#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os, re, sys, time, random, json, requests, subprocess, ctypes, base64, hmac, hashlib, struct
from seleniumbase import SB

# 环境变量配置(可以直接私库在双引号里填写)
EMAIL         = os.environ.get("EMAIL") or ""           # 邮箱必填，登录和通知使用
PASSWORD      = os.environ.get("PASSWORD") or ""        # 主用密码登录方式, 失败时才使用,必须填写
TG_CHAT_ID    = os.environ.get("TG_CHAT_ID") or ""      # TG chat id,不填写不通知，需和bot token一起填写生效
TG_BOT_TOKEN  = os.environ.get("TG_BOT_TOKEN") or ""    # TG bot token 
TOTP_SECRET   = os.environ.get("TOTP_SECRET") or ""     # 2FA 的 TOTP 密钥（Base32，可选）
TWO_FACTOR_CODE = os.environ.get("TWO_FACTOR_CODE") or ""  # 备用码（一次性，可选）
BACKUP_CODES_FILE = os.environ.get("BACKUP_CODES_FILE") or ""  # 备用码文件（每行一个 xxxx-xxxx）
BACKUP_CODES_USED_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backup_codes_used.txt")

BASE_URL = "https://bot-hosting.net"

_EARLY_COOKIE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cookies", "state.json")
if not (EMAIL and PASSWORD) and not os.path.exists(_EARLY_COOKIE) and not (os.environ.get("COOKIE_B64") or ""):
    print("ℹ️ 未配置 EMAIL/PASSWORD，且无 Cookie 缓存，脚本终止。")
    sys.exit(1)

# 截图目录（workflow 会把它作为 artifact 上传）
SHOT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "screenshots")
os.makedirs(SHOT_DIR, exist_ok=True)

def save_shot(sb, name="failure"):
    """保存当前页面截图到 screenshots/，返回路径；失败不抛异常。"""
    try:
        path = os.path.join(SHOT_DIR, f"{time.strftime('%Y%m%d-%H%M%S')}_{name}.png")
        sb.save_screenshot(path)
        print(f"📸 已保存截图: {path}")
        return path
    except Exception as e:
        print(f"⚠️ 截图失败: {type(e).__name__}: {e}")
        return None

def generate_totp(secret, digits=6, period=30, timestamp=None):
    """按 RFC 6238 生成 TOTP 6 位验证码。"""
    s = (secret or "").strip().replace(" ", "").upper()
    s += "=" * ((-len(s)) % 8)
    key = base64.b32decode(s, casefold=True)
    counter = int((time.time() if timestamp is None else timestamp) // period)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)

def handle_two_factor(sb):
    """处理登录后的两步验证页面（/login/2fa）。"""
    if "/login/2fa" not in sb.get_current_url():
        return False
    print("🔐 检测到两步验证页面")
    if TOTP_SECRET:
        try:
            code = generate_totp(TOTP_SECRET)
            print("🔑 使用 TOTP 验证码")
            return _submit_two_factor_code(sb, code, None)
        except Exception as e:
            print(f"⚠️ TOTP 验证码生成失败: {type(e).__name__}: {e}")

    # 收集备用码：文件（每行一个 xxxx-xxxx）+ 环境变量（逗号/换行分隔）
    codes = []
    if BACKUP_CODES_FILE and os.path.exists(BACKUP_CODES_FILE):
        try:
            text = open(BACKUP_CODES_FILE, "r", encoding="utf-8", errors="ignore").read()
            codes += re.findall(r"[A-Za-z0-9]{4}-[A-Za-z0-9]{4}", text)
        except Exception as e:
            print(f"⚠️ 读取备用码文件失败: {type(e).__name__}: {e}")
    if TWO_FACTOR_CODE:
        codes += re.findall(r"[A-Za-z0-9]{4}-[A-Za-z0-9]{4}", TWO_FACTOR_CODE)

    used = set()
    try:
        if os.path.exists(BACKUP_CODES_USED_FILE):
            used = set(x.strip().lower() for x in open(BACKUP_CODES_USED_FILE, encoding="utf-8", errors="ignore") if x.strip())
    except Exception:
        pass
    seen = set()
    codes = [c for c in codes if not (c.lower() in used or c.lower() in seen or seen.add(c.lower()))]

    if not codes:
        print("⚠️ 需要两步验证，但未配置 TOTP_SECRET、TWO_FACTOR_CODE 或可用备用码文件")
        return False
    print(f"🔑 使用备用码，剩余候选 {len(codes)} 个")
    try:
        if sb.is_element_present('button:contains("Use a backup code")'):
            sb.click('button:contains("Use a backup code")')
            sb.sleep(2)
    except Exception as e:
        print(f"⚠️ 切换备用码模式失败: {e}")

    for idx, code in enumerate(codes, 1):
        ok = _submit_two_factor_code(sb, code, BACKUP_CODES_USED_FILE)
        if ok:
            print(f"✅ 备用码 #{idx} 验证通过")
            return True
        try:
            text = sb.get_page_text()
        except Exception:
            text = ""
        if re.search(r"too many|rate.?limit|try again later", text, re.I):
            print("⚠️ 触发频率限制，停止继续尝试")
            break
        print(f"❌ 备用码 #{idx} 未通过，尝试下一个")
    return False

def _submit_two_factor_code(sb, code, used_file):
    """提交一个 2FA 验证码；成功时把备用码记入已用文件。"""
    try:
        if sb.is_element_present('#tf-code'):
            sb.input('#tf-code', code)
        else:
            sb.input('input[name="code"]', code)
        sb.sleep(2)
        # 输入 6 位 TOTP 后页面可能自动提交；已离开 2FA 页就不再点按钮
        if "/login/2fa" in sb.get_current_url():
            try:
                sb.click('button[type="submit"]', timeout=3)
            except Exception:
                pass
        sb.sleep(6)
        sb.wait_for_ready_state_complete()
        url = sb.get_current_url()
        print(f"📝 两步验证后URL: {url}")
        ok = "/login/2fa" not in url and "/login" not in url and "error=" not in url
        if ok and used_file:
            try:
                with open(used_file, "a", encoding="utf-8") as f:
                    f.write(code.strip().lower() + "\n")
            except Exception:
                pass
        return ok
    except Exception as e:
        print(f"⚠️ 两步验证提交异常: {type(e).__name__}: {e}")
        return False

# Cookie 缓存：Actions 里由 actions/cache 在多次运行之间保留 cookies/ 目录
COOKIE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cookies", "state.json")
COOKIE_B64 = os.environ.get("COOKIE_B64") or ""

def ensure_cookie_from_env():
    """首次运行且无缓存时，从 COOKIE_B64 secret（base64 的 state.json）恢复初始 Cookie。"""
    if os.path.exists(COOKIE_FILE) or not COOKIE_B64:
        return
    try:
        import base64
        raw = base64.b64decode(COOKIE_B64.encode()).decode("utf-8")
        json.loads(raw)  # 校验 JSON 合法
        os.makedirs(os.path.dirname(COOKIE_FILE), exist_ok=True)
        with open(COOKIE_FILE, "w", encoding="utf-8") as f:
            f.write(raw)
        print("🍪 已从 COOKIE_B64 secret 恢复初始 Cookie")
    except Exception as e:
        print(f"⚠️ COOKIE_B64 解析失败: {type(e).__name__}: {e}")

def load_cookies(sb) -> int:
    """把历史 Cookie 注入浏览器，返回成功注入条数；无缓存返回 0。"""
    try:
        ensure_cookie_from_env()
        if not os.path.exists(COOKIE_FILE):
            print("🍪 未找到历史 Cookie 缓存，跳过复用")
            return 0
        with open(COOKIE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        cookies = data.get("cookies") or []
        if not cookies:
            return 0
        sb.open(BASE_URL)  # 必须先在目标域下才能 add_cookie
        sb.wait_for_ready_state_complete()
        ok = 0
        fields = ("name", "value", "domain", "path", "expiry", "secure", "httpOnly", "sameSite")
        for c in cookies:
            ck = {k: c[k] for k in fields if isinstance(c, dict) and k in c and c[k] is not None}
            if ck.get("sameSite") not in (None, "Lax", "Strict", "None"):
                ck.pop("sameSite", None)
            try:
                sb.driver.add_cookie(ck)
                ok += 1
            except Exception:
                pass
        print(f"🍪 已注入历史 Cookie: {ok}/{len(cookies)} 条（保存于 {data.get('saved_at_human', '未知')}）")
        return ok
    except Exception as e:
        print(f"⚠️ 读取/注入 Cookie 失败: {type(e).__name__}: {e}")
        return 0

def save_cookies(sb):
    """把当前浏览器 Cookie 落盘，供下次运行复用（失败不影响主流程）。"""
    try:
        cookies = sb.get_cookies() or []
        os.makedirs(os.path.dirname(COOKIE_FILE), exist_ok=True)
        payload = {
            "saved_at": int(time.time()),
            "saved_at_human": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(time.time() + 8 * 3600)),
            "cookies": cookies,
        }
        with open(COOKIE_FILE, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False)
        print(f"🍪 已保存 {len(cookies)} 条 Cookie 到 {COOKIE_FILE}")
    except Exception as e:
        print(f"⚠️ 保存 Cookie 失败: {type(e).__name__}: {e}")

# 发送tg通知
def send_telegram_message(message: str):
    if not TG_BOT_TOKEN or not TG_CHAT_ID:
        print("⚠️ Telegram 未配置，跳过通知")
        return
    url = f"https://api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage"
    # 有代理先走代理，再用直连兜底（本地网络环境不同，两条路更稳）
    _px = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or ""
    routes = []
    if _px:
        routes.append((f"代理 {_px}", {"https": _px, "http": _px}))
    routes.append(("直连", None))
    for label, proxies in routes:
        for attempt in range(2):
            try:
                r = requests.post(
                    url,
                    json={"chat_id": TG_CHAT_ID, "text": message, "disable_web_page_preview": True},
                    timeout=20,
                    proxies=proxies,
                )
                if r.ok and r.json().get("ok"):
                    print(f"✅ Telegram 通知已发送（{label}）")
                    return
                print(f"⚠️ Telegram 返回异常({r.status_code}, {label}): {r.text[:150]}")
                break
            except Exception as e:
                print(f"❌ Telegram 发送失败({label}): {type(e).__name__}: {str(e)[:120]}")
                time.sleep(1)

# 通知格式
def format_notification(status: str, extra: str = "", error: str = "", expiry_date: str = "") -> str:
    local_time = time.gmtime(time.time() + 8 * 3600)
    now = time.strftime("%Y-%m-%d %H:%M:%S", local_time)
    if not EMAIL:
        masked_email = "Cookie 会话"
    elif '@' in EMAIL:
        name, domain = EMAIL.split('@', 1)
        if len(name) > 4:
            masked_email = f"{name[:2]}****{name[-2:]}@{domain}"
        else:
            masked_email = f"{name}@{domain}"
    else:
        masked_email = EMAIL[:2] + '****'
    
    lines = [
        "🇫🇮 Bot-hosting 续期通知",
        "",
        f"{status}",
        f"👤 登录账户: {masked_email}",
    ]
    if expiry_date:
        lines.append(f"📅 到期时间: {expiry_date}")
    if extra:
        lines.append(extra)
    if error:
        lines.append(f"⚠️ 错误信息: {error}")
    lines.append(f"⏱️ 登录时间: {now}")
    return "\n".join(lines)

# 统一失败处理：保存截图 + 发送通知 + 以非零退出码结束（Actions 会变红并上传 artifact）
def fail(sb, status: str, error: str, expiry_date: str = ""):
    save_shot(sb, "failure")
    send_telegram_message(format_notification(status, error=error, expiry_date=expiry_date))
    print(f"❌ 失败退出(exit 1): {status} / {error}")
    sys.exit(1)

# ---------- 基础工具 ----------
def js(sb, script, default=None, errors=None):
    try:
        result = sb.execute_script(script)
        return default if result is None else result
    except Exception as e:
        if errors is not None:
            errors.append(f"execute_script: {type(e).__name__}: {e}")
        try:
            result = sb.cdp.evaluate("(function(){ " + script + " })()")
            return default if result is None else result
        except Exception as e2:
            if errors is not None:
                errors.append(f"cdp.evaluate: {type(e2).__name__}: {e2}")
            return default

# Turnstile 定位失败时的现场诊断快照
def diag_turnstile_dom(sb, errors=None):
    snap = js(sb, """
        var out = [];
        var ifr = document.querySelectorAll('iframe');
        out.push('top-doc iframes: ' + ifr.length);
        for (var i = 0; i < ifr.length; i++) {
            var r = ifr[i].getBoundingClientRect();
            out.push('iframe w=' + Math.round(r.width) + ' h=' + Math.round(r.height) + ' src=' + (ifr[i].src || '').slice(0, 90));
        }
        var ts = document.querySelectorAll('[class*="turnstile"], [id*="turnstile"], input[name="cf-turnstile-response"]');
        out.push('turnstile-ish elements: ' + ts.length);
        for (var j = 0; j < ts.length; j++) {
            var rr = ts[j].getBoundingClientRect();
            var cls = (typeof ts[j].className === 'string') ? ts[j].className : (ts[j].getAttribute('class') || '');
            out.push(' - ' + ts[j].tagName + ' class=' + cls + ' w=' + Math.round(rr.width) + ' h=' + Math.round(rr.height));
        }
        out.push('window.turnstile=' + (typeof window.turnstile) + ' readyState=' + document.readyState);
        return out.join('\\n');
    """, "")
    for line in str(snap).splitlines():
        print("   [diag] " + line)
    if errors:
        for err in errors:
            print("   [diag][exec-error] " + str(err)[:200])

#  页面注入脚本
# Turnstile token（官方 JS 接口 或 表单隐藏域），未通过时为空串
TURNSTILE_TOKEN_JS = """
try { if (window.turnstile && window.turnstile.getResponse) {
        var t = window.turnstile.getResponse(); if (t) return t; } } catch (e) {}
var el = document.querySelector('input[name="cf-turnstile-response"]');
return el ? (el.value || '') : '';
"""

TURNSTILE_EXISTS_JS = """
return document.querySelector(
    'input[name="cf-turnstile-response"], iframe[src*="challenges.cloudflare.com"], .cf-turnstile'
) !== null;
"""
TS_COORDS_JS = """
function findWidget(root) {
    var els = root.querySelectorAll(
        'iframe[src*="challenges.cloudflare.com"], .cf-turnstile, [id*="cf-chl"]');
    for (var i = 0; i < els.length; i++) {
        var r = els[i].getBoundingClientRect();
        if (r.width > 50 && r.height > 20) return els[i];
    }
    var all = root.querySelectorAll('*');
    for (var j = 0; j < all.length; j++) {
        if (all[j].shadowRoot) {
            var f = findWidget(all[j].shadowRoot);
            if (f) return f;
        }
    }
    return null;
}
function boxFromTokenInput() {
    var el = document.querySelector('input[name="cf-turnstile-response"]');
    var cur = el ? el.parentElement : null;
    for (var k = 0; k < 6 && cur; k++) {
        var r = cur.getBoundingClientRect();
        if (r.width > 100 && r.width < 600 && r.height > 30 && r.height < 140) return cur;
        cur = cur.parentElement;
    }
    return null;
}
var hit = findWidget(document) || boxFromTokenInput();
if (!hit) return null;
var hr = hit.getBoundingClientRect();
return {cx: Math.round(hr.x + 30), cy: Math.round(hr.y + hr.height / 2)};
"""

# Turnstile 脚本异步渲染，轮询等待组件出现
def wait_turnstile_present(sb, timeout=12):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if js(sb, TURNSTILE_EXISTS_JS, False):
            return True
        time.sleep(1)
    return False

def _activate_window():
    if os.name == "nt":
        return

    for cls in ["chrome", "chromium", "Chromium", "Chrome", "google-chrome"]:
        try:
            r = subprocess.run(["xdotool", "search", "--onlyvisible", "--class", cls], capture_output=True, text=True, timeout=3)
            wids = [w for w in r.stdout.strip().split("\n") if w.strip()]
            if wids:
                subprocess.run(["xdotool", "windowactivate", "--sync", wids[0]], timeout=3, stderr=subprocess.DEVNULL)
                time.sleep(0.2)
                return
        except Exception:
            pass
    try:
        subprocess.run(["xdotool", "getactivewindow", "windowactivate"], timeout=3, stderr=subprocess.DEVNULL)
    except Exception:
        pass

def _windows_mouse_click(x: int, y: int):
    try:
        user32 = ctypes.windll.user32
        user32.SetCursorPos(int(x), int(y))
        time.sleep(0.08)
        user32.mouse_event(0x0002, 0, 0, 0, 0)
        time.sleep(0.03)
        user32.mouse_event(0x0004, 0, 0, 0, 0)
    except Exception:
        pass

def _cdp_click_at(sb, x: float, y: float) -> bool:
    """用 CDP 在页面视口坐标点击，不依赖系统鼠标和窗口前台（锁屏时也能用）。"""
    try:
        try:
            if hasattr(sb, "cdp") and hasattr(sb.cdp, "bring_active_window_to_front"):
                sb.cdp.bring_active_window_to_front()
        except Exception:
            pass
        sb.driver.execute_cdp_cmd("Input.dispatchMouseEvent", {
            "type": "mouseMoved", "x": float(x), "y": float(y), "button": "none"
        })
        time.sleep(0.05)
        sb.driver.execute_cdp_cmd("Input.dispatchMouseEvent", {
            "type": "mousePressed", "x": float(x), "y": float(y),
            "button": "left", "clickCount": 1
        })
        time.sleep(0.05)
        sb.driver.execute_cdp_cmd("Input.dispatchMouseEvent", {
            "type": "mouseReleased", "x": float(x), "y": float(y),
            "button": "left", "clickCount": 1
        })
        return True
    except Exception as e:
        print(f"⚠️ CDP 点击失败: {type(e).__name__}: {e}")
        return False

def _xdotool_click(x: int, y: int):
    if os.name == "nt":
        _windows_mouse_click(x, y)
        return

    _activate_window()
    try:
        subprocess.run(["xdotool", "mousemove", "--sync", str(x), str(y)], timeout=3, stderr=subprocess.DEVNULL)
        time.sleep(0.15)
        subprocess.run(["xdotool", "click", "1"], timeout=2, stderr=subprocess.DEVNULL)
    except Exception:
        os.system(f"xdotool mousemove {x} {y} click 1 2>/dev/null")

def turnstile_token(sb) -> str:
    token = js(sb, TURNSTILE_TOKEN_JS, "")
    return token if isinstance(token, str) else ""

def _click_turnstile(sb, locate_timeout=10) -> bool:
    coords = None
    errors = []
    deadline = time.time() + locate_timeout
    while time.time() < deadline:
        coords = js(sb, TS_COORDS_JS, None, errors)
        if coords:
            break
        time.sleep(1)
    if not coords:
        print("⚠️ 无法定位 Turnstile 坐标, 打印现场诊断:")
        diag_turnstile_dom(sb, errors)
        return False

    try:
        wi = js(sb, "return '' + (window.screenX || 0) + '|' + (window.screenY || 0) + '|' +"
                    " window.outerHeight + '|' + window.innerHeight;", "")
        parts = str(wi).split("|")
        sx, sy = int(parts[0] or 0), int(parts[1] or 0)
        bar = int(parts[2] or 800) - int(parts[3] or 768)
        ax = int(coords["cx"]) + sx
        ay = int(coords["cy"]) + sy + bar
        print(f"🖱️ 底层点击 Turnstile ({ax}, {ay})")
        _xdotool_click(ax, ay)
        time.sleep(3)
        return True
    except Exception as e:
        print(f"⚠️ 底层点击失败: {e}")
        return False

def click_turnstile(sb) -> bool:
    # 1) 优先用 CDP Input.dispatchMouseEvent：不依赖系统鼠标，锁屏/窗口被遮挡时也能点
    coords = js(sb, TS_COORDS_JS, None)
    if coords:
        try:
            if _cdp_click_at(sb, coords["cx"], coords["cy"]):
                print(f"🖱️ CDP 点击 Turnstile ({coords['cx']},{coords['cy']})")
                time.sleep(3)
                return True
        except Exception as e:
            print(f"⚠️ CDP 坐标点击异常: {e}")
    # 2) SeleniumBase 自带的 CDP captcha 点击
    try:
        if hasattr(sb, "cdp") and hasattr(sb.cdp, "click_captcha"):
            print("🖱️ 兜底调用 sb.cdp.click_captcha ...")
            sb.cdp.click_captcha()
            return True
    except Exception as e:
        print(f"⚠️ click_captcha 出错: {e}")
    # 3) 最后才用系统级鼠标（锁屏下可能失效）
    if _click_turnstile(sb):
        return True
    coords = js(sb, TS_COORDS_JS)
    if coords:
        try:
            if hasattr(sb, "cdp") and hasattr(sb.cdp, "gui_click_x_y"):
                print(f"🖱️ 坐标点击 Turnstile ({coords['cx']},{coords['cy']})")
                sb.cdp.gui_click_x_y(int(coords["cx"]), int(coords["cy"]))
                return True
        except Exception as e:
            print(f"⚠️ 坐标点击失败: {e}")
    return False

def solve_turnstile(sb, timeout=90, tag="Turnstile", first_wait=8) -> bool:
    if turnstile_token(sb):
        return True

    deadline = time.time() + timeout
    next_click = time.time() + first_wait
    clicks = 0
    while time.time() < deadline:
        if turnstile_token(sb):
            print(f"✅ {tag}已通过(已获取 token)")
            return True
        if time.time() >= next_click:
            clicks += 1
            print(f"🖱️ 第 {clicks} 次点击 Turnstile 验证框...")
            click_turnstile(sb)
            next_click = time.time() + 10 + random.uniform(0, 3)
        time.sleep(2)
    ok = bool(turnstile_token(sb))
    print(f"{'✅' if ok else '❌'} {tag}{'已通过' if ok else '未通过'}")
    return ok

def handle_turnstile(sb) -> bool:
    print("🛡️ 处理 Turnstile 验证...")
    return solve_turnstile(sb, timeout=90, tag="Turnstile", first_wait=8)
    
# 获取当前出口ip
def get_current_ip(proxy_server: str = "") -> str:
    proxies = None
    if proxy_server:
        proxies = {"http": proxy_server, "https": proxy_server}
    response = requests.get("https://api.ip.sb/ip", proxies=proxies, timeout=15)
    response.raise_for_status()
    return response.text.strip()

# 时间格式化
def format_countdown(countdown_str: str) -> str:
    try:
        h, m, _ = countdown_str.split(':')
        h = int(h)
        m = int(m)
        if h > 0:
            return f"{h}h{m}min"
        else:
            return f"{m}min"
    except:
        return countdown_str

# 归一化日期为 YYYY/MM/DD
def normalize_date(date_str: str) -> str:
    parts = date_str.split('/')
    if len(parts) == 3:
        if len(parts[2]) == 4:   # MM/DD/YYYY
            return f"{parts[2]}/{int(parts[0]):02d}/{int(parts[1]):02d}"
        if len(parts[0]) == 4:   # YYYY/MM/DD
            return f"{parts[0]}/{int(parts[1]):02d}/{int(parts[2]):02d}"
    return date_str

DATE_RE = r"(\d{4}/\d{1,2}/\d{1,2}|\d{1,2}/\d{1,2}/\d{4})"

# 获取过期日期
DATE_RE = r"(\d{1,2}\s+[A-Za-z]{3,9}\s+\d{4}|\d{1,2}/\d{1,2}/\d{4}|\d{4}-\d{2}-\d{2})"
def extract_expiry_date(page_source: str) -> str:
    patterns = [
        r"[Ee]xpires\s*[:\-]?\s*" + DATE_RE,   # 优先匹配包含 "Expires" 的
        DATE_RE,                                # 兜底匹配
    ]
    
    for pattern in patterns:
        match = re.search(pattern, page_source)
        if match:
            # match.group(1) 现在能准确拿到完整的日期字符串
            return normalize_date(match.group(1))
            
    return None

# 优先从 DOM 的 st-meta 元素提取到期日期 (不依赖页面语言)
def get_expiry_from_dom(sb) -> str:
    for selector in ['span.st-meta', '.st-meta', '[class*="st-meta"]']:
        try:
            if sb.is_element_present(selector):
                match = re.search(DATE_RE, sb.get_text(selector))
                if match:
                    return normalize_date(match.group(1))
        except Exception:
            pass
    return None

# 主流程
def main():
    print("#" * 25)
    print("   Bot-hosting 自动续期")
    print("#" * 25)

    IS_PROXY = os.environ.get("IS_PROXY", "false").lower() == "true"
    PROXY_SERVER = os.environ.get("PROXY_SERVER", "").strip() or "http://127.0.0.1:1080"
    HEADLESS = os.environ.get("HEADLESS", "false").lower() == "true" 

    sb_kwargs = {"uc": True, "headless": HEADLESS, "locale_code": "en-US"}
    # 锁屏/窗口被遮挡时尽量不让 Chrome 节流渲染与定时器
    sb_kwargs["chromium_arg"] = ",".join([
        "--disable-background-timer-throttling",
        "--disable-backgrounding-occluded-windows",
        "--disable-renderer-backgrounding",
        "--disable-features=CalculateNativeWinOcclusion",
    ])
    # 本地 Windows 运行支持：指定便携版 Chrome 与固定用户目录
    if os.environ.get("CHROME_BINARY"):
        sb_kwargs["binary_location"] = os.environ["CHROME_BINARY"]
    if os.environ.get("USER_DATA_DIR"):
        sb_kwargs["user_data_dir"] = os.environ["USER_DATA_DIR"]

    if IS_PROXY:
        print(f"🔗 挂载代理: {PROXY_SERVER}")
        sb_kwargs["proxy"] = PROXY_SERVER
    else:
        print("🍭 未使用代理，直连访问")

    with SB(**sb_kwargs) as sb:
        try:
            ip = get_current_ip(PROXY_SERVER if IS_PROXY else "")
            print(f"📍 当前出口IP: {ip}")
        except Exception as e:
            print(f"⚠️ 获取出口 IP 失败: {e}")

        login_ok = False

        # 账号密码登录（密码不过期，唯一登录方式；整段兜异常，失败只标记 login_ok=False 走统一失败通知）
        # 本地运行：只要存在 Cookie 缓存也进入，先试 Cookie 复用
        if os.path.exists(COOKIE_FILE) or (EMAIL and PASSWORD):
            print("🚀 启动浏览器...")
            try:
                # 1) 先尝试复用历史 Cookie：命中就完全跳过登录与 Turnstile
                if load_cookies(sb) > 0:
                    print(f"🌐 校验登录态: {BASE_URL}/dash/billings")
                    sb.open(f"{BASE_URL}/dash/billings")
                    sb.wait_for_ready_state_complete()
                    sb.sleep(3)
                    pre_url = sb.get_current_url()
                    print(f"📝 登录态校验URL: {pre_url}")
                    if "/dash/billings" in pre_url and "/login" not in pre_url and "error=" not in pre_url:
                        login_ok = True
                        print("✅ 复用历史 Cookie 登录成功，已跳过登录与 Turnstile")

                # 2) Cookie 不存在或已失效，走完整账号密码登录（会消耗一次 Turnstile）
                if not login_ok:
                    if not (EMAIL and PASSWORD):
                        print("⚠️ 历史 Cookie 已失效，且未配置 EMAIL/PASSWORD，无法完成完整登录")
                if not login_ok and (EMAIL and PASSWORD):
                    print(f"🌐 访问 {BASE_URL}/login")
                    sb.open(f"{BASE_URL}/login")
                    sb.wait_for_ready_state_complete()
                    sb.sleep(3)
                    sb.click('button[type="submit"]') # 点击 Continue with email 按钮
                    sb.sleep(12)  # 等待页面加载
                    print(f"📧 填写邮箱...")
                    sb.input('input[type="email"]', EMAIL)
                    sb.sleep(1)
                    print(f"🔑 填写密码...")
                    sb.input('input[type="password"]', PASSWORD)
                    sb.sleep(3)

                    if wait_turnstile_present(sb):
                        if not handle_turnstile(sb):
                            print("❌ 登录界面的 Turnstile 验证失败，尝试兜底点击...")
                            try:
                                sb.cdp.click_captcha()  # 再次尝试点击 Turnstile 验证
                                sb.sleep(4)
                            except Exception as e:
                                print(f"⚠️ 兜底点击失败: {e}")
                            save_shot(sb, "turnstile_failed")
                    else:
                        print("ℹ️ 未检测到 Turnstile")
                    sb.sleep(1)
                    sb.click('button[type="submit"]') # 点击登录按钮
                    print("🖱️ 提交登录按钮")
                    sb.sleep(6)  # 等待页面加载
                    sb.wait_for_ready_state_complete()
                    after_login_url = sb.get_current_url()
                    print(f"📝 登录后URL: {after_login_url}")
                    if "/login/2fa" in after_login_url:
                        if handle_two_factor(sb):
                            print("✅ 两步验证通过")
                        else:
                            print(f"❌ 两步验证未完成，当前URL: {sb.get_current_url()}")
                    sb.open(f"{BASE_URL}/dash/billings")
                    sb.wait_for_ready_state_complete()
                    sb.sleep(3)
                    current_url = sb.get_current_url()
                    current_title = sb.get_title()
                    print(f"📝 当前URL: {current_url}, Title: {current_title}")

                    if "/dash/billings" in current_url and "/login" not in current_url and "error=" not in current_url:
                        login_ok = True
                        print("✅ Password 登录成功,当前已到达账单页")
                    else:
                        print(f"❌ Password 登录后仍未到达账单页，当前URL: {current_url}")
            except Exception as e:
                print(f"❌ Password 登录过程异常: {type(e).__name__}: {str(e)[:150]}")

        if not login_ok:
            fail(sb, "❌ 登录失败", "Password 登录失败（Turnstile 未通过或账号密码错误）")

        # 登录态有效，刷新 Cookie 缓存（滚动有效期）
        save_cookies(sb)

        # 提取当前到期日期
        sb.sleep(3)
        try:
            page_source = sb.get_page_text() + "\n" + sb.get_page_source()
        except Exception:
            page_source = sb.get_page_source()
        current_expiry = get_expiry_from_dom(sb) or extract_expiry_date(page_source)
        if current_expiry:
            print(f"📅 当前到期日期: {current_expiry}")
        else:
            print("⚠️ 未能提取当前到期日期")

        # 寻找外部续期按钮
        outer_renew_selector = None
        countdown_text = None
        possible_selectors = [
            'type:button("Renew free plan")',
            'button:contains("Renew free plan")',
            '[class*="btn btn-primary btn-sm"]',
        ]

        for selector in possible_selectors:
            try:
                if sb.is_element_visible(selector):
                    button_text = sb.get_text(selector)
                    # "Renew in HH:MM:SS" / "Renewal cooldown HH:MM:SS" 都表示冷却中, 时间为距可续期的剩余时长
                    match = re.search(r"(?:Renew in|Renewal cooldown)\s+(\d{1,2}:\d{2}:\d{2})", button_text, re.I)
                    if match:
                        countdown_text = match.group(1)
                        print(f"⏳ 续期冷却中, 未到续期时间: '{button_text}'")
                        break
                    elif "Renew" in button_text:
                        outer_renew_selector = selector
                        print(f"✅ 续期按钮可用: '{button_text}'")
                        break
            except Exception as e:
                pass

        # 点击外部续期按钮等待弹窗
        if outer_renew_selector:
            print("🔄 点击外部续期按钮，等待验证窗口...")
            try:
                sb.sleep(2)
                sb.click(outer_renew_selector)
                sb.sleep(15)  # 等待模态框加载，可能因网络因素加载慢
            except Exception as e:
                print(f"❌ 点击外部按钮失败: {e}")
                fail(sb, "❌ 续期失败", f"点击外部续期按钮出错: {e}")

            # 处理弹窗中的 Turnstile
            turnstile_passed = True  # 未检测到 Turnstile 时视为无需验证
            if wait_turnstile_present(sb):
                turnstile_passed = handle_turnstile(sb)
                if not turnstile_passed:
                    print("❌ Turnstile 验证失败，尝试兜底点击...")
                    try:
                        sb.cdp.click_captcha()  # 再次尝试点击 Turnstile 验证
                        sb.sleep(4)
                        turnstile_passed = bool(turnstile_token(sb))
                    except Exception as e:
                        print(f"⚠️ 兜底点击失败: {e}")
                    save_shot(sb, "turnstile_failed")
            else:
                print("ℹ️ 未检测到 Turnstile")

            if not turnstile_passed:
                print("❌ Turnstile 验证最终未通过，脚本退出")
                fail(sb, "❌ 续期失败", "续期弹窗的 Turnstile 验证未通过")

            # 点击续期按钮
            print("⏳ 等待续期按钮可用并点击...")
            time.sleep(5) 

            modal_button_clicked = False
            try:
                selector = 'div[role="dialog"] button.btn-primary' 
                sb.click(selector, timeout=8)
                modal_button_clicked = True
                print("✅ 已点击续期按钮")
            except Exception as e:
                print(f"续期按钮点击失败: {e}")

            sb.sleep(5)
            sb.refresh()
            print("⏳ 等待新的过期时间...")
            sb.wait_for_ready_state_complete()
            sb.sleep(3)

            # 提取新的到期日期和倒计时
            try:
                new_page_text = sb.get_page_text() + "\n" + sb.get_page_source()
            except Exception:
                new_page_text = sb.get_page_source()
            new_expiry = get_expiry_from_dom(sb) or extract_expiry_date(new_page_text)
            new_match = re.search(r"(?:Renewal cooldown|Renew in)\s+(\d{1,2}:\d{2}:\d{2})", new_page_text)
            if new_match:
                new_countdown = new_match.group(1)
                print(f"✅ 续期成功！新的倒计时: {new_countdown}")
                if new_expiry:
                    print(f"📅 新的到期日期: {new_expiry}")
                send_telegram_message(
                    format_notification(
                        "✅ 续期成功",
                        extra=f"⏱️ 可续期时间: {format_countdown(new_countdown)}后",
                        expiry_date=new_expiry or "（未获取到）"
                    )
                )
            else:
                if new_expiry and new_expiry != current_expiry:
                    print(f"✅ 续期成功，到期日期已更新为: {new_expiry}")
                    send_telegram_message(
                        format_notification(
                            "✅ 续期成功",
                            extra="到期日期已更新",
                            expiry_date=new_expiry
                        )
                    )
                else:
                    print("⚠️ 续期结果未知，到期日期未变化，请手动检查")
                    fail(
                        sb,
                        "⚠️ 续期可能未成功",
                        "到期日期未变化，请登录后台检查",
                        expiry_date=current_expiry or "（未获取到）",
                    )

        else:
            if countdown_text:
                friendly = format_countdown(countdown_text)
                print(f"⏳ 未到续期时间，倒计时: {countdown_text} ({friendly})")
                send_telegram_message(
                    format_notification(
                        "⏳ 未到续期时间",
                        extra=f"⏱️ 可续期时间: {friendly}后",
                        expiry_date=current_expiry or "（未获取到）"
                    )
                )
            else:
                print("ℹ️ 未找到续期按钮或倒计时，状态未知")
                send_telegram_message(
                    format_notification(
                        "ℹ️ 无需续期",
                        extra="当前状态未知，请手动检查",
                        expiry_date=current_expiry or "（未获取到）"
                    )
                )

        print("🏁 脚本执行完毕")

if __name__ == "__main__":
    main()
