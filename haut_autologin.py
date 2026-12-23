#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HAUT portal auto-login for Windows and Termux. Credentials stay in RAM only."""
import argparse, base64, datetime, getpass, hashlib, hmac, http.client, http.cookiejar, json, os, random, time
import re, shutil, signal, socket, ssl, subprocess, sys, threading, traceback
import urllib.error, urllib.parse, urllib.request

# Values below are confirmed from the HAUT Srun portal page/JS (2026-11-10).
# Never put a student ID or password in this file.
CONFIG = {
    "PORTAL_CHECK_URL": "http://connect.rom.miui.com/generate_204",
    "LOGIN_URL": "http://172.16.154.130/cgi-bin/srun_portal",
    "SESSION_URL": "",                     # confirmed: challenge API needs no pre-GET cookie
    "HEARTBEAT_URL": "",                   # confirmed: Srun portal has no heartbeat endpoint
    "FIELD_USER": "username",
    "FIELD_PASS": "password",
    "FIELD_OPERATOR": "",                  # HAUT Srun has no operator field
    "OPERATOR_CODE": "",
    "EXTRA_FIELDS": {"ac_id": "1", "n": "200", "type": "1", "double_stack": "0"},
    "POST_ENCODING": "utf-8",
    "ONLINE_MARKERS": [],                  # online is HTTP 204 from PORTAL_CHECK_URL
    "DUP_LOGIN_MARKER": ["ip_already_online_error"],
    "AUTH_FAIL_MARKERS": ["login_error"],
    "CHECK_ONLINE_PATTERN": "204",
    "VERIFY_SSL": True,
}

# === CORE LOGIC (PLATFORM-INDEPENDENT) ===
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
POLL_INTERVAL, LOGIN_ATTEMPTS, AUTH_COOLDOWN, TCP_CHECK_HOST = 5.0, 3, 300.0, "www.baidu.com"
ALLOWED_SSIDS = ("HAUT", "STU_HAUT")  # HAUT campus SSIDs
_DEBUG, _SECRETS, _SSID_WARNED, _AUTH_UNTIL = False, set(), False, 0.0
try: _TTY = bool(sys.stdout and sys.stdout.isatty())
except Exception: _TTY = False
_EVENTS = {"START", "SSID_SKIP", "SSID_OK", "ONLINE", "OFFLINE", "LOGIN_TRY",
           "LOGIN_SUCCESS", "LOGIN_FAIL", "RETRY", "EXIT"}
_COLORS = {"INFO": "\033[32m", "WARN": "\033[33m", "ERROR": "\033[31m",
           "DEBUG": "\033[36m"}
_SENSITIVE = re.compile(r"pass(?:word)?|passwd|pwd|secret|token", re.I)
def _is_todo(value):
    return isinstance(value, str) and "TODO_FILL_ME" in value
def register_secret(password):
    """Remember only in-memory encodings for log redaction."""
    if not password: return
    _SECRETS.add(password)
    for enc in {CONFIG["POST_ENCODING"], "utf-8"}:
        try:
            _SECRETS.add(urllib.parse.quote_plus(password, encoding=enc))
            _SECRETS.add(urllib.parse.quote(password, encoding=enc))
        except (LookupError, UnicodeError): pass
def sanitize(value):
    """Redact password keys and literal password variants from any text."""
    if isinstance(value, dict):
        return " ".join("{}={}".format(k, "***" if str(k) == str(CONFIG["FIELD_PASS"])
                                       or _SENSITIVE.search(str(k)) else sanitize(v))
                        for k, v in value.items())
    if isinstance(value, (list, tuple, set)): return ",".join(sanitize(v) for v in value)
    text = str(value)
    for secret in sorted(_SECRETS, key=len, reverse=True):
        if secret: text = text.replace(secret, "***")
    keys = re.escape(str(CONFIG["FIELD_PASS"])) + "|pass(?:word)?|passwd|pwd"
    return re.sub(r'(?i)((?:"?(?:' + keys + r')"?)\s*[=:]\s*"?)[^"&\s,]+',
                  r"\1***", text)
def log(level, event, **fields):
    """Unified single-line console log; intentionally no file logging."""
    # Future file logging must rotate at a 1 MB per-file hard limit.
    if level == "DEBUG" and not _DEBUG: return
    level = level if level in ("INFO", "WARN", "ERROR", "DEBUG") else "INFO"
    event = event if event in _EVENTS else "START"
    parts = []
    for key, value in fields.items():
        text = sanitize(value).replace("\r", "\\r").replace("\n", "\\n")
        if not text or re.search(r"\s", text):
            text = '"{}"'.format(text.replace('"', "'"))
        parts.append("{}={}".format(key, text))
    line = "{} | {:<4} | {}".format(
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), level, event)
    if parts: line += " | " + " ".join(parts)
    if _TTY: line = _COLORS.get(level, "") + line + "\033[0m"
    try: print(line, flush=True)
    except Exception: pass
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args): return None
_COOKIE_JAR, _OPENER, _PROBE_OPENER = http.cookiejar.CookieJar(), None, None
_HTTP_READY, _SSL_WARNED = False, False
def _init_http():
    global _OPENER, _PROBE_OPENER, _HTTP_READY, _SSL_WARNED
    if _HTTP_READY: return
    if not CONFIG["VERIFY_SSL"] and not _SSL_WARNED:
        log("WARN", "START", warning="SSL_VERIFY_DISABLED"); _SSL_WARNED = True
    context = None if CONFIG["VERIFY_SSL"] else ssl._create_unverified_context()
    common = [urllib.request.HTTPCookieProcessor(_COOKIE_JAR)]
    if context is not None:
        common.append(urllib.request.HTTPSHandler(context=context))
    _OPENER = urllib.request.build_opener(*common)
    _PROBE_OPENER = urllib.request.build_opener(*(common + [_NoRedirect()]))
    _HTTP_READY = True
def _request(url, data=None, no_redirect=False):
    _init_http()
    if not isinstance(url, str) or not url or _is_todo(url):
        raise RuntimeError("URL_NOT_CONFIGURED")
    headers = {"User-Agent": UA, "Accept": "*/*"}
    if data is not None:
        headers["Content-Type"] = ("application/x-www-form-urlencoded; charset="
                                   + CONFIG["POST_ENCODING"])
    req = urllib.request.Request(url, data=data, headers=headers,
                                 method="POST" if data is not None else "GET")
    opener = _PROBE_OPENER if no_redirect else _OPENER
    try:
        with opener.open(req, timeout=5) as resp:
            return int(resp.getcode()), resp.read()
    except urllib.error.HTTPError as exc:
        try: payload = exc.read()
        except Exception: payload = b""
        return int(exc.code), payload
    except (urllib.error.URLError, TimeoutError, OSError,
            http.client.HTTPException, ValueError) as exc:
        raise RuntimeError("{}: {}".format(type(exc).__name__, exc)) from exc
def _tcp_probe():
    try:
        with socket.create_connection((TCP_CHECK_HOST, 443), timeout=5):
            log("DEBUG", "ONLINE", fallback="tcp443", result="open"); return True
    except OSError as exc:
        log("DEBUG", "OFFLINE", fallback="tcp443", result="closed",
            detail=sanitize(exc)); return False

def _check_online():
    try:
        status, raw = _request(CONFIG["PORTAL_CHECK_URL"], no_redirect=True)
    except Exception as exc:
        log("DEBUG", "OFFLINE", reason="portal_probe_failed",
            detail=sanitize(exc)); return _tcp_probe()
    body = raw.decode("utf-8", "replace")
    if status == 204: return True
    if status in (301, 302, 303, 307, 308):
        if CONFIG["CHECK_ONLINE_PATTERN"] == "302" and status in (302, 307):
            log("DEBUG", "ONLINE", reason="configured_302_pattern", status=status)
            return True
        log("DEBUG", "OFFLINE", reason="redirect_hijack", status=status); return False
    if status == 200:
        if any(str(m) and not _is_todo(m) and str(m) in body
               for m in CONFIG["ONLINE_MARKERS"]): return True
        log("DEBUG", "OFFLINE", reason="login_page_body", status=status); return False
    if status >= 500:
        log("WARN", "OFFLINE", reason="portal_5xx", status=status)
        return _tcp_probe()
    log("WARN", "OFFLINE", reason="probe_ambiguous", status=status); return False

_SRUN_STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_SRUN_ALPHABET = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"
def _srun_pack(text, tail):
    v = [0] * ((len(text) + 3) // 4)
    for i, ch in enumerate(text):
        v[i >> 2] = (v[i >> 2] | (ord(ch) << ((i & 3) * 8))) & 0xFFFFFFFF
    if tail: v.append(len(text))
    return v
def _srun_xencode(text, key):
    v, k = _srun_pack(text, True), _srun_pack(key, False)
    k += [0] * (4 - len(k))
    n, z, y, d = len(v) - 1, v[-1], v[0], 0
    for _ in range(6 + 52 // (n + 1)):
        d = (d + 0x9E3779B9) & 0xFFFFFFFF
        e = (d >> 2) & 3
        for p in range(n):
            y = v[p + 1]
            mix = ((z >> 5) ^ ((y << 2) & 0xFFFFFFFF)) + (((y >> 3) ^ ((z << 4) & 0xFFFFFFFF)) ^ (d ^ y)) + (k[(p & 3) ^ e] ^ z)
            z = (v[p] + mix) & 0xFFFFFFFF; v[p] = z
        y = v[0]
        mix = ((z >> 5) ^ ((y << 2) & 0xFFFFFFFF)) + (((y >> 3) ^ ((z << 4) & 0xFFFFFFFF)) ^ (d ^ y)) + (k[(n & 3) ^ e] ^ z)
        z = (v[n] + mix) & 0xFFFFFFFF; v[n] = z
    return bytes(b for x in v for b in (x & 255, (x >> 8) & 255, (x >> 16) & 255, (x >> 24) & 255))
def _srun_info(user, password, ip, acid, token):
    data = {"username": user, "password": password, "ip": ip, "acid": acid, "enc_ver": "srun_bx1"}
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return "{SRBX1}" + base64.b64encode(_srun_xencode(raw, token)).decode("ascii").translate(
        str.maketrans(_SRUN_STD, _SRUN_ALPHABET))
def _jsonp(text):
    body = text.strip()
    if body.endswith(")") and "(" in body: body = body[body.find("(") + 1:-1]
    return json.loads(body)
def _login(user, password):
    global _AUTH_UNTIL
    if (_is_todo(CONFIG["LOGIN_URL"]) or _is_todo(CONFIG["FIELD_USER"])
            or _is_todo(CONFIG["FIELD_PASS"])):
        log("WARN", "LOGIN_FAIL", reason="CONFIG_INCOMPLETE"); return False
    extra = CONFIG["EXTRA_FIELDS"] or {}
    acid = str(extra.get("ac_id", "1")); n = str(extra.get("n", "200"))
    typ = str(extra.get("type", "1")); ds = str(extra.get("double_stack", "0"))
    challenge_url = CONFIG["LOGIN_URL"].rsplit("/", 1)[0] + "/get_challenge"
    retry_reason = "UNKNOWN"
    for attempt in range(1, LOGIN_ATTEMPTS + 1):
        if _STOP.is_set(): return False
        _COOKIE_JAR.clear()
        log("INFO", "LOGIN_TRY", attempt=attempt)
        try:
            qs = urllib.parse.urlencode({"callback": "cb", "username": user},
                                        encoding=CONFIG["POST_ENCODING"])
            status, raw = _request(challenge_url + "?" + qs)
            if status >= 500: raise RuntimeError("CHALLENGE_HTTP_{}".format(status))
            if status in (401, 403):
                log("WARN", "LOGIN_FAIL", reason="AUTH_REJECTED", status=status)
                return False
            chal = _jsonp(raw.decode("utf-8", "replace"))
            if chal.get("error") != "ok":
                log("WARN", "LOGIN_FAIL", reason="CHALLENGE_REJECTED",
                    error=sanitize(chal.get("error"))); return False
            token, ip = str(chal["challenge"]), str(chal.get("client_ip", ""))
            info = _srun_info(user, password, ip, acid, token)
            hmd5 = hmac.new(token.encode(), password.encode(), hashlib.md5).hexdigest()
            chk = token + user + token + hmd5 + token + acid + token + ip
            chk += token + n + token + typ + token + info
            params = {"callback": "cb", "action": "login", "username": user,
                      "password": "{MD5}" + hmd5, "ac_id": acid, "ip": ip,
                      "chksum": hashlib.sha1(chk.encode()).hexdigest(), "info": info,
                      "n": n, "type": typ, "os": "Windows 10", "name": "Windows",
                      "double_stack": ds}
            log("DEBUG", "LOGIN_TRY", phase="srun", user=user, ac_id=acid,
                info_len=len(info))
            status, raw = _request(CONFIG["LOGIN_URL"] + "?" + urllib.parse.urlencode(
                params, encoding=CONFIG["POST_ENCODING"]))
            if status >= 500: raise RuntimeError("LOGIN_HTTP_{}".format(status))
            if status in (401, 403):
                log("WARN", "LOGIN_FAIL", reason="AUTH_REJECTED", status=status)
                return False
            resp = _jsonp(raw.decode("utf-8", "replace"))
        except Exception as exc:
            retry_reason = "NETWORK"
            log("WARN", "LOGIN_TRY", attempt=attempt, reason=retry_reason,
                detail=sanitize(exc))
        else:
            err = str(resp.get("error", ""))
            if err == "ok":
                log("INFO", "LOGIN_SUCCESS", attempt=attempt); return True
            if err in CONFIG["DUP_LOGIN_MARKER"] or err.lower() == "ip_already_online_error":
                log("INFO", "LOGIN_SUCCESS", attempt=attempt, duplicate="true")
                return True
            _AUTH_UNTIL = time.time() + AUTH_COOLDOWN
            log("WARN", "LOGIN_FAIL", reason="AUTH_REJECTED", error=err,
                error_msg=sanitize(resp.get("error_msg", ""))); return False
        if attempt < LOGIN_ATTEMPTS:
            delay = 3.0 + random.uniform(0.0, 1.0)
            log("INFO", "RETRY", attempt=attempt, delay="{:.2f}".format(delay),
                reason=retry_reason)
            if _STOP.wait(delay): return False
    log("WARN", "LOGIN_FAIL", attempts=LOGIN_ATTEMPTS, reason=retry_reason)
    return False
def _one_cycle(user, password):
    global _SSID_WARNED
    raw_ssid, ssid = get_ssid(), ""
    if raw_ssid is None:
        if not _SSID_WARNED:
            log("ERROR", "START",
                warning="无法获取SSID，会对非HAUT网络尝试认证，存在风险")
            _SSID_WARNED = True
        else: log("DEBUG", "START", warning="ssid_unavailable")
    else:
        ssid = str(raw_ssid).strip().upper()
        if ssid not in ALLOWED_SSIDS:
            log("INFO", "SSID_SKIP", ssid=raw_ssid); return 4
        log("INFO", "SSID_OK", ssid=ssid)
    if _check_online():
        log("INFO", "ONLINE", ssid=ssid or "UNKNOWN"); return 0
    log("INFO", "OFFLINE", ssid=ssid or "UNKNOWN")
    return 1 if _login(user, password) else 2

def _run(once, user, password):
    while not _STOP.is_set():
        code = _one_cycle(user, password)
        if once: return code
        delay = POLL_INTERVAL
        if code == 2 and _AUTH_UNTIL > time.time(): delay = _AUTH_UNTIL - time.time()
        if _STOP.wait(delay): break
    return 0

# === PLATFORM ADAPTERS ===
def _detect_platform():
    # Strict precedence: Termux, Windows, unsupported.
    if os.environ.get("TERMUX_VERSION"): return "termux"
    if sys.platform == "win32": return "windows"
    return None
PLATFORM = _detect_platform()
if PLATFORM == "windows":
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream is not None and hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception: pass
if PLATFORM == "termux":
    UNAVAILABLE, CANCELLED = object(), object()
    def get_ssid():
        tool = "termux-wifi-connectioninfo"
        if not shutil.which(tool):
            log("DEBUG", "START", reason="termux_wifi_tool_missing"); return None
        try:
            proc = subprocess.run([tool], capture_output=True, text=True,
                                  encoding="utf-8", errors="replace",
                                  timeout=5, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            log("DEBUG", "START", reason="ssid_cmd_failed", detail=sanitize(exc))
            return None
        if proc.returncode != 0:
            log("DEBUG", "START", reason="ssid_cmd_failed", code=proc.returncode)
            return None
        try: data = json.loads(proc.stdout)
        except (ValueError, TypeError) as exc:
            log("DEBUG", "START", reason="ssid_json_failed", detail=sanitize(exc))
            return None
        ssid = (data.get("SSID") or data.get("ssid")) if isinstance(data, dict) else None
        if not ssid or str(ssid).strip().lower() in ("<unknown ssid>", "unknown"):
            return None
        return str(ssid).strip()
    def _dialog(title, secret):
        if not shutil.which("termux-dialog"): return UNAVAILABLE
        try:
            proc = subprocess.run(["termux-dialog", "password" if secret else "text",
                                   "-t", title], capture_output=True, text=True,
                                  encoding="utf-8", errors="replace",
                                  timeout=5, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            log("DEBUG", "START", reason="termux_dialog_failed", detail=sanitize(exc))
            return UNAVAILABLE
        if proc.returncode != 0: return UNAVAILABLE
        try: data = json.loads(proc.stdout)
        except (ValueError, TypeError): return UNAVAILABLE
        if not isinstance(data, dict): return UNAVAILABLE
        if data.get("code") not in (0, None): return CANCELLED
        return str(data.get("text", ""))
    def _terminal_credentials():
        for _ in range(3):
            try: user, password = input("学号 (Student ID): "), getpass.getpass("密码 (Password): ")
            except (EOFError, KeyboardInterrupt): return "", ""
            if user.strip() and password: return user.strip(), password
            print("账号和密码不能为空，请重新输入。", flush=True)
        return "", ""
    def ask_credentials():
        for _ in range(3):
            try:
                user = _dialog("HAUT 校园网认证 - 学号", False)
                if user is UNAVAILABLE: return _terminal_credentials()
                if user is CANCELLED: return "", ""
                if not user.strip():
                    print("学号不能为空，请重新输入。", flush=True); continue
                password = _dialog("HAUT 校园网认证 - 密码", True)
                if password is UNAVAILABLE: return _terminal_credentials()
                if password is CANCELLED: return "", ""
                if not password:
                    print("密码不能为空，请重新输入。", flush=True); continue
                return user.strip(), password
            except (EOFError, KeyboardInterrupt): return "", ""
        return "", ""
    def keepalive_lock(acquire):
        command = "termux-wake-lock" if acquire else "termux-wake-unlock"
        if not shutil.which(command):
            log("DEBUG", "START", reason="wake_lock_tool_missing", lock=acquire)
            return
        try:
            subprocess.run([command], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=5, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            log("DEBUG", "EXIT", reason="wake_lock_failed", lock=acquire,
                detail=sanitize(exc))

elif PLATFORM == "windows":
    def get_ssid():
        try:
            proc = subprocess.run(["netsh", "wlan", "show", "interfaces"],
                                  capture_output=True, text=True, errors="replace",
                                  timeout=5, check=False,
                                  creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except (OSError, subprocess.SubprocessError) as exc:
            log("DEBUG", "START", reason="ssid_cmd_failed", detail=sanitize(exc))
            return None
        if proc.returncode != 0:
            log("DEBUG", "START", reason="ssid_cmd_failed", code=proc.returncode)
            return None
        for line in proc.stdout.splitlines():
            match = re.match(r"^\s*SSID\s*:\s*(.*?)\s*$", line, re.I)
            if match and match.group(1): return match.group(1)
        return None
    def ask_credentials():
        root = None
        try:
            import tkinter as tk
            from tkinter import messagebox, simpledialog
            root = tk.Tk(); root.withdraw()
            try: root.attributes("-topmost", True)
            except Exception: pass
            for _ in range(3):
                user = simpledialog.askstring("HAUT 校园网认证", "请输入学号：", parent=root)
                if user is None: return "", ""
                password = simpledialog.askstring("HAUT 校园网认证", "请输入密码：",
                                                   parent=root, show="*")
                if password is None: return "", ""
                if user.strip() and password: return user.strip(), password
                messagebox.showwarning("输入不完整", "学号和密码不能为空，请重新输入。",
                                       parent=root)
            return "", ""
        except Exception as exc:
            log("ERROR", "START", reason="credential_dialog_failed", detail=sanitize(exc))
            return "", ""
        finally:
            if root is not None:
                try: root.destroy()
                except Exception: pass
    def keepalive_lock(acquire): return

else:
    pass

# === ENTRY POINT ===
_STOP = threading.Event()
def _on_signal(signum, frame):
    _STOP.set()  # handler only sets a flag; cleanup is in main's finally

def main():
    global _DEBUG
    parser = argparse.ArgumentParser(
        description="HAUT portal auto-login; credentials are requested at runtime.")
    parser.add_argument("--once", action="store_true", help="one cycle then exit")
    parser.add_argument("--debug", action="store_true", help="enable DEBUG logs")
    args = parser.parse_args(); _DEBUG = bool(args.debug)
    for sig in (signal.SIGINT, signal.SIGTERM):
        try: signal.signal(sig, _on_signal)
        except (OSError, ValueError, AttributeError): pass
    if PLATFORM is None:
        log("ERROR", "START", reason="unsupported_platform")
        log("INFO", "EXIT", code=3); return 3
    log("INFO", "START", platform=PLATFORM, mode="once" if args.once else "loop")
    user, password = ask_credentials()
    if not user or not password:
        log("ERROR", "START", reason="empty_credentials")
        log("INFO", "EXIT", code=6); return 6
    register_secret(password); keepalive_lock(True); code = 5
    try:
        code = _run(args.once, user, password)
    except Exception as exc:
        log("ERROR", "EXIT", reason="uncaught_exception", detail=sanitize(exc))
        log("DEBUG", "EXIT", traceback=sanitize(traceback.format_exc())); code = 5
    finally:
        keepalive_lock(False); log("INFO", "EXIT", code=code)
    return code

if __name__ == "__main__":
    try: sys.exit(main())
    except SystemExit: raise
    except BaseException as exc:
        log("ERROR", "EXIT", reason="fatal_exception", detail=sanitize(exc))
        log("DEBUG", "EXIT", traceback=sanitize(traceback.format_exc()))
        sys.exit(5)
