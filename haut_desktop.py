#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Desktop GUI wrapper for haut_autologin.py (Windows)."""
import ctypes
import ctypes.wintypes as wt
import datetime
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import tkinter as tk
import webbrowser
from tkinter import messagebox, scrolledtext, ttk

import haut_autologin as core

PORTAL_PAGE = "http://172.16.154.130/srun_portal_pc?ac_id=1&theme=gongda"
APP_TITLE = "HAUT 校园网自动登录"
LOG = queue.Queue()
STATE = {"running": False, "debug": False}
CRED_DIR = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
                        "HAUT_AutoLogin")
CRED_FILE = os.path.join(CRED_DIR, "credentials.bin")


def _resource(name):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def _blob(data):
    buf = ctypes.create_string_buffer(data)
    return _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))), buf


def _protect(data):
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DataBlob), wt.LPCWSTR, ctypes.POINTER(_DataBlob),
        ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(_DataBlob)]
    crypt32.CryptProtectData.restype = wt.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    in_blob, buf = _blob(data)
    out = _DataBlob()
    if not crypt32.CryptProtectData(ctypes.byref(in_blob), "HAUT_AutoLogin", None,
                                    None, None, 0, ctypes.byref(out)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def _unprotect(data):
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DataBlob), ctypes.c_void_p, ctypes.POINTER(_DataBlob),
        ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(_DataBlob)]
    crypt32.CryptUnprotectData.restype = wt.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    in_blob, buf = _blob(data)
    out = _DataBlob()
    if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None,
                                      None, None, 0, ctypes.byref(out)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def save_credentials(user, password):
    os.makedirs(CRED_DIR, exist_ok=True)
    payload = json.dumps({"user": user, "password": password},
                         ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    with open(CRED_FILE, "wb") as handle:
        handle.write(_protect(payload))


def load_credentials():
    try:
        with open(CRED_FILE, "rb") as handle:
            obj = json.loads(_unprotect(handle.read()).decode("utf-8"))
        if isinstance(obj, dict) and obj.get("user") and obj.get("password"):
            return str(obj["user"]), str(obj["password"])
    except Exception:
        pass
    return None


def clear_credentials():
    try:
        os.remove(CRED_FILE)
    except FileNotFoundError:
        pass
    except OSError:
        pass


def _find_browser():
    roots = [os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"),
             os.environ.get("LOCALAPPDATA")]
    relatives = [
        r"Microsoft\Edge\Application\msedge.exe",
        r"Google\Chrome\Application\chrome.exe",
    ]
    for root in roots:
        if not root:
            continue
        for rel in relatives:
            path = os.path.join(root, rel)
            if os.path.isfile(path):
                return path
    return None


def gui_log(level, event, **fields):
    if level == "DEBUG" and not STATE["debug"]:
        return
    parts = []
    for key, value in fields.items():
        text = core.sanitize(value).replace("\r", "\\r").replace("\n", "\\n")
        if not text or re.search(r"\s", text):
            text = '"{}"'.format(text.replace('"', "'"))
        parts.append("{}={}".format(key, text))
    line = "{} | {:<4} | {}".format(
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), level, event)
    if parts:
        line += " | " + " ".join(parts)
    LOG.put(("log", line, level, event, fields))


class App:
    def __init__(self, root):
        self.root = root
        self.browser_proc = None
        self.browser_profile = None
        self.close_job = None
        self.close_scheduled = False
        self.last_online = False
        root.title(APP_TITLE)
        root.geometry("980x620+20+10")
        root.minsize(760, 520)
        try:
            root.iconbitmap(_resource("haut.ico"))
        except Exception:
            pass
        root.protocol("WM_DELETE_WINDOW", self.close)

        style = ttk.Style()
        try:
            style.theme_use("vista")
        except Exception:
            pass
        style.configure("Title.TLabel", font=("Microsoft YaHei UI", 16, "bold"))
        style.configure("Hint.TLabel", foreground="#666666")
        style.configure("Go.TButton", font=("Microsoft YaHei UI", 10, "bold"))

        outer = ttk.Frame(root, padding=14)
        outer.pack(fill=tk.BOTH, expand=True)
        ttk.Label(outer, text=APP_TITLE, style="Title.TLabel").pack(anchor="w")
        ttk.Label(outer, text="默认只保存在内存；勾选“下次启动自动登录”才会用 Windows DPAPI 加密保存。",
                  style="Hint.TLabel").pack(anchor="w", pady=(2, 10))

        form = ttk.LabelFrame(outer, text="校园网账号", padding=10)
        form.pack(fill=tk.X)
        ttk.Label(form, text="学号").grid(row=0, column=0, sticky="w", padx=(0, 8), pady=4)
        self.user = tk.StringVar()
        self.pwd = tk.StringVar()
        self.user_entry = ttk.Entry(form, textvariable=self.user, width=32)
        self.user_entry.grid(row=0, column=1, sticky="ew", pady=4)
        ttk.Label(form, text="密码").grid(row=1, column=0, sticky="w", padx=(0, 8), pady=4)
        self.pwd_entry = ttk.Entry(form, textvariable=self.pwd, width=32, show="*")
        self.pwd_entry.grid(row=1, column=1, sticky="ew", pady=4)
        form.columnconfigure(1, weight=1)

        buttons = ttk.Frame(outer)
        buttons.pack(fill=tk.X, pady=(10, 4))
        self.start_btn = ttk.Button(buttons, text="启动自动认证", style="Go.TButton",
                                    command=self.start)
        self.start_btn.pack(side=tk.LEFT)
        self.stop_btn = ttk.Button(buttons, text="停止", command=self.stop,
                                   state=tk.DISABLED)
        self.stop_btn.pack(side=tk.LEFT, padx=6)
        ttk.Button(buttons, text="打开认证页", command=self.open_portal).pack(side=tk.LEFT)
        ttk.Button(buttons, text="清空日志", command=self.clear_log).pack(side=tk.LEFT, padx=6)
        self.debug = tk.BooleanVar(value=False)
        ttk.Checkbutton(buttons, text="显示调试", variable=self.debug,
                        command=self.toggle_debug).pack(side=tk.RIGHT)

        options = ttk.Frame(outer)
        options.pack(fill=tk.X, pady=(0, 6))
        self.autologin = tk.BooleanVar(value=False)
        self.autoclose = tk.BooleanVar(value=True)
        ttk.Checkbutton(options, text="下次启动自动登录（DPAPI 加密保存）",
                        variable=self.autologin, command=self.toggle_autologin).pack(
            side=tk.LEFT)
        ttk.Button(options, text="清除已保存凭据", command=self.forget).pack(
            side=tk.LEFT, padx=8)
        ttk.Checkbutton(options, text="登录成功后 30 秒关闭认证页",
                        variable=self.autoclose).pack(side=tk.RIGHT)

        self.status = tk.StringVar(value="就绪")
        ttk.Label(outer, textvariable=self.status, foreground="#0B5FFF").pack(
            anchor="w", pady=(0, 6))

        self.log = scrolledtext.ScrolledText(
            outer, state=tk.DISABLED, height=8, wrap=tk.WORD,
            font=("Consolas", 9), background="#111111", foreground="#DDDDDD",
            insertbackground="#DDDDDD")
        self.log.pack(fill=tk.BOTH, expand=True)
        self.log.tag_configure("WARN", foreground="#FFB86C")
        self.log.tag_configure("ERROR", foreground="#FF6B6B")
        self.log.tag_configure("DEBUG", foreground="#8A8A8A")
        self.log.tag_configure("INFO", foreground="#DDDDDD")

        ttk.Label(outer, text="SSID 必须是 HAUT / STU_HAUT；连手机热点会跳过认证。",
                  style="Hint.TLabel").pack(anchor="w", pady=(6, 0))
        self.poll()
        saved = load_credentials()
        if saved:
            self.user.set(saved[0])
            self.pwd.set(saved[1])
            self.autologin.set(True)
            self.root.after(700, self.start)

    def toggle_debug(self):
        STATE["debug"] = self.debug.get()

    def toggle_autologin(self):
        if self.autologin.get():
            ok = messagebox.askyesno(
                APP_TITLE,
                "将使用 Windows DPAPI 加密保存学号和密码到本机，"
                "只有当前 Windows 用户能解密。\n\n"
                "共享电脑不要开启。是否继续？", parent=self.root)
            if not ok:
                self.autologin.set(False)
                return
        else:
            clear_credentials()

    def forget(self):
        clear_credentials()
        self.autologin.set(False)
        self.pwd.set("")
        self.set_status("已清除保存的凭据")

    def append(self, line, level):
        self.log.configure(state=tk.NORMAL)
        self.log.insert(tk.END, line + "\n", level)
        self.log.see(tk.END)
        self.log.configure(state=tk.DISABLED)

    def set_status(self, text, color="#0B5FFF"):
        self.status.set(text)

    def clear_log(self):
        self.log.configure(state=tk.NORMAL)
        self.log.delete("1.0", tk.END)
        self.log.configure(state=tk.DISABLED)

    def _cancel_portal_close(self):
        if self.close_job is not None:
            try:
                self.root.after_cancel(self.close_job)
            except Exception:
                pass
            self.close_job = None
        self.close_scheduled = False

    def _close_browser(self):
        proc = self.browser_proc
        self.browser_proc = None
        if proc is not None and proc.poll() is None:
            try:
                subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=5, check=False)
            except (OSError, subprocess.SubprocessError):
                pass
        if self.browser_profile:
            shutil.rmtree(self.browser_profile, ignore_errors=True)
            self.browser_profile = None

    def open_portal(self):
        self._cancel_portal_close()
        self._close_browser()
        browser = _find_browser()
        if browser:
            self.browser_profile = tempfile.mkdtemp(prefix="haut_portal_")
            args = [browser, "--user-data-dir=" + self.browser_profile,
                    "--no-first-run", "--no-default-browser-check",
                    "--new-window", PORTAL_PAGE]
            try:
                self.browser_proc = subprocess.Popen(
                    args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                self.set_status("已打开认证页")
            except OSError as exc:
                self._close_browser()
                messagebox.showwarning(APP_TITLE, "打开浏览器失败：\n{}".format(exc),
                                       parent=self.root)
                return
        else:
            webbrowser.open(PORTAL_PAGE)
            self.browser_proc = None
            messagebox.showwarning(
                APP_TITLE,
                "未找到 Edge/Chrome，已用默认浏览器打开；该页面无法由程序自动关闭。",
                parent=self.root)
        if self.last_online:
            self.schedule_portal_close()

    def schedule_portal_close(self):
        if (not self.autoclose.get() or self.browser_proc is None
                or self.close_scheduled):
            return
        self.close_scheduled = True
        self.set_status("认证成功，30 秒后关闭认证页")
        self.close_job = self.root.after(30000, self.close_portal)

    def close_portal(self):
        self._close_browser()
        self.close_job = None
        self.close_scheduled = False
        self.set_status("认证页已关闭")

    def start(self):
        if STATE["running"]:
            return
        user, pwd = self.user.get().strip(), self.pwd.get()
        if not user or not pwd:
            messagebox.showwarning(APP_TITLE, "学号和密码不能为空。", parent=self.root)
            return
        if core.PLATFORM != "windows":
            messagebox.showerror(APP_TITLE, "当前 GUI 只支持 Windows。", parent=self.root)
            return
        if self.autologin.get():
            try:
                save_credentials(user, pwd)
            except Exception as exc:
                messagebox.showerror(APP_TITLE, "保存凭据失败：\n{}".format(exc),
                                     parent=self.root)
                self.autologin.set(False)
        else:
            clear_credentials()
        self.pwd.set("")
        core.register_secret(pwd)
        core._STOP.clear()
        core._SSID_WARNED = False
        core._AUTH_UNTIL = 0.0
        STATE["running"] = True
        self.start_btn.configure(state=tk.DISABLED)
        self.stop_btn.configure(state=tk.NORMAL)
        self.user_entry.configure(state=tk.DISABLED)
        self.pwd_entry.configure(state=tk.DISABLED)
        self.set_status("运行中…")
        threading.Thread(target=self.worker, args=(user, pwd), daemon=True).start()

    def stop(self):
        if not STATE["running"]:
            return
        core._STOP.set()
        self._cancel_portal_close()
        self.stop_btn.configure(state=tk.DISABLED)
        self.set_status("正在停止…")

    def worker(self, user, pwd):
        code = 5
        try:
            core.log("INFO", "START", platform=core.PLATFORM, mode="desktop")
            core.keepalive_lock(True)
            code = core._run(False, user, pwd)
        except Exception as exc:
            core.log("ERROR", "EXIT", reason="uncaught_exception", detail=core.sanitize(exc))
            code = 5
        finally:
            core.keepalive_lock(False)
            core.log("INFO", "EXIT", code=code)
            LOG.put(("done", code))

    def poll(self):
        try:
            while True:
                item = LOG.get_nowait()
                if item[0] == "log":
                    _, line, level, event, fields = item
                    self.append(line, level)
                    if event in ("ONLINE", "LOGIN_SUCCESS"):
                        self.last_online = True
                        self.schedule_portal_close()
                        self.set_status("已在线" if event == "ONLINE" else "登录成功")
                    elif event == "OFFLINE":
                        self.set_status("离线，正在认证…")
                    elif event == "SSID_OK":
                        self.set_status("WiFi: {}".format(fields.get("ssid", "")))
                    elif event == "SSID_SKIP":
                        self.set_status("SSID 不匹配，等待下一轮")
                    elif event == "LOGIN_FAIL":
                        self.set_status("认证失败，详见日志")
                    elif event == "RETRY":
                        self.set_status("网络异常，重试中…")
                elif item[0] == "done":
                    STATE["running"] = False
                    self.start_btn.configure(state=tk.NORMAL)
                    self.stop_btn.configure(state=tk.DISABLED)
                    self.user_entry.configure(state=tk.NORMAL)
                    self.pwd_entry.configure(state=tk.NORMAL)
                    self.pwd.set("")
                    self.set_status("已停止（退出码 {}）".format(item[1]))
        except queue.Empty:
            pass
        self.root.after(100, self.poll)

    def close(self):
        if STATE["running"]:
            if not messagebox.askyesno(APP_TITLE, "认证仍在运行，确定退出吗？", parent=self.root):
                return
            core._STOP.set()
        self._cancel_portal_close()
        self._close_browser()
        self.root.destroy()


def main():
    core.log = gui_log
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
