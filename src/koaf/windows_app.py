"""Native Windows launcher for the local SCOPE dashboard."""

from __future__ import annotations

import ctypes
import os
import queue
import sys
import threading
import webbrowser
from collections.abc import Callable
from importlib.resources import files

from koaf.engine import AuditEngine
from koaf.gui import DashboardServer
from koaf.logger import setup_logger

WINDOW_PREFIX = "SCOPE — "
_ERROR_ALREADY_EXISTS = 183
_INSTANCE_NAME = "CipherGreyLabs.SCOPE.Desktop"
_BG = "#091923"
_PANEL = "#102b3c"
_PANEL_ALT = "#0d2230"
_TEXT = "#f2f7fa"
_MUTED = "#9eb1bf"
_CYAN = "#5fe5f1"
_CYAN_DARK = "#0f9fb6"
_ERROR = "#ff9ba5"


def show_message(message: str, *, error: bool = False) -> None:  # pragma: no cover
    """Show a native message when the Tk window cannot be created."""
    if os.name == "nt":
        flags = 0x10 if error else 0x40
        try:
            ctypes.windll.user32.MessageBoxW(0, message, "SCOPE", flags)
            return
        except (AttributeError, OSError):
            pass
    print(message, file=sys.stderr if error else sys.stdout)


def _startfile(url: str) -> None:
    # The URL is generated locally and points only at the private dashboard.
    os.startfile(url)  # type: ignore[attr-defined]  # nosec B606


def open_dashboard_url(url: str) -> bool:
    """Open the private loopback URL in the default browser."""
    if os.name == "nt":
        try:
            _startfile(url)
            return True
        except OSError:
            pass
    try:
        return bool(webbrowser.open(url, new=2, autoraise=True))
    except webbrowser.Error:
        return False


def _window_titles() -> list[tuple[int, str]]:  # pragma: no cover
    if os.name != "nt":
        return []
    user32 = ctypes.windll.user32
    callback_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    found: list[tuple[int, str]] = []

    def callback(window, _parameter):
        size = user32.GetWindowTextLengthW(window)
        if size:
            buffer = ctypes.create_unicode_buffer(size + 1)
            user32.GetWindowTextW(window, buffer, len(buffer))
            if buffer.value.startswith(WINDOW_PREFIX):
                found.append((int(window), buffer.value))
        return True

    user32.EnumWindows(callback_type(callback), 0)
    return found


def _focus_existing_window() -> bool:  # pragma: no cover
    user32 = ctypes.windll.user32
    user32.FindWindowW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p]
    user32.FindWindowW.restype = ctypes.c_void_p
    for state in ("Starting", "Dashboard ready", "Action required"):
        window = user32.FindWindowW(None, f"{WINDOW_PREFIX}{state}")
        if not window:
            continue
        ctypes.windll.user32.ShowWindow(window, 9)
        ctypes.windll.user32.SetForegroundWindow(window)
        return True
    return False


class _SingleInstance:  # pragma: no cover - exercised by the packaged GUI smoke test
    def __init__(self) -> None:
        self._handle = None
        self.primary = True

    def __enter__(self):
        if os.name != "nt":
            return self
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        self._handle = kernel32.CreateMutexW(None, False, _INSTANCE_NAME)
        if not self._handle:
            raise OSError("Could not create the SCOPE instance lock")
        if ctypes.get_last_error() == _ERROR_ALREADY_EXISTS:
            kernel32.CloseHandle(self._handle)
            self._handle = None
            self.primary = False
        return self

    def __exit__(self, *_exc):
        if self._handle:
            ctypes.WinDLL("kernel32").CloseHandle(self._handle)
            self._handle = None


class ScopeWindow:  # pragma: no cover - exercised by the packaged GUI smoke test
    def __init__(
        self,
        *,
        external_enabled: bool,
        no_browser: bool,
        redaction_locked: bool,
        browser_opener: Callable[[str], bool],
    ) -> None:
        import tkinter as tk

        self.external_enabled = external_enabled
        self.no_browser = no_browser
        self.redaction_locked = redaction_locked
        self.browser_opener = browser_opener
        self.root = tk.Tk()
        self.root.withdraw()
        self.root.title(f"{WINDOW_PREFIX}Starting")
        self.root.configure(background=_BG)
        icon_ico = files("koaf").joinpath("assets", "scope.ico")
        try:
            self.root.iconbitmap(default=str(icon_ico))
        except (OSError, tk.TclError):
            self.root.iconname("SCOPE")
        self.root.resizable(False, False)
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self._queue: queue.Queue[tuple] = queue.Queue()
        self._closing = threading.Event()
        self._server: DashboardServer | None = None
        self._server_thread: threading.Thread | None = None
        self._action = "none"
        self._build()
        self.root.update_idletasks()
        width = self.root.winfo_reqwidth()
        height = self.root.winfo_reqheight()
        left = max(0, (self.root.winfo_screenwidth() - width) // 2)
        top = max(0, (self.root.winfo_screenheight() - height) // 2)
        self.root.geometry(f"+{left}+{top}")
        self.root.deiconify()
        self.root.after(80, self._poll)
        self._start()

    def _build(self) -> None:
        import tkinter as tk
        from tkinter import ttk

        outer = tk.Frame(self.root, bg=_BG, padx=30, pady=24)
        outer.pack(fill="both", expand=True)
        header = tk.Frame(outer, bg=_BG)
        header.pack(fill="x")
        icon_path = files("koaf").joinpath("assets", "scope-icon.png")
        self._logo = tk.PhotoImage(file=str(icon_path)).subsample(4, 4)
        self.root.wm_iconphoto(True, self._logo)
        tk.Label(header, image=self._logo, bg=_BG, bd=0).pack(side="left")
        brand = tk.Frame(header, bg=_BG, padx=16)
        brand.pack(side="left", anchor="center")
        tk.Label(
            brand, text="SCOPE", font=("Segoe UI Semibold", 24),
            fg=_TEXT, bg=_BG, anchor="w",
        ).pack(fill="x")
        tk.Label(
            brand, text="SECURITY / PRIVACY", font=("Segoe UI Semibold", 9),
            fg=_MUTED, bg=_BG, anchor="w",
        ).pack(fill="x")

        panel = tk.Frame(outer, bg=_PANEL, padx=24, pady=20)
        panel.pack(fill="both", expand=True, pady=(22, 0))
        tk.Label(
            panel, text="Local security assessment",
            font=("Segoe UI Semibold", 17), fg=_TEXT, bg=_PANEL, anchor="w",
        ).pack(fill="x")
        self._status = tk.StringVar(value="Preparing the local assessment…")
        tk.Label(
            panel, textvariable=self._status, font=("Segoe UI", 11),
            fg=_MUTED, bg=_PANEL, anchor="w", justify="left", wraplength=540,
        ).pack(fill="x", pady=(6, 14))
        style = ttk.Style(self.root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure(
            "SCOPE.Horizontal.TProgressbar", troughcolor=_PANEL_ALT,
            background=_CYAN, bordercolor=_PANEL_ALT, lightcolor=_CYAN,
            darkcolor=_CYAN, thickness=5,
        )
        self._progress = ttk.Progressbar(
            panel, style="SCOPE.Horizontal.TProgressbar",
            mode="determinate", maximum=10, value=0,
        )
        self._progress.pack(fill="x")
        self._detail = tk.StringVar(
            value="Read-only checks stay on this computer. Sensitive values are hidden by default."
        )
        tk.Label(
            panel, textvariable=self._detail, font=("Segoe UI", 10),
            fg=_MUTED, bg=_PANEL, anchor="w", justify="left", wraplength=540,
        ).pack(fill="x", pady=(14, 0))

        actions = tk.Frame(outer, bg=_BG)
        actions.pack(fill="x", pady=(18, 0))
        self._action_button = tk.Button(
            actions, text="Open dashboard", command=self._act,
            font=("Segoe UI Semibold", 10), bg=_CYAN, fg=_BG,
            activebackground="#9af5ff", activeforeground=_BG,
            relief="flat", bd=0, padx=18, pady=9, state="disabled",
        )
        self._action_button.pack(side="right")
        tk.Button(
            actions, text="Quit", command=self.close,
            font=("Segoe UI", 10), bg=_PANEL_ALT, fg=_TEXT,
            activebackground=_PANEL, activeforeground=_TEXT,
            relief="flat", bd=0, padx=18, pady=9,
        ).pack(side="right", padx=(0, 10))
        tk.Label(
            actions, text="INSPECT · ASSESS · REPORT", font=("Segoe UI Semibold", 9),
            fg=_MUTED, bg=_BG,
        ).pack(side="left")

    def _start(self) -> None:
        self.root.title(f"{WINDOW_PREFIX}Starting")
        self._status.set("Preparing the local assessment…")
        self._action = "none"
        self._action_button.configure(state="disabled", text="Open dashboard")
        self._progress.configure(maximum=10, value=0)
        threading.Thread(target=self._initialize, name="scope-startup", daemon=True).start()

    def _initialize(self) -> None:
        try:
            logger = setup_logger(enable_console=False)
            engine = AuditEngine(logger, external_enabled=self.external_enabled)
            findings, alerts = engine.run(
                lambda completed, total: self._queue.put(("progress", completed, total))
            )
            if self._closing.is_set():
                return
            server = DashboardServer(
                findings, alerts,
                external_enabled=self.external_enabled,
                redaction_locked=self.redaction_locked,
                runner=engine.run,
            )
            findings.clear()
            alerts.clear()
            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.25},
                name="scope-dashboard",
                daemon=True,
            )
            thread.start()
            self._server, self._server_thread = server, thread
            if self._closing.is_set():
                self._shutdown_server()
                return
            self._queue.put(("ready",))
        except BaseException:
            if not self._closing.is_set():
                self._queue.put(("error",))

    def _poll(self) -> None:
        if self._closing.is_set():
            return
        while True:
            try:
                event = self._queue.get_nowait()
            except queue.Empty:
                break
            if event[0] == "progress":
                _, completed, total = event
                self._progress.configure(maximum=max(total, 1), value=completed)
                self._status.set(f"Assessing local configuration · {completed}/{total}")
            elif event[0] == "ready":
                self._progress.configure(value=self._progress.cget("maximum"))
                if self.no_browser:
                    self._ready()
                else:
                    self._open_browser()
            elif event[0] == "error":
                self._startup_error()
        self.root.after(80, self._poll)

    def _ready(self) -> None:
        self._action = "open"
        self.root.title(f"{WINDOW_PREFIX}Dashboard ready")
        self._status.set("Dashboard ready.")
        self._detail.set(
            "The dashboard runs only on this computer. Close this window to end the session."
        )
        self._action_button.configure(state="normal", text="Open dashboard")

    def _open_browser(self) -> None:
        if self._server is None:
            return
        if self.browser_opener(self._server.dashboard_url):
            self._ready()
            self._detail.set(
                "Opened in your default browser. Close this window to end the local session."
            )
            return
        self._action = "browser"
        self.root.title(f"{WINDOW_PREFIX}Action required")
        self._status.set("The dashboard is ready, but the default browser did not open.")
        self._detail.set(
            "Install or select a default browser, then choose Try browser again."
        )
        self._action_button.configure(state="normal", text="Try browser again")

    def _startup_error(self) -> None:
        self._action = "retry"
        self.root.title(f"{WINDOW_PREFIX}Action required")
        self._status.set("SCOPE could not finish starting.")
        self._detail.set(
            "Retry the local assessment. If the problem continues, close other SCOPE "
            "applications and try again."
        )
        self._action_button.configure(state="normal", text="Retry startup")

    def _act(self) -> None:
        if self._action == "open":
            self._open_browser()
        elif self._action == "browser":
            self._open_browser()
        elif self._action == "retry":
            self._shutdown_server()
            self._start()

    def _shutdown_server(self) -> None:
        server, self._server = self._server, None
        thread, self._server_thread = self._server_thread, None
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None and thread.is_alive():
            thread.join(timeout=2)

    def close(self) -> None:
        if self._closing.is_set():
            return
        self._closing.set()
        self._shutdown_server()
        self.root.destroy()

    def run(self) -> None:
        try:
            self.root.mainloop()
        finally:
            self._closing.set()
            self._shutdown_server()


def _prepare_windows_process() -> None:  # pragma: no cover
    if os.name != "nt":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except (AttributeError, OSError):
        pass
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
            "CipherGreyLabs.SCOPE"
        )
    except (AttributeError, OSError):
        pass


def run_windowed(
    *,
    external_enabled: bool = False,
    no_browser: bool = False,
    redaction_locked: bool = False,
    browser_opener: Callable[[str], bool] = open_dashboard_url,
) -> int:  # pragma: no cover - exercised by the packaged GUI smoke test
    """Start the GUI and return an exit code suitable for the windowed executable."""
    _prepare_windows_process()
    try:
        with _SingleInstance() as instance:
            if not instance.primary:
                _focus_existing_window()
                return 0
            application = ScopeWindow(
                external_enabled=external_enabled,
                no_browser=no_browser,
                redaction_locked=redaction_locked,
                browser_opener=browser_opener,
            )
            application.run()
            return 0
    except BaseException:
        show_message(
            "SCOPE could not open its desktop window. Restart Windows and try again.",
            error=True,
        )
        return 1
