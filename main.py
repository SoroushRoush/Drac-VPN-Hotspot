"""Drac v1.0 — Windows Secure VPN Hotspot Utility entry point."""

from __future__ import annotations

import os
import sys

# Redirect missing standard streams when launched via pythonw.exe / PyInstaller --windowed
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w", encoding="utf-8")

import atexit
import ctypes
import signal
import subprocess
import threading
from pathlib import Path

from core.api_bridge import HotspotAPI
from core.icons import ensure_app_ico
from core.leak_protection import cleanup_orphan_rules
from core.logger import get_log_path, get_logger
from core.tray import TrayManager
from core.window_effects import (
    apply_rounded_corners,
    bring_window_to_foreground,
    hide_console_window,
)

log = get_logger("main")

MB_OK = 0x00000000
MB_ICONERROR = 0x00000010
SW_HIDE = 0
SW_SHOWNORMAL = 1


def is_user_admin() -> bool:
    """Return True if the process has Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _select_elevation_executable(debug_mode: bool) -> str:
    """Pick pythonw.exe for windowless UAC re-launch from source unless --debug is set."""
    if getattr(sys, "frozen", False) or debug_mode:
        return sys.executable

    exe_path = Path(sys.executable)
    if exe_path.name.lower() == "python.exe":
        pythonw = exe_path.with_name("pythonw.exe")
        if pythonw.is_file():
            return str(pythonw)
    return sys.executable


def ensure_elevated(debug_mode: bool = False) -> None:
    """Elevate to Administrator via UAC if not already elevated."""
    if is_user_admin():
        return

    executable = _select_elevation_executable(debug_mode)
    if getattr(sys, "frozen", False):
        params = subprocess.list2cmdline(sys.argv[1:])
    else:
        script_path = os.path.abspath(__file__)
        params = subprocess.list2cmdline([script_path, *sys.argv[1:]])

    show_cmd = SW_SHOWNORMAL if debug_mode else SW_HIDE
    ret = ctypes.windll.shell32.ShellExecuteW(
        None,
        "runas",
        executable,
        params,
        os.path.dirname(os.path.abspath(__file__)),
        show_cmd,
    )
    if ret <= 32:
        ctypes.windll.user32.MessageBoxW(
            0,
            "Drac requires Administrator privileges to configure Windows Mobile Hotspot, "
            "Internet Connection Sharing (ICS), and DNS leak-protection firewall rules.\n\n"
            "Please accept the UAC prompt to launch Drac.",
            "Drac — Administrator Privileges Required",
            MB_OK | MB_ICONERROR,
        )
        sys.exit(1)

    sys.exit(0)


def _resolve_base_dir() -> Path:
    if hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent


def resolve_gui_path() -> str:
    """Resolve GUI/index.html for both direct Python execution and PyInstaller bundles."""
    gui_index = (_resolve_base_dir() / "GUI" / "index.html").resolve()
    if not gui_index.is_file():
        raise FileNotFoundError(f"GUI entry file not found: {gui_index}")
    return str(gui_index)


def resolve_icon_path() -> str:
    """Resolve or generate assets/drac.ico for window, taskbar, and tray."""
    bundled_ico = (_resolve_base_dir() / "assets" / "drac.ico").resolve()
    if bundled_ico.is_file():
        return str(bundled_ico)
    return str(ensure_app_ico())


def main() -> None:
    """Launch Drac v1.0 desktop application."""
    debug_mode = "--debug" in sys.argv[1:]
    ensure_elevated(debug_mode=debug_mode)

    if not debug_mode and not getattr(sys, "frozen", False):
        hide_console_window()

    log.info("Starting Drac v1.0 (Admin=True, debug=%s)...", debug_mode)

    # Startup crash-recovery cleanup: restore dirty snapshot synchronously if present,
    # otherwise sweep any orphan DracHotspot_* rules asynchronously under _op_lock so the UI shows faster.
    api = HotspotAPI()
    if api._has_dirty_snapshot():
        log.warning("Dirty state snapshot detected on startup; running crash-safe recovery...")
        rec = api.recover_dirty_snapshot()
        log.info("Dirty snapshot recovery result: ok=%s, warnings=%s", rec.get("ok"), rec.get("warnings"))
        cleanup_orphan_rules()
    else:
        def _bg_orphan_sweep() -> None:
            with api._op_lock:
                cleanup_orphan_rules()
                api._boot_rules_swept = True

        threading.Thread(target=_bg_orphan_sweep, name="DracStartupRuleSweep", daemon=True).start()

    cleanup_lock = threading.Lock()
    cleaned_up = False
    window_ref: list[object] = []
    tray_ref: list[TrayManager] = []

    def _cleanup_once() -> None:
        nonlocal cleaned_up
        with cleanup_lock:
            if cleaned_up:
                return
            cleaned_up = True
        try:
            api._shutdown()
        finally:
            if tray_ref:
                tray_ref[0].stop()

    # Win32 console-close / shutdown handler (CTRL_C/BREAK/CLOSE/SHUTDOWN)
    _CTRL_HANDLER_TYPE = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_uint)

    def _console_ctrl_handler(ctrl_type: int) -> bool:
        log.info("Received Win32 console control event %s; running cleanup...", ctrl_type)
        _cleanup_once()
        return False

    _ctrl_handler_ref = _CTRL_HANDLER_TYPE(_console_ctrl_handler)
    try:
        ctypes.windll.kernel32.SetConsoleCtrlHandler(_ctrl_handler_ref, True)
    except Exception:
        pass

    def _close_application() -> None:
        _cleanup_once()
        if window_ref:
            try:
                window_ref[0].destroy()
            except Exception:
                pass

    def _show_window() -> None:
        if window_ref:
            bring_window_to_foreground(window_ref[0])
            apply_rounded_corners(window_ref[0], radius_dip=14)

    tray = TrayManager(
        on_show=_show_window,
        on_stop_hotspot=lambda: api.stop_hotspot(caller="tray"),
        on_exit=_close_application,
    )
    tray_ref.append(tray)

    atexit.register(_cleanup_once)

    def _handle_signal(signum: int, _frame: object) -> None:
        log.info("Received signal %s; shutting down cleanly...", signum)
        _close_application()
        sys.exit(0)

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except Exception:
                pass

    gui_path = resolve_gui_path()
    icon_path = resolve_icon_path()

    import webview

    window = webview.create_window(
        title="Drac",
        url=gui_path,
        js_api=api,
        width=420,
        height=640,
        resizable=False,
        frameless=True,
        easy_drag=False,
        shadow=False,
        background_color="#F8F9FA",
        text_select=True,
    )
    window_ref.append(window)

    api._set_ui_hooks(
        window=window,
        on_state_change=tray.update_state,
        on_close_request=_close_application,
    )

    def _on_shown() -> None:
        try:
            window.resize(420, 640)
        except Exception:
            pass
        apply_rounded_corners(window, radius_dip=14)

    def _on_restored() -> None:
        apply_rounded_corners(window, radius_dip=14)

    window.events.shown += _on_shown
    window.events.restored += _on_restored
    window.events.closing += _cleanup_once
    window.events.closed += _cleanup_once

    tray.start()
    try:
        webview.start(gui="edgechromium", icon=icon_path, debug=debug_mode)
    finally:
        _cleanup_once()


if __name__ == "__main__":
    try:
        main()
    except Exception as _exc:
        log.exception("Fatal startup error in Drac: %s", _exc)
        try:
            ctypes.windll.user32.MessageBoxW(
                0,
                f"Drac encountered an unexpected startup error:\n\n{_exc}\n\n"
                f"See {get_log_path()} for full diagnostic details.",
                "Drac — Startup Error",
                MB_OK | MB_ICONERROR,
            )
        except Exception:
            pass
        sys.exit(1)
