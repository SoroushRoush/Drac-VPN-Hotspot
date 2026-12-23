"""Win32 window helpers: DPI-aware rounded corners, foreground restore, console hide."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
from typing import Optional

from core.logger import get_logger

log = get_logger("window_effects")

SW_HIDE = 0
SW_RESTORE = 9


def get_hwnd(window: object) -> Optional[int]:
    """Extract the native Win32 HWND from a pywebview Window instance."""
    try:
        native = getattr(window, "native", None)
        if native is None:
            return None
        handle = getattr(native, "Handle", None)
        if handle is None:
            return None
        if hasattr(handle, "ToInt64"):
            hwnd = int(handle.ToInt64())
        else:
            hwnd = int(handle.ToInt32())
        return hwnd if hwnd else None
    except Exception as exc:
        log.debug("Could not extract HWND: %s", exc)
        return None


def get_window_dpi_scale(hwnd: int) -> float:
    """Return the DPI scale factor (1.0 = 96 DPI) for the specified window."""
    try:
        dpi = ctypes.windll.user32.GetDpiForWindow(wt.HWND(hwnd))
        if dpi > 0:
            return dpi / 96.0
    except Exception:
        pass
    return 1.0


def apply_rounded_corners(window: object, radius_dip: int = 14) -> bool:
    """Apply DPI-scaled OS-level rounded window clipping via SetWindowRgn.

    Uses CreateRoundRectRgn(0, 0, width + 1, height + 1, d, d) so the
    bottom-right 1px border is preserved cleanly on Windows 10 and Windows 11.
    """
    hwnd = get_hwnd(window)
    if not hwnd:
        return False

    rect = wt.RECT()
    if not ctypes.windll.user32.GetWindowRect(wt.HWND(hwnd), ctypes.byref(rect)):
        return False

    phys_w = rect.right - rect.left
    phys_h = rect.bottom - rect.top
    if phys_w <= 0 or phys_h <= 0:
        return False

    scale = get_window_dpi_scale(hwnd)
    radius_px = max(2, round(radius_dip * scale))
    diameter = radius_px * 2

    hrgn = ctypes.windll.gdi32.CreateRoundRectRgn(0, 0, phys_w + 1, phys_h + 1, diameter, diameter)
    if not hrgn:
        return False

    # Note: Windows takes ownership of hrgn when SetWindowRgn succeeds
    if not ctypes.windll.user32.SetWindowRgn(wt.HWND(hwnd), hrgn, True):
        ctypes.windll.gdi32.DeleteObject(hrgn)
        return False

    log.debug(
        "Applied rounded region: hwnd=%s, phys=%dx%d, scale=%.2f, radius=%dpx",
        hwnd,
        phys_w,
        phys_h,
        scale,
        radius_px,
    )
    return True


def bring_window_to_foreground(window: object) -> None:
    """Show, restore if minimized, and bring the pywebview window to the foreground."""
    try:
        window.show()
    except Exception as exc:
        log.debug("window.show() error: %s", exc)

    try:
        window.restore()
    except Exception:
        pass

    hwnd = get_hwnd(window)
    if not hwnd:
        return

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    try:
        if user32.IsIconic(wt.HWND(hwnd)):
            user32.ShowWindow(wt.HWND(hwnd), SW_RESTORE)

        fg_hwnd = user32.GetForegroundWindow()
        fg_tid = user32.GetWindowThreadProcessId(fg_hwnd, None) if fg_hwnd else 0
        cur_tid = kernel32.GetCurrentThreadId()

        attached = False
        if fg_tid and fg_tid != cur_tid:
            attached = bool(user32.AttachThreadInput(fg_tid, cur_tid, True))

        try:
            user32.BringWindowToTop(wt.HWND(hwnd))
            user32.SetForegroundWindow(wt.HWND(hwnd))
        finally:
            if attached:
                user32.AttachThreadInput(fg_tid, cur_tid, False)
    except Exception as exc:
        log.debug("Win32 foreground focus fallback error: %s", exc)


def hide_console_window() -> None:
    """Hide any attached Win32 console window cleanly."""
    try:
        hwnd = ctypes.windll.kernel32.GetConsoleWindow()
        if hwnd:
            ctypes.windll.user32.ShowWindow(wt.HWND(hwnd), SW_HIDE)
    except Exception as exc:
        log.debug("Could not hide console window: %s", exc)
