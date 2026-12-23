"""System Tray controller using pystray and Pillow."""

from __future__ import annotations

import threading
from typing import Callable, Optional

import pystray
from pystray import Menu, MenuItem

from core.icons import create_shield_icon
from core.logger import get_logger

log = get_logger("tray")


class TrayManager:
    """Manages Drac's Windows System Tray icon and context menu."""

    def __init__(
        self,
        on_show: Callable[[], None],
        on_stop_hotspot: Callable[[], None],
        on_exit: Callable[[], None],
    ) -> None:
        self._on_show = on_show
        self._on_stop_hotspot = on_stop_hotspot
        self._on_exit = on_exit

        self._lock = threading.Lock()
        self._state: str = "idle"
        self._adapter_name: Optional[str] = None
        self._icon_idle = create_shield_icon(active=False, size=64)
        self._icon_active = create_shield_icon(active=True, size=64)
        self._icon: Optional[pystray.Icon] = None
        self._thread: Optional[threading.Thread] = None
        self._stopped = False

    def _status_label(self, _item: MenuItem) -> str:
        with self._lock:
            state = self._state
            adapter = self._adapter_name
        if state == "active":
            suffix = f" ({adapter})" if adapter else ""
            return f"Status: Active{suffix}"
        if state == "connecting":
            return "Status: Connecting..."
        return "Status: Stopped"

    def _is_active(self, _item: MenuItem) -> bool:
        with self._lock:
            return self._state == "active"

    def _handle_show(self, _icon: pystray.Icon, _item: MenuItem) -> None:
        try:
            self._on_show()
        except Exception as exc:
            log.error("Tray Show action failed: %s", exc)

    def _handle_stop(self, _icon: pystray.Icon, _item: MenuItem) -> None:
        threading.Thread(target=self._on_stop_hotspot, name="DracTrayStop", daemon=True).start()

    def _handle_exit(self, _icon: pystray.Icon, _item: MenuItem) -> None:
        threading.Thread(target=self._on_exit, name="DracTrayExit", daemon=True).start()

    def start(self) -> None:
        """Start the pystray icon in a background daemon thread."""
        with self._lock:
            if self._icon is not None:
                return
            self._stopped = False

            menu = Menu(
                MenuItem("Show Drac", self._handle_show, default=True),
                MenuItem(self._status_label, None, enabled=False),
                Menu.SEPARATOR,
                MenuItem("Stop Hotspot", self._handle_stop, enabled=self._is_active),
                MenuItem("Exit", self._handle_exit),
            )
            self._icon = pystray.Icon(
                name="Drac",
                icon=self._icon_idle,
                title="Drac — Stopped",
                menu=menu,
            )

        self._thread = threading.Thread(
            target=self._run_icon,
            name="DracTrayThread",
            daemon=True,
        )
        self._thread.start()
        log.info("System tray icon started.")

    def _run_icon(self) -> None:
        icon = self._icon
        if icon is None:
            return
        try:
            icon.run()
        except Exception as exc:
            log.error("Tray icon loop error: %s", exc, exc_info=True)

    def update_state(self, state: str, adapter_name: Optional[str] = None) -> None:
        """Update tray icon color, tooltip, and menu enabled states dynamically."""
        with self._lock:
            self._state = state
            self._adapter_name = adapter_name
            icon = self._icon

        if icon is None or self._stopped:
            return

        try:
            is_active = state == "active"
            icon.icon = self._icon_active if is_active else self._icon_idle
            if is_active:
                suffix = f" ({adapter_name})" if adapter_name else ""
                icon.title = f"Drac — Active{suffix}"
            elif state == "connecting":
                icon.title = "Drac — Connecting..."
            else:
                icon.title = "Drac — Stopped"
            icon.update_menu()
        except Exception as exc:
            log.debug("Tray update_state error: %s", exc)

    def stop(self) -> None:
        """Idempotently remove and stop the system tray icon."""
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
            icon = self._icon
            self._icon = None

        if icon is not None:
            try:
                icon.visible = False
                icon.stop()
                log.info("System tray icon stopped.")
            except Exception as exc:
                log.debug("Tray stop error: %s", exc)
