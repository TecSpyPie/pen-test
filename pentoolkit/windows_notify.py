"""Small, optional Windows notification-area balloon helper (ctypes only)."""
from __future__ import annotations

import ctypes
import os
from ctypes import wintypes


class _NotifyIconDataW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HANDLE),
        ("szTip", wintypes.WCHAR * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", wintypes.WCHAR * 256),
        ("uTimeout", wintypes.UINT),
        ("szInfoTitle", wintypes.WCHAR * 64),
        ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", ctypes.c_byte * 16),
        ("hBalloonIcon", wintypes.HANDLE),
    ]


class WindowsNotifier:
    """Show short taskbar notifications while a user-started monitor is active."""

    NIM_ADD = 0x00000000
    NIM_MODIFY = 0x00000001
    NIM_DELETE = 0x00000002
    NIF_ICON = 0x00000002
    NIF_TIP = 0x00000004
    NIF_INFO = 0x00000010
    NIIF_INFO = 0x00000001

    def __init__(self, root):
        self.root = root
        self._added = False
        self._shell = None
        self._icon = None
        self._remove_after_id = None
        if os.name == "nt":
            self._shell = ctypes.WinDLL("shell32", use_last_error=True)
            self._shell.Shell_NotifyIconW.argtypes = (
                wintypes.DWORD, ctypes.POINTER(_NotifyIconDataW))
            self._shell.Shell_NotifyIconW.restype = wintypes.BOOL
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            user32.LoadIconW.argtypes = (wintypes.HANDLE, wintypes.LPCWSTR)
            user32.LoadIconW.restype = wintypes.HANDLE
            self._icon = user32.LoadIconW(
                None, ctypes.cast(ctypes.c_void_p(32516), wintypes.LPCWSTR))

    def _data(self) -> _NotifyIconDataW:
        data = _NotifyIconDataW()
        data.cbSize = ctypes.sizeof(data)
        data.hWnd = self.root.winfo_id()
        data.uID = 1
        data.hIcon = self._icon
        return data

    def notify(self, title: str, message: str) -> bool:
        if self._shell is None:
            return False
        if not self._added:
            data = self._data()
            data.uFlags = self.NIF_ICON | self.NIF_TIP
            data.szTip = "pentoolkit alerts"
            if not self._shell.Shell_NotifyIconW(self.NIM_ADD, ctypes.byref(data)):
                return False
            self._added = True

        data = self._data()
        data.uFlags = self.NIF_INFO
        data.szInfoTitle = str(title)[:63]
        data.szInfo = str(message)[:255]
        data.dwInfoFlags = self.NIIF_INFO
        data.uTimeout = 8000
        shown = bool(self._shell.Shell_NotifyIconW(self.NIM_MODIFY, ctypes.byref(data)))
        if shown:
            if self._remove_after_id is not None:
                try:
                    self.root.after_cancel(self._remove_after_id)
                except Exception:
                    pass
            self._remove_after_id = self.root.after(10000, self.close)
        return shown

    def close(self) -> None:
        if self._remove_after_id is not None:
            try:
                self.root.after_cancel(self._remove_after_id)
            except Exception:
                pass
            self._remove_after_id = None
        if self._shell is None or not self._added:
            return
        data = self._data()
        self._shell.Shell_NotifyIconW(self.NIM_DELETE, ctypes.byref(data))
        self._added = False
