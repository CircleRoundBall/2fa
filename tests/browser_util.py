# -*- coding: utf-8 -*-
"""测试用浏览器启动助手。

优先使用 Playwright 自带的 Chromium（`pip install playwright && playwright install chromium`）；
如果机器上只有系统装的 Chromium（常见于 Linux 容器 / CI），会自动回退到系统浏览器。
"""
import shutil

_SYSTEM_FLAGS = ["--no-sandbox", "--disable-dev-shm-usage"]
_CANDIDATES = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable")


def launch(p, args=None):
    args = list(args or [])
    try:
        return p.chromium.launch(args=args or None)
    except Exception as first:
        exe = next((shutil.which(n) for n in _CANDIDATES if shutil.which(n)), None)
        if not exe:
            raise first
        return p.chromium.launch(executable_path=exe, args=_SYSTEM_FLAGS + args)
