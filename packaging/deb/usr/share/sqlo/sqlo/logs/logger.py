"""
sqlo/logs/logger.py — логгер с ротацией, gzip-архивацией и очисткой старых.

Перенесён из sqli_orchestrator.py (класс Logger) без изменений поведения;
добавлено: потокобезопасная запись, уровень ERROR-счётчик, экспорт сводки.
"""
from __future__ import annotations

import datetime
import glob
import gzip
import os
import shutil
import threading


class Logger:
    def __init__(self, log_dir: str = "logs", max_bytes: int = 10 * 1024 * 1024,
                 max_segments: int = 5, retention_days: int = 30):
        os.makedirs(log_dir, exist_ok=True)
        self.log_dir = log_dir
        self.max_bytes = max_bytes
        self.max_segments = max_segments
        self._lock = threading.Lock()
        self.error_count = 0
        self._cleanup_old(log_dir, retention_days)
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        self.base_path = os.path.join(log_dir, f"scan_{stamp}.log")
        self.log_path = self.base_path
        self._fp = open(self.base_path, "a", encoding="utf-8")
        self._status_active = False

    # ------------------------------------------------------------------
    def _rotate(self):
        self._fp.close()
        idx = self.max_segments
        while idx > 1:
            src = f"{self.base_path}.{idx - 1}"
            dst = f"{self.base_path}.{idx}"
            if os.path.exists(src):
                os.replace(src, dst)
            idx -= 1
        if os.path.exists(self.base_path):
            os.replace(self.base_path, f"{self.base_path}.1")
        # gzip самых старых сегментов (экономия места)
        old = f"{self.base_path}.{self.max_segments}"
        if os.path.exists(old) and not os.path.exists(old + ".gz"):
            with open(old, "rb") as fin, gzip.open(old + ".gz", "wb") as fout:
                shutil.copyfileobj(fin, fout)
            os.remove(old)
        self._fp = open(self.base_path, "a", encoding="utf-8")

    def _cleanup_old(self, log_dir: str, retention_days: int):
        cutoff = datetime.datetime.now() - datetime.timedelta(
            days=retention_days)
        for path in glob.glob(os.path.join(log_dir, "scan_*.log*")):
            try:
                if datetime.datetime.fromtimestamp(
                        os.path.getmtime(path)) < cutoff:
                    os.remove(path)
            except OSError:
                pass

    # ------------------------------------------------------------------
    def log(self, msg, console: bool = True):
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        if "ERROR" in str(msg) or "[!!]" in str(msg):
            self.error_count += 1
        with self._lock:
            self._fp.write(line + "\n")
            self._fp.flush()
            if self._fp.tell() > self.max_bytes:
                self._rotate()
        if console:
            if self._status_active:
                self.clear_status()
            print(line)

    def status(self, text: str):
        """Однострочный статус поверх вывода (перезапись строки)."""
        if not sys_is_tty():
            return
        self._status_active = True
        sys_write("\r\033[K" + text[:os.get_terminal_size().columns - 1])

    def clear_status(self):
        if self._status_active:
            sys_write("\r\033[K")
            self._status_active = False

    def summary(self) -> dict:
        return {"log_path": self.log_path,
                "errors": self.error_count}

    def close(self):
        try:
            self.clear_status()
            self._fp.close()
        except Exception:
            pass


# --- helpers (отдельно, чтобы не тянуть sys в заголовке класса) ---------
def sys_is_tty() -> bool:
    import sys
    return sys.stdout.isatty()


def sys_write(s: str):
    import sys
    sys.stdout.write(s)
    sys.stdout.flush()


# Глобальный экземпляр + модульная функция log() — совместимость с
# оригинальным оркестратором (там log(msg) использовался повсеместно).
LOGGER: Logger | None = None


def log(msg: str, console: bool = True):
    if LOGGER is not None:
        LOGGER.log(msg, console=console)
    else:
        print(msg)
