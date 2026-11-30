"""
sqlo/ui/app.py — GUI SQLOrchestra (Tkinter).

Покрывает основные возможности CLI: цель/список, СУБД, тамперы/payloads,
CVE, crack, инструменты, HTML-отчёт и режим --auto (п.16: «для тупых» —
указал URL/IP → полный цикл разведка→эксплуатация→рассоливание).

Логика запуска: сбор аргументов -> subprocess текущего оркестратора
(тот же кодовый путь, что и CLI; дублирования нет). Поток stdout читается
в отдельном потоке и пишется в текстовое окно без блокировки UI.
"""
from __future__ import annotations

import os
import queue
import shutil
import subprocess
import sys
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))  # каталог проекта
_ORCH = os.path.join(_ROOT, "sqli_orchestrator.py")


def _python_bin() -> str:
    """Интерпретатор для дочернего процесса (venv-aware)."""
    return sys.executable or shutil.which("python3") or "python"


class SqloGui:
    """Главное окно. Собирает cmdline и стримит вывод оркестратора."""

    def __init__(self, root) -> None:
        self.root = root
        self.proc: subprocess.Popen | None = None
        self.q: queue.Queue = queue.Queue()
        self._build()
        root.after(100, self._drain)

    # ---------------- UI -------------------------------------------------
    def _build(self) -> None:
        import tkinter as tk
        from tkinter import ttk

        tk_ = tk
        self.tk = tk
        r = self.root
        r.title("SQLOrchestra 4.0 — SQL Injection Orchestrator")
        r.geometry("980x720")
        try:
            r.configure(bg="#101418")
        except Exception:
            pass

        top = ttk.Frame(r)
        top.pack(fill="x", padx=8, pady=6)

        tk_.Label(top, text="Цель (URL / IP / IP:port):").grid(
            row=0, column=0, sticky="w")
        self.e_target = ttk.Entry(top, width=70)
        self.e_target.grid(row=0, column=1, columnspan=3, sticky="we", padx=4)

        tk_.Label(top, text="Параметр:").grid(row=1, column=0, sticky="w")
        self.e_param = ttk.Entry(top, width=20)
        self.e_param.grid(row=1, column=1, sticky="w", padx=4)
        tk_.Label(top, text="Cookie:").grid(row=1, column=2, sticky="e")
        self.e_cookie = ttk.Entry(top, width=30)
        self.e_cookie.grid(row=1, column=3, sticky="we", padx=4)

        opt = ttk.LabelFrame(r, text="Режимы и движки")
        opt.pack(fill="x", padx=8, pady=4)
        self.v_auto = tk_.BooleanVar(value=True)   # режим «для тупых» по умолчанию
        self.v_own = tk_.BooleanVar(value=False)
        self.v_dump = tk_.BooleanVar(value=True)
        self.v_sqlmap = tk_.BooleanVar(value=True)
        self.v_ghauri = tk_.BooleanVar(value=False)
        self.v_cve = tk_.BooleanVar(value=True)
        self.v_crack = tk_.BooleanVar(value=True)
        self.v_html = tk_.BooleanVar(value=True)
        self.v_worm = tk_.BooleanVar(value=False)
        for var, lbl in (
            (self.v_auto, "--auto (полный автомат: порты→CVE→payloads→crack)"),
            (self.v_own, "--own (собственный SQLi-движок, без sqlmap)"),
            (self.v_dump, "--dump (активный дамп через свой движок)"),
            (self.v_sqlmap, "sqlmap (--no-sqlmap снять галку чтобы выкл.)"),
            (self.v_ghauri, "--ghauri"),
            (self.v_cve, "CVE-подбор (п.13)"),
            (self.v_crack, "Рассолирование хэшей дампа (п.15)"),
            (self.v_html, "HTML-отчёт"),
            (self.v_worm, "WormGPT/ИИ tamper+payloads (нужны ключи)"),
        ):
            tk_.Checkbutton(opt, text=lbl, variable=var, bg="#101418",
                            fg="#d8e0e8", selectcolor="#1c2430",
                            anchor="w").pack(side="left", padx=6)

        dbf = ttk.Frame(r)
        dbf.pack(fill="x", padx=8, pady=2)
        tk_.Label(dbf, text="СУБД:").pack(side="left")
        self.cb_db = ttk.Combobox(dbf, width=12,
                                  values=["auto", "mysql", "postgres",
                                          "mssql", "oracle", "sqlite"])
        self.cb_db.set("auto")
        self.cb_db.pack(side="left", padx=4)
        tk_.Label(dbf, text="Delay:").pack(side="left", padx=(12, 0))
        self.e_delay = ttk.Entry(dbf, width=5)
        self.e_delay.insert(0, "1.0")
        self.e_delay.pack(side="left", padx=4)
        tk_.Label(dbf, text="Workers:").pack(side="left", padx=(12, 0))
        self.e_workers = ttk.Entry(dbf, width=5)
        self.e_workers.insert(0, "8")
        self.e_workers.pack(side="left", padx=4)

        btns = ttk.Frame(r)
        btns.pack(fill="x", padx=8, pady=6)
        ttk.Button(btns, text="▶ ЗАПУСК", command=self.start).pack(side="left")
        ttk.Button(btns, text="■ Стоп", command=self.stop).pack(side="left",
                                                                padx=6)
        ttk.Button(btns, text="Проверить/установить тулзы",
                   command=self.check_tools).pack(side="left")
        ttk.Button(btns, text="Очистить",
                   command=lambda: self.txt.delete("1.0", "end")
                   ).pack(side="right")

        self.txt = tk_.Text(r, bg="#0b0f14", fg="#c9f0d0",
                            insertbackground="#c9f0d0", wrap="word",
                            font=("Consolas", 10))
        self.txt.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    # ---------------- LOGIC ----------------------------------------------
    def _cmdline(self) -> list[str]:
        cmd = [_python_bin(), _ORCH]
        target = self.e_target.get().strip()
        if not target:
            raise ValueError("Укажи цель (URL/IP/IP:port)")
        # цель всегда позиционный аргумент; --auto добавляется до неё,
        # чтобы argparse видел: sqlo --auto <TARGET>
        if self.v_auto.get():
            cmd.append("--auto")
        cmd.append(target)
        if self.v_own.get():
            cmd.append("--own")
        if self.v_dump.get():
            cmd.append("--dump")
        if not self.v_sqlmap.get():
            cmd.append("--no-sqlmap")
        if self.v_ghauri.get():
            cmd.append("--ghauri")
        if not self.v_cve.get():
            cmd.append("--no-cve")
        if not self.v_crack.get():
            cmd.append("--no-crack")
        if self.v_html.get():
            cmd.append("--html")
        if self.v_worm.get():
            cmd.append("--worm")
        if self.e_param.get().strip():
            cmd += ["--param", self.e_param.get().strip()]
        if self.e_cookie.get().strip():
            cmd += ["--cookie", self.e_cookie.get().strip()]
        db = self.cb_db.get()
        if db and db != "auto":
            cmd += ["--db", db]
        cmd += ["--delay", self.e_delay.get() or "1.0",
                "--workers", self.e_workers.get() or "8"]
        return cmd

    def _spawn(self, cmd: list[str]) -> None:
        if self.proc and self.proc.poll() is None:
            self._write("[!] Процесс уже запущен.\n")
            return
        self._write("$ " + " ".join(cmd) + "\n")
        env = dict(os.environ, PYTHONUNBUFFERED="1")
        self.proc = subprocess.Popen(
            cmd, cwd=_ROOT, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1)
        threading.Thread(target=self._reader, args=(self.proc,),
                         daemon=True).start()

    def _reader(self, proc) -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            self.q.put(line)
        self.q.put(f"\n[exit {proc.wait()}]\n")

    def _drain(self) -> None:
        try:
            while True:
                self._write(self.q.get_nowait())
        except queue.Empty:
            pass
        self.root.after(100, self._drain)

    def _write(self, s: str) -> None:
        self.txt.insert("end", s)
        self.txt.see("end")

    def start(self) -> None:
        try:
            cmd = self._cmdline()
        except ValueError as e:
            self._write(f"[-] {e}\n")
            return
        self._spawn(cmd)

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            self._write("[!] Остановлено пользователем.\n")

    def check_tools(self) -> None:
        self._spawn([_python_bin(), _ORCH, "--check-tools"])


def run_gui(argv=None) -> int:
    """Точка входа GUI (вызывается из main() оркестратора при --gui)."""
    try:
        import tkinter as tk
    except ImportError:
        print("[-] Tkinter недоступен (ставь python3-tk). Возврат в CLI.")
        return 2
    root = tk.Tk()
    SqloGui(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(run_gui(sys.argv[1:]))
