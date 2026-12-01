"""sqlo/ui/app.py — GUI SQLOrchestra (Tkinter, swamp-night тема).

Покрывает основные возможности CLI: цель/список, СУБД, тамперы/payloads,
CVE, crack, инструменты, HTML-отчёт и режим --auto.

Логика запуска: сбор аргументов -> subprocess текущего оркестратора
(тот же кодовый путь, что и CLI; дублирования нет). Поток stdout читается
в отдельном потоке и пишется в live-консоль без блокировки UI.

Архитектура layout:
  Root
   ├── Header: ASCII-логотип + tagline + status dot        [fixed]
   ├── Body: Notebook (Target / Engine / Attack / Output),
   │         каждая вкладка = ScrollPanel — контент не клипится [expand]
   ├── Console: live stdout оркестратора с тегами           [expand]
   └── Footer: START / STOP / Clear / Open report           [fixed]

Токены дизайна — в theme.py, переиспользуемые виджеты — в widgets.py.
"""
from __future__ import annotations

import os
import queue
import shutil
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .theme import (ACCENT, BG, BG2, BORDER, CONSOLE_BG, FG, FG_DIM,
                    LOGO_LINES, TAGLINE, apply_dark_style, mono_font)
from .widgets import Card, CheckRow, Console, ScrollPanel, StatusDot

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))  # каталог проекта
_ORCH = os.path.join(_ROOT, "sqli_orchestrator.py")


def _python_bin() -> str:
    """Интерпретатор для дочернего процесса (venv-aware)."""
    return sys.executable or shutil.which("python3") or "python"


class SqloApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SQLOrchestra — SQL Injection Orchestrator")
        self.geometry("1200x800")
        self.minsize(960, 640)
        self.configure(bg=BG)
        self._proc: subprocess.Popen | None = None
        self._q: queue.Queue[str] = queue.Queue()
        self._last_report = ""
        apply_dark_style(self)
        self._build_layout()
        self.after(100, self._drain_queue)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------- layout --
    def _build_layout(self):
        root = tk.Frame(self, bg=BG)
        root.pack(fill="both", expand=True, padx=12, pady=(10, 8))
        root.columnconfigure(0, weight=1)
        root.rowconfigure(1, weight=3)
        root.rowconfigure(2, weight=2)

        # ---- header: логотип + статус -----------------------------------
        head = tk.Frame(root, bg=BG)
        head.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        logo_f = tk.Frame(head, bg=BG)
        logo_f.pack(side="left")
        for line in LOGO_LINES:
            tk.Label(logo_f, text=line, bg=BG, fg=ACCENT,
                     font=mono_font(9, True)).pack(anchor="w")
        tk.Label(logo_f, text=TAGLINE, bg=BG, fg=FG_DIM,
                 font=mono_font(8)).pack(anchor="w", pady=(2, 0))
        st = tk.Frame(head, bg=BG)
        st.pack(side="right", pady=(6, 0))
        self.dot = StatusDot(st)
        self.dot.pack(anchor="e")
        self.status_var = tk.StringVar(value="idle")
        tk.Label(st, textvariable=self.status_var, bg=BG, fg=FG_DIM,
                 font=mono_font(9)).pack(anchor="e")

        # ---- body: notebook вкладок + консоль ----------------------------
        mid = tk.Frame(root, bg=BG)
        mid.grid(row=1, column=0, sticky="nsew")
        mid.columnconfigure(0, weight=5)
        mid.columnconfigure(1, weight=4)
        mid.rowconfigure(0, weight=1)

        nb = ttk.Notebook(mid)
        nb.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        for key, name in (("target", "◎  TARGET"), ("engine", "⚙  ENGINE"),
                          ("attack", "⚔  ATTACK"), ("output", "▤  OUTPUT")):
            page = ScrollPanel(nb)
            nb.add(page, text=name)
            setattr(self, f"_page_{key}", page)
        self._build_target(self._page_target)
        self._build_engine(self._page_engine)
        self._build_attack(self._page_attack)
        self._build_output(self._page_output)

        con_card = Card(mid, "live console", icon="▮")
        con_card.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        wrap = tk.Frame(con_card.body, bg=CONSOLE_BG)
        wrap.pack(fill="both", expand=True)
        self.txt = Console(wrap)
        csb = ttk.Scrollbar(wrap, orient="vertical", command=self.txt.yview)
        self.txt.configure(yscrollcommand=csb.set)
        csb.pack(side="right", fill="y")
        self.txt.pack(side="left", fill="both", expand=True)
        self.txt.write("SQLOrchestra GUI ready. Configure → START.", "dim")

        # ---- footer -------------------------------------------------------
        foot = tk.Frame(root, bg=BG2, highlightbackground=BORDER,
                        highlightthickness=1)
        foot.grid(row=2, column=0, sticky="ew", pady=(8, 0))
        inner = tk.Frame(foot, bg=BG2)
        inner.pack(fill="x", padx=10, pady=8)
        ttk.Button(inner, text="▶  START", style="Start.TButton",
                   command=self.start).pack(side="left")
        ttk.Button(inner, text="■  STOP", style="Stop.TButton",
                   command=self.stop).pack(side="left", padx=(8, 0))
        ttk.Button(inner, text="Clear log", style="Ghost.TButton",
                   command=self.txt.clear).pack(side="left", padx=(16, 0))
        ttk.Button(inner, text="Open report", style="Ghost.TButton",
                   command=self.open_report).pack(side="right")
        self.cmd_preview = tk.Label(inner, text="", bg=BG2, fg=FG_DIM,
                                    font=mono_font(8), anchor="e")
        self.cmd_preview.pack(side="right", padx=(8, 12))

    # ---- helper: строка поля ------------------------------------------------
    def _field(self, parent, label: str, var, *, browse=None):
        tk.Label(parent, text=label.upper(), bg=parent["bg"], fg=FG_DIM,
                 font=mono_font(8)).pack(anchor="w", pady=(10, 1))
        row = tk.Frame(parent, bg=parent["bg"])
        row.pack(fill="x")
        e = ttk.Entry(row, textvariable=var)
        e.pack(side="left", fill="x", expand=True)
        if browse:
            ttk.Button(row, text="…", width=3, style="Ghost.TButton",
                       command=browse).pack(side="right", padx=(6, 0))
        return e

    # ------------------------------------------------------------ target --
    def _build_target(self, pan: ScrollPanel):
        p = pan.inner
        c1 = Card(p, "цель", icon="◎")
        c1.pack(fill="x", padx=10, pady=(10, 4))
        self.var_target = tk.StringVar()
        self._field(c1.body, "URL / IP (можно host:port)", self.var_target)
        self.var_params = tk.StringVar(value="id")
        self._field(c1.body, "параметры (через запятую)", self.var_params)
        self.var_wordlist = tk.StringVar()
        self._field(c1.body, "wordlist (brute paths)", self.var_wordlist,
                    browse=self.pick_wordlist)

        c2 = Card(p, "режим разведки", icon="◈")
        c2.pack(fill="x", padx=10, pady=4)
        self.v_auto = tk.BooleanVar(value=True)
        CheckRow(c2.body, "--auto полный цикл", self.v_auto,
                 hint="recon → ports → CVE → exploit → crack").pack(fill="x",
                                                                    pady=3)
        self.v_crawl = tk.BooleanVar(value=True)
        CheckRow(c2.body, "Crawl / поиск параметров",
                 self.v_crawl).pack(fill="x", pady=3)
        self.v_cf = tk.BooleanVar(value=False)
        CheckRow(c2.body, "CF unhide", self.v_cf,
                 hint="обход Cloudflare (email-probe/hostcat)").pack(fill="x",
                                                                     pady=3)

    # ------------------------------------------------------------ engine --
    def _build_engine(self, pan: ScrollPanel):
        p = pan.inner
        c1 = Card(p, "движок", icon="⚙")
        c1.pack(fill="x", padx=10, pady=(10, 4))
        self.var_backend = tk.StringVar(value="auto")
        for val, lab, hint in (
                ("auto", "auto", "определить сам"),
                ("sqlmap", "sqlmap", "классика"),
                ("ghauri", "ghauri", "форк sqlmap, лучше WAF"),
                ("own", "own_sql", "собственный движок, без внешних тулз")):
            row = tk.Frame(c1.body, bg=BG2)
            row.pack(fill="x", pady=2)
            ttk.Radiobutton(row, text=f"{lab:<8} {hint}", value=val,
                            variable=self.var_backend).pack(anchor="w")
        c2 = Card(p, "dbms / глубина", icon="▦")
        c2.pack(fill="x", padx=10, pady=4)
        self.var_dbms = tk.StringVar(value="auto")
        tk.Label(c2.body, text="DBMS", bg=BG2, fg=FG_DIM,
                 font=mono_font(8)).pack(anchor="w")
        ttk.Combobox(c2.body, textvariable=self.var_dbms, state="readonly",
                     values=["auto", "mysql", "postgresql", "mssql",
                             "oracle", "sqlite"]).pack(fill="x", pady=(2, 6))
        self.v_dump = tk.BooleanVar(value=False)
        CheckRow(c2.body, "--dump дамп таблиц", self.v_dump).pack(fill="x",
                                                                  pady=3)
        self.v_crack = tk.BooleanVar(value=True)
        CheckRow(c2.body, "Crack дампа", self.v_crack,
                 hint="hashcat/john авто-детект хэшей").pack(fill="x", pady=3)
        self.v_cve = tk.BooleanVar(value=True)
        CheckRow(c2.body, "CVE-матчинг", self.v_cve,
                 hint="по версии БД из публичных фидов").pack(fill="x", pady=3)

    # ------------------------------------------------------------ attack --
    def _build_attack(self, pan: ScrollPanel):
        p = pan.inner
        c1 = Card(p, "векторы", icon="⚔")
        c1.pack(fill="x", padx=10, pady=(10, 4))
        self.v_tamper = tk.BooleanVar(value=True)
        CheckRow(c1.body, "Tamper-цепочки", self.v_tamper,
                 hint="WAF bypass, локальные + GitHub").pack(fill="x", pady=3)
        self.v_payloads = tk.BooleanVar(value=True)
        CheckRow(c1.body, "Payload-фиды", self.v_payloads,
                 hint="local + открытые репозитории").pack(fill="x", pady=3)
        self.v_blind = tk.BooleanVar(value=True)
        CheckRow(c1.body, "Blind (bool/time)", self.v_blind,
                 hint="когда ошибки не выводятся").pack(fill="x", pady=3)
        self.v_oob = tk.BooleanVar(value=False)
        CheckRow(c1.body, "OOB DNS-канал", self.v_oob,
                 hint="слепые дампы через внешние DNS").pack(fill="x", pady=3)

        c2 = Card(p, "настройки", icon="≡")
        c2.pack(fill="x", padx=10, pady=4)
        tk.Label(c2.body, text="LEVEL (1-5)", bg=BG2, fg=FG_DIM,
                 font=mono_font(8)).pack(anchor="w")
        self.var_level = tk.IntVar(value=3)
        ttk.Spinbox(c2.body, from_=1, to=5, width=8,
                    textvariable=self.var_level).pack(anchor="w", pady=(2, 6))
        self.var_tampers = tk.StringVar()
        self._field(c2.body, "ручные tamper (через запятую)",
                    self.var_tampers)
        self.var_proxy = tk.StringVar()
        self._field(c2.body, "прокси (http://…)", self.var_proxy)

    # ------------------------------------------------------------- output --
    def _build_output(self, pan: ScrollPanel):
        p = pan.inner
        c1 = Card(p, "отчётность", icon="▤")
        c1.pack(fill="x", padx=10, pady=(10, 4))
        self.v_html = tk.BooleanVar(value=True)
        CheckRow(c1.body, "HTML-отчёт", self.v_html).pack(fill="x", pady=3)
        self.v_json = tk.BooleanVar(value=False)
        CheckRow(c1.body, "JSON-отчёт", self.v_json).pack(fill="x", pady=3)
        self.var_outdir = tk.StringVar(value=os.path.join(_ROOT, "reports"))
        self._field(c1.body, "каталог отчётов", self.var_outdir,
                    browse=self.pick_outdir)
        c2 = Card(p, "запуск", icon="▶")
        c2.pack(fill="x", padx=10, pady=4)
        self.v_newterm = tk.BooleanVar(value=False)
        CheckRow(c2.body, "Ядро в новом окне терминала", self.v_newterm,
                 hint="отдельная консоль (WSL-aware)").pack(fill="x", pady=3)

    # ---------------------------------------------------------- helpers --
    def pick_wordlist(self):
        p = filedialog.askopenfilename(filetypes=[("Text", "*.txt")])
        if p:
            self.var_wordlist.set(p)

    def pick_outdir(self):
        p = filedialog.askdirectory()
        if p:
            self.var_outdir.set(p)

    def open_report(self):
        d = self.var_outdir.get() or os.path.join(_ROOT, "reports")
        if self._last_report and os.path.exists(self._last_report):
            d = os.path.dirname(self._last_report)
        if not os.path.isdir(d):
            return
        if sys.platform == "win32":
            os.startfile(d)  # type: ignore[attr-defined]
        else:
            os.system(f'xdg-open "{d}" >/dev/null 2>&1 &')

    # ----------------------------------------------------------- control --
    def build_args(self) -> list[str]:
        a = [_python_bin(), _ORCH]
        tgt = self.var_target.get().strip()
        if tgt:
            a.append(tgt)
        if self.v_auto.get():
            a.append("--auto")
        if self.var_params.get().strip():
            a += ["--param", self.var_params.get().strip()]
        if self.var_wordlist.get().strip():
            a += ["--wordlist", self.var_wordlist.get().strip()]
        if self.v_crawl.get():
            a.append("--crawl")
        if self.v_cf.get():
            a.append("--cf-unhide")
        if self.var_backend.get() != "auto":
            a += ["--engine", self.var_backend.get()]
        if self.var_dbms.get() != "auto":
            a += ["--dbms", self.var_dbms.get()]
        if self.v_dump.get():
            a.append("--dump")
        if self.v_crack.get():
            a.append("--crack")
        if self.v_cve.get():
            a.append("--cve")
        if not self.v_tamper.get():
            a.append("--no-tamper")
        if not self.v_payloads.get():
            a.append("--no-payloads")
        if self.v_blind.get():
            a.append("--blind")
        if self.v_oob.get():
            a.append("--oob")
        a += ["--level", str(self.var_level.get())]
        if self.var_tampers.get().strip():
            a += ["--tamper", self.var_tampers.get().strip()]
        if self.var_proxy.get().strip():
            a += ["--proxy", self.var_proxy.get().strip()]
        if self.v_html.get():
            a.append("--html")
        if self.v_json.get():
            a.append("--json")
        a += ["--outdir", self.var_outdir.get()]
        if self.v_newterm.get():
            a.append("--new-term")
        return a

    def start(self):
        if self._proc and self._proc.poll() is None:
            messagebox.showwarning("SQLO", "Уже выполняется.")
            return
        args = self.build_args()
        preview = " ".join(os.path.basename(a) if a.endswith(".py") else a
                           for a in args[1:])
        self.cmd_preview.config(text=preview[:120])
        self.txt.write("$ " + " ".join(args[1:]), "cmd")
        self.status_var.set("running…")
        self.dot.set_state("run")
        try:
            self._proc = subprocess.Popen(args, cwd=_ROOT,
                                          stdout=subprocess.PIPE,
                                          stderr=subprocess.STDOUT,
                                          text=True, bufsize=1)
        except OSError as e:
            self.txt.write(f"[!] запуск не удался: {e}", "err")
            self.status_var.set("error")
            self.dot.set_state("err")
            return
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self):
        assert self._proc and self._proc.stdout
        for line in self._proc.stdout:
            self._q.put(line.rstrip("\n"))
        code = self._proc.wait()
        self._q.put(f"[exit {code}]")

    def _drain_queue(self):
        try:
            while True:
                line = self._q.get_nowait()
                low = line.lower()
                if "[!]" in low or "error" in low or "fail" in low:
                    tag = "err"
                elif "[+]" in low or "found" in low or " ok" in low:
                    tag = "ok"
                elif "warn" in low:
                    tag = "warn"
                else:
                    tag = ""
                self.txt.write(line, tag)
                if "report" in low and ".html" in low:
                    self._last_report = line.split()[-1]
                if line.startswith("[exit"):
                    ok = line == "[exit 0]"
                    self.status_var.set("done" if ok else "stopped")
                    self.dot.set_state("ok" if ok else "err")
        except queue.Empty:
            pass
        self.after(100, self._drain_queue)

    def stop(self):
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            self.txt.write("[!] остановлено оператором", "warn")
            self.status_var.set("stopped")
            self.dot.set_state("err")

    def _on_close(self):
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
        self.destroy()


def run_gui(argv=None):
    """Точка входа GUI.

    Принимает argv для совместимости с лаунчером (bin/sqlo_gui.py) и
    оркестратором (--gui); возвращает код выхода 0 после закрытия окна.
    """
    app = SqloApp()
    if argv:
        # зарезервировано: пре-заполнение формы из CLI-аргументов
        pass
    app.mainloop()
    return 0


def main():
    return run_gui()


if __name__ == "__main__":
    raise SystemExit(main())
