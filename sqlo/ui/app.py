"""
sqlo/ui/app.py — GUI SQLOrchestra (Tkinter, dark theme, scrollable sections).

Покрывает основные возможности CLI: цель/список, СУБД, тамперы/payloads,
CVE, crack, инструменты, HTML-отчёт и режим --auto.

Логика запуска: сбор аргументов -> subprocess текущего оркестратора
(тот же кодовый путь, что и CLI; дублирования нет). Поток stdout читается
в отдельном потоке и пишется в текстовое окно без блокировки UI.

Архитектура layout:
  Root
   ├── Header (brand + status)             [fixed]
   ├── Body: notebook of ScrolledPanels    [expand] | live console [expand]
   └── Footer: Start / Stop / Clear / Open [fixed]

Каждая секция — ScrolledPanel: Canvas + Scrollbar + inner Frame с
привязкой колеса мыши. Чекбоксы никогда не уходят за границу окна.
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

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))  # каталог проекта
_ORCH = os.path.join(_ROOT, "sqli_orchestrator.py")

# ---------------------------------------------------------------- palette ---
BG      = "#0d1117"   # фон окна (github-dark)
BG2     = "#161b22"   # фон панелей
BG3     = "#21262d"   # поля ввода
FG      = "#c9d1d9"   # основной текст
FG_DIM  = "#8b949e"   # вторичный текст
ACCENT  = "#58a6ff"   # синий акцент
GREEN   = "#3fb950"   # run
RED     = "#f85149"   # stop / error
AMBER   = "#d29922"   # warn
FONT    = ("Consolas", 10)
FONT_B  = ("Consolas", 10, "bold")
FONT_H  = ("Consolas", 11, "bold")


def _python_bin() -> str:
    """Интерпретатор для дочернего процесса (venv-aware)."""
    return sys.executable or shutil.which("python3") or "python"


# ======================================================== scrolled panel ====
class ScrolledPanel(ttk.Frame):
    """Вертикально прокручиваемая панель с поддержкой колеса мыши."""

    _is_scroller = True  # маркер для глобального wheel-хендлера

    def __init__(self, master, title: str, height: int = 200, **kw):
        super().__init__(master, style="Card.TFrame", **kw)
        lbl = ttk.Label(self, text=title, style="Section.TLabel")
        lbl.pack(anchor="w", padx=10, pady=(8, 2))
        ttk.Separator(self, orient="horizontal").pack(fill="x", padx=10)

        wrap = ttk.Frame(self, style="Card.TFrame")
        wrap.pack(fill="both", expand=True, padx=6, pady=(2, 6))

        self.canvas = tk.Canvas(wrap, bg=BG2, highlightthickness=0,
                                borderwidth=0, height=height)
        vsb = ttk.Scrollbar(wrap, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)

        self.inner = ttk.Frame(self.canvas, style="Card.TFrame")
        self._win = self.canvas.create_window((0, 0), window=self.inner,
                                              anchor="nw")
        self.inner.bind("<Configure>", self._on_inner)
        self.canvas.bind("<Configure>", self._on_canvas)
        for ev in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            self.canvas.bind_all(ev, self._on_wheel, add="+")

    def _on_inner(self, _e):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas(self, e):
        self.canvas.itemconfigure(self._win, width=e.width - 4)

    def _on_wheel(self, e):
        w = e.widget
        while w is not None:
            if isinstance(w, tk.Text) or getattr(w, "_is_scroller", False):
                return  # скроллит тот виджет, над которым курсор
            w = getattr(w, "master", None)
        if getattr(e, "num", None) == 4:
            self.canvas.yview_scroll(-1, "units")
        elif getattr(e, "num", None) == 5:
            self.canvas.yview_scroll(1, "units")
        else:
            self.canvas.yview_scroll(int(-1 * (e.delta / 120)), "units")

    def add(self, widget, **pack_kw):
        pack_kw.setdefault("anchor", "w")
        pack_kw.setdefault("padx", 8)
        pack_kw.setdefault("pady", 2)
        widget.pack(in_=self.inner, **pack_kw)
        return widget


# ============================================================== main app ====
class SqloApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SQLOrchestra — SQL Injection Orchestrator")
        self.geometry("1180x760")
        self.minsize(980, 640)
        self.configure(bg=BG)
        self._proc: subprocess.Popen | None = None
        self._q: queue.Queue[str] = queue.Queue()
        self._build_style()
        self._build_layout()
        self.after(100, self._drain_queue)

    # ------------------------------------------------------------- styles --
    def _build_style(self):
        s = ttk.Style(self)
        try:
            s.theme_use("clam")
        except tk.TclError:
            pass
        s.configure(".", background=BG, foreground=FG, font=FONT)
        s.configure("Card.TFrame", background=BG2)
        s.configure("Root.TFrame", background=BG)
        s.configure("Footer.TFrame", background=BG2)
        s.configure("Section.TLabel", background=BG2, foreground=ACCENT,
                    font=FONT_H)
        s.configure("TLabel", background=BG, foreground=FG)
        s.configure("Dim.TLabel", background=BG2, foreground=FG_DIM)
        s.configure("TCheckbutton", background=BG2, foreground=FG,
                    focuscolor=BG2, padding=2)
        s.map("TCheckbutton",
              background=[("active", BG2)],
              foreground=[("selected", GREEN)])
        s.configure("TRadiobutton", background=BG2, foreground=FG,
                    focuscolor=BG2)
        s.map("TRadiobutton", background=[("active", BG2)])
        s.configure("TEntry", fieldbackground=BG3, foreground=FG,
                    insertcolor=FG, bordercolor=BG3, lightcolor=BG3,
                    darkcolor=BG3)
        s.configure("TSpinbox", fieldbackground=BG3, foreground=FG,
                    arrowcolor=FG, bordercolor=BG3)
        s.configure("TNotebook", background=BG, tabmargins=(8, 4, 8, 0))
        s.configure("TNotebook.Tab", background=BG3, foreground=FG_DIM,
                    padding=(14, 6))
        s.map("TNotebook.Tab",
              background=[("selected", BG2)],
              foreground=[("selected", ACCENT)])
        s.configure("Vertical.TScrollbar", background=BG3,
                    troughcolor=BG2, arrowcolor=FG)
        s.configure("Start.TButton", background=GREEN, foreground="#0d1117",
                    font=FONT_B)
        s.configure("Stop.TButton", background=RED, foreground="#ffffff",
                    font=FONT_B)
        s.configure("Neutral.TButton", background=BG3, foreground=FG)

    # ------------------------------------------------------------- layout --
    def _build_layout(self):
        root = ttk.Frame(self, style="Root.TFrame")
        root.pack(fill="both", expand=True, padx=10, pady=8)
        root.columnconfigure(0, weight=1)
        root.columnconfigure(1, weight=1)
        root.rowconfigure(1, weight=1)

        # ---- header ----
        head = ttk.Frame(root, style="Root.TFrame")
        head.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 6))
        ttk.Label(head, text="▓█ SQLOrchestra █▓",
                  style="Section.TLabel").pack(side="left")
        self.status_var = tk.StringVar(value="idle")
        ttk.Label(head, textvariable=self.status_var,
                  style="Dim.TLabel").pack(side="right")

        # ---- left: notebook ----
        nb = ttk.Notebook(root)
        nb.grid(row=1, column=0, sticky="nsew", padx=(0, 6))
        pages = {}
        for key, name in (("target", " Target "), ("engine", " Engine "),
                          ("attack", " Attack "), ("output", " Output ")):
            f = ttk.Frame(nb, style="Card.TFrame")
            nb.add(f, text=name)
            f.columnconfigure(0, weight=1)
            f.rowconfigure(0, weight=1)
            pages[key] = f
        self._build_target(pages["target"])
        self._build_engine(pages["engine"])
        self._build_attack(pages["attack"])
        self._build_output(pages["output"])

        # ---- right: live console ----
        con = ttk.Frame(root, style="Card.TFrame")
        con.grid(row=1, column=1, sticky="nsew", padx=(6, 0))
        ttk.Label(con, text="LIVE CONSOLE",
                  style="Section.TLabel").pack(anchor="w", padx=10,
                                               pady=(8, 2))
        self.txt = tk.Text(con, bg="#010409", fg=FG, insertbackground=FG,
                           font=FONT, wrap="word", state="disabled",
                           relief="flat", padx=8, pady=6)
        sb = ttk.Scrollbar(con, orient="vertical", command=self.txt.yview)
        self.txt.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y", pady=(0, 8))
        self.txt.pack(side="left", fill="both", expand=True,
                      padx=(8, 0), pady=(0, 8))
        self.txt.tag_config("ok", foreground=GREEN)
        self.txt.tag_config("err", foreground=RED)
        self.txt.tag_config("warn", foreground=AMBER)
        self.txt.tag_config("info", foreground=ACCENT)

        # ---- footer ----
        foot = ttk.Frame(root, style="Footer.TFrame")
        foot.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        ttk.Button(foot, text="▶ START", style="Start.TButton",
                   command=self.start).pack(side="left", padx=8, pady=6)
        ttk.Button(foot, text="■ STOP", style="Stop.TButton",
                   command=self.stop).pack(side="left", padx=8, pady=6)
        ttk.Button(foot, text="Clear log", style="Neutral.TButton",
                   command=self.clear_log).pack(side="left", padx=8, pady=6)
        ttk.Button(foot, text="Open report", style="Neutral.TButton",
                   command=self.open_report).pack(side="right", padx=8,
                                                  pady=6)

    # ------------------------------------------------------------ target --
    def _build_target(self, parent):
        pan = ScrolledPanel(parent, "TARGET", height=0)
        pan.pack(fill="both", expand=True)
        self.var_target = tk.StringVar()
        ttk.Label(pan.inner, text="URL / IP (можно host:port):",
                  style="Dim.TLabel").pack(anchor="w", padx=8, pady=(6, 0))
        ttk.Entry(pan.inner, textvariable=self.var_target,
                  font=FONT).pack(fill="x", padx=8, pady=2)
        self.var_wordlist = tk.StringVar()
        ttk.Label(pan.inner, text="Wordlist (brute paths):",
                  style="Dim.TLabel").pack(anchor="w", padx=8, pady=(6, 0))
        row = ttk.Frame(pan.inner, style="Card.TFrame")
        row.pack(fill="x", padx=8, pady=2)
        ttk.Entry(row, textvariable=self.var_wordlist,
                  font=FONT).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="…", width=3,
                   command=self.pick_wordlist).pack(side="right", padx=(4, 0))
        self.var_params = tk.StringVar(value="id")
        ttk.Label(pan.inner, text="Параметры (через запятую):",
                  style="Dim.TLabel").pack(anchor="w", padx=8, pady=(6, 0))
        ttk.Entry(pan.inner, textvariable=self.var_params,
                  font=FONT).pack(fill="x", padx=8, pady=2)
        self.v_auto = tk.BooleanVar(value=True)
        pan.add(ttk.Checkbutton(pan.inner,
                                text="--auto (полный автомат: recon→exploit→crack)",
                                variable=self.v_auto))
        self.v_crawl = tk.BooleanVar(value=True)
        pan.add(ttk.Checkbutton(pan.inner, text="Crawl / поиск параметров",
                                variable=self.v_crawl))
        self.v_cf = tk.BooleanVar(value=False)
        pan.add(ttk.Checkbutton(pan.inner,
                                text="CF unhide (обход Cloudflare)",
                                variable=self.v_cf))

    # ------------------------------------------------------------ engine --
    def _build_engine(self, parent):
        pan = ScrolledPanel(parent, "ENGINE", height=0)
        pan.pack(fill="both", expand=True)
        self.var_backend = tk.StringVar(value="auto")
        for val, lab in (("auto", "auto — определить сам"),
                         ("sqlmap", "sqlmap"),
                         ("ghauri", "ghauri"),
                         ("own", "own_sql (собственный движок)")):
            pan.add(ttk.Radiobutton(pan.inner, text=lab, value=val,
                                    variable=self.var_backend))
        self.var_dbms = tk.StringVar(value="auto")
        ttk.Label(pan.inner, text="DBMS:", style="Dim.TLabel").pack(
            anchor="w", padx=8, pady=(8, 0))
        ttk.Combobox(pan.inner, textvariable=self.var_dbms, state="readonly",
                     values=["auto", "mysql", "postgresql", "mssql",
                             "oracle", "sqlite"]).pack(fill="x", padx=8,
                                                       pady=2)
        self.v_dump = tk.BooleanVar(value=False)
        pan.add(ttk.Checkbutton(pan.inner, text="--dump (дамп таблиц)",
                                variable=self.v_dump))
        self.v_crack = tk.BooleanVar(value=True)
        pan.add(ttk.Checkbutton(pan.inner,
                                text="Crack дампа (hashcat/john)",
                                variable=self.v_crack))
        self.v_cve = tk.BooleanVar(value=True)
        pan.add(ttk.Checkbutton(pan.inner,
                                text="CVE-матчинг по версии БД",
                                variable=self.v_cve))

    # ------------------------------------------------------------ attack --
    def _build_attack(self, parent):
        pan = ScrolledPanel(parent, "ATTACK", height=0)
        pan.pack(fill="both", expand=True)
        self.v_tamper = tk.BooleanVar(value=True)
        pan.add(ttk.Checkbutton(pan.inner,
                                text="Tamper-цепочки (WAF bypass)",
                                variable=self.v_tamper))
        self.v_payloads = tk.BooleanVar(value=True)
        pan.add(ttk.Checkbutton(pan.inner,
                                text="Payload-фиды (local + GitHub)",
                                variable=self.v_payloads))
        self.v_blind = tk.BooleanVar(value=True)
        pan.add(ttk.Checkbutton(pan.inner,
                                text="Blind (bool/time) без вывода ошибок",
                                variable=self.v_blind))
        self.v_oob = tk.BooleanVar(value=False)
        pan.add(ttk.Checkbutton(pan.inner, text="OOB (DNS-канал)",
                                variable=self.v_oob))
        ttk.Label(pan.inner, text="Level (1-5):",
                  style="Dim.TLabel").pack(anchor="w", padx=8, pady=(8, 0))
        self.var_level = tk.IntVar(value=3)
        ttk.Spinbox(pan.inner, from_=1, to=5, width=6,
                    textvariable=self.var_level).pack(anchor="w", padx=8)
        ttk.Label(pan.inner, text="Ручные tamper (через запятую):",
                  style="Dim.TLabel").pack(anchor="w", padx=8, pady=(8, 0))
        self.var_tampers = tk.StringVar()
        ttk.Entry(pan.inner, textvariable=self.var_tampers,
                  font=FONT).pack(fill="x", padx=8, pady=2)
        ttk.Label(pan.inner, text="Прокси (http://…):",
                  style="Dim.TLabel").pack(anchor="w", padx=8, pady=(8, 0))
        self.var_proxy = tk.StringVar()
        ttk.Entry(pan.inner, textvariable=self.var_proxy,
                  font=FONT).pack(fill="x", padx=8, pady=2)

    # ------------------------------------------------------------- output --
    def _build_output(self, parent):
        pan = ScrolledPanel(parent, "OUTPUT", height=0)
        pan.pack(fill="both", expand=True)
        self.v_html = tk.BooleanVar(value=True)
        pan.add(ttk.Checkbutton(pan.inner, text="HTML-отчёт",
                                variable=self.v_html))
        self.v_json = tk.BooleanVar(value=False)
        pan.add(ttk.Checkbutton(pan.inner, text="JSON-отчёт",
                                variable=self.v_json))
        self.var_outdir = tk.StringVar(value=os.path.join(_ROOT, "reports"))
        ttk.Label(pan.inner, text="Каталог отчётов:",
                  style="Dim.TLabel").pack(anchor="w", padx=8, pady=(8, 0))
        row = ttk.Frame(pan.inner, style="Card.TFrame")
        row.pack(fill="x", padx=8, pady=2)
        ttk.Entry(row, textvariable=self.var_outdir,
                  font=FONT).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="…", width=3,
                   command=self.pick_outdir).pack(side="right", padx=(4, 0))
        self.v_newterm = tk.BooleanVar(value=False)
        pan.add(ttk.Checkbutton(pan.inner,
                                text="Ядро в новом окне терминала",
                                variable=self.v_newterm))

    # ---------------------------------------------------------- helpers --
    def pick_wordlist(self):
        p = filedialog.askopenfilename(filetypes=[("Text", "*.txt")])
        if p:
            self.var_wordlist.set(p)

    def pick_outdir(self):
        p = filedialog.askdirectory()
        if p:
            self.var_outdir.set(p)

    def clear_log(self):
        self.txt.configure(state="normal")
        self.txt.delete("1.0", "end")
        self.txt.configure(state="disabled")

    def open_report(self):
        d = self.var_outdir.get() or os.path.join(_ROOT, "reports")
        if not os.path.isdir(d):
            return
        if sys.platform == "win32":
            os.startfile(d)  # type: ignore[attr-defined]
        else:
            os.system(f'xdg-open "{d}" >/dev/null 2>&1 &')

    def _log(self, line: str, tag: str = ""):
        self.txt.configure(state="normal")
        self.txt.insert("end", line + "\n", tag)
        self.txt.see("end")
        self.txt.configure(state="disabled")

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
        return a

    def start(self):
        if self._proc and self._proc.poll() is None:
            messagebox.showwarning("SQLO", "Уже выполняется.")
            return
        args = self.build_args()
        self._log("$ " + " ".join(args[2:]), "info")
        self.status_var.set("running…")
        try:
            self._proc = subprocess.Popen(args, cwd=_ROOT,
                                          stdout=subprocess.PIPE,
                                          stderr=subprocess.STDOUT,
                                          text=True, bufsize=1)
        except OSError as e:
            self._log(f"[!] запуск не удался: {e}", "err")
            self.status_var.set("error")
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
                self._log(line, tag)
                if line.startswith("[exit"):
                    self.status_var.set("idle")
        except queue.Empty:
            pass
        self.after(100, self._drain_queue)

    def stop(self):
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            self._log("[!] остановлено оператором", "warn")
            self.status_var.set("stopped")


def run_gui(argv=None):
    """Точка входа GUI.

    Принимает argv для совместимости с лаунчером (bin/sqlo_gui.py) и
    оркестратором (--gui); аргументы пока не разбираются — окно стартует
    в интерактивном режиме. Возвращает код выхода 0 после закрытия окна.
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
