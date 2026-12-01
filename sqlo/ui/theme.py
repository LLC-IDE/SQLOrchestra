"""sqlo/ui/theme.py — дизайн-система SQLOrchestra GUI.

Единый источник правды для палитры, шрифтов и ttk-стилей. app.py импортирует
отсюда токены; здесь же lives хелперы (ASCII-логотип, градиентные фоны).

Палитра: "swamp night" — тёмно-болотная база (отсылка к Shrek/matrix-эстетике)
с ядовито-зелёным акцентом и матричным изумрудом для консоли.
"""
from __future__ import annotations

# ------------------------------------------------------------- palette -----
BG      = "#0a0f0d"   # окно: почти чёрный с зелёным подтоном
BG2     = "#101915"   # карточки/панели
BG3     = "#18241e"   # поля ввода, hover
BORDER  = "#2a3b32"   # тонкие границы
FG      = "#d7e4dc"   # основной текст
FG_DIM  = "#7c9086"   # вторичный
ACCENT  = "#4ade80"   # ядовитый болотный зелёный (brand)
ACCENT2 = "#22c55e"   # нажатое/выделенное
MATRIX  = "#00ff41"   # матричный изумруд (консоль)
GREEN   = "#3fb950"
RED     = "#f85149"
AMBER   = "#e3b341"
CYAN    = "#56d4dd"
VIOLET  = "#bc8cff"

CONSOLE_BG = "#030806"

# ------------------------------------------------------------- fonts -------
_MONO_CANDIDATES = ("Cascadia Mono", "Consolas", "DejaVu Sans Mono",
                    "Menlo", "Courier New")


def mono_font(size: int = 10, bold: bool = False) -> tuple:
    """Моноширинный шрифт с fallback по платформе."""
    from tkinter.font import families as _families  # локальный импорт
    try:
        fams = set(_families())
    except Exception:
        fams = set()
    fam = next((f for f in _MONO_CANDIDATES if f in fams), "TkFixedFont")
    return (fam, size, "bold" if bold else "normal")


def ui_font(size: int = 10, bold: bool = False) -> tuple:
    """UI-шрифт (заголовки/лейблы) — системный sans с fallback."""
    try:
        from tkinter.font import families as _families
        fams = set(_families())
    except Exception:
        fams = set()
    fam = next((f for f in ("Segoe UI", "Inter", "Noto Sans",
                            "Helvetica") if f in fams), "TkDefaultFont")
    return (fam, size, "bold" if bold else "normal")


# ------------------------------------------------------------- logo --------
LOGO_LINES = [
    "███████╗ ██████╗ ██╗       ██████╗ ",
    "██╔════╝██╔═══██╗██║      ██╔═══██╗",
    "███████╗██║   ██║██║      ██║   ██║",
    "╚════██║██║▄▄ ██║██║      ██║   ██║",
    "███████║╚██████╔╝████████╗╚██████╔╝",
    "╚══════╝ ╚══▀▀═╝ ╚═══════╝ ╚═════╝ ",
]

TAGLINE = "SQL INJECTION ORCHESTRATOR"


def apply_dark_style(root) -> None:
    """Настроить ttk.Style + опции TkOptionMenu/Listbox под тёмную тему."""
    import tkinter as tk
    from tkinter import ttk

    s = ttk.Style(root)
    try:
        s.theme_use("clam")
    except tk.TclError:
        pass

    F, FB, FH = mono_font(10), mono_font(10, True), ui_font(11, True)

    s.configure(".", background=BG, foreground=FG, font=F)
    s.configure("Card.TFrame", background=BG2)
    s.configure("Root.TFrame", background=BG)
    s.configure("Footer.TFrame", background=BG2, borderwidth=1,
                relief="solid")
    s.configure("Section.TLabel", background=BG2, foreground=ACCENT,
                font=FH)
    s.configure("TLabel", background=BG, foreground=FG)
    s.configure("Dim.TLabel", background=BG2, foreground=FG_DIM)
    s.configure("Brand.TLabel", background=BG, foreground=ACCENT,
                font=mono_font(9, True))
    s.configure("StatusOk.TLabel", background=BG2, foreground=GREEN,
                font=F)
    s.configure("StatusRun.TLabel", background=BG2, foreground=AMBER,
                font=F)

    s.configure("TCheckbutton", background=BG2, foreground=FG,
                focuscolor=BG2, padding=3, indicatorspace=6)
    s.map("TCheckbutton",
          background=[("active", BG3)],
          foreground=[("selected", ACCENT)],
          indicatorcolor=[("selected", ACCENT2), ("active", BG3)])

    s.configure("TRadiobutton", background=BG2, foreground=FG,
                focuscolor=BG2, padding=3)
    s.map("TRadiobutton", background=[("active", BG3)],
          indicatorcolor=[("selected", ACCENT2)])

    s.configure("TEntry", fieldbackground=BG3, foreground=FG,
                insertcolor=ACCENT, bordercolor=BORDER,
                lightcolor=BORDER, darkcolor=BORDER, padding=5)
    s.map("TEntry", bordercolor=[("focus", ACCENT)])
    s.configure("TSpinbox", fieldbackground=BG3, foreground=FG,
                arrowcolor=FG, bordercolor=BORDER, arrowsize=12)
    s.map("TSpinbox", bordercolor=[("focus", ACCENT)])
    s.configure("TCombobox", fieldbackground=BG3, background=BG3,
                foreground=FG, arrowcolor=FG, bordercolor=BORDER)
    s.map("TCombobox", fieldbackground=[("readonly", BG3)],
          selectbackground=[("readonly", BG3)],
          selectforeground=[("readonly", FG)],
          bordercolor=[("focus", ACCENT)])

    s.configure("TNotebook", background=BG, tabmargins=(8, 6, 8, 0),
                borderwidth=0)
    s.configure("TNotebook.Tab", background=BG3, foreground=FG_DIM,
                padding=(16, 7), font=FB, borderwidth=0)
    s.map("TNotebook.Tab",
          background=[("selected", BG2), ("active", BG2)],
          foreground=[("selected", ACCENT)],
          expand=[("selected", (0, 0, 0, 6))])

    s.configure("Vertical.TScrollbar", background=BG3, troughcolor=BG,
                arrowcolor=FG_DIM, bordercolor=BG, gripcount=0, width=10)
    s.map("Vertical.TScrollbar", background=[("active", BORDER)])

    # кнопки: три семантических варианта с «плоским» видом
    for name, base, fg_ in (("Start.TButton", GREEN, "#04140a"),
                            ("Stop.TButton", RED, "#ffffff"),
                            ("Ghost.TButton", BG3, FG)):
        s.configure(name, background=base, foreground=fg_, font=FB,
                    bordercolor=base, lightcolor=base, darkcolor=base,
                    focusthickness=0, padding=(14, 7))
        s.map(name,
              background=[("active", ACCENT if name == "Start.TButton"
                           else base),
                          ("disabled", BG3)],
              foreground=[("disabled", FG_DIM)])

    # выпадающие меню / списки (tk-виджеты не покрыты ttk)
    root.option_add("*TearOff", False)
    root.option_add("*Background", BG2)
    root.option_add("*Foreground", FG)
    root.option_add("*SelectColor", ACCENT2)
    root.option_add("*SelectBackground", BG3)
    root.option_add("*highlightBackground", BG2)
    root.option_add("*Menu*Background", BG2)
    root.option_add("*Listbox*Background", BG3)
    root.option_add("*Listbox*SelectBackground", ACCENT2)
    root.option_add("*Listbox*SelectForeground", "#04140a")
