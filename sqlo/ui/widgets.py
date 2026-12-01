"""sqlo/ui/widgets.py — кастомные виджеты SQLOrchestra GUI.

CardFrame   — панель с заголовком-бейджем и скруглённой границей (canvas).
ScrollPanel — вертикально прокручиваемая область (Canvas+Scrollbar), колесо мыши
              работает над любым дочерним виджетом, ширина контента = ширине окна.
PillToggle  — чекбокс в виде «пилюли» ON/OFF (стиль modern dashboard).
StatusDot   — цветовой индикатор состояния процесса.

Все виджеты используют токены из theme.py; никаких хардкод-цветов снаружи.
"""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from .theme import (ACCENT, BG, BG2, BG3, BORDER, CONSOLE_BG, FG, FG_DIM,
                    GREEN, RED, AMBER, mono_font)


# ============================================================== scroll =====
class ScrollPanel(ttk.Frame):
    """Прокручиваемый контейнер. Добавлять виджеты в .inner (pack/grid)."""

    _is_scroller = True  # маркер для wheel-роутинга

    def __init__(self, master, *, bg: str = BG2, **kw):
        super().__init__(master, style="Card.TFrame", **kw)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0,
                                borderwidth=0)
        self.vsb = ttk.Scrollbar(self, orient="vertical",
                                 command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self.vsb.set)
        self.vsb.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.inner = tk.Frame(self.canvas, bg=bg)
        self._win = self.canvas.create_window((0, 0), window=self.inner,
                                              anchor="nw")
        self.inner.bind("<Configure>", self._sync_region)
        self.canvas.bind("<Configure>", self._sync_width)
        for ev in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            self.canvas.bind_all(ev, self._wheel, add="+")

    def _sync_region(self, _e=None):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _sync_width(self, e):
        self.canvas.itemconfigure(self._win, width=max(e.width - 2, 1))

    def _wheel(self, e):
        w = e.widget
        while w is not None and w is not self:
            if isinstance(w, tk.Text) or getattr(w, "_is_scroller", False):
                return  # курсор над другим скроллером/текстом — не мешаем
            w = getattr(w, "master", None)
        if w is not self:
            return
        if getattr(e, "num", None) == 4:
            self.canvas.yview_scroll(-2, "units")
        elif getattr(e, "num", None) == 5:
            self.canvas.yview_scroll(2, "units")
        else:
            self.canvas.yview_scroll(int(-e.delta / 60), "units")


# ================================================================ card =====
class Card(ttk.Frame):
    """Панель с заголовком и разделителем. Контент — в .body."""

    def __init__(self, master, title: str, *, icon: str = "", **kw):
        super().__init__(master, style="Card.TFrame", **kw)
        head = tk.Frame(self, bg=BG2)
        head.pack(fill="x", padx=12, pady=(10, 2))
        text = f"{icon}  {title}" if icon else title
        tk.Label(head, text=text.upper(), bg=BG2, fg=ACCENT,
                 font=mono_font(10, True)).pack(side="left")
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x", padx=12,
                                                 pady=(4, 0))
        self.body = tk.Frame(self, bg=BG2)
        self.body.pack(fill="both", expand=True, padx=12, pady=(8, 10))


# ============================================================== toggle =====
class PillToggle(tk.Canvas):
    """Переключатель ON/OFF (пилюля). .get()/.set(bool), command(cb)."""

    W, H, R = 46, 22, 9

    def __init__(self, master, variable: tk.BooleanVar, command=None,
                 **kw):
        super().__init__(master, width=self.W, height=self.H, bg=BG2,
                         highlightthickness=0, bd=0, **kw)
        self.var = variable
        self.command = command
        self.bind("<Button-1>", self._flip)
        self.var.trace_add("write", lambda *_: self._draw())
        self._draw()

    def _flip(self, _e=None):
        self.var.set(not self.var.get())
        if self.command:
            self.command()

    def _draw(self):
        self.delete("all")
        on = bool(self.var.get())
        track = ACCENT if on else BG3
        knob = "#04140a" if on else FG_DIM
        h = self.H
        # capsule: два овса по краям + прямоугольник между (radius нет в Tk8.6)
        r = h // 2 - 1
        self.create_rectangle(r, 1, self.W - r, h - 1, fill=track,
                              outline="")
        self.create_oval(1, 1, 2 * r + 1, h - 1, fill=track, outline="")
        self.create_oval(self.W - 2 * r - 1, 1, self.W - 1, h - 1,
                         fill=track, outline="")
        if not on:
            self.create_line(r, 1, self.W - r, 1, fill=BORDER)
            self.create_line(r, h - 2, self.W - r, h - 2, fill=BORDER)
        cx = self.W - self.R - 4 if on else self.R + 4
        self.create_oval(cx - self.R, self.H // 2 - self.R,
                         cx + self.R, self.H // 2 + self.R,
                         fill=knob, outline="")


class CheckRow(ttk.Frame):
    """Строка: пилюля + подпись + подсказка. Интерфейс совместим с BooleanVar."""

    def __init__(self, master, text: str, variable: tk.BooleanVar,
                 hint: str = "", command=None, **kw):
        super().__init__(master, style="Card.TFrame", **kw)
        self.var = variable
        PillToggle(self, variable, command=command).pack(side="left")
        box = tk.Frame(self, bg=BG2)
        box.pack(side="left", padx=(10, 0))
        tk.Label(box, text=text, bg=BG2, fg=FG,
                 font=mono_font(10)).pack(anchor="w")
        if hint:
            tk.Label(box, text=hint, bg=BG2, fg=FG_DIM,
                     font=mono_font(8)).pack(anchor="w")


# ============================================================ status dot ====
class StatusDot(tk.Canvas):
    """Точка-индикатор: idle(серый)/run(янтарь, пульс)/ok(зелёный)/err(красный)."""

    def __init__(self, master, size: int = 12, **kw):
        super().__init__(master, width=size + 4, height=size + 4, bg=BG2,
                         highlightthickness=0, bd=0, **kw)
        self.size = size
        self.state_name = "idle"
        self._pulse = 0.0
        self._job = None
        self.draw()

    def set_state(self, name: str):
        self.state_name = name
        if self._job:
            self.after_cancel(self._job)
            self._job = None
        if name == "run":
            self._tick()
        else:
            self.draw()

    def _color(self):
        return {"idle": FG_DIM, "run": AMBER, "ok": GREEN,
                "err": RED}.get(self.state_name, FG_DIM)

    def draw(self):
        self.delete("all")
        c = self._color()
        s = self.size * (0.75 + 0.25 * self._pulse) \
            if self.state_name == "run" else self.size
        x0 = (self.winfo_width() or self.W_) / 2 - s / 2
        y0 = (self.winfo_height() or self.size + 4) / 2 - s / 2
        self.create_oval(x0, y0, x0 + s, y0 + s, fill=c, outline="")

    W_ = 16

    def _tick(self):
        import math
        self._pulse = (math.sin(self._ticks * 0.35) + 1) / 2
        self._ticks += 1
        self.draw()
        self._job = self.after(90, self._tick)

    def _ticks_init(self):
        pass

    def __getattr__(self, item):
        if item == "_ticks":
            self._ticks = 0
            return 0
        raise AttributeError(item)


# ============================================================ console =======
class Console(tk.Text):
    """Live-консоль с тегами [ok]/[err]/[warn]/[info]/[cmd] и авто-скроллом."""

    def __init__(self, master, **kw):
        super().__init__(master, bg=CONSOLE_BG, fg=FG,
                         insertbackground=ACCENT, relief="flat",
                         font=mono_font(10), wrap="word", state="disabled",
                         padx=10, pady=8, selectbackground=BORDER, **kw)
        for tag, color in (("ok", GREEN), ("err", RED), ("warn", AMBER),
                           ("info", ACCENT), ("cmd", CYAN := "#56d4dd"),
                           ("dim", FG_DIM)):
            self.tag_config(tag, foreground=color)

    def write(self, line: str, tag: str = ""):
        self.configure(state="normal")
        self.insert("end", line + "\n", tag)
        # cap buffer at ~5000 lines to keep memory bounded
        lines = int(self.index("end-1c").split(".")[0])
        if lines > 5000:
            self.delete("1.0", f"{lines - 5000}.0")
        self.see("end")
        self.configure(state="disabled")

    def clear(self):
        self.configure(state="normal")
        self.delete("1.0", "end")
        self.configure(state="disabled")
