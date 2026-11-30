"""
sqlo/brand.py — бренд SQLOrchestra (SQLO): ASCII-логотипы и анимация шприца.

CLI-версия логотипа стилизована под жирный блочный шрифт sqlmap:
        S Q [шприц] L O
Анимация `animate_syringe()` вызывается во время проверки инструментов
(paycheck в sqlo/cli/menu.py) — шприц «вводит» поршень между Q и L/O.
"""
from __future__ import annotations

import os
import sys
import time

# ANSI bold + bright blue — «жирные» символы для CLI (п.8 ТЗ)
_BOLD = "\033[1;94m"
_RESET = "\033[0m"
_CYAN = "\033[1;96m"

# Канонический статичный логотип (из ТЗ оператора, строка 3 содержит
# артефакт оригинала '██████╔╝' — сохранён как есть для совместимости).
LOGO_STATIC = """
 ███████╗ ██████╗ ██╗        ██████╗      ████ ███████╗
 ██╔════╝██╔═══██╗██║       ██╔═══██╗  ██╔══██╗██╔════╝
 ███████╗██║   ██║██║       ██║   ██║       ██████╔╝███████╗
 ╚════██║██║▄▄ ██║██║   ██╗ ██║   ██║       ██╔══██╗╚════██║
 ███████║╚██████╔╝╚██████╔╝ ╚██████╔╝        ██║███████║
 ╚══════╝ ╚══▀▀═╝  ╚═════╝   ╚═════╝
"""

# Улучшенная (выровненная) версия для новых сборок: та же сетка, но
# колонки точно выровнены по 8-символьным ячейкам.
LOGO_ALIGN = r"""
 ███████╗ ██████╗ ██╗      ██████╗  ██████╗ ██╗
 ██╔════╝██╔═══██╗██║     ██╔═══██╗██╔═══██╗██║
 ███████╗██║   ██║██║     ██║   ██║██║   ██║██║
 ╚════██║██║▄▄ ██║██║     ██║   ██║██║   ██║╚═╝
 ███████║╚██████╔╝███████╗╚██████╔╝╚██████╔╝██╗
 ╚══════╝ ╚══▀▀═╝ ╚══════╝ ╚═════╝  ╚═════╝ ╚═╝
"""

TAGLINE = "SQLOrchestra v{version} — SQL injection orchestrator"


def _color_enabled() -> bool:
    """Цвет только на TTY и если не отключен NO_COLOR."""
    return (sys.stdout.isatty()
            and os.environ.get("NO_COLOR", "") == ""
            and os.environ.get("SQLO_NO_COLOR", "") == "")


def print_logo(align: bool = False) -> None:
    """Печать жирного ASCII-логотипа SQLO (CLI)."""
    logo = LOGO_ALIGN if align else LOGO_STATIC
    if _color_enabled():
        print(_BOLD + logo + _RESET)
    else:
        print(logo)


def print_banner(version: str = "4.0.0") -> None:
    """Логотип + подпись (используется точкой входа CLI)."""
    print_logo()
    line = TAGLINE.format(version=version)
    print(_CYAN + line + _RESET if _color_enabled() else line)
    print("-" * 64)


# --- Анимация шприца (п.7 ТЗ): выполняется ПОСЛЕ выбора CLI/GUI,
# --- параллельно с проверкой инструментов (dependency check).
SYRINGE_FRAMES = [
    # игла входит сверху, поршень наверху
    "          ▄",
    "          █",
    "          █",
    "          █",
    "          █",
    "          ▀",
    "     ┌────┐",
    "     │S Q ⌁│  <- frame 0",
]

# Кадры из ТЗ оператора (шприц смещается вниз = нажатие поршня),
# использованы как базовый набор; добавлены плавные промежуточные фазы.
TZ_FRAMES = [
    " ███████╗ ██████╗   /\\  ██╗       ██████╗      ████ ███████╗",
    " ██╔════╝██╔═══██╗  ||   ██║      ██╔═══██╗  ██╔══██╗██╔════╝",
    " ███████╗██║   ██║ /||\\ ██║      ██║   ██║       ██████╔╝███████╗",
    " ╚════██║██║▄▄ ██║  ||   ██║   ██╗██║   ██║       ██╔══██╗╚════██║",
    " ███████║╚██████╔╝ \\/   ╚██████╔╝╚██████╔╝        ██║███████║",
    " ╚══════╝ ╚══▀▀═╝   |     ╚═════╝  ╚═════╝",
]


def syringe_frames() -> list:
    """Расширенный набор кадров: 12 фаз хода поршня (вход->нажатие->выход).

    Шприц рисуется поверх колонок между 'Q' и 'L':
      фаза A (0..3): игла опускается сверху,
      фаза B (4..7): поршень давит (содержимое уходит в линию),
      фаза C (8..11): инъекция завершена, капля.
    """
    frames = []
    needle_top = ["   /|", "   /||", "  //||", " //|||"]
    press = ["  |##|", "  |##|", "  |# |", "  |  |"]
    drop = ["  ''''", "  ~~~~", "  ....", "       "]
    for i in range(4):
        frames.append(f"{needle_top[i]:^8}")
    for i in range(4):
        frames.append(f"{press[i]:^8}")
    for i in range(4):
        frames.append(f"{drop[i]:^8}")
    return frames


def animate_syringe(duration: float = 3.0, status: str = "") -> None:
    """Анимация введения шприца между Q и L во время проверки инструментов.

    Совместима с сигнатурой из ТЗ (duration). Рисует логотип с наложенным
    шприцем покадрово; по завершении оставляет статичный логотип.
    В не-TTY среде печатает один кадр (без управления курсором).
    """
    frames = TZ_FRAMES + list(reversed(TZ_FRAMES[:-1]))
    n = len(frames)
    if not sys.stdout.isatty():
        print(frames[0])
        return
    frame_delay = max(duration / max(n, 1), 0.05)
    try:
        for idx in range(n * max(1, int(duration // (n * frame_delay)))):
            frame = frames[idx % n]
            body = (_BOLD + frame + _RESET) if _color_enabled() else frame
            sys.stdout.write("\r\033[K" + body.splitlines()[0][:70])
            sys.stdout.flush()
            time.sleep(frame_delay)
        sys.stdout.write("\r\033[K")
    except KeyboardInterrupt:
        sys.stdout.write("\r\033[K")
    # финальный кадр — полный статичный логотип
    print_logo()
    if status:
        print(status)


def gui_logo_pixmap(size: int = 220):
    """Отрисовка логотипа для GUI (п.8 ТЗ «для GUI отрисуй по тематике»).

    Возвращает PIL.Image с тематикой: шприц + капля + буквы SQLO.
    Если Pillow недоступен — возвращает None (GUI использует текстовый
    рендер ASCII-логотипа моноширинным шрифтом).
    """
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        return None
    img = Image.new("RGBA", (size, size), (10, 12, 20, 255))
    d = ImageDraw.Draw(img)
    # фон: радиальная «сетка БД»
    for y in range(0, size, 16):
        d.line([(0, y), (size, y)], fill=(40, 90, 120, 60))
    for x in range(0, size, 16):
        d.line([(x, 0), (x, size)], fill=(40, 90, 120, 60))
    cx, cy = size // 2, size // 2
    # корпус шприца (диагонально)
    d.rectangle([cx - 60, cy - 14, cx + 40, cy + 14],
                outline=(0, 220, 255, 255), width=3)
    for i in range(-40, 40, 16):  # деления
        d.line([(cx + i, cy - 14), (cx + i, cy - 4)],
               fill=(0, 220, 255, 200), width=2)
    d.rectangle([cx - 70, cy - 20, cx - 60, cy + 20],
                outline=(0, 220, 255, 255), width=3)   # поршень
    d.line([(cx + 40, cy), (cx + 78, cy + 26)],
           fill=(200, 230, 255, 255), width=2)         # игла
    d.ellipse([cx + 76, cy + 24, cx + 86, cy + 34],
              fill=(80, 255, 140, 255))                # капля
    try:
        font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/"
                                  "DejaVuSans-Bold.ttf", size // 6)
    except OSError:
        font = ImageFont.load_default()
    d.text((cx - 58, cy + 46), "SQLO", font=font,
           fill=(0, 255, 160, 255))
    d.text((cx - 92, cy - size // 3), "SQLOrchestra", font=font,
           fill=(0, 200, 255, 255))
    return img
