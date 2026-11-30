"""
sqlo/crack/rules.py — генератор команд и правил для Hashcat / John (п.15).

RuleSet кодирует профиль политики паролей цели (из recon/дамп-эвристики):
длина, классы символов, годовые паттерны — и на выходе даёт:
  * hashcat: -m <mode>, маску (?u?l?d?s), оптимизм по скорости brute-force;
  * john:    --format + сгенерированный rule-файл (Exhaustive не нужен —
             правила плюс словарь эффективнее на реальных политиках).
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class RuleSet:
    """Профиль парольной политики (поля заполняются эвристикой дампа)."""
    min_len: int = 4
    max_len: int = 16
    upper: bool = True
    lower: bool = True
    digit: bool = True
    special: bool = False
    year_pattern: bool = True      # Qwerty2023! стиль
    wordlist: str = ""             # путь к базовому словарю
    extra_rules: List[str] = field(default_factory=list)

    @classmethod
    def from_samples(cls, plaintexts: List[str]) -> "RuleSet":
        """Скорректировать профиль по уже вскрытым паролям (self-tuning):
        после первой волны unhash/crack правила сужаются автоматически."""
        rs = cls()
        if not plaintexts:
            return rs
        rs.min_len = min(len(p) for p in plaintexts)
        rs.max_len = max(min(max(len(p) for p in plaintexts), 24), rs.min_len)
        rs.upper = any(c.isupper() for p in plaintexts for c in p)
        rs.lower = any(c.islower() for p in plaintexts for c in p)
        rs.digit = any(c.isdigit() for p in plaintexts for c in p)
        rs.special = any(not c.isalnum() for p in plaintexts for c in p)
        rs.year_pattern = any(re.search(r"(19|20)\d{2}", p)
                              for p in plaintexts)
        return rs

    # ------------------------------------------------------------------
    def hashcat_mask(self) -> str:
        chars = ""
        if self.lower:
            chars += "?l"
        if self.upper:
            chars += "?u"
        if self.digit:
            chars += "?d"
        if self.special:
            chars += "?s"
        if not chars:
            chars = "?a"
        return f"{chars}"

    def build_hashcat_cmd(self, mode: str, pot: str = "",
                          outfile: str = "", workers: int = 0,
                          session: str = "sqlo") -> List[str]:
        """Собрать argv hashcat: словарь+правила, затем маска до max_len."""
        cmd = ["hashcat", "-m", str(mode), "--session", session,
               "--quiet", "--show"]
        if pot:
            cmd += ["--potfile-path", pot]
        if outfile:
            cmd += ["-o", outfile]
        if workers:
            cmd += ["-d", str(workers)]
        if self.wordlist and os.path.isfile(self.wordlist):
            cmd.append(self.wordlist)
        else:
            cmd.append(f"--increment --increment-min {self.min_len} "
                       f"-a 3 {{HASHFILE}}")   # placeholder подставляется
        return cmd

    def hashcat_bruteforce(self, hashfile: str, mode: str,
                           outfile: str = "") -> List[str]:
        """Чистый mask-атака вариант (без словаря)."""
        out = ["hashcat", "-m", str(mode), "-a", "3", hashfile,
               self.hashcat_mask(),
               "--increment", "--increment-min", str(self.min_len),
               "--increment-max", str(min(self.max_len, 8))]
        if outfile:
            out += ["-o", outfile]
        return out

    # ------------------------------------------------------------------
    JOHN_RULES_DEFAULT = [
        ":",                  # как есть
        "c",                  # Capitalize
        "C",                  # capitalize first, lowercase rest
        "$1", "$!", "$@",     # суффиксы
        "'1",                 # удаление хвоста
        "l", "u", "U",        # регистр
        "$20$23", "$1$9$8",   # годовые паттерны
    ]

    def john_rule_file(self, path: str) -> str:
        """Записать .rules файл для john (--rule=path)."""
        rules = list(self.JOHN_RULES_DEFAULT) + self.extra_rules
        if not self.year_pattern:
            rules = [r for r in rules if not re.match(r"\$20|\$1\$9", r)]
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fp:
            fp.write("[SQLO_Custom]\n")
            fp.write("\n".join(rules) + "\n")
        return path

    def build_john_cmd(self, fmt: str, hashfile: str,
                       wordlist: Optional[str] = None,
                       rulepath: Optional[str] = None) -> List[str]:
        cmd = ["john", f"--format={fmt}", hashfile]
        wl = wordlist or self.wordlist
        if wl and os.path.isfile(wl):
            cmd.insert(1, f"--wordlist={wl}")
            if rulepath:
                cmd.append(f"--rule={rulepath}")
        else:
            cmd.append("--single")
        return cmd


# ---------------------------------------------------------------------------
# Модульные функции (API пакета sqlo.crack): тонкая обёртка над RuleSet —
# профиль по умолчанию + явные аргументы. Совместимость с __init__.py.
# ---------------------------------------------------------------------------

def build_hashcat_cmd(hashfile: str, mode: str = "0",
                      wordlist: str = "", outfile: str = "",
                      profile: Optional[RuleSet] = None) -> List[str]:
    """Hashcat argv: словарь+инкремент либо чистая маска (бэкенд-агностично)."""
    rs = profile or RuleSet(wordlist=wordlist)
    if wordlist:
        rs.wordlist = wordlist
    if rs.wordlist and os.path.isfile(rs.wordlist):
        cmd = rs.build_hashcat_cmd(mode, outfile=outfile)
        cmd.insert(1, hashfile)
        return cmd
    return rs.hashcat_bruteforce(hashfile, mode, outfile=outfile)


def build_john_cmd(hashfile: str, fmt: str = "raw-md5",
                   wordlist: str = "", rulepath: str = "",
                   profile: Optional[RuleSet] = None) -> List[str]:
    """John argv: --format + словарь/правила (или --single без словаря)."""
    rs = profile or RuleSet(wordlist=wordlist)
    return rs.build_john_cmd(fmt, hashfile,
                             wordlist=wordlist or None,
                             rulepath=rulepath or None)
