"""
sqlo/crack/orchestrator.py — CrackOrchestrator: полный цикл п.15 ТЗ.

Вход: результат дампа (dict из SQLExploiter.run / exploit_data) —
таблицы/колонки/строки. Алгоритм:
  1. extract_hashes()  — найти колонки, похожие на хэши (имя + форма);
  2. identify          — sqlo.crack.identify (+context_boost);
  3. unhash pass       — reverse_lookup для unsalted MD5/NTLM/SHA1
                         (без GPU, мгновенно);
  4. RuleSet.from_samples(вскрытое) -> сузить правила;
  5. hashcat/john pass — если инструмент установлен (sqlo.tools.deps),
                         запустить с таймаутом; иначе — вернуть готовые
                         команды для ручного прогона (offline box);
  6. results в Report (rep.cracked) + JSON-выгрузка.

Никакой деактивации защит не выполняется: слой работает только с тем,
что уже легально скачано стендом (п.15 формулировка «рассоливание»).
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from sqlo.crack.identify import context_boost, identify_hash
from sqlo.crack.rules import RuleSet
from sqlo.crack.unhash import nt_lm_split, reverse_lookup

_HASH_COL_RE = re.compile(r"pass|pwd|hash|secret|token|ntlm|md5|sha", re.I)
_HEX_RE = re.compile(r"^[0-9a-fA-F*$:./+]{16,200}$")


@dataclass
class CrackJob:
    user: str                 # login/идентификатор из строки дампа
    table: str
    column: str
    value: str
    algo: str = ""            # NTLM / MD5 / MySQL5.7+ ...
    hashcat_mode: str = ""
    john_format: str = ""
    cracked: Optional[str] = None
    method: str = ""          # lookup | hashcat | john | pending

    def as_dict(self) -> dict:
        return {"user": self.user, "table": self.table,
                "column": self.column, "algo": self.algo,
                "cracked": self.cracked, "method": self.method}


def _tool(name: str) -> bool:
    """Есть ли бинарь в PATH (кэш-проверка без импорта deps)."""
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if os.path.isfile(os.path.join(d, name)) and \
                os.access(os.path.join(d, name), os.X_OK):
            return True
    return False


class CrackOrchestrator:
    def __init__(self, workdir: str = "crack_work",
                 wordlist: str = "", run_tools: bool = True,
                 tool_timeout: float = 120.0):
        self.workdir = workdir
        self.wordlist = wordlist
        self.run_tools = run_tools
        self.tool_timeout = tool_timeout
        self.jobs: List[CrackJob] = []
        self.commands: List[List[str]] = []   # для ручного прогона

    # ------------------------------------------------------------------
    def extract_hashes(self, exploit_data: Dict) -> List[CrackJob]:
        """Пройти rep.exploit_data[dbms][i]['tables'] и собрать хэши."""
        jobs: List[CrackJob] = []
        for dbms, runs in (exploit_data or {}).items():
            for run in runs:
                for tab in run.get("tables", []):
                    tname = tab.get("name", "?")
                    cols = tab.get("columns", [])
                    rows = tab.get("rows", {})
                    for col in cols:
                        if not _HASH_COL_RE.search(col):
                            continue
                        for row in rows.get(col, []) if isinstance(
                                rows.get(col), list) else []:
                            val = str(row).strip()
                            if not val or not _HEX_RE.match(val):
                                continue
                            jobs.append(CrackJob(
                                user=f"{dbms}:{tname}", table=tname,
                                column=col, value=val))
        self.jobs = jobs
        return jobs

    # ------------------------------------------------------------------
    def identify_all(self) -> None:
        for j in self.jobs:
            cands = context_boost(identify_hash(j.value), j.column, j.table)
            if not cands:
                continue
            top = cands[0]
            j.algo, j.hashcat_mode, j.john_format = (
                top["name"], top["hashcat"], top["john"])

    # ------------------------------------------------------------------
    def unhash_pass(self) -> int:
        """Lookup против словаря для unsalted форматов. Возвращает число."""
        n = 0
        wl = None
        if self.wordlist and os.path.isfile(self.wordlist):
            with open(self.wordlist, encoding="utf-8",
                      errors="replace") as fp:
                wl = [x.strip() for x in fp if x.strip()]
        for j in self.jobs:
            if j.cracked:
                continue
            plain = None
            if j.algo == "NTLM":
                parts = nt_lm_split(j.value)
                plain = reverse_lookup(parts["nt"] or j.value, "ntlm", wl)
            elif j.algo == "MD5":
                plain = reverse_lookup(j.value, "md5", wl)
            elif j.algo == "SHA1":
                plain = reverse_lookup(j.value, "sha1", wl)
            if plain:
                j.cracked, j.method = plain, "lookup"
                n += 1
        return n

    # ------------------------------------------------------------------
    def build_commands(self) -> List[List[str]]:
        """Сгенерировать hashcat/john команды по группам алгоритмов."""
        rs = RuleSet.from_samples([j.cracked for j in self.jobs
                                   if j.cracked])
        if self.wordlist:
            rs.wordlist = self.wordlist
        os.makedirs(self.workdir, exist_ok=True)
        groups: Dict[str, List[str]] = {}
        for j in self.jobs:
            if j.cracked or not j.hashcat_mode:
                continue
            mode = re.sub(r"[^\d]", "", j.hashcat_mode) or "0"
            groups.setdefault(mode, []).append(j.value)
        cmds = []
        for mode, hashes in groups.items():
            hf = os.path.join(self.workdir, f"hashes_{mode}.txt")
            with open(hf, "w") as fp:
                fp.write("\n".join(hashes) + "\n")
            if _tool("hashcat"):
                cmds.append(rs.hashcat_bruteforce(
                    hf, mode,
                    outfile=os.path.join(self.workdir, f"out_{mode}.txt")))
            elif _tool("john"):
                rp = rs.john_rule_file(
                    os.path.join(self.workdir, "sqlo.rule"))
                cmds.append(rs.build_john_cmd("all", hf,
                                              rulepath=rp))
            else:
                # инструменты поставит sqlo/tools/deps (п.6); команды —
                # пользователю для офлайн-машины
                cmds.append(["hashcat", "-m", mode, "-a", "3", hf,
                             rs.hashcat_mask(), "--increment"])
        self.commands = cmds
        return cmds

    # ------------------------------------------------------------------
    def run_tools(self) -> int:
        """Выполнить построенные команды с таймаутом; парсить выход."""
        if not self.run_tools:
            return 0
        cracked = 0
        for cmd in self.commands:
            if not _tool(cmd[0]):
                continue
            try:
                r = subprocess.run(cmd, capture_output=True, text=True,
                                   timeout=self.tool_timeout)
                out = (r.stdout or "") + (r.stderr or "")
                for line in out.splitlines():
                    m = re.match(r"^([0-9a-fA-F:$.*+/]{16,200})[:\s]+"
                                 r"(\S{1,64})$", line.strip())
                    if m:
                        for j in self.jobs:
                            if (j.value.lower().startswith(
                                    m.group(1)[:16].lower())
                                    and not j.cracked):
                                j.cracked = m.group(2)
                                j.method = cmd[0]
                                cracked += 1
            except (subprocess.TimeoutExpired, OSError):
                continue
        return cracked

    # ------------------------------------------------------------------
    def execute(self, exploit_data: Dict) -> Dict:
        """Полный цикл; возвращает сводку для Report/HTML."""
        t0 = time.time()
        self.extract_hashes(exploit_data)
        self.identify_all()
        lk = self.unhash_pass()
        self.build_commands()
        # атрибут run_tools (bool, см. __init__) затенял одноимённый метод —
        # берём функцию из класса напрямую; внутри она сама уважает флаг.
        _run = CrackOrchestrator.run_tools
        tc = (_run(self) if _tool("hashcat") or _tool("john") else 0)
        summary = {
            "total_hashes": len(self.jobs),
            "identified": sum(1 for j in self.jobs if j.algo),
            "cracked_lookup": lk,
            "cracked_tools": tc,
            "cracked_total": sum(1 for j in self.jobs if j.cracked),
            "pending_commands": self.commands,
            "jobs": [j.as_dict() for j in self.jobs],
            "elapsed": round(time.time() - t0, 1),
        }
        path = os.path.join(self.workdir, "crack_summary.json")
        os.makedirs(self.workdir, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fp:
            json.dump(summary, fp, indent=1, ensure_ascii=False)
        summary["summary_path"] = path
        return summary
