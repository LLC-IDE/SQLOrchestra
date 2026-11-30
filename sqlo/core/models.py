"""
sqlo/core/models.py — модели данных (InjectionFinding, Report).

Перенос 1:1 из оригинала + расширение полей под новые фазы:
  advanced_hits  — срабатывания расширенных пейлоадов (п.11)
  hashes         — найденные хэши из дампа (п.15, для crack-оркестрации)
  cve_matches    — CVE, подошедшие по версии СУБД (п.13)
  cf_unhide      — результаты разблокировки origin (п.14)
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import List, Dict


@dataclass
class InjectionFinding:
    param: str
    method: str
    location: str
    dbms: str
    payload: str
    technique: str            # time / error / diff / oob / nosql / header
    confidence: float
    latency_delta: float = 0.0
    evidence: str = ""        # фрагмент ответа/задержка


@dataclass
class Report:
    target: str
    findings: List[InjectionFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    sqlmap_output: str = ""
    ghauri_output: str = ""
    sqlninja_output: str = ""
    recon_data: Dict = field(default_factory=dict)
    worm_strategy: Dict = field(default_factory=dict)
    responses: List[Dict] = field(default_factory=list)
    scanned_at: str = ""
    duration_sec: float = 0.0
    # --- SQLO v4 (новые фазы) ---
    advanced_hits: List[Dict] = field(default_factory=list)
    hashes: List[Dict] = field(default_factory=list)     # {type,value,table,col}
    cve_matches: List[Dict] = field(default_factory=list)
    cf_unhide: Dict = field(default_factory=dict)
    cracked: List[Dict] = field(default_factory=list)    # {hash,plain,mode}

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, ensure_ascii=False)
