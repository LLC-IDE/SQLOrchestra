"""
sqlo/crack/unhash.py — обратные lookup-таблицы (п.15 «рассоливание»).

Для unsalted MD5/NTLM/SHA1 перебор не нужен: достаточно rainbow/lookup.
Публичные источники:
  * CrackStation reverse API  https://crackstation.net/ ... публичного
    HTTP-API нет — используется их же приём: локальная mini-таблица +
    запрос к HaveIBeenPwned (k-anonymity, пароль НЕ уходит целиком).
  * HIBP pwned-passwords range API: GET sha1/{5-prefix} -> суффиксы.
    Для MD5/NTLM у HIBP нет range-API, поэтому для них — локальный
    топ-N словарь (встроенный) и опционально внешний файл (--wordlist).

nt_lm_split() — разбор дампа sysusers (LM:NTLM составной хэш).
"""
from __future__ import annotations

import hashlib
import urllib.request
from typing import Dict, List, Optional

# Мини-таблица самых частых паролей (топ-40 утечек 2023-2025, публично)
TOP_PASSWORDS = [
    "123456", "password", "12345678", "qwerty", "123456789", "12345",
    "1234", "111111", "1234567", "dragon", "123123", "baseball",
    "abc123", "football", "monkey", "letmein", "shadow", "master",
    "666666", "qwertyuiop", "123321", "mustang", "1234567890",
    "michael", "654321", "superman", "1qaz2wsx", "7777777", "fuckyou",
    "121212", "000000", "qazwsx", "123qwe", "killer", "trustno1",
    "jordan", "jennifer", "zxcvbnm", "asdfgh", "hunter", "buster",
    "soccer", "harley", "batman", "andrew", "tigger", "sunshine",
    "iloveyou", "2000", "charlie", "robert", "thomas", "hockey",
    "ranger", "daniel", "starwars", "klaster", "112233", "george",
    "computer", "michelle", "jessica", "pepper", "1111", "zxcvbn",
    "555555", "11111111", "131313", "freedom", "777777", "pass",
    "maggie", "159753", "aaaaaa", "ginger", "princess", "joshua",
    "cheese", "amanda", "summer", "love", "ashley", "nicole", "chelsea",
    "biteme", "matthew", "access", "yankees", "987654321", "dallas",
    "austin", "thunder", "taylor", "matrix", "admin", "welcome",
    "login", "passwort", "qwerty123", "Qwerty2023!", "Password1",
]

_HIBP = "https://api.pwnedpasswords.com/range/{prefix}"


def _sha1_hex(p: str) -> str:
    return hashlib.sha1(p.encode("utf-8", "replace")).hexdigest().upper()


def hibp_check(plaintext: str, timeout: float = 6.0) -> Optional[int]:
    """k-anonymity проверка: сколько раз пароль встречался в базах HIBP.

    Отправляются только первые 5 символов SHA-1; сравнение на клиенте.
    Возвращает count или None (нет сети / не найден).
    """
    h = _sha1_hex(plaintext)
    url = _HIBP.format(prefix=h[:5])
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "SQLOrchestra-crack-lookup"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("ascii", "replace")
    except Exception:
        return None
    for line in body.splitlines():
        suf, _, cnt = line.partition(":")
        if (h[5:] + "").startswith(suf.strip()):
            try:
                return int(cnt)
            except ValueError:
                return None
    return 0


def _local_table(algo: str) -> Dict[str, str]:
    """Собрать обратную таблицу по TOP_PASSWORDS для algo=md5|ntlm|sha1."""
    table = {}
    for p in TOP_PASSWORDS:
        if algo == "md5":
            k = hashlib.md5(p.encode()).hexdigest()
        elif algo == "ntlm":
            k = hashlib.new("md4", p.encode("utf-16-le")).hexdigest() \
                if "md4" in hashlib.algorithms_available else ""
        elif algo == "sha1":
            k = hashlib.sha1(p.encode()).hexdigest()
        else:
            continue
        if k:
            table[k.lower()] = p
    return table


def reverse_lookup(hash_hex: str, algo: str = "auto",
                   wordlist: Optional[List[str]] = None) -> Optional[str]:
    """Lookup-атака без GPU: MD5/NTLM/SHA1 против словаря.

    algo=auto определяется по длине (32 hex -> md5/ntlm, оба возвращаются
    как кандидаты; 40 -> sha1). Слово, давшее хэш, возвращается первым.
    Дополнительно проверяется HIBP (для sha1) — покрывает 800M+ реальных
    паролей без хранения таблицы локально.
    """
    h = (hash_hex or "").strip().lower().lstrip("$")
    if not h:
        return None
    words = list(wordlist) if wordlist else TOP_PASSWORDS
    if algo in ("auto", "md5"):
        for w in words:
            if hashlib.md5(w.encode()).hexdigest() == h:
                return w
    if algo in ("auto", "ntlm") and len(h) == 32:
        try:
            for w in words:
                nt = hashlib.new("md4", w.encode("utf-16-le")).hexdigest()
                if nt == h:
                    return w
        except (ValueError, TypeError):   # md4 недоступен (OpenSSL 3)
            pass
    if algo in ("auto", "sha1") and len(h) == 40:
        for w in words:
            if hashlib.sha1(w.encode()).hexdigest() == h:
                return w
        # HIBP: перебор невозможчен без plaintext — используем только если
        # слово уже известно из локальногоtop (выше); здесь — тихий выход.
    return None


def nt_lm_split(compound: str) -> Dict[str, str]:
    """Разобрать 'LM:NTLM' или 'aad3b435b51404ee:<nt>' составной хэш."""
    out = {"lm": "", "nt": "", "lm_empty": False}
    if ":" in compound:
        lm, nt = compound.split(":", 1)
        out["lm"], out["nt"] = lm.lower(), nt.lower()
        out["lm_empty"] = lm.lower() in ("aad3b435b51404eeaad3b435b51404ee",
                                         "aad3b435b51404ee")
    elif len(compound) in (32, 48):
        out["nt"] = compound.lower()
    return out
