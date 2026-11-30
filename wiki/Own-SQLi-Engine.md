# Own SQLi Engine (`sqlo/core/own_sql.py`)

SQLO can "cook the database itself" — no external backend required.

## Capabilities
| Vector | Backends | Notes |
|--------|----------|-------|
| Error-based | MySQL/MariaDB, PostgreSQL, MSSQL, Oracle | XPATH/convert/group-by fingerprints + version echo via `extractvalue/updatexml`, `::type cast`, `CONVERT(int,...)`, `ORA-` errors |
| UNION-based | all | column-count bisection, type fitting, concat exfil |
| Boolean blind | all | differential baseline comparison, noise-tolerant voting |
| Time blind | MySQL `sleep`, Pg `pg_sleep`, MSSQL `WAITFOR`, Oracle `dbms_pipe` | median-of-3 timing |
| Direct connect | MySQL, Pg, MSSQL, Oracle (when libs present) | dump via real driver after creds/known DSN |

## Fingerprinting
DBMS guessed from error signatures and banner tokens before injection; drives payload grammar selection.

## Why it exists
1. Works when sqlmap is blocked/absent.
2. Fast triage: parallel probes with small request budget.
3. Feeds the crack pipeline directly (column values containing hashes are auto-detected by `sqlo/crack/identify.py`).

Usage: `sqlo <target> --own [--dump]` or automatically inside `--auto`.
