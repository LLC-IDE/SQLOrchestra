# Tamper Chains (`sqlo/tamper/`)

## Builtins (`builtin.py`)
sqlmap-compatible + native tampers: space2comment, space2dash, space2plus, between, versionedkeywords, randomcase, charencode, apostrophemask, equaltolike, ifnull2ifisnull, nonrecursivereplacement, plus SQLO-native: `unicodewrap`, `nestedcomment`, `casewrap`, `splitfunc`.

## Chain generator (`extra.py` + orchestrator `--tamper-chain`)
1. Probe baseline → identify filter behavior (which tokens get blocked).
2. Greedy chain builder: applies single tampers first, composes those that individually reduce block rate; chains capped at length 4 (diminishing returns, request budget respected).
3. Validation pass: each candidate chain re-probed against live target before being handed to the backend.
4. Output: ordered list ready for `sqlmap --tamper=a,b,c` or for the native engine's transform pipeline.

## LLM-assisted generation
With API keys in config, `--auto` asks the model for novel transforms for unknown WAF signatures; generated code is sandbox-checked (pure string functions, no imports) before joining the chain pool.
