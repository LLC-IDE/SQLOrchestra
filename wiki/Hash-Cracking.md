# Hash Cracking — "Unsalting" Pipeline (`sqlo/crack/`)

Dumped credentials are useless if they're bcrypt hashes nobody touches. SQLO orchestrates the whole chain.

## 1. Identify (`identify.py`)
Regex + length + charset classifier for: MD5, SHA1, SHA256/512, NTLM, MySQL4.1 ($mysql$), PostgreSQL SCRAM, PHPASS, bcrypt, apr1/md5crypt, Django pbkdf2/scrypt, JWT, WPA handshake markers... Returns hashcat `-m` mode and john format name.

## 2. Rules (`rules.py`)
Per-format rule sets best-practice defaults (prepend/append year patterns, leetspeak, capitalization) + targeted wordlist choice (rockyou-style base if present).

## 3. Orchestrate (`orchestrator.py`)
- Builds commands: `hashcat -m <mode> -a 0 ... --rules=...` / `john --format=... --wordlist=... --rules=...`
- GPU auto-detect (falls back CPU/john when no CUDA/OpenCL).
- Salt handling: salted formats routed to modes preserving `$salt$` structure; unsalted fast hashes batched.
- Session persistence: resume interrupted cracks (`--session`).

## 4. Integration
- Auto-run when `--crack` or `--auto` + dumped values contain hash-shaped strings.
- Results written into report ("Cracked credentials" table: user, hash, plaintext, method, time).

## Availability
hashcat/john are part of the core-kit bootstrap ([First Run](First-Run-and-Tool-Bootstrap.md)); without them the pipeline stops at *command generation* and prints ready-to-run lines for an external cracking box.
