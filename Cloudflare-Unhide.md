# Cloudflare Unhide (`sqlo/core/http_client.py` + `tools/origin_hunter.py`)

Goal: find the **real origin IP** behind CF so scans hit the app directly (bypasses edge WAF rules).

## Methods (run in order until confidence ≥ threshold)
1. **Historical DNS** — SecurityTrails/ViewDNS free endpoints when API key present in config.
2. **Subdomain sweep** — mail./dev./stage./ftp./admin. often resolve straight to origin (CF not proxied). Aiodns/socket resolution, small wordlist built-in, custom file via config.
3. **Certificate transparency** — crt.sh query for the domain, extract SAN hosts, resolve them, compare TLS handshake (same cert serial / same server header = origin candidate).
4. **Mail headers** — SPF record + received-from IPs extracted from MX host lookup.
5. **Error/info leaks** — 500 pages, phpinfo, server-status probes returning internal IPs.
6. **Non-standard ports** — CF proxies only 80/443(+few); probing 8080/8443/4443/9000 often reveals raw app.
7. **IP range scan** — CF announced v4/v4 ranges fetched once/day; candidates outside those ranges matching page hash = origin.

## Verification
Candidate confirmed when direct request (Host: original-domain) returns byte-comparable body/hash with the proxied site and CF headers disappear (`cf-ray` absent, `server` changes).

## Usage
Auto mode does this transparently; manual: `python tools/origin_hunter.py <domain>` prints ranked candidates. All found origins feed back into the recon stage.
