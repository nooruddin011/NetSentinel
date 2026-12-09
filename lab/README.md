# NetSentinel lab: safely test a vulnerable website and watch detections live

Everything runs on **your own computer** in Docker, bound to `127.0.0.1` (nothing is reachable from other machines).

```
 you (browser / attack tools) ─▶ target-proxy (nginx) ─▶ DVWA (vulnerable site)
                                      │ writes access.log
                                      ▼
                                  collector ─▶ NetSentinel backend ─▶ NetSentinel dashboard (you watch here)
```
**Only attack the lab target.** Attacking systems you do not own is illegal.

## 0. One-time setup
Install **Docker Desktop** (free for personal and educational use). On Windows keep the *WSL 2* option ticked, restart, and check `docker run hello-world` works. You need about 4 GB of free RAM.

## 1. Start everything
From the project folder:
```bash
docker compose --env-file .env -f lab/docker-compose.lab.yml up --build -d
```
The first run downloads images and builds the application (several minutes). Check all services are up: `docker compose --env-file .env -f lab/docker-compose.lab.yml ps`.

| What | Address | Login |
|---|---|---|
| NetSentinel dashboard | http://localhost:8080 | `admin` / `Lab-Admin-Passw0rd!` |
| Target website (DVWA) | http://localhost:8081 | `admin` / `password` (after step 2) |

## 2. Prepare the target (once)
1. Open http://localhost:8081/setup.php and click **Create / Reset Database**.
2. Sign in with `admin` / `password`.
3. Open **DVWA Security** and set the level to **Low**.

## 3. Confirm the source is connected
Dashboard → **Sources**: *Lab web server (DVWA)* should show **Connected**. The **Overview** switches to **Live mode** and the *simulated demo feed* turns itself off.
If it stays on "Waiting": `docker compose --env-file .env -f lab/docker-compose.lab.yml logs collector`.

## 4. Attack it in the browser
In DVWA (left menu) try these. Each produces a request with the payload in the URL, so it appears in the access log:

| Page | Type | Example |
|---|---|---|
| SQL Injection | SQL injection | `1' OR '1'='1` in *User ID*, press Submit |
| XSS (Reflected) | script injection | `<script>alert(1)</script>` in the name box |
| Brute Force | password guessing | submit the login form 10+ times quickly with different passwords |
| File Inclusion | path traversal | change the URL to `?page=../../../../etc/passwd` |

Watch **Alerts** and **Overview** update within about two seconds. Open an alert: you see the request, the evidence, the explanation, and mitigation options. Browser traffic is observed by Nginx as Docker gateway 172.18.0.1; that infrastructure address is permanently protected and cannot be blocked.

*Not visible:* DVWA's *Command Injection* page sends its input in a POST **body**, and access logs do not record bodies. This is a genuine limit of log-based monitoring (see docs/WEB_DETECTOR.md).

## 5. Optional: demonstrate a real temporary block

Simulation remains the default. To enable real blocking in this isolated lab, set MITIGATION_MODE=lab in the private project-root .env and restart the stack. Compose requires a strong NETSENTINEL_MITIGATION_TOKEN; generate one with: python -c "import secrets; print(secrets.token_urlsafe(48))". Store it in .env and never commit it. The lab rule service has no published host port and can block only 172.18.254.10, the separately isolated attacker container. Gateway and service addresses, pseudonymized addresses, uploads, and other unverified sources are rejected.

Start the Kali attacker container as shown below and use it to generate a detected request. In Alerts, review the source address and target, select a duration (up to 30 minutes), then confirm the action. The lab Nginx returns HTTP 403 to that test container until expiry or an Admin removes the rule. Your browser access through 172.18.0.1 remains available. The block affects every user sharing this local DVWA lab target.

This is a lab demonstration, not production mitigation. Do not point it at customer systems.

## 6. Or run real attack tools
Automated demo (no tools needed; runs on your computer against the target):
```bash
python lab/attack_demo.py                  # SQLi, XSS, traversal, command injection, brute force, scan, flood
python lab/attack_demo.py sqli xss brute   # only some
```
Real tools in a throwaway Kali container:
```bash
docker compose --env-file .env -f lab/docker-compose.lab.yml --profile attacker run --rm attacker
# inside it (takes a few minutes to install the first time):
sqlmap -u "http://target-proxy/vulnerabilities/sqli/?id=1&Submit=Submit" --batch --level=1
nikto -h http://target-proxy
```
(`sqlmap`/`nikto`/`hydra` identify themselves in the User-Agent, which NetSentinel can detect. DVWA pages need a logged-in session to *succeed*, but the requests are logged and detected either way.)

## Notes
* Host-browser requests appear as the protected Docker gateway 172.18.0.1. The optional Kali attacker has a fixed, distinct address for the guarded lab demonstration.
* Verify the detection chain **without Docker**: `python scripts/verify_connector_pipeline.py`.
* If the `ghcr.io/digininja/dvwa` image changes or is unavailable, replace the `dvwa` and `db` services with the single-container image `vulnerables/web-dvwa` (service name must stay `dvwa`).
* Stop: `docker compose --env-file .env -f lab/docker-compose.lab.yml down`. Wipe all lab data too: add `-v`.
* The passwords and API key in the compose file are published and for this lab only. NetSentinel refuses to start with that pre-shared key when `APP_ENV=production`.
