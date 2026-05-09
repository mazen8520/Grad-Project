# VulnScan Project Audit

Updated: May 8, 2026

## 1. Purpose

VulnScan is a full-stack security scanning application with:

- a TanStack Start frontend for authentication, scan submission, scan browsing, and AI-assisted review
- a FastAPI backend that executes scanner jobs
- Supabase for authentication and persistence
- Groq for post-scan AI analysis and remediation text

The project supports two broad scan modes:

1. Web target scanning for live URLs
2. Repository scanning for Git targets using Semgrep and Bandit

This document explains the source layout, the runtime flow, the threat discovery methodology, the dashboard run inventory, and the confirmed vulnerabilities found during validation runs.

## 2. High-Level Architecture

```text
Browser
  -> TanStack Start frontend
  -> Supabase auth session
  -> TanStack server functions for scan list/detail and AI actions
  -> FastAPI /scan endpoint for starting scanner work

FastAPI backend
  -> verifies caller token with Supabase
  -> runs scanner in a background task
  -> writes status, findings, raw_report, and summary back to Supabase

Supabase
  -> auth
  -> scans table

Groq
  -> AI analysis
  -> AI remediation
  -> scan chat assistant
```

## 3. Source Structure

This is the important source layout. Runtime artifacts such as `backend/.venv` and `__pycache__` are intentionally excluded from this tree because they are not application source.

```text
.
├── README.md
├── PROJECT_AUDIT.md
├── package.json
├── scripts/
│   └── dev-local.sh
├── supabase/
│   └── config.toml
├── backend/
│   ├── README.md
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── app/
│   │   ├── main.py
│   │   ├── scanner.py
│   │   └── supabase_client.py
│   └── tests/
│       └── test_scanner_web.py
├── src/
│   ├── router.tsx
│   ├── routeTree.gen.ts
│   ├── styles.css
│   ├── components/
│   │   ├── theme-provider.tsx
│   │   ├── theme-toggle.tsx
│   │   └── ui/
│   │       └── many reusable Radix/shadcn UI primitives
│   ├── hooks/
│   │   ├── use-auth.tsx
│   │   └── use-mobile.tsx
│   ├── integrations/
│   │   └── supabase/
│   │       ├── auth-middleware.ts
│   │       ├── client.ts
│   │       ├── client.server.ts
│   │       └── types.ts
│   ├── lib/
│   │   ├── api.ts
│   │   ├── scans.functions.ts
│   │   ├── ai.functions.ts
│   │   └── utils.ts
│   └── routes/
│       ├── __root.tsx
│       ├── index.tsx
│       ├── auth.tsx
│       ├── _authenticated.tsx
│       └── _authenticated/
│           ├── dashboard.tsx
│           └── scans.$scanId.tsx
└── wrangler.jsonc
```

### Key Files

- `backend/app/main.py`
  Handles `/health`, `/scan`, startup stale-scan reconciliation, and token verification.

- `backend/app/scanner.py`
  Core scanning engine. This file contains the URL scanner, the Git repo scanner, finding builders, deduplication, and risk scoring.

- `backend/app/supabase_client.py`
  Builds Supabase clients, verifies user tokens, updates scan rows, and reconciles stale `scanning` rows.

- `src/routes/_authenticated/dashboard.tsx`
  Scan list page, scan creation dialog, polling, and dashboard card rendering.

- `src/routes/_authenticated/scans.$scanId.tsx`
  Scan detail page with findings, AI analysis, remediation, chat, and raw report tabs.

- `src/lib/scans.functions.ts`
  Server-side scan list/detail/create/fail functions. This is the main safe path for dashboard data reads and writes.

- `src/lib/ai.functions.ts`
  Groq-backed AI analysis, remediation generation, and scan chat.

- `scripts/dev-local.sh`
  One-command local startup for frontend and backend.

- `backend/tests/test_scanner_web.py`
  Local vulnerable regression harness that verifies XSS, SQLi, and CSRF detection behavior.

## 4. Local Runtime Model

The standard local entrypoint is:

```bash
npm run dev:local
```

That script:

- checks that `.env` exists
- checks that the backend virtualenv exists
- checks that ports `8000` and `8080` are free
- warns when `SUPABASE_SERVICE_ROLE_KEY` or `GROQ_API_KEY` are missing
- starts FastAPI on `http://localhost:8000`
- starts Vite on `http://localhost:8080`
- forces the frontend to target the local API

Important environment variables:

- `SUPABASE_URL`
- `SUPABASE_PUBLISHABLE_KEY`
- `SUPABASE_SERVICE_ROLE_KEY`
- `GROQ_API_KEY`
- `GROQ_MODEL` optional
- `ALLOWED_ORIGINS` optional

## 5. End-to-End Scan Flow

### Authentication

- The user signs up or signs in through Supabase on `/auth`.
- The frontend stores the Supabase session and exposes it through `useAuth`.
- TanStack server functions require a bearer token through `requireSupabaseAuth`.

### Dashboard Creation Flow

When the user clicks `New scan` on the dashboard:

1. The frontend validates the input as either a URL or a Git target.
2. `createScanRecord` inserts a `pending` row into the `scans` table.
3. The frontend calls `startScan()` in `src/lib/api.ts`.
4. `POST /scan` on the FastAPI backend verifies the access token against Supabase.
5. If valid, FastAPI starts `run_scan()` in a background task.

### Backend Execution Flow

`run_scan(scan_id, url, depth)` does the following:

1. Updates the row to `scanning`
2. Decides whether the target is:
   - a Git repo
   - a live URL
3. Runs the appropriate scanner path
4. Builds normalized findings
5. Computes a risk summary
6. Writes:
   - `status`
   - `summary`
   - `raw_report`
   - `error` if any
7. Marks the scan `completed` or `failed`

### Dashboard Read Flow

- The dashboard uses `listScans()` every 5 seconds.
- The scan detail page uses `getScan()` and polls every 4 seconds while the scan is still active.
- This means the UI is eventually consistent against the `scans` table rather than streaming directly from the backend worker.

## 6. Threat Discovery Methodology

## 6.1 URL Target Scanning

The URL scanner is implemented in `backend/app/scanner.py`.

### Stage A: Basic HTTP Probe

Every URL scan begins with a lightweight HTTP probe that records:

- status code
- response headers
- missing security headers
- plain HTTP usage
- technology disclosure headers

This is where findings such as:

- missing `Content-Security-Policy`
- missing `X-Frame-Options`
- exposed `Server` header
- `HTTP 500`
- plain HTTP transport

come from.

### Stage B: Controlled Crawl

The scanner performs a small same-origin crawl with bounded breadth:

- `single` depth:
  - up to 6 documents
  - up to 8 GET targets
  - up to 8 POST targets
- `full` depth:
  - up to 14 documents
  - up to 20 GET targets
  - up to 20 POST targets

The crawler collects:

- same-origin links
- `iframe` and `frame` sources
- GET forms
- POST forms
- select fields
- default and seeded field values

This is important because many vulnerable pages are not the landing page itself. The crawler tries to reach them using harmless seeded input values such as:

- `scanner`
- `scanner@example.com`
- `1`
- `test`

### Stage C: Reflected XSS Checks

For GET and POST parameters, the scanner injects a harmless marker payload and checks whether it is returned in the HTML response without encoding.

Current behavior:

- GET reflected XSS checks
- POST reflected XSS checks
- evidence includes the exact reflected URL or POST target
- snippets include the surrounding response excerpt

### Stage D: SQL Injection Checks

The SQLi logic now covers three modes for both GET and POST:

1. Error-based SQLi
2. Boolean-based SQLi
3. Time-based SQLi

#### Error-based

The scanner sends quote-style probes and searches for:

- MySQL error text
- PostgreSQL error text
- SQL Server error text
- Oracle error text
- SQLite error text
- generic SQL failure phrases

#### Boolean-based

The scanner compares:

- true condition responses
- false condition responses
- baseline responses

The signal is considered suspicious when the true probe looks like baseline but the false probe changes the response meaningfully.

#### Time-based

The scanner tries a small set of timing probes such as:

- `SLEEP(2)`
- `pg_sleep(2)`
- `WAITFOR DELAY '0:0:2'`

and compares elapsed response times against baseline and false controls.

### Stage E: CSRF Checks

The CSRF logic inspects same-origin POST forms and reports findings when:

- no token-like field is present
- cookies were observed without `SameSite`
- CORS and credentials look unsafe

The current CSRF model is best understood as a structural CSRF detector. It is checking whether the defenses appear missing, not performing full browser-simulated session abuse.

### Stage F: Finding Normalization

Raw findings are normalized into a structured model with:

- `id`
- `source`
- `severity`
- `title`
- `description`
- `location`
- `rule_id`
- `snippet`
- `remediation`
- `references`
- `evidence`

The scanner also merges duplicate findings by source, rule, title, and normalized location.

### Stage G: Risk Scoring

The summary logic computes:

- `critical`
- `high`
- `medium`
- `low`
- `total`
- `headline`
- `risk_score`

Current score formula:

```text
risk_score =
  critical * 25 +
  high * 10 +
  medium * 4 +
  low * 1

clamped to 100
```

## 6.2 Git Repository Scanning

If the target looks like a Git repo:

1. the backend clones it into a temporary directory
2. Semgrep runs with:
   - `p/security-audit` for `single`
   - `p/default` for `full`
3. Bandit runs only when Python files are present
4. the results are normalized into the same finding model used by URL scans

This path is static analysis, not live application testing.

## 6.3 AI Analysis Layer

The AI layer is separate from scanner truth.

The detail page explicitly treats:

- `Findings` as scanner output
- `AI Analysis`, `Remediation`, and `Chat` as advisory layers

AI is used to:

- summarize scan output
- generate remediation text
- answer scan-specific questions

It does not modify the actual findings list or summary counts.

## 7. Dashboard Behavior

## 7.1 What a Dashboard Row Means

Each scan card on `/dashboard` shows:

- status badge
- risk score if present
- critical count if present
- high count if present
- target URL
- summary headline
- created timestamp
- depth

Clicking a row opens `/scans/$scanId`.

## 7.2 Status Lifecycle

- `pending`
  The row exists in Supabase but the worker has not started

- `scanning`
  The backend accepted the job and is running it

- `completed`
  Findings, summary, and raw report were persisted

- `failed`
  The job could not finish, the target could not be fetched, or a stale worker was reconciled

## 7.3 Detail Page Tabs

The scan detail page exposes:

- `Findings`
- `AI Analysis`
- `Remediation`
- `Chat`
- `Raw report`

The most important tab is `Findings`, because that is where the normalized scanner evidence lives.

## 8. Current Dashboard Inventory Snapshot

Snapshot source: `scans` table queried on May 8, 2026.

Recent table snapshot returned:

- `23` completed rows
- `12` failed rows

Most recent unique targets in the table:

| Created (UTC) | Target | Status | Depth | Summary |
| --- | --- | --- | --- | --- |
| 2026-05-08 01:40:13 | `https://pentest-ground.com:4280/` | completed | single | 7 low, risk 7 |
| 2026-05-08 01:31:45 | `http://testasp.vulnweb.com/` | completed | single | 2 high, 3 medium, 7 low, risk 39 |
| 2026-05-08 01:16:08 | `http://altoro.testfire.net/search.jsp?query=test&utm_source=chatgpt.com` | completed | single | 1 high, 1 medium, 7 low, risk 21 |
| 2026-05-07 20:10:31 | `http://testphp.vulnweb.com` | completed | single | 1 medium, risk 4 |
| 2026-05-07 15:54:03 | `https://0aff004003e5b6e080eb08c80028005f.web-security-academy.net/` | completed | full | 1 high, 6 low, risk 16 |
| 2026-05-06 17:24:18 | `http://testaspnet.vulnweb.com` | completed | single | 1 high, 1 medium, 7 low, risk 21 |

### Representative Persisted Runs

#### `https://pentest-ground.com:4280/`

Persisted dashboard row:

- status: completed
- depth: single
- summary: 7 low findings

Persisted findings were only the header and technology-disclosure issues on the landing page. This is an example of a real limitation of shallow scans: the first dashboard run did not reach the deeper vulnerable pages.

#### `http://testasp.vulnweb.com/`

Persisted dashboard row:

- status: completed
- depth: single
- summary: 12 findings, risk 39

Representative findings:

- `POST form missing CSRF protection` on `Login.asp`
- `POST form missing CSRF protection` on `Register.asp`
- `SQL injection candidate in POST parameter 'tfUName'`
- `SQL injection candidate in POST parameter 'tfUPass'`
- plus HTTP and header findings

#### `http://altoro.testfire.net/search.jsp?query=test&utm_source=chatgpt.com`

Persisted dashboard row:

- status: completed
- depth: single
- summary: 9 findings, risk 21

Representative findings:

- `Reflected XSS candidate in parameter 'content'`
- plain HTTP
- missing security headers
- technology disclosure header

#### `http://testaspnet.vulnweb.com`

Persisted dashboard row:

- status: completed
- depth: single
- summary: 9 findings, risk 21

Representative findings:

- `Server returned HTTP 500`
- plain HTTP
- missing security headers
- technology disclosure

### Historical Failures In The Table

The table also contains older failed rows caused by:

- `Failed to fetch`
- stale workers that were later reconciled to:
  - `Scan worker stopped before completion. Re-run the scan.`

This is expected in the history because the scanner and the startup reconciliation logic were improved during this project iteration.

## 9. Ad Hoc Validation Runs Performed During Review

Some of the most useful validation runs were executed directly from Python against the scanner routines instead of being inserted through the dashboard. Those runs prove the detection logic even when the dashboard only stored a shallow or earlier scan.

| Date | Target | Method | Result |
| --- | --- | --- | --- |
| 2026-05-08 | `http://demo.testfire.net/` | direct XSS routine | confirmed reflected XSS on `content` |
| 2026-05-08 | `http://testasp.vulnweb.com/showforum.asp?id=0` | direct SQLi routine | confirmed boolean-based SQLi on `id` |
| 2026-05-08 | `http://testasp.vulnweb.com/Login.asp` and `Register.asp` | direct CSRF routine | confirmed missing CSRF protection |
| 2026-05-08 | `https://pentest-ground.com:4280/` | direct full crawl | confirmed POST reflected XSS and multiple CSRF findings |
| 2026-05-08 | `http://zero.webappsecurity.com/` | direct full crawl | only hygiene findings from current crawl path |
| 2026-05-08 | `https://demo.owasp-juice.shop/` | direct full crawl | returned HTTP 503 from this environment |

### Direct Full-Crawl Result: `https://pentest-ground.com:4280/`

The direct full run reached:

- 14 documents
- 19 targets

Confirmed findings included:

- `POST form missing CSRF protection` on `/vulnerabilities/captcha/`
- `Reflected XSS candidate in POST parameter 'include'` on `/vulnerabilities/csp/`
- `POST form missing CSRF protection` on `/vulnerabilities/csp/`
- `POST form missing CSRF protection` on `/vulnerabilities/exec/`

Observed weak cookies:

- `PHPSESSID`
- `security`

## 10. Vulnerability Briefs And Controlled Reproduction

Important: the reproduction guidance below is written for:

- the local regression harness in this repo
- intentionally vulnerable public training targets that were used during validation

Do not use these techniques against third-party systems without explicit authorization.

## 10.1 Reflected XSS

### What It Is

Reflected cross-site scripting happens when user-controlled input is returned to the browser without proper output encoding. If that reflection lands in an executable HTML or JavaScript context, attacker-controlled script can execute in the victim's browser.

### Where It Was Confirmed

- `http://demo.testfire.net/index.jsp`
  - parameter: `content`
- `https://pentest-ground.com:4280/vulnerabilities/csp/`
  - POST parameter: `include`

### Controlled Reproduction

Use a harmless reflection marker rather than a destructive payload.

Example GET proof on the TestFire demo:

```text
http://demo.testfire.net/index.jsp?content=business.htm%22%3E%3Cvulnscan-xss-test%3E
```

What to verify:

1. The marker appears in the returned HTML response
2. It is not encoded as text
3. The response snippet shows the marker inserted into the page template

For the Pentest Ground POST case:

1. Submit a POST request to `/vulnerabilities/csp/`
2. Put a harmless marker such as `"><vulnscan-xss-test>` in the `include` field
3. Verify that the exact marker is returned in the HTML response

### Impact

If the reflected sink is executable, an attacker could potentially:

- run script in the victim browser
- steal session data
- perform actions on behalf of the victim
- alter page content

## 10.2 SQL Injection

### What It Is

SQL injection happens when user input changes the structure or logic of a backend database query.

### Where It Was Confirmed

- `http://testasp.vulnweb.com/showforum.asp`
  - parameter: `id`
  - confirmed with boolean-based differential behavior

The dashboard dataset also contains persisted SQLi candidates on:

- `http://testasp.vulnweb.com/Login.asp`
  - POST parameter: `tfUName`
  - POST parameter: `tfUPass`

### Controlled Reproduction

On the intentionally vulnerable Acunetix demo site, compare:

```text
http://testasp.vulnweb.com/showforum.asp?id=0 AND 1=1
http://testasp.vulnweb.com/showforum.asp?id=0 AND 1=2
```

What to verify:

1. The `1=1` version behaves like baseline
2. The `1=2` version changes the response materially or triggers an error page
3. The difference is consistent and tied to the injected condition

For the login form, the scanner flagged the POST username and password fields as SQLi candidates. A safe validation approach on that training target is to use non-destructive quote-based probes and compare response behavior rather than trying to extract data.

### Impact

If fully exploitable, SQLi can allow:

- authentication bypass
- data extraction
- data modification
- administrative compromise of the application database

## 10.3 CSRF

### What It Is

Cross-site request forgery happens when a browser can be tricked into sending an authenticated state-changing request to a target application without a proper anti-CSRF defense.

### Where It Was Confirmed

- `http://testasp.vulnweb.com/Login.asp`
- `http://testasp.vulnweb.com/Register.asp`
- `https://pentest-ground.com:4280/vulnerabilities/captcha/`
- `https://pentest-ground.com:4280/vulnerabilities/csp/`
- `https://pentest-ground.com:4280/vulnerabilities/exec/`

### Controlled Reproduction

The current scanner looks for three core signs:

1. a same-origin POST form exists
2. there is no token-like field such as `csrf`, `xsrf`, `nonce`, or `token`
3. cookies are weak enough to be sent cross-site or appear structurally unsafe

Observed weak cookies on Pentest Ground:

- `PHPSESSID`
- `security`

To validate manually on an authorized training target:

1. Inspect the form HTML
2. Confirm that no CSRF token field exists
3. Confirm whether session cookies lack `SameSite`
4. Determine whether the form would perform a state-changing action for an authenticated user

### Impact

If exploitable in a real authenticated session, CSRF could allow:

- forced state changes
- password or profile changes
- administrative actions
- unwanted transactions

## 10.4 Transport And Hardening Findings

These were common across many runs:

- plain HTTP rather than HTTPS
- missing `Content-Security-Policy`
- missing `Strict-Transport-Security`
- missing `X-Frame-Options`
- missing `X-Content-Type-Options`
- missing `Referrer-Policy`
- missing `Permissions-Policy`
- technology disclosure via `Server` or `X-Powered-By`
- raw `HTTP 500` responses

These issues are not always directly exploitable on their own, but they widen attack surface and weaken browser-side defenses.

## 11. Known Limitations

The current scanner is useful, but it is not a full browser-driven DAST engine.

Notable limitations:

- no JavaScript execution
- no DOM XSS detection
- no stored XSS confirmation
- no authenticated crawl using user workflows
- no full browser state machine
- no file-upload or multipart attack coverage
- no SSRF, XXE, or deserialization analysis
- no GraphQL- or WebSocket-specific logic
- SQLi timing checks are basic and intentionally conservative
- single-depth scans can miss deeper vuln pages
- results depend on target availability and network conditions

Also note:

- dashboard rows reflect the scanner version that existed when the scan ran
- direct CLI validation runs are not automatically inserted into the dashboard

## 12. Strengths Of The Current Version

Compared with earlier iterations of this project, the current scanner now has:

- better same-origin crawl breadth
- GET and POST target extraction
- reflected XSS checks for GET and POST
- SQLi error-based, boolean-based, and time-based checks
- structural CSRF detection with token and cookie checks
- duplicate finding merging
- persisted raw reports and normalized findings
- an automated local regression harness

## 13. Recommended Next Steps

1. Add an authenticated crawler mode that can reuse a session and navigate login-only pages safely.
2. Persist targeted validation runs through the normal `/scan` flow so the dashboard reflects the same research runs used during manual validation.
3. Add a headless browser stage for DOM-based XSS and richer client-side behavior.
4. Add request and response captures to `raw_report` so each finding has first-class replay evidence.
5. Add explicit SQLi target prioritization for known query pages such as `search`, `item`, `id`, `forum`, and `login`.
6. Add a "research mode" or "deep web scan mode" in the UI so users understand why shallow scans sometimes only return header issues.
7. Add more tests around duplicate suppression and multi-page crawling.

## 14. Bottom Line

This project is no longer just a header checker. It now has:

- a working dashboard and detail workflow
- live URL scanning
- Git repo scanning
- structured findings
- AI-assisted interpretation
- confirmed detection of real XSS, SQLi, and CSRF issues on intentionally vulnerable public targets

The strongest proof points from the live validations were:

- reflected XSS on TestFire and Pentest Ground
- SQLi on `testasp.vulnweb.com`
- CSRF on `testasp.vulnweb.com` and Pentest Ground

The most important remaining gap is depth and browser realism. The scanner is already useful for lightweight web discovery and static code scanning, but it still needs authenticated and browser-driven crawling to behave like a mature DAST platform.
