"""Real Semgrep + Bandit scanning."""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from difflib import SequenceMatcher
from html.parser import HTMLParser
from time import perf_counter
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import httpx

from .supabase_client import update_scan

GIT_RE = re.compile(r"^(https?://[^\s]+\.git|git@[^\s:]+:[^\s]+|https?://github\.com/[\w.-]+/[\w.-]+/?)$", re.I)
SHORTHAND_RE = re.compile(r"^([\w.-]+)/([\w.-]+)$")
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SECURITY_HEADER_REMEDIATIONS = {
    "content-security-policy": "Define a restrictive Content-Security-Policy that only allows trusted script, style, image, and frame sources.",
    "strict-transport-security": "Redirect all traffic to HTTPS and add Strict-Transport-Security with a long max-age once HTTPS is fully enforced.",
    "x-frame-options": "Send X-Frame-Options: DENY or SAMEORIGIN to reduce clickjacking exposure.",
    "x-content-type-options": "Send X-Content-Type-Options: nosniff so browsers do not MIME-sniff responses.",
    "referrer-policy": "Set Referrer-Policy to a restrictive value such as strict-origin-when-cross-origin.",
    "permissions-policy": "Set Permissions-Policy to explicitly disable browser features you do not need.",
}
DISCLOSURE_HEADERS = {
    "server": "Hide or generalize the Server header at the web server or reverse proxy layer.",
    "x-powered-by": "Disable X-Powered-By so framework details are not exposed in HTTP responses.",
    "x-aspnet-version": "Strip X-AspNet-Version from responses to avoid disclosing the runtime version.",
}
TEXT_INPUT_TYPES = {"text", "search", "url", "email", "textarea", "tel", "number", "password"}
SKIPPED_INPUT_TYPES = {"submit", "button", "image", "reset", "file"}
TOKEN_FIELD_RE = re.compile(r"(csrf|xsrf|authenticity|nonce|token)", re.I)
STATE_CHANGE_HINT_RE = re.compile(r"(account|login|profile|email|password|comment|address|cart|checkout|change|update|delete)", re.I)
ASSET_PATH_RE = re.compile(r"\.(?:css|js|jpg|jpeg|png|gif|svg|ico|woff2?|ttf|map|pdf|zip)$", re.I)
SQL_ERROR_PATTERNS: dict[str, list[str]] = {
    "MySQL": [
        "you have an error in your sql syntax",
        "warning: mysql",
        "mysql_fetch",
        "supplied argument is not a valid mysql",
        "mysql_num_rows",
        "mysql_query",
        "com.mysql.jdbc",
    ],
    "PostgreSQL": [
        "postgresql query failed",
        "pg_query",
        "pg_exec",
        "postgresql",
        "psql:",
        "pgsqlexception",
        "org.postgresql",
    ],
    "SQL Server": [
        "unclosed quotation mark after the character string",
        "microsoft ole db provider for sql server",
        "microsoft odbc sql server driver",
        "sqlserverexception",
        "incorrect syntax near",
        "mssqlexception",
        "sqlexception",
    ],
    "Oracle": [
        "ora-00933",
        "ora-01756",
        "ora-00936",
        "oracle error",
        "oracle database",
        "ora-01722",
        "ora-00907",
    ],
    "SQLite": [
        "sqlite error",
        "sqlite3.operationalerror",
        "sql error or missing database",
        "sqlite_exception",
        "sqlite3::exception",
    ],
    "Generic": [
        "sql syntax",
        "syntax error in your sql",
        "invalid column name",
        "unknown column",
        "operationalerror",
        "pdoexception",
        "invalid sql statement",
        "database error occurred",
        "jdbc exception",
        "hibernate exception",
    ],
}
WEB_REFERENCES = {
    "XSS": ["OWASP A03:2021 Injection", "CWE-79"],
    "SQLI": ["OWASP A03:2021 Injection", "CWE-89"],
    "CSRF": ["OWASP A01:2021 Broken Access Control", "CWE-352"],
}
DEFAULT_HTTP_HEADERS = {
    "user-agent": "Mozilla/5.0 VulnScan/1.0",
    "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}


class _DocumentParser(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.forms: list[dict[str, Any]] = []
        self.links: list[str] = []
        self._current_form: dict[str, Any] | None = None
        self._current_select: dict[str, str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {str(key).lower(): (value or "") for key, value in attrs}
        if tag == "form":
            self._current_form = {
                "action": _canonicalize_url(urljoin(self.base_url, attr_map.get("action") or self.base_url)),
                "method": (attr_map.get("method") or "get").lower(),
                "inputs": [],
            }
            return

        if tag == "a":
            href = attr_map.get("href")
            if href:
                self.links.append(_canonicalize_url(urljoin(self.base_url, href)))
            return

        if tag in {"frame", "iframe"}:
            src = attr_map.get("src")
            if src:
                self.links.append(_canonicalize_url(urljoin(self.base_url, src)))
            return

        if self._current_form is None:
            return

        if tag == "input":
            name = attr_map.get("name")
            if not name:
                return
            self._current_form["inputs"].append({
                "name": name,
                "type": (attr_map.get("type") or "text").lower(),
                "value": attr_map.get("value") or "",
            })
        elif tag == "textarea":
            name = attr_map.get("name")
            if not name:
                return
            self._current_form["inputs"].append({
                "name": name,
                "type": "textarea",
                "value": "",
            })
        elif tag == "select":
            name = attr_map.get("name")
            if not name:
                return
            self._current_select = {"name": name, "value": attr_map.get("value") or ""}
        elif tag == "option" and self._current_select is not None and not self._current_select.get("value"):
            value = attr_map.get("value") or ""
            if value:
                self._current_select["value"] = value

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None
            self._current_select = None
            return
        if tag == "select" and self._current_form is not None and self._current_select is not None:
            self._current_form["inputs"].append({
                "name": self._current_select["name"],
                "type": "select",
                "value": self._current_select.get("value") or "",
            })
            self._current_select = None


def _is_git_target(url: str) -> str | None:
    """Return clonable git URL or None."""
    url = url.strip().rstrip("/")
    if GIT_RE.match(url):
        return url if url.endswith(".git") else url + ".git"
    m = SHORTHAND_RE.match(url)
    if m:
        return f"https://github.com/{m.group(1)}/{m.group(2)}.git"
    return None


def _run(cmd: list[str], cwd: str | None = None, timeout: int = 600) -> tuple[int, str, str]:
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def _timed_run(cmd: list[str], cwd: str | None = None, timeout: int = 600) -> tuple[int, str, str, float]:
    started = perf_counter()
    rc, out, err = _run(cmd, cwd=cwd, timeout=timeout)
    return rc, out, err, perf_counter() - started


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _has_python_files(path: str) -> bool:
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d != ".git"]
        if any(name.endswith(".py") for name in files):
            return True
    return False


def _parse_json_output(out: str, err: str, parse_error: str) -> dict[str, Any]:
    try:
        return json.loads(out) if out else {"error": err}
    except json.JSONDecodeError:
        return {"error": parse_error, "stderr": err[:2000]}


def _normalize_severity(value: str | None, default: str = "INFO") -> str:
    sev = (value or default).upper()
    if sev == "ERROR":
        return "HIGH"
    if sev == "WARNING":
        return "MEDIUM"
    return sev if sev in SEVERITY_ORDER else default


def _as_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    if value is None:
        return []
    text = str(value).strip()
    return [text] if text else []


def _format_location(path: str | None, line: int | None = None) -> str | None:
    if not path:
        return None
    return f"{path}:{line}" if line else path


def _clean_snippet(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip("\n")
    return text[:4000] if text else None


def _header_label(name: str) -> str:
    return "-".join(part.capitalize() for part in name.split("-"))


def _canonicalize_url(url: str) -> str:
    parsed = urlparse(url)
    return urlunparse(parsed._replace(fragment=""))


def _same_origin(base_url: str, candidate_url: str) -> bool:
    base = urlparse(base_url)
    candidate = urlparse(candidate_url)
    return base.scheme == candidate.scheme and base.netloc == candidate.netloc


def _is_asset_url(url: str) -> bool:
    return bool(ASSET_PATH_RE.search(urlparse(url).path))


def _looks_like_html(response: httpx.Response) -> bool:
    content_type = response.headers.get("content-type", "").lower()
    if "text/html" in content_type or "application/xhtml+xml" in content_type:
        return True
    text = response.text[:200].lower()
    return "<html" in text or "<!doctype html" in text


def _request_url(url: str, params: dict[str, str]) -> str:
    if not params:
        return url
    return f"{url}?{urlencode(params, doseq=True)}"


def _seed_field_value(name: str, field_type: str) -> str:
    lowered_name = name.lower()
    if field_type == "email" or "email" in lowered_name:
        return "scanner@example.com"
    if field_type == "url":
        return "https://example.com"
    if field_type == "tel":
        return "1234567890"
    if field_type == "password":
        return "Password123!"
    if field_type == "number" or re.search(r"(id|page|qty|amount|price|count|age|year|num)", lowered_name):
        return "1"
    if re.search(r"(search|query|term|keyword|content|message|comment)", lowered_name):
        return "test"
    return "scanner"


def _default_form_values(form: dict[str, Any], populate_blanks: bool = False) -> dict[str, str]:
    values: dict[str, str] = {}
    for field in form.get("inputs", []):
        name = str(field.get("name") or "").strip()
        if not name or name in values:
            continue
        field_type = str(field.get("type") or "text").lower()
        if field_type in SKIPPED_INPUT_TYPES:
            continue
        if field_type in {"checkbox", "radio"}:
            if field.get("value"):
                values[name] = str(field["value"])
            continue
        if field.get("value"):
            values[name] = str(field["value"])
            continue
        values[name] = _seed_field_value(name, field_type) if populate_blanks and field_type in TEXT_INPUT_TYPES else ""
    return values


def _form_candidate_fields(form: dict[str, Any]) -> list[str]:
    names: list[str] = []
    for field in form.get("inputs", []):
        name = str(field.get("name") or "").strip()
        field_type = str(field.get("type") or "text").lower()
        if name and field_type in TEXT_INPUT_TYPES:
            names.append(name)
    return names


def _prioritize_links(base_url: str, links: list[str]) -> list[str]:
    unique: list[tuple[int, str]] = []
    seen: set[str] = set()
    for link in links:
        normalized = _canonicalize_url(link)
        if normalized in seen or not _same_origin(base_url, normalized) or _is_asset_url(normalized):
            continue
        seen.add(normalized)
        parsed = urlparse(normalized)
        score = 10
        if parsed.query:
            score -= 5
        if STATE_CHANGE_HINT_RE.search(parsed.path):
            score -= 3
        unique.append((score, normalized))
    unique.sort(key=lambda item: (item[0], item[1]))
    return [item[1] for item in unique]


def _form_navigation_urls(base_url: str, document_url: str, forms: list[dict[str, Any]]) -> list[str]:
    candidates: list[str] = []
    seen: set[str] = set()
    for form in forms:
        if str(form.get("method") or "get").lower() != "get":
            continue
        action = str(form.get("action") or document_url)
        if not _same_origin(base_url, action):
            continue
        params = _default_form_values(form, populate_blanks=True)
        if not params:
            continue
        candidate = _request_url(action, params)
        if candidate in seen:
            continue
        seen.add(candidate)
        candidates.append(candidate)
    return candidates


def _make_http_client() -> httpx.Client:
    return httpx.Client(
        follow_redirects=True,
        timeout=httpx.Timeout(12.0, connect=5.0),
        headers=DEFAULT_HTTP_HEADERS,
        http2=False,
    )


def _fetch_document(client: httpx.Client, url: str) -> dict[str, Any]:
    response = client.get(url)
    document: dict[str, Any] = {
        "url": str(response.url),
        "status_code": response.status_code,
        "headers": dict(response.headers),
        "set_cookie": response.headers.get_list("set-cookie"),
        "forms": [],
        "links": [],
        "body_excerpt": _clean_snippet(response.text[:2000]),
    }
    if _looks_like_html(response):
        parser = _DocumentParser(str(response.url))
        parser.feed(response.text[:250000])
        document["forms"] = parser.forms
        document["links"] = parser.links
    return document


def _collect_documents(client: httpx.Client, start_url: str, depth: str) -> list[dict[str, Any]]:
    max_documents = 6 if depth != "full" else 14
    queue = [_canonicalize_url(start_url)]
    seen: set[str] = set()
    documents: list[dict[str, Any]] = []

    while queue and len(documents) < max_documents:
        current = queue.pop(0)
        if current in seen:
            continue
        seen.add(current)
        try:
            document = _fetch_document(client, current)
        except Exception as exc:
            documents.append({
                "url": current,
                "error": str(exc),
                "forms": [],
                "links": [],
                "set_cookie": [],
            })
            continue
        documents.append(document)
        for candidate in _form_navigation_urls(start_url, str(document.get("url") or current), document.get("forms", [])):
            if candidate not in seen and candidate not in queue:
                queue.append(candidate)
        for link in _prioritize_links(start_url, document.get("links", [])):
            if link not in seen and link not in queue:
                queue.append(link)

    return documents


def _document_summary(document: dict[str, Any]) -> dict[str, Any]:
    forms = document.get("forms", [])
    return {
        "url": document.get("url"),
        "status_code": document.get("status_code"),
        "error": document.get("error"),
        "body_excerpt": document.get("body_excerpt"),
        "set_cookie": document.get("set_cookie") or [],
        "forms": [
            {
                "action": form.get("action"),
                "method": form.get("method"),
                "fields": [field.get("name") for field in form.get("inputs", []) if field.get("name")],
            }
            for form in forms
        ],
        "link_count": len(document.get("links", [])),
    }


def _build_get_targets(base_url: str, documents: list[dict[str, Any]], depth: str) -> list[dict[str, Any]]:
    max_targets = 8 if depth != "full" else 20
    targets: list[dict[str, Any]] = []
    seen: set[tuple[str, tuple[tuple[str, str], ...], str]] = set()

    for document in documents:
        document_url = str(document.get("url") or "")
        if not document_url or document.get("error"):
            continue

        parsed_document_url = urlparse(document_url)
        if parsed_document_url.query:
            params = dict(parse_qsl(parsed_document_url.query, keep_blank_values=True))
            for param_name in params:
                request_url = urlunparse(parsed_document_url._replace(query="", fragment=""))
                key = (request_url, tuple(sorted(params.items())), param_name)
                if key in seen:
                    continue
                seen.add(key)
                targets.append({
                    "kind": "page",
                    "request_url": request_url,
                    "params": params,
                    "param_name": param_name,
                    "context_url": document_url,
                })

        for link in _prioritize_links(base_url, document.get("links", [])):
            parsed_link = urlparse(link)
            params = dict(parse_qsl(parsed_link.query, keep_blank_values=True))
            if not params:
                continue
            request_url = urlunparse(parsed_link._replace(query="", fragment=""))
            for param_name in params:
                key = (request_url, tuple(sorted(params.items())), param_name)
                if key in seen:
                    continue
                seen.add(key)
                targets.append({
                    "kind": "link",
                    "request_url": request_url,
                    "params": params,
                    "param_name": param_name,
                    "context_url": document_url,
                })

        for form in document.get("forms", []):
            if str(form.get("method") or "get").lower() != "get":
                continue
            action = str(form.get("action") or document_url)
            if not _same_origin(base_url, action):
                continue
            params = _default_form_values(form, populate_blanks=True)
            for param_name in _form_candidate_fields(form):
                key = (action, tuple(sorted(params.items())), param_name)
                if key in seen:
                    continue
                seen.add(key)
                targets.append({
                    "kind": "form",
                    "request_url": action,
                    "params": params,
                    "param_name": param_name,
                    "context_url": document_url,
                })

    targets.sort(key=lambda item: (0 if item["kind"] in {"page", "link"} else 1, item["request_url"], item["param_name"]))
    return targets[:max_targets]


def _build_post_targets(base_url: str, documents: list[dict[str, Any]], depth: str) -> list[dict[str, Any]]:
    """Build injection targets from POST form fields."""
    max_targets = 8 if depth != "full" else 20
    targets: list[dict[str, Any]] = []
    seen: set[tuple[str, tuple[tuple[str, str], ...], str]] = set()

    for document in documents:
        document_url = str(document.get("url") or "")
        if not document_url or document.get("error"):
            continue
        for form in document.get("forms", []):
            if str(form.get("method") or "get").lower() != "post":
                continue
            action = str(form.get("action") or document_url)
            if not _same_origin(base_url, action):
                continue
            base_values = _default_form_values(form, populate_blanks=True)
            for param_name in _form_candidate_fields(form):
                key = (action, tuple(sorted(base_values.items())), param_name)
                if key in seen:
                    continue
                seen.add(key)
                targets.append({
                    "kind": "post_form",
                    "request_url": action,
                    "params": base_values,
                    "param_name": param_name,
                    "context_url": document_url,
                })

    return targets[:max_targets]


def _response_excerpt(body: str, needle: str, radius: int = 180) -> str | None:
    index = body.find(needle)
    if index < 0:
        return None
    start = max(0, index - radius)
    end = min(len(body), index + len(needle) + radius)
    return _clean_snippet(body[start:end])


def _detect_sql_signatures(body: str) -> list[str]:
    lowered = body.lower()
    matches: list[str] = []
    for label, patterns in SQL_ERROR_PATTERNS.items():
        if any(pattern in lowered for pattern in patterns):
            matches.append(label)
    return matches


def _sql_excerpt(body: str) -> str | None:
    lowered = body.lower()
    for patterns in SQL_ERROR_PATTERNS.values():
        for pattern in patterns:
            index = lowered.find(pattern)
            if index >= 0:
                start = max(0, index - 180)
                end = min(len(body), index + len(pattern) + 180)
                return _clean_snippet(body[start:end])
    return _clean_snippet(body[:400])


def _looks_numeric(value: str) -> bool:
    return bool(re.fullmatch(r"-?\d+(?:\.\d+)?", value.strip()))


def _normalized_body(body: str, limit: int = 4000) -> str:
    return re.sub(r"\s+", " ", body).strip()[:limit]


def _body_similarity(left: str, right: str) -> float:
    return SequenceMatcher(None, _normalized_body(left), _normalized_body(right)).ratio()


def _response_differs_significantly(baseline: httpx.Response, candidate: httpx.Response) -> bool:
    if baseline.status_code != candidate.status_code:
        return True

    baseline_body = baseline.text
    candidate_body = candidate.text
    similarity = _body_similarity(baseline_body, candidate_body)
    if similarity < 0.85:
        return True

    baseline_length = max(1, len(_normalized_body(baseline_body)))
    candidate_length = len(_normalized_body(candidate_body))
    return abs(candidate_length - baseline_length) / baseline_length > 0.20


def _build_sqli_probe_sets(original_value: str) -> dict[str, Any]:
    seed = original_value or "1"
    probes = {
        "error": [
            f"{seed}'",
            f'{seed}"',
            f"{seed}')",
            f"{seed}'-- ",
            f'{seed}"-- ',
        ],
        "boolean": [],
        "time": [],
    }

    if _looks_numeric(seed):
        probes["boolean"] = [
            {
                "label": "numeric-and",
                "true": f"{seed} AND 1=1",
                "false": f"{seed} AND 1=2",
            },
            {
                "label": "numeric-or",
                "true": f"{seed} OR 1=1",
                "false": f"{seed} AND 1=2",
            },
        ]
        probes["time"] = [
            {
                "label": "mysql-sleep",
                "true": f"{seed} AND SLEEP(2)",
                "false": f"{seed} AND SLEEP(0)",
            },
            {
                "label": "postgres-pg-sleep",
                "true": f"{seed};SELECT pg_sleep(2)--",
                "false": f"{seed};SELECT pg_sleep(0)--",
            },
            {
                "label": "sqlserver-waitfor",
                "true": f"{seed};WAITFOR DELAY '0:0:2'--",
                "false": f"{seed};WAITFOR DELAY '0:0:0'--",
            },
        ]
    else:
        probes["boolean"] = [
            {
                "label": "string-and",
                "true": f"{seed}' AND '1'='1",
                "false": f"{seed}' AND '1'='2",
            },
            {
                "label": "string-or-comment",
                "true": f"{seed}' OR '1'='1'-- ",
                "false": f"{seed}' OR '1'='2'-- ",
            },
        ]
        probes["time"] = [
            {
                "label": "mysql-sleep-string",
                "true": f"{seed}' AND SLEEP(2)-- ",
                "false": f"{seed}' AND SLEEP(0)-- ",
            },
            {
                "label": "postgres-pg-sleep-string",
                "true": f"{seed}';SELECT pg_sleep(2)--",
                "false": f"{seed}';SELECT pg_sleep(0)--",
            },
            {
                "label": "sqlserver-waitfor-string",
                "true": f"{seed}';WAITFOR DELAY '0:0:2'--",
                "false": f"{seed}';WAITFOR DELAY '0:0:0'--",
            },
        ]

    return probes


def _has_database_hint(body: str) -> bool:
    lowered = body.lower()
    return any(token in lowered for token in ("sql", "database", "query failed", "syntax error", "ora-", "sqlite", "postgres", "mysql"))


def _response_elapsed_seconds(response: httpx.Response) -> float:
    try:
        return float(response.elapsed.total_seconds())
    except Exception:
        return 0.0


def _cookies_without_samesite(set_cookie_headers: list[str]) -> list[str]:
    weak: list[str] = []
    for cookie in set_cookie_headers:
        if not cookie:
            continue
        name = cookie.split("=", 1)[0].strip()
        if "samesite=" not in cookie.lower():
            weak.append(name)
    return weak


def _run_reflected_xss_checks(client: httpx.Client, targets: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    checks: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    payload = f'"><vulnscan-xss-{secrets.token_hex(4)}>'

    for target in targets:
        params = dict(target["params"])
        original_value = params.get(target["param_name"], "")
        params[target["param_name"]] = f"{original_value}{payload}" if original_value else payload
        try:
            response = client.get(target["request_url"], params=params)
        except Exception as exc:
            checks.append({
                "type": "xss",
                "target": _request_url(target["request_url"], params),
                "parameter": target["param_name"],
                "status": "error",
                "error": str(exc),
            })
            continue

        if _looks_like_html(response) and payload in response.text:
            full_url = str(response.url)
            findings.append({
                "id": f"xss-{len(findings) + 1}",
                "source": "web_xss",
                "severity": "HIGH",
                "title": f"Reflected XSS candidate in parameter '{target['param_name']}'",
                "description": "A basic reflected XSS probe was returned in the HTML response without encoding.",
                "location": full_url,
                "rule_id": "XSS-REFLECTED",
                "snippet": _response_excerpt(response.text, payload),
                "remediation": "HTML-encode untrusted input before rendering it, use context-aware templating, and validate or allow-list user-controlled parameters.",
                "references": WEB_REFERENCES["XSS"],
                "evidence": [
                    f"Parameter: {target['param_name']}",
                    f"Surface: {target['kind']}",
                    f"Reflected payload observed at: {full_url}",
                ],
            })
            checks.append({
                "type": "xss",
                "target": full_url,
                "parameter": target["param_name"],
                "status": "reflected",
            })
        else:
            checks.append({
                "type": "xss",
                "target": _request_url(target["request_url"], params),
                "parameter": target["param_name"],
                "status": "no_issue",
                "status_code": response.status_code,
            })

    return checks, findings


def _run_reflected_xss_post_checks(client: httpx.Client, targets: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Test POST form fields for reflected XSS."""
    checks: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    payload = f'"><vulnscan-xss-{secrets.token_hex(4)}>'

    for target in targets:
        data = dict(target["params"])
        original_value = data.get(target["param_name"], "")
        data[target["param_name"]] = f"{original_value}{payload}" if original_value else payload
        try:
            response = client.post(target["request_url"], data=data)
        except Exception as exc:
            checks.append({
                "type": "xss_post", "target": target["request_url"],
                "parameter": target["param_name"], "status": "error", "error": str(exc),
            })
            continue

        if _looks_like_html(response) and payload in response.text:
            full_url = str(response.url)
            findings.append({
                "id": f"xss-post-{len(findings) + 1}",
                "source": "web_xss",
                "severity": "HIGH",
                "title": f"Reflected XSS candidate in POST parameter '{target['param_name']}'",
                "description": "A basic reflected XSS probe submitted via POST was returned in the HTML response without encoding.",
                "location": target["request_url"],
                "rule_id": "XSS-REFLECTED-POST",
                "snippet": _response_excerpt(response.text, payload),
                "remediation": "HTML-encode untrusted input before rendering it and use context-aware templating.",
                "references": WEB_REFERENCES["XSS"],
                "evidence": [
                    f"Parameter: {target['param_name']}",
                    "Method: POST",
                    f"Reflected payload observed at: {full_url}",
                ],
            })
            checks.append({"type": "xss_post", "target": full_url, "parameter": target["param_name"], "status": "reflected"})
        else:
            checks.append({
                "type": "xss_post", "target": target["request_url"],
                "parameter": target["param_name"], "status": "no_issue",
                "status_code": response.status_code,
            })

    return checks, findings


def _run_sqli_checks(client: httpx.Client, targets: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    checks: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    response_cache: dict[tuple[str, tuple[tuple[str, str], ...]], httpx.Response] = {}

    def fetch(request_url: str, params: dict[str, str]) -> httpx.Response:
        cache_key = (request_url, tuple(sorted(params.items())))
        if cache_key not in response_cache:
            response_cache[cache_key] = client.get(request_url, params=params)
        return response_cache[cache_key]

    for target in targets:
        try:
            baseline = fetch(target["request_url"], dict(target["params"]))
        except Exception as exc:
            checks.append({
                "type": "sqli",
                "target": _request_url(target["request_url"], target["params"]),
                "parameter": target["param_name"],
                "status": "error",
                "error": str(exc),
            })
            continue

        baseline_signatures = _detect_sql_signatures(baseline.text)
        detected = False
        probe_sets = _build_sqli_probe_sets(str(target["params"].get(target["param_name"], "") or "1"))

        for probe in probe_sets["error"]:
            params = dict(target["params"])
            params[target["param_name"]] = probe
            try:
                response = fetch(target["request_url"], params)
            except Exception as exc:
                checks.append({
                    "type": "sqli",
                    "target": _request_url(target["request_url"], params),
                    "parameter": target["param_name"],
                    "status": "error",
                    "error": str(exc),
                })
                continue

            signatures = _detect_sql_signatures(response.text)
            new_signatures = [signature for signature in signatures if signature not in baseline_signatures]
            if new_signatures or (response.status_code >= 500 and baseline.status_code < 500 and _has_database_hint(response.text)):
                detected = True
                severity = "HIGH" if new_signatures else "MEDIUM"
                evidence = [
                    f"Parameter: {target['param_name']}",
                    f"Surface: {target['kind']}",
                    f"Probe payload: {probe}",
                    f"Status changed from {baseline.status_code} to {response.status_code}",
                ]
                if new_signatures:
                    evidence.append(f"Observed database error signature(s): {', '.join(new_signatures)}")
                findings.append({
                    "id": f"sqli-{len(findings) + 1}",
                    "source": "web_sqli",
                "severity": severity,
                "title": f"SQL injection candidate in parameter '{target['param_name']}'",
                "description": "A basic SQL injection probe triggered a database error pattern or a suspicious server-side failure.",
                "location": str(response.url),
                "rule_id": "SQLI-ERROR-BASED",
                "snippet": _sql_excerpt(response.text),
                "remediation": "Use parameterized queries or prepared statements for every database interaction and validate or allow-list user-controlled input.",
                "references": WEB_REFERENCES["SQLI"],
                "evidence": evidence,
            })
            checks.append({
                "type": "sqli",
                "target": str(response.url),
                "parameter": target["param_name"],
                "status": "suspicious",
                "technique": "error-based",
                "signatures": new_signatures,
            })
            break

        if detected:
            continue

        for boolean_probe in probe_sets["boolean"]:
            true_params = dict(target["params"])
            false_params = dict(target["params"])
            true_params[target["param_name"]] = boolean_probe["true"]
            false_params[target["param_name"]] = boolean_probe["false"]
            try:
                true_response = fetch(target["request_url"], true_params)
                false_response = fetch(target["request_url"], false_params)
            except Exception as exc:
                checks.append({
                    "type": "sqli",
                    "target": _request_url(target["request_url"], false_params),
                    "parameter": target["param_name"],
                    "status": "error",
                    "error": str(exc),
                })
                continue

            true_like_baseline = not _response_differs_significantly(baseline, true_response)
            false_differs = _response_differs_significantly(baseline, false_response)
            responses_diverge = _response_differs_significantly(true_response, false_response)
            if true_like_baseline and false_differs and responses_diverge:
                detected = True
                findings.append({
                    "id": f"sqli-{len(findings) + 1}",
                    "source": "web_sqli",
                    "severity": "MEDIUM",
                    "title": f"SQL injection candidate in parameter '{target['param_name']}'",
                    "description": "A true/false SQL-style condition changed the response in a way that suggests the parameter may influence a backend query.",
                    "location": str(false_response.url),
                    "rule_id": "SQLI-BOOLEAN-BASED",
                    "snippet": _clean_snippet(false_response.text[:500]),
                    "remediation": "Use parameterized queries or prepared statements for every database interaction and validate or allow-list user-controlled input.",
                    "references": WEB_REFERENCES["SQLI"],
                    "evidence": [
                        f"Parameter: {target['param_name']}",
                        f"Surface: {target['kind']}",
                        f"Technique: {boolean_probe['label']}",
                        f"True probe preserved the baseline response at {str(true_response.url)}",
                        f"False probe changed the response at {str(false_response.url)}",
                    ],
                })
                checks.append({
                    "type": "sqli",
                    "target": str(false_response.url),
                    "parameter": target["param_name"],
                    "status": "suspicious",
                    "technique": boolean_probe["label"],
                })
                break

        if detected:
            continue

        baseline_elapsed = _response_elapsed_seconds(baseline)
        for time_probe in probe_sets["time"]:
            true_params = dict(target["params"])
            false_params = dict(target["params"])
            true_params[target["param_name"]] = time_probe["true"]
            false_params[target["param_name"]] = time_probe["false"]
            try:
                true_response = fetch(target["request_url"], true_params)
                false_response = fetch(target["request_url"], false_params)
            except Exception as exc:
                checks.append({
                    "type": "sqli",
                    "target": _request_url(target["request_url"], false_params),
                    "parameter": target["param_name"],
                    "status": "error",
                    "error": str(exc),
                })
                continue

            true_elapsed = _response_elapsed_seconds(true_response)
            false_elapsed = _response_elapsed_seconds(false_response)
            if true_elapsed >= max(1.8, baseline_elapsed + 1.5) and true_elapsed - false_elapsed >= 1.5:
                detected = True
                findings.append({
                    "id": f"sqli-{len(findings) + 1}",
                    "source": "web_sqli",
                    "severity": "MEDIUM",
                    "title": f"SQL injection candidate in parameter '{target['param_name']}'",
                    "description": "A time-based SQL-style condition delayed the server response in a way that suggests the parameter may influence a backend query.",
                    "location": str(true_response.url),
                    "rule_id": "SQLI-TIME-BASED",
                    "snippet": _clean_snippet(true_response.text[:500]),
                    "remediation": "Use parameterized queries or prepared statements for every database interaction and validate or allow-list user-controlled input.",
                    "references": WEB_REFERENCES["SQLI"],
                    "evidence": [
                        f"Parameter: {target['param_name']}",
                        f"Surface: {target['kind']}",
                        f"Technique: {time_probe['label']}",
                        f"Baseline response time: {baseline_elapsed:.2f}s",
                        f"True probe response time: {true_elapsed:.2f}s",
                        f"False probe response time: {false_elapsed:.2f}s",
                    ],
                })
                checks.append({
                    "type": "sqli",
                    "target": str(true_response.url),
                    "parameter": target["param_name"],
                    "status": "suspicious",
                    "technique": time_probe["label"],
                })
                break

        if not detected:
            checks.append({
                "type": "sqli",
                "target": _request_url(target["request_url"], target["params"]),
                "parameter": target["param_name"],
                "status": "no_issue",
                "status_code": baseline.status_code,
            })

    return checks, findings


def _run_sqli_post_checks(client: httpx.Client, targets: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Test POST form fields for SQL injection (error-based and boolean-based)."""
    checks: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for target in targets:
        base_data = dict(target["params"])
        try:
            baseline = client.post(target["request_url"], data=base_data)
        except Exception as exc:
            checks.append({
                "type": "sqli_post", "target": target["request_url"],
                "parameter": target["param_name"], "status": "error", "error": str(exc),
            })
            continue

        baseline_signatures = _detect_sql_signatures(baseline.text)
        detected = False
        probe_sets = _build_sqli_probe_sets(str(base_data.get(target["param_name"], "") or "1"))

        for probe in probe_sets["error"]:
            data = dict(base_data)
            data[target["param_name"]] = probe
            try:
                response = client.post(target["request_url"], data=data)
            except Exception:
                continue

            signatures = _detect_sql_signatures(response.text)
            new_signatures = [s for s in signatures if s not in baseline_signatures]
            if new_signatures or (response.status_code >= 500 and baseline.status_code < 500 and _has_database_hint(response.text)):
                detected = True
                severity = "HIGH" if new_signatures else "MEDIUM"
                evidence = [
                    f"Parameter: {target['param_name']}",
                    "Method: POST",
                    f"Probe payload: {probe}",
                    f"Status: {baseline.status_code} → {response.status_code}",
                ]
                if new_signatures:
                    evidence.append(f"Database error signature(s): {', '.join(new_signatures)}")
                findings.append({
                    "id": f"sqli-post-{len(findings) + 1}",
                    "source": "web_sqli",
                    "severity": severity,
                    "title": f"SQL injection candidate in POST parameter '{target['param_name']}'",
                    "description": "A SQL injection probe via POST triggered a database error pattern or suspicious server failure.",
                    "location": target["request_url"],
                    "rule_id": "SQLI-ERROR-BASED-POST",
                    "snippet": _sql_excerpt(response.text),
                    "remediation": "Use parameterized queries or prepared statements for every database interaction.",
                    "references": WEB_REFERENCES["SQLI"],
                    "evidence": evidence,
                })
                checks.append({
                    "type": "sqli_post", "target": target["request_url"],
                    "parameter": target["param_name"], "status": "suspicious", "technique": "error-based",
                    "signatures": new_signatures,
                })
                break

        if detected:
            continue

        for boolean_probe in probe_sets["boolean"]:
            true_data = dict(base_data)
            false_data = dict(base_data)
            true_data[target["param_name"]] = boolean_probe["true"]
            false_data[target["param_name"]] = boolean_probe["false"]
            try:
                true_response = client.post(target["request_url"], data=true_data)
                false_response = client.post(target["request_url"], data=false_data)
            except Exception:
                continue

            true_like_baseline = not _response_differs_significantly(baseline, true_response)
            false_differs = _response_differs_significantly(baseline, false_response)
            if true_like_baseline and false_differs and _response_differs_significantly(true_response, false_response):
                detected = True
                findings.append({
                    "id": f"sqli-post-{len(findings) + 1}",
                    "source": "web_sqli",
                    "severity": "MEDIUM",
                    "title": f"SQL injection candidate in POST parameter '{target['param_name']}'",
                    "description": "True/false SQL conditions via POST changed the response in a way suggesting the parameter influences a backend query.",
                    "location": target["request_url"],
                    "rule_id": "SQLI-BOOLEAN-BASED-POST",
                    "snippet": _clean_snippet(false_response.text[:500]),
                    "remediation": "Use parameterized queries or prepared statements for every database interaction.",
                    "references": WEB_REFERENCES["SQLI"],
                    "evidence": [
                        f"Parameter: {target['param_name']}",
                        "Method: POST",
                        f"Technique: {boolean_probe['label']}",
                    ],
                })
                checks.append({
                    "type": "sqli_post", "target": target["request_url"],
                    "parameter": target["param_name"], "status": "suspicious",
                    "technique": boolean_probe["label"],
                })
                break

        if detected:
            continue

        baseline_elapsed = _response_elapsed_seconds(baseline)
        for time_probe in probe_sets["time"]:
            true_data = dict(base_data)
            false_data = dict(base_data)
            true_data[target["param_name"]] = time_probe["true"]
            false_data[target["param_name"]] = time_probe["false"]
            try:
                true_response = client.post(target["request_url"], data=true_data)
                false_response = client.post(target["request_url"], data=false_data)
            except Exception:
                continue

            true_elapsed = _response_elapsed_seconds(true_response)
            false_elapsed = _response_elapsed_seconds(false_response)
            if true_elapsed >= max(1.8, baseline_elapsed + 1.5) and true_elapsed - false_elapsed >= 1.5:
                detected = True
                findings.append({
                    "id": f"sqli-post-{len(findings) + 1}",
                    "source": "web_sqli",
                    "severity": "MEDIUM",
                    "title": f"SQL injection candidate in POST parameter '{target['param_name']}'",
                    "description": "A time-based SQL-style condition delayed the server response in a way that suggests the POST parameter may influence a backend query.",
                    "location": target["request_url"],
                    "rule_id": "SQLI-TIME-BASED-POST",
                    "snippet": _clean_snippet(true_response.text[:500]),
                    "remediation": "Use parameterized queries or prepared statements for every database interaction.",
                    "references": WEB_REFERENCES["SQLI"],
                    "evidence": [
                        f"Parameter: {target['param_name']}",
                        "Method: POST",
                        f"Technique: {time_probe['label']}",
                        f"Baseline response time: {baseline_elapsed:.2f}s",
                        f"True probe response time: {true_elapsed:.2f}s",
                        f"False probe response time: {false_elapsed:.2f}s",
                    ],
                })
                checks.append({
                    "type": "sqli_post", "target": target["request_url"],
                    "parameter": target["param_name"], "status": "suspicious",
                    "technique": time_probe["label"],
                })
                break

        if not detected:
            checks.append({
                "type": "sqli_post", "target": target["request_url"],
                "parameter": target["param_name"], "status": "no_issue",
                "status_code": baseline.status_code,
            })

    return checks, findings


def _run_csrf_checks(base_url: str, documents: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    checks: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    weak_cookies = sorted({
        cookie_name
        for document in documents
        for cookie_name in _cookies_without_samesite(document.get("set_cookie", []) or [])
    })

    for document in documents:
        document_url = str(document.get("url") or "")
        if not document_url or document.get("error"):
            continue

        for form in document.get("forms", []):
            method = str(form.get("method") or "get").lower()
            action = str(form.get("action") or document_url)
            if method != "post" or not _same_origin(base_url, action):
                continue

            field_names = [str(field.get("name")) for field in form.get("inputs", []) if field.get("name")]
            token_fields = [name for name in field_names if TOKEN_FIELD_RE.search(name)]
            if token_fields:
                checks.append({
                    "type": "csrf",
                    "target": action,
                    "status": "protected",
                    "token_fields": token_fields,
                })
                continue

            stateful = bool(STATE_CHANGE_HINT_RE.search(action) or any(STATE_CHANGE_HINT_RE.search(name) for name in field_names))
            severity = "HIGH" if weak_cookies and stateful else "MEDIUM"
            evidence = [
                f"Form action: {action}",
                f"Form fields: {', '.join(field_names) if field_names else '(none)'}",
                "No anti-CSRF token-like field was present in the POST form.",
            ]
            if weak_cookies:
                evidence.append(f"Observed cookies without SameSite: {', '.join(weak_cookies)}")

            findings.append({
                "id": f"csrf-{len(findings) + 1}",
                "source": "web_csrf",
                "severity": severity,
                "title": "POST form missing CSRF protection",
                "description": "A same-origin POST form was discovered without a CSRF token-like parameter. If the endpoint changes server state for authenticated users, it may be vulnerable to cross-site request forgery.",
                "location": action,
                "rule_id": "CSRF-MISSING-TOKEN",
                "remediation": "Add a synchronizer token or equivalent CSRF defense to state-changing requests, validate Origin or Referer, and set SameSite on session cookies.",
                "references": WEB_REFERENCES["CSRF"],
                "evidence": evidence,
            })
            checks.append({
                "type": "csrf",
                "target": action,
                "status": "missing_token",
                "fields": field_names,
            })

    # Also check CORS headers for API-style CSRF exposure
    origin = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}"
    for document in documents:
        document_url = str(document.get("url") or "")
        if not document_url or document.get("error"):
            continue
        headers = {k.lower(): v for k, v in (document.get("headers") or {}).items()}
        acao = headers.get("access-control-allow-origin", "")
        acac = headers.get("access-control-allow-credentials", "").lower()
        if not acao:
            continue
        if acao == "*" and acac == "true":
            findings.append({
                "id": f"csrf-cors-{len(findings) + 1}",
                "source": "web_csrf",
                "severity": "HIGH",
                "title": "CORS wildcard origin with credentials allowed",
                "description": "The server sends Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true. This combination is invalid per spec but may be exploitable in misconfigured servers or browsers, enabling cross-site requests that carry cookies.",
                "location": document_url,
                "rule_id": "CSRF-CORS-WILDCARD-CREDENTIALS",
                "remediation": "Restrict Access-Control-Allow-Origin to a specific trusted origin and remove the wildcard. Never combine * with credentials.",
                "references": WEB_REFERENCES["CSRF"],
                "evidence": [
                    f"Access-Control-Allow-Origin: {acao}",
                    f"Access-Control-Allow-Credentials: {acac}",
                ],
            })
            checks.append({"type": "csrf_cors", "target": document_url, "status": "cors_wildcard_credentials"})
        elif acao not in ("", origin) and acac == "true":
            findings.append({
                "id": f"csrf-cors-{len(findings) + 1}",
                "source": "web_csrf",
                "severity": "MEDIUM",
                "title": "Broad CORS origin with credentials allowed",
                "description": f"The server allows cross-origin requests with credentials from '{acao}'. If this origin is attacker-controlled or broadly trusted, authenticated API calls can be made cross-site.",
                "location": document_url,
                "rule_id": "CSRF-CORS-BROAD-CREDENTIALS",
                "remediation": "Restrict Access-Control-Allow-Origin to only explicitly trusted origins and avoid reflecting arbitrary Origin headers.",
                "references": WEB_REFERENCES["CSRF"],
                "evidence": [
                    f"Access-Control-Allow-Origin: {acao}",
                    f"Access-Control-Allow-Credentials: {acac}",
                ],
            })
            checks.append({"type": "csrf_cors", "target": document_url, "status": "cors_broad_credentials", "acao": acao})

    return checks, findings


def _scan_web_target(url: str, depth: str) -> dict[str, Any]:
    web_scan: dict[str, Any] = {
        "documents": [],
        "targets": [],
        "xss_checks": [],
        "sqli_checks": [],
        "csrf_checks": [],
        "findings": [],
    }

    try:
        with _make_http_client() as client:
            documents = _collect_documents(client, url, depth)
            web_scan["documents"] = [_document_summary(document) for document in documents]

            get_targets = _build_get_targets(url, documents, depth)
            post_targets = _build_post_targets(url, documents, depth)
            all_targets = get_targets + post_targets
            web_scan["targets"] = [
                {
                    "kind": target["kind"],
                    "request_url": target["request_url"],
                    "parameter": target["param_name"],
                    "context_url": target["context_url"],
                }
                for target in all_targets
            ]

            xss_checks, xss_findings = _run_reflected_xss_checks(client, get_targets)
            xss_post_checks, xss_post_findings = _run_reflected_xss_post_checks(client, post_targets)
            sqli_checks, sqli_findings = _run_sqli_checks(client, get_targets)
            sqli_post_checks, sqli_post_findings = _run_sqli_post_checks(client, post_targets)
            csrf_checks, csrf_findings = _run_csrf_checks(url, documents)

            web_scan["xss_checks"] = [*xss_checks, *xss_post_checks]
            web_scan["sqli_checks"] = [*sqli_checks, *sqli_post_checks]
            web_scan["csrf_checks"] = csrf_checks
            web_scan["findings"] = [
                *xss_findings, *xss_post_findings,
                *sqli_findings, *sqli_post_findings,
                *csrf_findings,
            ]
    except Exception as exc:
        web_scan["error"] = str(exc)

    return web_scan


def _build_semgrep_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, result in enumerate(report.get("semgrep", {}).get("results", []) or [], start=1):
        extra = result.get("extra") or {}
        metadata = extra.get("metadata") or {}
        severity = _normalize_severity(extra.get("severity"))
        start = result.get("start") or {}
        location = _format_location(result.get("path"), start.get("line"))
        rule_id = result.get("check_id")
        message = extra.get("message") or "Potential issue reported by Semgrep."
        references = _as_list(metadata.get("references"))
        references.extend(_as_list(metadata.get("cwe")))
        references.extend(_as_list(metadata.get("owasp")))
        evidence = [f"Rule: {rule_id}"] if rule_id else []
        if location:
            evidence.append(f"Location: {location}")
        findings.append({
            "id": f"semgrep-{idx}",
            "source": "semgrep",
            "severity": severity,
            "title": message,
            "description": str(metadata.get("description") or message),
            "location": location,
            "rule_id": rule_id,
            "snippet": _clean_snippet(extra.get("lines")),
            "remediation": str(
                metadata.get("fix")
                or metadata.get("remediation")
                or "Review the affected code path and apply the Semgrep recommendation before merging."
            ),
            "references": references,
            "evidence": evidence,
        })
    return findings


def _build_bandit_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, result in enumerate(report.get("bandit", {}).get("results") or [], start=1):
        severity = _normalize_severity(result.get("issue_severity"), default="LOW")
        location = _format_location(result.get("filename"), result.get("line_number"))
        rule_id = result.get("test_id")
        title = str(result.get("test_name") or rule_id or "Bandit finding")
        description = str(result.get("issue_text") or "Potentially unsafe Python pattern reported by Bandit.")
        evidence = []
        if result.get("issue_confidence"):
            evidence.append(f"Confidence: {result['issue_confidence']}")
        if location:
            evidence.append(f"Location: {location}")
        findings.append({
            "id": f"bandit-{idx}",
            "source": "bandit",
            "severity": severity,
            "title": title,
            "description": description,
            "location": location,
            "rule_id": rule_id,
            "snippet": _clean_snippet(result.get("code")),
            "remediation": "Replace the unsafe pattern or API usage and verify the fix with a targeted test.",
            "references": _as_list(result.get("more_info")),
            "evidence": evidence,
        })
    return findings


def _build_http_findings(url: str, report: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    probe = report.get("http_probe") or {}
    if not probe:
        return findings

    if probe.get("error"):
        findings.append({
            "id": "http-probe-error",
            "source": "http_probe",
            "severity": "MEDIUM",
            "title": "HTTP probe failed",
            "description": "The scanner could not complete a basic HTTP request to the target.",
            "location": url,
            "remediation": "Verify the target URL, DNS resolution, TLS settings, and any network controls that may block the request.",
            "references": [],
            "evidence": [str(probe["error"])],
        })
        return findings

    status_code = probe.get("status_code")
    server_error = isinstance(status_code, int) and status_code >= 500
    if isinstance(status_code, int) and status_code >= 500:
        findings.append({
            "id": f"http-status-{status_code}",
            "source": "http_probe",
            "severity": "HIGH",
            "title": f"Server returned HTTP {status_code}",
            "description": "The target returned a server-side error to a basic request. This often exposes unstable or failing application behavior.",
            "location": url,
            "remediation": "Review application and server logs for the failing request, fix the exception path, and ensure the route returns a controlled response.",
            "references": [],
            "evidence": [f"Observed status code: {status_code}"],
        })
    elif isinstance(status_code, int) and status_code >= 400:
        findings.append({
            "id": f"http-status-{status_code}",
            "source": "http_probe",
            "severity": "MEDIUM",
            "title": f"Server returned HTTP {status_code}",
            "description": "The target returned a client-visible error status to a basic request.",
            "location": url,
            "remediation": "Confirm the route is expected to be public and return a consistent response for anonymous requests.",
            "references": [],
            "evidence": [f"Observed status code: {status_code}"],
        })

    headers = {str(k).lower(): str(v) for k, v in (probe.get("headers") or {}).items()}
    if not server_error:
        missing_headers = probe.get("missing_security_headers") or []
        for header_name in missing_headers:
            findings.append({
                "id": f"missing-header-{header_name}",
                "source": "http_probe",
                "severity": "LOW",
                "title": f"Missing {_header_label(header_name)} header",
                "description": f"The response does not include the {_header_label(header_name)} security header.",
                "location": url,
                "remediation": SECURITY_HEADER_REMEDIATIONS.get(
                    header_name,
                    f"Add {_header_label(header_name)} to the HTTP response and verify it is sent on every page.",
                ),
                "references": [],
                "evidence": [f"Header not present in the response: {_header_label(header_name)}"],
            })

        disclosed = [name for name in DISCLOSURE_HEADERS if name in headers]
        if disclosed:
            findings.append({
                "id": "technology-disclosure-headers",
                "source": "http_probe",
                "severity": "LOW",
                "title": "Technology disclosure headers exposed",
                "description": "The server exposes implementation details that make fingerprinting easier for attackers.",
                "location": url,
                "remediation": "Remove framework and version disclosure headers in production responses.",
                "references": [],
                "evidence": [f"{_header_label(name)}: {headers[name]}" for name in disclosed],
                "metadata": {name: DISCLOSURE_HEADERS[name] for name in disclosed},
            })

    parsed = urlparse(url)
    if parsed.scheme.lower() == "http":
        findings.append({
            "id": "plain-http",
            "source": "http_probe",
            "severity": "MEDIUM",
            "title": "Target uses plain HTTP",
            "description": "The target is served over HTTP, so traffic can be intercepted or modified in transit.",
            "location": url,
            "remediation": "Serve the application over HTTPS, redirect HTTP to HTTPS, and add Strict-Transport-Security after validation.",
            "references": [],
            "evidence": [f"Scanned URL scheme: {parsed.scheme.lower()}"],
        })

    return findings


def _build_web_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    findings = report.get("web_scan", {}).get("findings") or []
    return [finding for finding in findings if isinstance(finding, dict)]


def _finding_location_key(finding: dict[str, Any]) -> str:
    location = str(finding.get("location") or "")
    if not location:
        return ""

    parsed = urlparse(location)
    query_names = sorted({name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)})
    normalized_query = "&".join(query_names)
    return urlunparse(parsed._replace(query=normalized_query, fragment=""))


def _merge_duplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[tuple[str, str, str, str], dict[str, Any]] = {}

    for finding in findings:
        key = (
            str(finding.get("source") or ""),
            str(finding.get("rule_id") or ""),
            str(finding.get("title") or ""),
            _finding_location_key(finding),
        )
        if key not in merged:
            copy = dict(finding)
            copy["references"] = list(dict.fromkeys(_as_list(finding.get("references"))))
            copy["evidence"] = list(dict.fromkeys(_as_list(finding.get("evidence"))))
            merged[key] = copy
            continue

        current = merged[key]
        current["references"] = list(dict.fromkeys([*current.get("references", []), *_as_list(finding.get("references"))]))
        current["evidence"] = list(dict.fromkeys([*current.get("evidence", []), *_as_list(finding.get("evidence"))]))
        if not current.get("snippet") and finding.get("snippet"):
            current["snippet"] = finding["snippet"]
        if not current.get("description") and finding.get("description"):
            current["description"] = finding["description"]

    return list(merged.values())


def _findings_from_report(url: str, report: dict[str, Any]) -> list[dict[str, Any]]:
    findings = [
        *_build_http_findings(url, report),
        *_build_web_findings(report),
        *_build_semgrep_findings(report),
        *_build_bandit_findings(report),
    ]
    findings = _merge_duplicate_findings(findings)
    findings.sort(key=lambda item: (SEVERITY_ORDER.get(str(item.get("severity")).upper(), 99), str(item.get("title"))))
    return findings


def _summary_from_report(url: str, report: dict[str, Any]) -> dict[str, Any]:
    findings = report.get("findings")
    if not isinstance(findings, list):
        findings = _findings_from_report(url, report)
    sev_count = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for finding in findings:
        sev = _normalize_severity(str(finding.get("severity")), default="INFO")
        sev_count[sev] = sev_count.get(sev, 0) + 1

    total = sum(sev_count.values())
    risk = min(100, sev_count["CRITICAL"] * 25 + sev_count["HIGH"] * 10 + sev_count["MEDIUM"] * 4 + sev_count["LOW"])
    return {
        "total": total,
        "critical": sev_count["CRITICAL"],
        "high": sev_count["HIGH"],
        "medium": sev_count["MEDIUM"],
        "low": sev_count["LOW"],
        "risk_score": risk,
        "headline": "No findings detected" if total == 0 else f"{total} findings ({sev_count['CRITICAL']} critical, {sev_count['HIGH']} high)",
    }


def _scan_path(path: str, depth: str) -> dict[str, Any]:
    report: dict[str, Any] = {"semgrep": {}, "bandit": {}, "timings": {}}

    semgrep_cfg = "p/security-audit" if depth != "full" else "p/default"
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = {
            "semgrep": executor.submit(
                _timed_run,
                ["semgrep", "--config", semgrep_cfg, "--json", "--quiet", "--timeout", "120", path],
                timeout=900,
            )
        }
        if _has_python_files(path):
            futures["bandit"] = executor.submit(
                _timed_run,
                ["bandit", "-r", path, "-f", "json", "-q"],
                timeout=600,
            )
        else:
            report["bandit"] = {"skipped": "No Python files found"}
            report["timings"]["bandit_seconds"] = 0.0

        semgrep_rc, semgrep_out, semgrep_err, semgrep_elapsed = futures["semgrep"].result()
        report["timings"]["semgrep_seconds"] = round(semgrep_elapsed, 2)
        report["semgrep"] = _parse_json_output(semgrep_out, semgrep_err, "semgrep parse failed")
        if semgrep_rc != 0 and semgrep_out:
            report["semgrep"]["exit_code"] = semgrep_rc

        if "bandit" in futures:
            bandit_rc, bandit_out, bandit_err, bandit_elapsed = futures["bandit"].result()
            report["timings"]["bandit_seconds"] = round(bandit_elapsed, 2)
            report["bandit"] = _parse_json_output(bandit_out, bandit_err, "bandit parse failed")
            if bandit_rc != 0 and bandit_out:
                report["bandit"]["exit_code"] = bandit_rc

    return report


def _probe_url(url: str) -> dict[str, Any]:
    """Lightweight HTTP probe for non-repo targets."""
    info: dict[str, Any] = {"url": url}
    try:
        with _make_http_client() as client:
            response = client.get(url)
        info["status_code"] = response.status_code
        info["headers"] = dict(response.headers)
        security_headers = [
            "content-security-policy",
            "strict-transport-security",
            "x-frame-options",
            "x-content-type-options",
            "referrer-policy",
            "permissions-policy",
        ]
        info["missing_security_headers"] = [header for header in security_headers if header not in {key.lower() for key in response.headers.keys()}]
    except Exception as exc:
        info["error"] = str(exc)
    return info


def run_scan(scan_id: str, url: str, depth: str) -> None:
    update_scan(scan_id, {"status": "scanning", "updated_at": _now()})
    workdir = tempfile.mkdtemp(prefix="vulnscan-")
    scan_started = perf_counter()
    try:
        git_url = _is_git_target(url)
        if git_url:
            repo_dir = os.path.join(workdir, "repo")
            clone_started = perf_counter()
            rc, out, err = _run(["git", "clone", "--depth", "1", git_url, repo_dir], timeout=300)
            if rc != 0:
                raise RuntimeError(f"git clone failed: {err.strip() or out.strip()}")
            report = _scan_path(repo_dir, depth)
            report["timings"]["clone_seconds"] = round(perf_counter() - clone_started, 2)
        else:
            probe_started = perf_counter()
            report = {
                "semgrep": {"results": []},
                "bandit": {"results": []},
                "http_probe": _probe_url(url),
                "web_scan": _scan_web_target(url, depth),
                "timings": {"probe_seconds": round(perf_counter() - probe_started, 2)},
            }

        report["findings"] = _findings_from_report(url, report)
        report["timings"]["total_seconds"] = round(perf_counter() - scan_started, 2)

        summary = _summary_from_report(url, report)
        update_scan(scan_id, {
            "status": "completed",
            "error": None,
            "raw_report": report,
            "summary": summary,
            "updated_at": _now(),
        })
    except Exception as exc:
        update_scan(scan_id, {"status": "failed", "error": str(exc)[:1000], "updated_at": _now()})
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
