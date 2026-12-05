#!/usr/bin/env python3
"""
Hooudinii V10
Interactive, single-target, authorized web security assessment.

Runtime: Python 3.9+ (standard library only; Termux-friendly)

Active testing is deliberately bounded and non-destructive:
- GET/HEAD/OPTIONS only by default. POST is used solely for the opt-in
  file-upload validation probe, which uploads tiny inert text files.
- No password guessing, credential stuffing, or session theft
- No data extraction, persistence, destructive actions, or DoS
- No WAF evasion: challenges are analysed and reported, never solved
- Only the confirmed target domain and its subdomains are scanned
- Third-party scripts are inventoried but never fetched or tested
- Out-of-scope redirects are never followed

This is an assessment aid, not a replacement for a professional penetration test.
"""

import argparse
import base64
import difflib
import hashlib
import html
import http.cookies
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime, timezone
from html.parser import HTMLParser
from http.cookiejar import Cookie, CookieJar
from pathlib import Path

TOOL = "Hooudinii"
VERSION = "10.0"
USER_AGENT = "Hooudinii/10.0 (authorized-security-assessment)"
TIMEOUT = 12
MAX_BODY = 1_500_000
MAX_COMPARE_CHARS = 200_000
MAX_LEDGER = 4000

# Marker hosts under the reserved .example TLD: they can never resolve, and the
# scoped redirect handler blocks them anyway, so nothing ever leaves the scope.
MARKER_ORIGIN = "https://buguard-invalid-origin.example"
REDIRECT_MARKER_HOST = "buguard-redirect.example"
CALLBACK_BLOCKED_HOSTS = ("127.0.0.1", "localhost", "0.0.0.0", "::1", "169.254.169.254", "metadata.google.internal")

PROFILES = {
    "quick": dict(
        label="Quick", max_pages=15, max_depth=2, max_params=2, delay=0.5, max_js=6,
        max_sub_probe=8, max_apis=10, max_requests=500, verify_rounds=1,
        note="Fast overview, fewer probes per parameter.",
    ),
    "standard": dict(
        label="Standard", max_pages=40, max_depth=3, max_params=3, delay=1.0, max_js=12,
        max_sub_probe=20, max_apis=25, max_requests=1600, verify_rounds=2,
        note="Balanced coverage with second-round verification of every lead.",
    ),
    "thorough": dict(
        label="Thorough", max_pages=80, max_depth=4, max_params=5, delay=1.0, max_js=25,
        max_sub_probe=40, max_apis=50, max_requests=3500, verify_rounds=2,
        note="Deep crawl, more parameters, more JavaScript, more API endpoints.",
    ),
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 3, "INFO": 1}
CONFIDENCE_WEIGHT = {"HIGH": 1.0, "MEDIUM": 0.6, "LOW": 0.3}
STATUS_LABEL = {
    "confirmed": "Confirmed (reproduced)",
    "probable": "Probable (single observation, checks passed)",
    "lead": "Lead (needs manual validation)",
    "pending-oob": "Pending out-of-band confirmation",
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def utc_now():
    return datetime.now(timezone.utc).isoformat()


def sha256_text(text):
    return hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()


def short(text, limit):
    text = text if isinstance(text, str) else str(text)
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def shell_quote(text):
    return "'" + str(text).replace("'", "'\\''") + "'"


def json_try_loads(text):
    try:
        return json.loads(text)
    except Exception:
        return None


def title_of(body):
    match = re.search(r"<title[^>]*>(.*?)</title>", body or "", re.I | re.S)
    return re.sub(r"\s+", " ", match.group(1)).strip()[:160] if match else ""


def version_tuple(text):
    parts = re.findall(r"\d+", text or "")
    return tuple(int(x) for x in parts[:3]) if parts else ()


def lt_version(found, fixed):
    """True when `found` sorts below `fixed` (both 'x.y.z' strings)."""
    a, b = version_tuple(found), version_tuple(fixed)
    length = max(len(a), len(b))
    return (a + (0,) * length)[:length] < (b + (0,) * length)[:length]


def random_hex(size=8):
    return hashlib.sha256(os.urandom(16)).hexdigest()[:size]


def confidence_score(base, reproduced=1, noisy=False, cached=False, specific=False):
    """base 0-100; extra reproduced rounds push up, noise/cache push down."""
    score = base + 15 * max(0, int(reproduced) - 1) - 30 * bool(noisy) - 20 * bool(cached) + 10 * bool(specific)
    return max(5, min(95, int(score)))


def curl_command(method, url, extra_headers=None, data=None):
    parts = ["curl", "-sS", "-i"]
    if method and method != "GET":
        parts += ["-X", method]
    for key, value in (extra_headers or {}).items():
        parts += ["-H", shell_quote("%s: %s" % (key, value))]
    if data is not None:
        parts += ["--data-binary", shell_quote(data if isinstance(data, str) else data.decode("utf-8", "replace"))]
    parts.append(shell_quote(url))
    return " ".join(parts)


# ---------------------------------------------------------------------------
# Console output (Termux-friendly, optional colour)
# ---------------------------------------------------------------------------

def supports_color():
    try:
        return sys.stdout.isatty() and os.environ.get("TERM") not in (None, "") \
            and os.environ.get("NO_COLOR") is None and os.environ.get("TERM") != "dumb"
    except Exception:
        return False


class Console:
    COLORS = {"CRITICAL": "35;1", "HIGH": "31;1", "MEDIUM": "33", "LOW": "36", "INFO": "36", "OK": "32", "WARN": "33", "ERR": "31", "DIM": "2", "BOLD": "1"}

    def __init__(self, color=True, quiet=False):
        self.color = color and supports_color()
        self.quiet = quiet
        self.last_phase = None

    def paint(self, text, name):
        if not self.color:
            return text
        return "\033[%sm%s\033[0m" % (self.COLORS.get(name, "0"), text)

    def line(self, text="", end="\n"):
        if not self.quiet:
            sys.stdout.write(text + end)
            sys.stdout.flush()

    def phase(self, index, total, name, text=""):
        self.last_phase = name
        if self.quiet:
            return
        tag = "[%s/%s] %-11s" % (str(index).rjust(2), str(total).rjust(2), name)
        sys.stdout.write("\n" + self.paint(tag, "BOLD") + (" " + text if text else "") + "\n")
        sys.stdout.flush()

    def info(self, text):
        self.line("  " + text)

    def dim(self, text):
        self.line(self.paint("  " + text, "DIM"))

    def ok(self, text):
        self.line(self.paint("  [+] " + text, "OK"))

    def warn(self, text):
        self.line(self.paint("  [!] " + text, "WARN"))

    def error(self, text):
        self.line(self.paint("  [x] " + text, "ERR"))

    def finding(self, severity, text):
        if self.quiet:
            return
        sys.stdout.write(self.paint("  [%s] " % severity.ljust(8), severity) + text + "\n")
        sys.stdout.flush()

    def banner(self):
        width = 60
        self.line("=" * width)
        self.line(self.paint(("%s V%s" % (TOOL, VERSION)).center(width), "BOLD"))
        self.line("Authorized Single-Target Web Security Assessment".center(width))
        self.line("=" * width)


# ---------------------------------------------------------------------------
# Target and scope
# ---------------------------------------------------------------------------

def normalize_target(value):
    """Accepts example.com, https://example.com/app, localhost:8080, 10.0.0.5:3000.

    Returns (root, port). Raises ValueError with a user-facing message.
    """
    value = (value or "").strip()
    if not value:
        raise ValueError("Please enter a domain name.")
    if "://" in value:
        parsed = urllib.parse.urlsplit(value)
        host = parsed.hostname or ""
        port = parsed.port
        root = host.lower().rstrip(".")
    else:
        authority = value.split("/")[0].split("?")[0]
        authority = authority.split("@")[-1]
        if authority.startswith("["):  # IPv6 literal: not supported
            raise ValueError("IPv6 literals are not supported; enter a hostname.")
        root, port = authority.lower().rstrip("."), None
        if root.count(":") == 1 and root.rsplit(":", 1)[1].isdigit():
            root, port = root.rsplit(":", 1)
            port = int(port)
    if not root or len(root) > 253:
        raise ValueError("Please enter a valid domain name.")
    if not re.fullmatch(r"[a-z0-9.-]+", root):
        raise ValueError("Target contains unsupported characters.")
    if root.startswith(".") or ".." in root or root.startswith("-") or root.endswith("-"):
        raise ValueError("Invalid target format.")
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Port must be between 1 and 65535.")
    return root, port


def host_in_scope(host, root):
    if not host:
        return False
    host = host.lower().rstrip(".")
    return host == root or host.endswith("." + root)


def url_in_scope(url, root, port=None):
    try:
        parsed = urllib.parse.urlsplit(url)
    except Exception:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    if parsed.username or parsed.password:
        return False
    if not host_in_scope(parsed.hostname, root):
        return False
    try:
        url_port = parsed.port
    except ValueError:
        return False
    allowed = {None, 80, 443}
    if port:
        allowed.add(port)
    return url_port in allowed


def start_urls(root, port):
    if port:
        return ["http://%s:%d/" % (root, port), "https://%s:%d/" % (root, port)]
    return ["https://%s/" % root, "http://%s/" % root]


def redact_url(url):
    """Mask values of sensitive-looking query parameters in anything we log."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except Exception:
        return short(url, 300)
    sensitive = re.compile(r"(?i)(token|key|sig|secret|passw|sess|auth|code|jwt|csrf|credential)")
    pairs = []
    for key, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        if sensitive.search(key) or len(value) > 48:
            value = "***"
        pairs.append((key, value))
    query = urllib.parse.urlencode(pairs)
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, parsed.fragment))


# ---------------------------------------------------------------------------
# Text normalisation and similarity (used by the false-positive filters)
# ---------------------------------------------------------------------------

VOLATILE_PATTERNS = [
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "§UUID§"),
    (re.compile(r"\b[0-9a-fA-F]{24,}\b"), "§HEX§"),
    (re.compile(r"\b1[0-9]{12}\b"), "§TS13§"),
    (re.compile(r"\b1[6-9][0-9]{8}\b"), "§TS10§"),
    (re.compile(r"\b20\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"), "§DATE§"),
    (re.compile(r"""\bname=["'][^"']*(?:csrf|token|nonce|viewstate)[^"']*["']\s+value=["'][^"']*["']""", re.I), "§FIELD§"),
    (re.compile(r"""\bvalue=["'][^"']*["']\s+name=["'][^"']*(?:csrf|token|nonce|viewstate)[^"']*["']""", re.I), "§FIELD§"),
    (re.compile(r"""((?:csrf|token|nonce|signature|digest|_hash|hash)["']?\s*[:=]\s*["'])[^"'\s]{6,}(["'])""", re.I), r"\1§TOK§\2"),
    (re.compile(r"""(\bdata-[a-z-]*(?:nonce|token)=["'])[^"']*(["'])""", re.I), r"\1§TOK§\2"),
]


def payload_variants(term):
    variants = set()
    for candidate in (term, html.escape(term, quote=True), html.escape(term, quote=False),
                      urllib.parse.quote(term, safe=""), urllib.parse.quote_plus(term),
                      urllib.parse.unquote(term), html.unescape(term)):
        if candidate:
            variants.add(candidate)
    return variants


def normalize_body(text, strip_terms=()):
    """Collapse volatile markup and remove every copy of the probe payload.

    Removing the payload itself is what stops a page that merely echoes the
    query string from looking like a boolean differential.
    """
    text = text or ""
    for term in strip_terms:
        if not term:
            continue
        for variant in payload_variants(term):
            if variant and variant in text:
                text = text.replace(variant, "§PAYLOAD§")
    for pattern, replacement in VOLATILE_PATTERNS:
        text = pattern.sub(replacement, text)
    return re.sub(r"\s+", " ", text).strip()


def _shingles(text, size=4):
    tokens = re.findall(r"[A-Za-z0-9_]+|[^A-Za-z0-9_\s]", text[:MAX_COMPARE_CHARS])
    return {tuple(tokens[index:index + size]) for index in range(0, max(1, len(tokens) - size + 1))}


def text_similarity(left, right):
    """0..1 similarity: length ratio plus token-shingle Jaccard. 1.0 == identical."""
    left, right = left or "", right or ""
    if left == right:
        return 1.0
    if not left or not right:
        return 0.0
    len_ratio = min(len(left), len(right)) / max(len(left), len(right))
    a, b = _shingles(left), _shingles(right)
    jaccard = len(a & b) / max(1, len(a | b))
    return round(0.4 * len_ratio + 0.6 * jaccard, 4)


def page_family(left, right):
    """True when two normalized bodies are essentially the same page (>= 0.92)."""
    return text_similarity(left, right) >= 0.92


# ---------------------------------------------------------------------------
# DNS-over-HTTPS lookups (works on Termux even when raw UDP/53 is blocked)
# ---------------------------------------------------------------------------

DOH_ENDPOINTS = [
    ("dns.google", "https://dns.google/resolve?name=%s&type=%s", {}),
    ("cloudflare-dns.com", "https://cloudflare-dns.com/dns-query?name=%s&type=%s", {"Accept": "application/dns-json"}),
]


def doh_query(name, qtype, timeout=8):
    """Returns {"status": int|None, "answers": [...], "resolver": str, "error": str|None}."""
    result = {"status": None, "answers": [], "resolver": None, "error": None}
    for resolver, template, headers in DOH_ENDPOINTS:
        url = template % (urllib.parse.quote(name, safe=""), qtype)
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **headers})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = json.loads(response.read(200_000).decode("utf-8", "replace"))
            result["status"] = data.get("Status")
            result["answers"] = [item.get("data", "") for item in data.get("Answer", []) if item.get("data")]
            result["resolver"] = resolver
            result["error"] = None
            return result
        except Exception as exc:
            result["error"] = "%s: %s" % (resolver, exc)
    return result


def resolve_host(host):
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception as exc:
        return [], str(exc)
    addresses = sorted({info[4][0] for info in infos})
    return addresses, None


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

class Config:
    def __init__(self):
        self.target = ""
        self.port = None
        self.profile = "standard"
        self.delay = 1.0
        self.max_pages = 40
        self.max_depth = 3
        self.max_params = 3
        self.max_js = 12
        self.max_sub_probe = 20
        self.max_apis = 25
        self.max_requests = 1600
        self.verify_rounds = 2
        self.session_base = None      # https://app.example.com/ when authenticated testing is on
        self.cookie_a = None          # never written to reports
        self.cookie_b = None
        self.callback_url = None      # user-controlled out-of-band listener for SSRF markers
        self.time_based = False       # opt-in: SLEEP-type confirmation payloads
        self.upload_test = False      # opt-in: inert file-upload validation probes
        self.ipv4 = False
        self.report_dir = Path(__file__).resolve().parent / "reports" if "__file__" in globals() else Path("reports")
        self.color = True
        self.quiet = False
        self.include_subdomains = True

    def apply_profile(self, name):
        profile = PROFILES.get(name, PROFILES["standard"])
        self.profile = name if name in PROFILES else "standard"
        for key in ("max_pages", "max_depth", "max_params", "delay", "max_js",
                    "max_sub_probe", "max_apis", "max_requests", "verify_rounds"):
            setattr(self, key, profile[key])

    @property
    def root(self):
        return self.target

    def in_scope(self, url):
        return url_in_scope(url, self.target, self.port)

    def summary(self):
        lines = [
            "Target        : %s%s" % (self.target, ":%d" % self.port if self.port else ""),
            "Scope         : %s and its subdomains (in-scope redirects only)" % self.target,
            "Profile       : %s (max %d pages, %d params/URL, %.1fs delay, max %d requests)" % (
                PROFILES[self.profile]["label"], self.max_pages, self.max_params, self.delay, self.max_requests),
            "Requests      : GET/HEAD/OPTIONS only" + (" + inert multipart upload probe" if self.upload_test else ""),
            "Authenticated : " + ("yes, account A%s" % (" + account B" if self.cookie_b else "") if self.cookie_a else "no (anonymous scan only)"),
            "SSRF callback : " + ("%s" % self.callback_url if self.callback_url else "not provided (markers not injected)"),
            "Time-based    : " + ("enabled (opt-in)" if self.time_based else "disabled"),
            "Upload probe  : " + ("enabled (inert text files only)" if self.upload_test else "disabled"),
        ]
        return lines


# ---------------------------------------------------------------------------
# Rate limiting, request budget and the scoped HTTP client
# ---------------------------------------------------------------------------

SCOPE_REDIRECT_SENTINEL = "BUGUARD_SCOPE_REDIRECT_BLOCKED"
_ORIGINAL_GETADDRINFO = socket.getaddrinfo


def _ipv4_getaddrinfo(host, port, family=0, *args, **kwargs):
    return _ORIGINAL_GETADDRINFO(host, port, socket.AF_INET, *args, **kwargs)


def enable_ipv4_mode():
    socket.getaddrinfo = _ipv4_getaddrinfo


class Throttle:
    def __init__(self, delay):
        self.delay = max(0.0, float(delay))
        self.next_at = 0.0

    def wait(self):
        now = time.time()
        if now < self.next_at:
            time.sleep(self.next_at - now)
            now = time.time()
        self.next_at = now + self.delay


class Budget:
    def __init__(self, maximum, console):
        self.maximum = maximum
        self.used = 0
        self.console = console
        self.exhausted_note = False

    def take(self):
        if self.used >= self.maximum:
            if not self.exhausted_note:
                self.exhausted_note = True
                self.console.warn("Request budget of %d reached; no further requests will be sent." % self.maximum)
            return False
        self.used += 1
        return True


class Response:
    __slots__ = ("method", "request_url", "url", "status", "headers", "header_list", "body", "error",
                 "bytes", "ms", "blocked_redirect", "redirect_target", "hops", "from_cache", "content_type")

    def __init__(self, method="GET", request_url="", error=None):
        self.method = method
        self.request_url = request_url
        self.url = request_url
        self.status = None
        self.headers = {}
        self.header_list = []
        self.body = ""
        self.error = error
        self.bytes = 0
        self.ms = 0
        self.blocked_redirect = False
        self.redirect_target = None
        self.hops = []
        self.from_cache = False
        self.content_type = ""

    @property
    def ok(self):
        return self.error is None and self.status is not None

    def header(self, name, default=""):
        return self.headers.get(name.lower(), default)

    def set_cookie_headers(self):
        return [value for key, value in self.header_list if key.lower() == "set-cookie"]

    def is_html(self):
        return "html" in self.content_type.lower()

    def is_json(self):
        ctype = self.content_type.lower()
        return "json" in ctype or (ctype == "" and (self.body or "").lstrip()[:1] in "{[")


class ScopeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed):
        super().__init__()
        self.allowed = allowed
        self.hops = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urljoin(req.full_url, newurl)
        self.hops.append([code, target])
        if not self.allowed(target):
            raise urllib.error.HTTPError(target, code, SCOPE_REDIRECT_SENTINEL, headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class WebClient:
    """Scoped, rate-limited client. One instance per identity (anonymous, account A, account B)."""

    def __init__(self, cfg, console, throttle, budget, ledger, label="anonymous",
                 cookie_header=None, session_host=None, session_secure=True):
        self.cfg = cfg
        self.console = console
        self.throttle = throttle
        self.budget = budget
        self.ledger = ledger
        self.label = label
        self.session_secure = bool(session_secure)
        self.restrict_host = (session_host or "").lower() or None
        self.static_cookie = None
        self.cookies = CookieJar()
        handlers = []
        if cookie_header:
            # User-supplied session cookies are sent verbatim, restricted to the session
            # host, instead of through the cookie jar: jar domain matching rejects
            # host-only cookies on dot-less hosts (e.g. "localhost" on Termux).
            self.static_cookie = cookie_header
        self.redirect_handler = ScopeRedirectHandler(self._redirect_allowed)
        handlers.append(self.redirect_handler)
        self.opener = urllib.request.build_opener(*handlers)
        self.sent = 0

    def _seed_cookies(self, cookie_header, secure):
        pairs = []
        for part in cookie_header.split(";"):
            if "=" in part:
                name, value = part.split("=", 1)
                name, value = name.strip(), value.strip().strip('"')
                if name:
                    pairs.append((name, value))
        for name, value in pairs:
            self.cookies.set_cookie(Cookie(
                version=0, name=name, value=value, port=None, port_specified=False,
                domain=self.restrict_host or self.cfg.target, domain_specified=False,
                domain_initial_dot=False, path="/", path_specified=True, secure=bool(secure),
                expires=None, discard=True, comment=None, comment_url=None, rest={}, rfc2109=False))
        return bool(pairs)

    def _redirect_allowed(self, url):
        if not self.cfg.in_scope(url):
            return False
        if self.restrict_host:
            try:
                if (urllib.parse.urlsplit(url).hostname or "").lower() != self.restrict_host:
                    return False
            except Exception:
                return False
        return True

    def _record(self, method, url, response, engine):
        self.ledger.append({
            "method": method, "url": redact_url(url), "final_url": redact_url(response.url) if response.url and response.url != url else "",
            "status": response.status, "bytes": response.bytes, "ms": response.ms,
            "session": self.label, "engine": engine, "error": short(response.error, 160) if response.error else "",
        })
        if len(self.ledger) > MAX_LEDGER:
            del self.ledger[: len(self.ledger) - MAX_LEDGER]

    def request(self, method, url, extra_headers=None, engine="recon", data=None, record=True):
        response = Response(method, url)
        if not self.cfg.in_scope(url):
            response.error = "out_of_scope"
            return response
        if self.restrict_host:
            try:
                host = (urllib.parse.urlsplit(url).hostname or "").lower()
            except Exception:
                host = ""
            if host != self.restrict_host:
                response.error = "session_restricted"
                return response
        if not self.budget.take():
            response.error = "budget_exhausted"
            return response
        self.throttle.wait()
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/json,application/javascript,text/javascript,*/*;q=0.8",
            "Connection": "close",
        }
        if self.static_cookie:
            headers["Cookie"] = self.static_cookie
        if extra_headers:
            headers.update(extra_headers)
        body_bytes = None
        content_type = None
        if data is not None:
            body_bytes = data if isinstance(data, bytes) else str(data).encode("utf-8")
            content_type = headers.get("Content-Type") or headers.get("Content-type") or "application/x-www-form-urlencoded"
        request = urllib.request.Request(url, data=body_bytes, headers=headers, method=method.upper())
        if body_bytes is not None and content_type:
            request.add_unredirected_header("Content-Type", content_type)
        self.redirect_handler.hops = []
        self.sent += 1
        started = time.time()
        try:
            with self.opener.open(request, timeout=TIMEOUT) as raw:
                raw_bytes = raw.read(MAX_BODY)
                response.status = raw.status
                response.header_list = [(k, v) for k, v in raw.headers.items()]
                response.headers = {k.lower(): v for k, v in response.header_list}
                response.content_type = response.header("content-type")
                charset = raw.headers.get_content_charset() or "utf-8"
                response.body = self._decode(raw_bytes, charset)
                response.url = raw.geturl()
        except urllib.error.HTTPError as exc:
            try:
                raw_bytes = exc.read(MAX_BODY)
            except Exception:
                raw_bytes = b""
            response.status = exc.code
            response.header_list = [(k, v) for k, v in exc.headers.items()] if exc.headers else []
            response.headers = {k.lower(): v for k, v in response.header_list}
            response.content_type = response.header("content-type")
            response.body = self._decode(raw_bytes, "utf-8")
            response.url = exc.geturl() or url
            if getattr(exc, "msg", "") == SCOPE_REDIRECT_SENTINEL:
                response.blocked_redirect = True
                response.redirect_target = response.header("location") or (self.redirect_handler.hops[-1][1] if self.redirect_handler.hops else "")
                response.url = url
        except Exception as exc:
            response.error = self._network_error(exc)
            response.url = url
        finally:
            response.bytes = len(response.body.encode("utf-8", "replace")) if response.body else 0
            response.ms = int((time.time() - started) * 1000)
            response.hops = [list(hop) for hop in self.redirect_handler.hops]
            cache_status = (response.header("cf-cache-status") + " " + response.header("x-cache")).upper()
            age = response.header("age", "0")
            response.from_cache = "HIT" in cache_status or (age.isdigit() and int(age) > 0)
            if record:
                self._record(method, url, response, engine)
        return response

    @staticmethod
    def _decode(raw_bytes, charset):
        try:
            return raw_bytes.decode(charset, errors="replace") if charset else raw_bytes.decode("utf-8", errors="replace")
        except (LookupError, UnicodeError):
            return raw_bytes.decode("utf-8", errors="replace")

    @staticmethod
    def _network_error(exc):
        reason = getattr(exc, "reason", None) or exc
        text = str(reason) or reason.__class__.__name__
        lowered = text.lower()
        if isinstance(reason, socket.timeout) or "timed out" in lowered or "timeout" in lowered:
            return "timeout: " + short(text, 120)
        if isinstance(reason, socket.gaierror) or "name or service" in lowered or "getaddrinfo" in lowered:
            return "dns: " + short(text, 120)
        return short(reason.__class__.__name__ + ": " + text, 160)

    # Convenience wrappers -------------------------------------------------
    def get(self, url, extra_headers=None, engine="recon"):
        return self.request("GET", url, extra_headers, engine)

    def head(self, url, extra_headers=None, engine="recon"):
        return self.request("HEAD", url, extra_headers, engine)

    def options(self, url, extra_headers=None, engine="api"):
        return self.request("OPTIONS", url, extra_headers, engine)


def make_curl(method, url, extra_headers=None, data=None):
    parts = ["curl", "-sS", "-i", "-X", method]
    for key, value in (extra_headers or {}).items():
        if key.lower() == "cookie":
            parts += ["-H", shell_quote("Cookie: <paste your authorized test-account cookie>")]
        else:
            parts += ["-H", shell_quote("%s: %s" % (key, value))]
    if data is not None:
        parts += ["--data-binary", shell_quote(data if isinstance(data, str) else data.decode("utf-8", "replace"))]
    parts.append(shell_quote(url))
    return " ".join(parts)


def excerpt_around(body, needle, width=70):
    if not body or not needle or needle not in body:
        return ""
    index = body.find(needle)
    start, end = max(0, index - width), min(len(body), index + len(needle) + width)
    return ("…" if start > 0 else "") + body[start:end].replace("\n", " ") + ("…" if end < len(body) else "")


def confidence_level(score):
    return "HIGH" if score >= 75 else "MEDIUM" if score >= 45 else "LOW"


# ---------------------------------------------------------------------------
# Report state: findings with evidence, reproducible test cases and FP checks
# ---------------------------------------------------------------------------

def check(name, result, detail=""):
    return {"name": name, "result": result, "detail": detail}


def finding(kind, category, title, severity, score, url, evidence, recommendation, **extra):
    evidence = [e if isinstance(e, str) else str(e) for e in (evidence if isinstance(evidence, (list, tuple)) else [evidence])]
    checks = extra.get("checks") or []
    failed = [c for c in checks if c.get("result") == "fail"]
    if failed:
        score -= 20 * len(failed)
    status = extra.get("status")
    if not status:
        reproduced = any(c.get("name") == "reproduced" and c.get("result") == "pass" for c in checks)
        status = "confirmed" if (reproduced and score >= 75) else ("probable" if score >= 45 else "lead")
    return {
        "id": None, "kind": kind, "category": category, "title": title, "severity": severity,
        "confidence": confidence_level(score), "confidence_score": max(0, min(100, int(score))),
        "status": status, "url": url, "parameter": extra.get("parameter"),
        "evidence": [short(e, 700) for e in evidence], "checks": checks,
        "test_case": extra.get("test_case") or {}, "recommendation": recommendation,
        "affected": [], "occurrences": 1, "timestamp": utc_now(),
    }


def test_case(steps, curl, expected, control="", note=""):
    return {"steps": steps, "curl": curl, "control": control, "expected": expected, "note": note}


class Report:
    def __init__(self, cfg):
        self.cfg = cfg
        self.started_at = time.time()
        self.interrupted = False
        self.authenticated = False
        self.findings = []
        self.observations = []
        self.limitations = [
            "Unauthenticated checks cover what an anonymous visitor can reach. IDOR, privilege escalation and object-level authorization are only tested when two authorized test-account cookies are supplied.",
            "SSRF is confirmed only through a listener you control: markers are injected, the report lists them, and you confirm which ones arrived. Internal addresses and cloud metadata endpoints are never targeted.",
            "File-upload validation is passive unless the opt-in probe is enabled; the probe uploads inert text files only, never executable code.",
            "SQLi, XSS and redirect checks are bounded probes. Every finding lists the false-positive checks that were run, but manual validation in an authorized browser or staging environment is still required.",
            "Only the target domain and its subdomains are actively accessed. Third-party script references are inventoried, not fetched. Out-of-scope redirects are never followed.",
            "Certificate transparency is passive and does not discover every active subdomain.",
            "No WAF evasion is attempted. Challenge pages are analysed and reported; coverage behind an unsolved challenge is limited.",
        ]
        self.data = {}
        self.pages = []

    def add(self, item):
        key = (item["kind"], item.get("parameter"), urllib.parse.urlsplit(item["url"] or "").netloc,
               urllib.parse.urlsplit(item["url"] or "").path, item["title"])
        for existing in self.findings:
            if self._key(existing) == key:
                if item["url"] not in existing["affected"] and item["url"] != existing["url"]:
                    existing["affected"].append(item["url"])
                existing["occurrences"] += 1
                if item["confidence_score"] > existing["confidence_score"]:
                    existing["confidence_score"] = item["confidence_score"]
                    existing["confidence"] = item["confidence"]
                return existing
        self.findings.append(item)
        return item

    @staticmethod
    def _key(item):
        return (item["kind"], item.get("parameter"), urllib.parse.urlsplit(item["url"] or "").netloc,
                urllib.parse.urlsplit(item["url"] or "").path, item["title"])

    def observe(self, kind, url, detail):
        self.observations.append({"type": kind, "url": url or "", "detail": short(detail, 400)})

    def limit(self, text):
        if text not in self.limitations:
            self.limitations.append(text)

    def note_limitation(self, text):
        self.limit(text)

    def note_error(self, where, detail):
        self.observations.append({"type": "engine-error", "url": "", "detail": "%s: %s" % (where, short(str(detail), 260))})

    def sorted(self):
        return sorted(self.findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), -f["confidence_score"], f["kind"]))

    def counts(self):
        out = {name: 0 for name in SEVERITY_ORDER}
        for item in self.findings:
            out[item["severity"]] = out.get(item["severity"], 0) + 1
        return out

    def risk_score(self):
        total = 0.0
        for item in self.findings:
            total += SEVERITY_WEIGHT.get(item["severity"], 0) * CONFIDENCE_WEIGHT.get(item["confidence"], 0.3)
        return int(round(min(100.0, total)))

    def by_kind(self, kind):
        return [f for f in self.findings if f["kind"] == kind]

# ===========================================================================
# PART 3 - Signature database: DB errors, technologies, WAF providers,
#          JavaScript libraries, takeover fingerprints, secrets
# ===========================================================================

DB_ERROR_SIGNATURES = [
    ("MySQL / MariaDB", [r"You have an error in your SQL syntax", r"check the manual that corresponds to your MySQL",
                         r"MariaDB server version", r"mysql_num_rows\(\) expects", r"mysqli?_query\(\):",
                         r"SQLSTATE\[42000\]"]),
    ("PostgreSQL", [r"ERROR:\s+syntax error at or near", r"PG::SyntaxError", r"pg_query\(\):", r"PostgreSQL query failed",
                    r"org\.postgresql\.util\.PSQLException"]),
    ("Microsoft SQL Server", [r"Unclosed quotation mark after the character string", r"Microsoft OLE DB Provider for SQL Server",
                              r"ODBC SQL Server Driver", r"mssql_query\(\)", r"SQL Server Native Client",
                              r"com\.microsoft\.sqlserver\.jdbc\.SQLServerException"]),
    ("Oracle", [r"ORA-\d{5}:", r"oracle\.jdbc"]),
    ("SQLite", [r"SQLite3::query\(\)", r"unrecognized token:", r"SQLITE_ERROR", r"sqlite_master",
                r"android\.database\.sqlite\.SQLiteException"]),
    ("Generic JDBC", [r"java\.sql\.SQLException", r"java\.sql\.SQLSyntaxErrorException"]),
]

# --- Technologies -----------------------------------------------------------
# Each match adds weight: header=25, cookie=20, url=15, html=15. Cap at 95.
TECH_SIGNATURES = [
    {"name": "WordPress", "category": "CMS", "urls": [r"/wp-content/", r"/wp-includes/"],
     "cookies": [r"^wordpress_[a-z_]+$", r"^wp-settings-"], "headers": [("x-pingback", r".")],
     "html": [r"""<meta name="generator" content="WordPress\s*([\d.]+)?"""], "version_html": r"""<meta name="generator" content="WordPress\s*([\d.]+)"""},
    {"name": "Drupal", "category": "CMS", "urls": [r"/sites/default/files/", r"/core/misc/"],
     "headers": [("x-generator", r"Drupal"), ("x-drupal-cache", r".")],
     "html": [r"""<meta name="Generator" content="Drupal\s*([\d.]+)?"""], "version_html": r"""content="Drupal\s*([\d.]+)"""},
    {"name": "Joomla", "category": "CMS", "urls": [r"/media/jui/", r"/components/com_", r"/modules/mod_"],
     "html": [r"""<meta name="generator" content="Joomla!?\s*([\d.]+)?"""], "version_html": r"""generator" content="Joomla!?\s*([\d.]+)"""},
    {"name": "Shopify", "category": "E-commerce", "urls": [r"cdn\.shopify\.com"], "headers": [("x-shopify-stage", r".")],
     "html": [r"Shopify\.theme"]},
    {"name": "WooCommerce", "category": "E-commerce", "urls": [r"/wp-content/plugins/woocommerce"],
     "html": [r"woocommerce"]},
    {"name": "Next.js", "category": "Framework", "urls": [r"/_next/static/"], "html": [r"__NEXT_DATA__"],
     "headers": [("x-nextjs-cache", r"."), ("x-powered-by", r"Next\.js")]},
    {"name": "Nuxt", "category": "Framework", "urls": [r"/_nuxt/"], "html": [r"__NUXT__|window\.__NUXT__"]},
    {"name": "React", "category": "JS library", "urls": [r"react(-dom)?[.-][\d.]*[\.-]?(production|development)?[\.-]?(\.min)?\.js"],
     "html": [r"data-reactroot"]},
    {"name": "Vue", "category": "JS library", "urls": [r"vue[.-][\d.]*[\.-]?(\.prod)?(\.min)?\.js|vue@[\d.]+"],
     "html": [r"data-v-[0-9a-f]{6,}", r'data-server-rendered="true"']},
    {"name": "AngularJS 1.x", "category": "JS library (end-of-life January 2022)", "urls": [r"angular[.-][\d.]*?(\.min)?\.js"],
     "html": [r"\bng-app\b", r"\bng-controller\b", r"\bng-repeat\b"], "version_url": r"angular[.-]([\d.]+)(\.min)?\.js"},
    {"name": "Angular (2+)", "category": "Framework", "html": [r'ng-version="([\d.]+)"'],
     "version_html": r'ng-version="([\d.]+)"'},
    {"name": "Svelte", "category": "Framework", "html": [r'class="[^"]*\bsvelte-[0-9a-z]{4,}']},
    {"name": "jQuery", "category": "JS library", "urls": [r"jquery[.-]([\d.]+)?(\.min)?\.js"],
     "html": [r"jQuery (?:JavaScript Library )?v?([\d.]+)"], "version_url": r"jquery[.-]([\d.]+)(\.min)?\.js"},
    {"name": "Bootstrap", "category": "CSS/JS library", "urls": [r"bootstrap[.-]([\d.]+)?(\.min)?\.(js|css)"],
     "html": [r"Bootstrap v([\d.]+)"], "version_url": r"bootstrap[.-]([\d.]+)(\.min)?\.(js|css)"},
    {"name": "Lodash", "category": "JS library", "urls": [r"lodash(\.min)?\.js|lodash@([\d.]+)"],
     "version_url": r"lodash@?([\d.]+)"},
    {"name": "Moment.js", "category": "JS library", "urls": [r"moment(-[\d.]+)?(\.min)?\.js|moment@([\d.]+)"],
     "version_url": r"moment[-@]([\d.]+)"},
    {"name": "Laravel", "category": "Framework", "cookies": [r"^laravel_session$", r"^XSRF-TOKEN$"]},
    {"name": "Django", "category": "Framework", "cookies": [r"^csrftoken$", r"^django_language$"],
     "html": [r"name=\"csrfmiddlewaretoken\""]},
    {"name": "Ruby on Rails", "category": "Framework", "cookies": [r"_[a-z0-9_]+_session$"],
     "headers": [("x-runtime", r".")], "html": [r'name="authenticity_token"']},
    {"name": "ASP.NET", "category": "Framework", "cookies": [r"^ASP\.NET_SessionId$", r"^\.ASPXAUTH$"],
     "headers": [("x-aspnet-version", r"([\d.]+)"), ("x-aspnetmvc-version", r"."), ("x-powered-by", r"ASP\.NET")],
     "html": [r"name=\"__VIEWSTATE\""], "version_header": "x-aspnet-version"},
    {"name": "PHP", "category": "Language", "cookies": [r"^PHPSESSID$"], "headers": [("x-powered-by", r"PHP/([\d.]+)")],
     "version_header": "x-powered-by"},
    {"name": "Java / JSP", "category": "Language", "cookies": [r"^JSESSIONID$"], "headers": [("x-powered-by", r"Servlet|JSP")]},
    {"name": "Adobe ColdFusion", "category": "Language", "cookies": [r"^CFID$", r"^CFTOKEN$"]},
    {"name": "Node.js / Express", "category": "Framework", "headers": [("x-powered-by", r"Express")],
     "cookies": [r"^connect\.sid$"]},
    {"name": "nginx", "category": "Web server", "headers": [("server", r"nginx(?:/([\d.]+))?")], "version_header": "server"},
    {"name": "Apache httpd", "category": "Web server", "headers": [("server", r"Apache(?:/([\d.\-]+))?")], "version_header": "server"},
    {"name": "Microsoft IIS", "category": "Web server", "headers": [("server", r"Microsoft-IIS/([\d.]+)")], "version_header": "server"},
    {"name": "LiteSpeed", "category": "Web server", "headers": [("server", r"LiteSpeed")]},
    {"name": "Caddy", "category": "Web server", "headers": [("server", r"Caddy")]},
    {"name": "Apache Tomcat", "category": "Web server", "headers": [("server", r"Coyote|Tomcat")]},
    {"name": "gunicorn", "category": "App server", "headers": [("server", r"gunicorn")]},
    {"name": "Werkzeug (development server)", "category": "App server", "headers": [("server", r"Werkzeug/([\d.]+)")],
     "version_header": "server"},
    {"name": "Vercel", "category": "Edge/hosting", "headers": [("server", r"Vercel"), ("x-vercel-id", r".")]},
    {"name": "Netlify", "category": "Edge/hosting", "headers": [("server", r"Netlify"), ("x-nf-request-id", r".")]},
    {"name": "GitHub Pages", "category": "Edge/hosting", "headers": [("server", r"GitHub\.com")]},
    {"name": "Fly.io", "category": "Edge/hosting", "headers": [("server", r"Fly/")]},
    {"name": "Google Analytics / GTM", "category": "Analytics", "urls": [r"googletagmanager\.com|google-analytics\.com"],
     "html": [r"\bgtag\(", r"ga\('create"]},
    {"name": "Meta Pixel", "category": "Analytics", "urls": [r"connect\.facebook\.net"], "html": [r"\bfbq\("]},
    {"name": "Sentry", "category": "Monitoring", "urls": [r"browser\.sentry-cdn\.com|sentry[-.]cdn?\.(io|com)"]},
    {"name": "Hotjar", "category": "Analytics", "urls": [r"static\.hotjar\.com"]},
    {"name": "Microsoft Clarity", "category": "Analytics", "urls": [r"clarity\.ms"]},
    {"name": "Google reCAPTCHA", "category": "Anti-bot", "urls": [r"google\.com/recaptcha"], "html": [r"g-recaptcha"]},
    {"name": "hCaptcha", "category": "Anti-bot", "urls": [r"hcaptcha\.com/1/api\.js"]},
    {"name": "Cloudflare Turnstile", "category": "Anti-bot", "urls": [r"challenges\.cloudflare\.com/turnstile"]},
    {"name": "Stripe", "category": "Payments", "urls": [r"js\.stripe\.com"]},
    {"name": "GraphQL", "category": "API", "urls": [r"/graphql"], "html": [r"graphiql"]},
]

# --- WAF / edge providers ---------------------------------------------------
WAF_SIGNATURES = [
    {"name": "Cloudflare", "headers": [("server", r"cloudflare"), ("cf-ray", r"."), ("cf-mitigated", r".")],
     "cookies": [r"^__cf_bm$", r"^cf_clearance$", r"^_cfuvid$"],
     "body": [r"Attention Required!.*Cloudflare", r"/cdn-cgi/challenge-platform/", r"__cf_chl_", r"Just a moment\.\.\."]},
    {"name": "Akamai", "headers": [("server", r"AkamaiGHost"), ("x-akamai-transformed", r".")],
     "cookies": [r"^_abck", r"^ak_bmsc", r"^bm_sv", r"^AKA_A2"], "body": [r"errors\.edgesuite\.net", r"support\.akamai\.com"]},
    {"name": "Imperva / Incapsula", "headers": [("x-iinfo", r"."), ("x-cdn", r"Imperva")],
     "cookies": [r"^visid_incap_", r"^incap_ses_", r"^nlbi_"],
     "body": [r"Incapsula incident ID", r"Request unsuccessful\. Incapsula"]},
    {"name": "AWS WAF", "headers": [("x-amzn-waf-action", r".")], "cookies": [r"^aws-waf-token$"],
     "body": [r"awselb", r"Request blocked"]},
    {"name": "AWS CloudFront", "headers": [("x-amz-cf-id", r"."), ("x-amz-cf-pop", r".")],
     "body": [r"Generated by cloudfront"]},
    {"name": "AWS ELB", "headers": [("server", r"awselb"), ("x-amzn-trace-id", r"Root=")]},
    {"name": "Azure Front Door / WAF", "headers": [("x-azure-ref", r".")],
     "cookies": [r"^ARRAffinity", r"^ApplicationGatewayAffinity"]},
    {"name": "Fastly", "headers": [("x-served-by", r"cache-"), ("x-fastly-request-id", r".")],
     "body": [r"Fastly error"]},
    {"name": "Google Cloud (Frontend/Armor)", "headers": [("server", r"Google Frontend"), ("via", r"1\.1 google"),
                                                          ("x-cloud-trace-context", r".")]},
    {"name": "F5 BIG-IP (ASM/Advanced WAF)", "headers": [("x-cnection", r".")],
     "cookies": [r"^BIGipServer", r"^TS01", r"^TS%02"],
     "body": [r"The requested URL was rejected", r"Request Rejected"]},
    {"name": "Sucuri CloudProxy", "headers": [("server", r"Sucuri/Cloudproxy"), ("x-sucuri-id", r".")],
     "cookies": [r"sucuri_cloudproxy_js"], "body": [r"Sucuri Website Firewall", r"Access Denied - Sucuri"]},
    {"name": "ModSecurity", "headers": [("server", r"Mod_Security|NOYB")],
     "body": [r"Mod_Security", r"This error was generated by Mod_Security"]},
    {"name": "Wordfence (WordPress)", "cookies": [r"^wordfence_verifiedComputer$", r"^wfvt_"],
     "body": [r"Your access to this site has been limited", r"Block added by Wordfence"]},
    {"name": "Citrix NetScaler", "cookies": [r"^NSC_"]},
    {"name": "DataDome", "cookies": [r"^datadome$"], "headers": [("x-dd-b", r".")]},
    {"name": "Varnish", "headers": [("x-varnish", r"."), ("via", r"varnish")]},
]

# --- Challenge / block markers ----------------------------------------------
CHALLENGE_MARKERS = [
    {"type": "Cloudflare JS/managed challenge", "mitigates": True, "patterns": [r"Just a moment\.\.\.", r"/cdn-cgi/challenge-platform/"]},
    {"type": "Cloudflare Turnstile CAPTCHA", "mitigates": True, "patterns": [r"cf-turnstile", r"Verifying you are human"]},
    {"type": "Cloudflare block page", "mitigates": True, "patterns": [r"Attention Required!", r"Error 10(00|01|10|15|20)"]},
    {"type": "Cloudflare legacy JS challenge", "mitigates": True, "patterns": [r"Checking your browser before accessing", r"One more step"]},
    {"type": "AWS WAF CAPTCHA", "mitigates": True, "patterns": [r"awswaf", r"captcha\.js"]},
    {"type": "Imperva / Incapsula block", "mitigates": True, "patterns": [r"Incapsula incident ID"]},
    {"type": "F5 BIG-IP block page", "mitigates": True, "patterns": [r"The requested URL was rejected"]},
    {"type": "Sucuri block page", "mitigates": True, "patterns": [r"Access Denied - Sucuri"]},
    {"type": "Wordfence lockout", "mitigates": True, "patterns": [r"Your access to this site has been limited"]},
    {"type": "DataDome CAPTCHA", "mitigates": True, "patterns": [r"captcha-delivery\.com", r"DataDome"]},
    {"type": "Akamai Bot Manager challenge", "mitigates": True, "patterns": [r"_abck", r"bm-verify"]},
    {"type": "Generic block / forbidden page", "mitigates": True,
     "patterns": [r"\baccess denied\b", r"\brequest blocked\b", r"\bforbidden\b", r"\bbanned\b", r"\bfirewall\b", r"\brejected\b"]},
]

CLOUDFLARE_ERROR_CODES = {
    "1000": "DNS resolution error", "1001": "DNS resolution error", "1006": "Access denied (IP banned)",
    "1010": "Browser signature banned (Browser Integrity Check)", "1012": "Virus detected",
    "1015": "Rate limited by the owner", "1020": "Access denied by a firewall rule",
}

# --- Common sensitive paths (each checked against a soft-404 control) --------
COMMON_PROBE_PATHS = [
    ("/.well-known/security.txt", "security.txt"),
    ("/robots.txt", "robots.txt"),
    ("/sitemap.xml", "sitemap.xml"),
    ("/.git/HEAD", "git-head"),
    ("/.env", "env-file"),
    ("/.svn/wc.db", "svn-db"),
    ("/.DS_Store", "ds-store"),
    ("/backup.zip", "backup-archive"),
    ("/phpinfo.php", "phpinfo"),
    ("/.htaccess", "htaccess"),
    ("/composer.json", "composer"),
    ("/package.json", "npm-package"),
    ("/web.config", "webconfig"),
    ("/.aws/credentials", "aws-credentials"),
    ("/server-status", "apache-server-status"),
    ("/actuator", "spring-actuator"),
]

# --- Subdomain takeover fingerprints (OWASP Subdomain Takeover Prevention Cheat Sheet)
TAKEOVER_FINGERPRINTS = [
    {"service": "AWS S3", "cname": r"\.s3[.-](amazonaws\.com|website-[a-z-]+\.amazonaws\.com)|\.s3\.",
     "body": [r"NoSuchBucket", r"The specified bucket does not exist"], "risk": "high"},
    {"service": "GitHub Pages", "cname": r"\.github\.io",
     "body": [r"There isn't a GitHub Pages site here\."], "risk": "high"},
    {"service": "Heroku", "cname": r"\.herokuapp\.com", "body": [r"No such app"], "risk": "high"},
    {"service": "Microsoft Azure App Service", "cname": r"\.azurewebsites\.net",
     "body": [r"404 Web Site not found"], "risk": "high"},
    {"service": "Shopify", "cname": r"\.myshopify\.com",
     "body": [r"Sorry, this shop is currently unavailable\."], "risk": "high"},
    {"service": "Netlify", "cname": r"\.netlify\.(app|com|global)", "body": [r"Not Found - Request ID:"], "risk": "high"},
    {"service": "Fastly", "cname": r"\.fastly\.net", "body": [r"Fastly error: unknown domain"], "risk": "conditional"},
    {"service": "Zendesk", "cname": r"\.zendesk\.com", "body": [r"Help Center Closed"], "risk": "high"},
]

# --- Secrets in first-party JavaScript (standard token formats) --------------
SECRET_PATTERNS = [
    {"name": "AWS access key ID", "severity": "HIGH", "regex": r"\b(A[KS]IA|ASIA)[0-9A-Z]{16}\b"},
    {"name": "Google API key", "severity": "HIGH", "regex": r"\bAIza[0-9A-Za-z_\-]{35}\b"},
    {"name": "Stripe live secret key", "severity": "CRITICAL", "regex": r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b"},
    {"name": "Stripe publishable key (public by design)", "severity": "INFO", "regex": r"\bpk_live_[0-9a-zA-Z]{20,}\b"},
    {"name": "Slack token", "severity": "HIGH", "regex": r"\bxox[baprs]-[0-9a-zA-Z\-]{10,}\b"},
    {"name": "GitHub token", "severity": "HIGH", "regex": r"\b(ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{22,})\b"},
    {"name": "SendGrid API key", "severity": "HIGH", "regex": r"\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}\b"},
    {"name": "Twilio API key", "severity": "MEDIUM", "regex": r"\bSK[0-9a-fA-F]{32}\b"},
    {"name": "Private key block", "severity": "CRITICAL", "regex": r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY( BLOCK)?-----"},
    {"name": "JSON Web Token", "severity": "LOW", "regex": r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"},
    {"name": "Hard-coded credential assignment", "severity": "LOW",
     "regex": r"""(?i)\b(api[_-]?key|apikey|secret|passw(?:or)?d|auth[_-]?token|access[_-]?token)["']?\s*[:=]\s*["'][A-Za-z0-9_\-./+=]{12,}["']"""},
]

# --- Sensitive JSON keys in API responses ------------------------------------
SENSITIVE_JSON_KEYS = {
    1: [r"password", r"passwd", r"password_hash", r"passwordhash", r"hashed_password", r"secret", r"api_key",
        r"apikey", r"access_token", r"refresh_token", r"private_key", r"privatekey", r"session_token",
        r"auth_token", r"authorization", r"secret_key", r"client_secret", r"token", r"cvv", r"ssn",
        r"credit_card", r"card_number", r"cardnumber"],
    2: [r"email", r"phone", r"date_of_birth", r"dob", r"national_id", r"address", r"iban", r"api_secret",
        r"otp_secret", r"recovery_code", r"two_factor"],
    3: [r"first_name", r"last_name", r"username", r"user_name", r"mobile", r"gender", r"salary", r"ip_address"],
}

# --- DOM XSS sources and sinks (first-party JS heuristics) -------------------
DOM_SINKS = [
    (r"\.innerHTML\s*=", "innerHTML assignment"), (r"\.outerHTML\s*=", "outerHTML assignment"),
    (r"document\.write\s*\(", "document.write"), (r"document\.writeln\s*\(", "document.writeln"),
    (r"\beval\s*\(", "eval()"), (r"new\s+Function\s*\(", "new Function()"),
    (r"setTimeout\s*\(\s*['\"`]", "setTimeout with string"), (r"setInterval\s*\(\s*['\"`]", "setInterval with string"),
    (r"insertAdjacentHTML\s*\(", "insertAdjacentHTML"), (r"\$\.parseHTML\s*\(", "jQuery.parseHTML"),
    (r"\.html\s*\(\s*[^)]", "jQuery .html()"), (r"document\.location(\.href)?\s*=", "location assignment"),
    (r"\.src\s*=\s*[^=]", "element.src assignment"), (r"location\.(href|replace|assign)\s*[=(]", "location navigation"),
]
DOM_SOURCES = [
    r"location\.hash", r"location\.search", r"location\.href", r"document\.URL", r"document\.documentURI",
    r"document\.referrer", r"window\.name", r"URLSearchParams", r"event\.data", r"\bpostMessage\b",
    r"localStorage", r"sessionStorage", r"history\.state", r"window\.location",
]

# --- Parameters that commonly carry URLs (SSRF / open-redirect candidates) ---
URL_PARAM_HINTS = [
    "url", "uri", "u", "link", "dest", "destination", "redirect", "redirect_uri", "redirect_url", "return",
    "return_url", "return_to", "returnto", "next", "target", "tgt", "src", "source", "rurl", "continue",
    "callback", "callback_url", "callbackurl", "webhook", "webhook_url", "feed", "host", "domain", "path",
    "file", "document", "fetch", "load", "proxy", "reference", "site", "image", "img", "media", "download",
    "go", "goto", "out", "view", "open",
]

# --- JavaScript libraries with verified vulnerable version thresholds --------
JS_LIBRARIES = {
    "jQuery": [
        {"below": "3.5.0", "cves": ["CVE-2020-11022", "CVE-2020-11023"],
         "summary": "XSS via untrusted HTML passed to jQuery DOM-manipulation methods, even after sanitizing (patched in 3.5.0)."},
        {"below": "3.0.0", "cves": ["CVE-2015-9251"],
         "summary": "XSS when a cross-domain Ajax request returns text/javascript and is executed (patched in 3.0.0)."},
    ],
    "Bootstrap": [
        {"below": "3.4.1", "cves": ["CVE-2019-8331"],
         "summary": "XSS in tooltip/popover data-template attribute (3.x before 3.4.1 and 4.3.x before 4.3.1)."},
    ],
    "Lodash": [
        {"below": "4.17.21", "cves": ["CVE-2021-23337"], "summary": "Command injection via the template function."},
        {"below": "4.17.19", "cves": ["CVE-2020-8203"], "summary": "Prototype pollution in zipObjectDeep and related functions."},
        {"below": "4.17.11", "cves": ["CVE-2018-16487"], "summary": "Prototype pollution via merge, mergeWith and defaultsDeep."},
    ],
    "Moment.js": [
        {"below": "2.29.4", "cves": ["CVE-2022-31129"], "summary": "Path traversal and ReDoS in date parsing (patched in 2.29.4)."},
    ],
}

EOL_LIBRARIES = {
    "AngularJS 1.x": "AngularJS support ended in January 2022 (all 1.x versions).",
    "Vue": "Vue 2 reached end of life on 31 December 2023 (2.7.16 is the final release).",
}

# --- Canonical, non-obfuscated payloads for the authorized WAF battery -------
WAF_TEST_PAYLOADS = [
    ("sqli-boolean", "1 AND 1=1"),
    ("sqli-quote", "' OR '1'='1"),
    ("sqli-union", "1 UNION SELECT NULL--"),
    ("xss-script", "<script>alert(1)</script>"),
    ("xss-event", "<img src=x onerror=alert(1)>"),
    ("path-traversal", "../../../etc/passwd"),
    ("command-injection", "; cat /etc/passwd"),
]

WAF_BLOCK_STATUSES = {403, 406, 418, 429, 503}

DB_COMPILE = [(dbms, re.compile(pattern, re.I)) for dbms, patterns in DB_ERROR_SIGNATURES for pattern in patterns]

SENSITIVE_KEY_RES = {
    tier: [re.compile(r"(?i)(^|\b|_)" + key + r"($|\b|_)$") for key in keys]
    for tier, keys in SENSITIVE_JSON_KEYS.items()
}

URL_PARAM_HINTS_SET = set(URL_PARAM_HINTS)

# ===========================================================================
# PART 4 - Reconnaissance: DNS/TLS, subdomain intelligence, crawler,
#          JavaScript analysis, API mapping, technology fingerprinting
# ===========================================================================

NS_PROVIDER_HINTS = [
    ("Cloudflare DNS", r"cloudflare"), ("AWS Route 53", r"awsdns"), ("Google Cloud DNS", r"ns-cloud|googledomains|googledns"),
    ("Azure DNS", r"azure|msn\.net"), ("GoDaddy", r"domaincontrol"), ("Namecheap", r"registrar-servers"),
    ("DigitalOcean", r"digitalocean"), ("NS1", r"nsone"), ("Dyn/Oracle", r"dynect"), ("DNSPod/Tencent", r"dnspod"),
    ("Alibaba Cloud", r"alidns|hichina"), ("Gcore", r"gcorelabs|gcore"), ("Vercel DNS", r"vercel-dns"),
]


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = set()
        self.scripts = set()
        self.forms = []
        self.metas = []
        self.inline_scripts = []
        self.iframes = set()
        self.base_href = ""
        self.current_form = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "base" and attrs.get("href"):
            self.base_href = attrs["href"]
        elif tag == "a" and attrs.get("href"):
            self.links.add(attrs["href"])
        elif tag == "iframe" and attrs.get("src"):
            self.iframes.add(attrs["src"])
        elif tag == "script" and attrs.get("src"):
            self.scripts.add(attrs["src"])
        elif tag == "script":
            self.current_script = []
        elif tag == "form":
            self.current_form = {
                "action": attrs.get("action", ""), "method": attrs.get("method", "GET").upper(),
                "enctype": attrs.get("enctype", ""), "fields": [], "user_fields": [], "hidden_fields": [],
                "input_types": [], "has_file": False, "has_password": False,
            }
        elif tag == "meta":
            self.metas.append((attrs.get("name") or attrs.get("property") or attrs.get("http-equiv") or "",
                               attrs.get("content") or ""))
        if self.current_form is not None:
            if tag == "input":
                name = attrs.get("name")
                kind = (attrs.get("type") or "text").lower()
                self.current_form["input_types"].append(kind)
                if kind == "file":
                    self.current_form["has_file"] = True
                    self.current_form.setdefault("file_accept", attrs.get("accept", ""))
                if kind == "password":
                    self.current_form["has_password"] = True
                if name:
                    self.current_form["fields"].append(name)
                if kind == "hidden":
                    self.current_form["hidden_fields"].append(name)
                    if name not in self.current_form.setdefault("hidden_values", {}):
                        self.current_form["hidden_values"][name] = attrs.get("value", "")
                    elif kind not in ("submit", "button", "reset", "image"):
                        self.current_form["user_fields"].append(name)
            elif tag in ("textarea", "select") and attrs.get("name"):
                self.current_form["fields"].append(attrs["name"])
                self.current_form["user_fields"].append(attrs["name"])

    def handle_data(self, data):
        if getattr(self, "current_script", None) is not None and not self.current_form:
            if len(self.inline_scripts) < 12:
                self.inline_scripts.append(data[:120_000])

    def handle_endtag(self, tag):
        if tag == "script" and getattr(self, "current_script", None) is not None:
            self.current_script = None
        if tag == "form" and self.current_form is not None:
            self.forms.append(self.current_form)
            self.current_form = None


def parse_page(body, page_url, cfg):
    parser = PageParser()
    try:
        parser.feed(body)
    except Exception:
        pass
    base = urllib.parse.urljoin(page_url, parser.base_href) if parser.base_href else page_url
    links, scripts, iframes = set(), set(), set()
    for raw in parser.links:
        absolute = urllib.parse.urldefrag(urllib.parse.urljoin(base, raw))[0]
        if cfg.in_scope(absolute):
            links.add(absolute)
    for raw in parser.scripts:
        absolute = urllib.parse.urljoin(base, raw)
        parsed = urllib.parse.urlsplit(absolute)
        if parsed.scheme in ("http", "https") and parsed.hostname:
            scripts.add(absolute)
    for raw in parser.iframes:
        absolute = urllib.parse.urljoin(base, raw)
        if cfg.in_scope(absolute):
            iframes.add(absolute)
    forms = []
    for form in parser.forms:
        action = urllib.parse.urljoin(base, form["action"] or page_url)
        if cfg.in_scope(action):
            form["action"] = action
            for key in ("fields", "user_fields", "hidden_fields", "input_types"):
                form[key] = list(dict.fromkeys(form[key]))
            forms.append(form)
    return {"links": links, "scripts": scripts, "forms": forms, "metas": parser.metas,
            "inline": parser.inline_scripts, "iframes": iframes, "title": title_of(body)}


# ---------------------------------------------------------------------------
# DNS, DNS records and TLS
# ---------------------------------------------------------------------------

def dns_tls_assessment(ctx):
    cfg, report, console = ctx.cfg, ctx.report, ctx.console
    console.info("Resolving DNS records (via DNS-over-HTTPS) ...")
    target = cfg.target
    addresses, dns_error = resolve_host(target)
    data = {"target": target, "addresses": addresses, "dns_error": dns_error, "records": {}}
    for label, qtype, name in (("A/AAAA hints", "A", target), ("NS", "NS", target), ("MX", "MX", target),
                               ("TXT (SPF)", "TXT", target), ("TXT (DMARC)", "TXT", "_dmarc." + target)):
        result = doh_query(name, qtype)
        data["records"][label] = {"name": name, "type": qtype, "status": result["status"],
                                  "answers": [str(a)[:300] for a in result["answers"]], "resolver": result["resolver"]}
        if result["error"]:
            data["records"][label]["error"] = result["error"]
    ns_answers = " ".join(data["records"]["NS"]["answers"]).lower()
    for provider, hint in NS_PROVIDER_HINTS:
        if re.search(hint, ns_answers):
            data["dns_provider"] = provider
            break
    spf = data["records"]["TXT (SPF)"]["answers"]
    dmarc = data["records"]["TXT (DMARC)"]["answers"]
    data["spf_present"] = any("v=spf1" in a.lower() for a in spf)
    data["dmarc_present"] = any("v=dmarc1" in a.lower() for a in dmarc)
    if not data["spf_present"]:
        report.add(finding("dns", "email-security", "No SPF record published for " + target, "LOW", 70, "https://" + target + "/",
                           ["No DNS TXT record starting with v=spf1 was found for the domain.",
                            "Without SPF, third parties can send email that claims to be from this domain."],
                           "Publish an SPF record (v=spf1) and move towards DMARC enforcement.", checks=[
                               check("doh_query_answered", "pass" if data["records"]["TXT (SPF)"]["answers"] is not None else "unknown"),
                               check("dmarc_separately_checked", "pass", "DMARC checked as its own finding below")]))
    if not data["dmarc_present"]:
        report.add(finding("dns", "email-security", "No DMARC policy published for " + target, "LOW", 70, "https://" + target + "/",
                           ["No DNS TXT record starting with v=DMARC1 was found at _dmarc.%s." % target,
                            "Without DMARC, receivers cannot act on SPF/DKIM failures."],
                           "Publish a DMARC record (start with p=none and monitor, then tighten)."))
    # TLS
    tls = {}
    port = cfg.port or 443
    if port in (443, 80, None):
        port = 443
    try:
        ctx_ok = ssl.create_default_context()
        with socket.create_connection((target, port), timeout=TIMEOUT) as sock:
            with ctx_ok.wrap_socket(sock, server_hostname=target) as tls_sock:
                cert = tls_sock.getpeercert()
                tls["version"] = tls_sock.version()
                tls["cipher"] = tls_sock.cipher()[0] if tls_sock.cipher() else None
                issuer = dict(x[0] for x in cert.get("issuer", ())) if cert else {}
                tls["issuer"] = issuer.get("organizationName") or issuer.get("commonName")
                tls["subject"] = (dict(x[0] for x in cert.get("subject", ())) if cert else {}).get("commonName")
                not_after = cert.get("notAfter")
                tls["not_after"] = not_after
                if not_after:
                    try:
                        expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days = (expires - datetime.now(timezone.utc)).days
                        tls["days_remaining"] = days
                        if days < 0:
                            report.add(finding("tls", "transport", "TLS certificate has expired", "HIGH", 85, "https://" + target + "/",
                                               ["The certificate expired on %s (%d days ago)." % (not_after, -days)],
                                               "Renew the certificate immediately."))
                        elif days < 14:
                            report.add(finding("tls", "transport", "TLS certificate expires within %d days" % days, "LOW", 75, "https://" + target + "/",
                                               ["The certificate expires on %s." % not_after], "Renew the certificate."))
                    except ValueError:
                        pass
                tls["san"] = sorted({v for kind, v in cert.get("subjectAltName", ()) if kind == "DNS"})[:12] if cert else []
    except Exception as exc:
        tls["error"] = short(str(exc), 200)
    if "version" in tls:
        try:
            legacy = ssl.SSLContext(protocol=ssl.PROTOCOL_TLS_CLIENT)
            legacy.check_hostname = False
            legacy.verify_mode = ssl.CERT_NONE
            legacy.maximum_version = ssl.TLSVersion.TLSv1_1
            legacy.minimum_version = ssl.TLSVersion.SSLv3
            with socket.create_connection((target, port), timeout=TIMEOUT) as sock:
                with legacy.wrap_socket(sock, server_hostname=target) as legacy_sock:
                    tls["legacy_protocol_accepted"] = legacy_sock.version()
            if tls.get("legacy_protocol_accepted"):
                report.add(finding("tls", "transport", "Server accepts legacy TLS (%s)" % tls["legacy_protocol_accepted"], "MEDIUM", 80,
                                   "https://" + target + "/",
                                   ["A handshake using %s succeeded; modern browsers reject these protocol versions." % tls["legacy_protocol_accepted"]],
                                   "Disable TLS 1.0/1.1 and require TLS 1.2+ with modern ciphers."))
        except Exception:
            tls["legacy_protocol_accepted"] = None
    data["tls"] = tls
    ctx.report.data["dns_tls"] = data
    for line in ("Addresses: %s" % (", ".join(addresses) or "n/a"), "DNS provider: %s" % data.get("dns_provider", "n/a"),
                 "TLS: %s %s" % (tls.get("version", "n/a"), tls.get("issuer", "") or tls.get("error", ""))):
        console.dim(line)
    return data


# ---------------------------------------------------------------------------
# Subdomain intelligence
# ---------------------------------------------------------------------------

def ct_subdomains(root, console):
    found = set()
    sources = []
    # Source 1: crt.sh certificate transparency JSON
    try:
        url = "https://crt.sh/?q=%25." + urllib.parse.quote(root) + "&output=json"
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=20) as response:
            data = json.loads(response.read(4_000_000).decode("utf-8", "replace"))
        for item in data[:4000]:
            for name in (item.get("name_value") or "").splitlines():
                name = name.strip().lower().lstrip("*.").rstrip(".")
                if host_in_scope(name, root) and name != root:
                    found.add(name)
        sources.append("crt.sh (%d entries)" % len(data))
    except Exception as exc:
        sources.append("crt.sh unavailable (%s)" % short(str(exc), 60))
    # Source 2: certspotter (limited unauthenticated queries)
    try:
        url = "https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names" % urllib.parse.quote(root)
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=20) as response:
            data = json.loads(response.read(4_000_000).decode("utf-8", "replace"))
        if isinstance(data, list):
            for item in data[:4000]:
                for name in item.get("dns_names") or []:
                    name = str(name).strip().lower().lstrip("*.").rstrip(".")
                    if host_in_scope(name, root) and name != root:
                        found.add(name)
            sources.append("certspotter (%d issuances)" % len(data))
    except Exception as exc:
        sources.append("certspotter unavailable (%s)" % short(str(exc), 60))
    console.dim("CT sources: " + "; ".join(sources))
    return sorted(found)[:400], sources


def subdomain_intelligence(ctx):
    cfg, report, console = ctx.cfg, ctx.report, ctx.console
    console.info("Querying certificate transparency logs (passive) ...")
    candidates, ct_sources = ct_subdomains(cfg.target, console)
    console.ok("%d unique subdomains from certificate logs" % len(candidates))
    # Wildcard detection - stops certificate-log noise from flooding the report
    wildcard = False
    probe_label = "buguard-%s.%s" % (random_hex(10), cfg.target)
    w_addresses, _ = resolve_host(probe_label)
    if w_addresses:
        wildcard = True
        console.warn("Wildcard DNS detected (%s resolves); random labels are excluded from probing." % probe_label)
    records = []
    resolved, to_probe = [], []
    for name in candidates:
        addresses, error = resolve_host(name)
        entry = {"name": name, "sources": ["certificate-transparency"], "addresses": addresses, "dns_error": error,
                 "wildcard": wildcard, "live": False, "status": None, "title": "", "server": "",
                 "redirect_out": "", "takeover": "", "cname": "", "technologies": []}
        records.append(entry)
        if addresses and not wildcard:
            to_probe.append(entry)
        elif addresses and wildcard:
            entry["note"] = "wildcard DNS: may not be an individually configured host"
    console.info("Probing up to %d resolving subdomains for liveness ..." % cfg.max_sub_probe)
    cname_checked = 0
    for entry in to_probe[: cfg.max_sub_probe]:
        client = ctx.anon
        response = client.get("https://" + entry["name"] + "/", engine="recon")
        if response.error and not response.status:
            response = client.get("http://" + entry["name"] + "/", engine="recon")
        if not response.status:
            entry["http_error"] = response.error
            continue
        entry["live"] = True
        entry["status"] = response.status
        entry["title"] = title_of(response.body)
        entry["server"] = response.header("server")[:120]
        entry["final_url"] = response.url
        if response.blocked_redirect:
            entry["redirect_out"] = short(response.redirect_target, 300)
        if response.is_html():
            parsed = parse_page(response.body, response.url, cfg)
            fp = fingerprint_page(ctx, response, parsed["scripts"], hostname=entry["name"])
            entry["technologies"] = [t["name"] for t in fp][:8]
        takeover = match_takeover(entry["name"], response.body, cname_checked < 12)
        if takeover:
            cname_checked += 1
            entry["takeover"] = takeover
            cname = takeover_cname(entry["name"])
            entry["cname_record"] = cname
            cname_confirms = bool(cname) and bool(re.search(takeover["cname"], cname, re.I))
            score = confidence_score(75 if cname_confirms else 55, reproduced=1)
            severity = "MEDIUM" if takeover["risk"] == "high" else "LOW"
            report.add(finding("recon", "subdomain-takeover",
                               "Possible subdomain takeover on %s (%s)" % (entry["name"], takeover["service"]),
                               severity, score, "https://" + entry["name"] + "/",
                               ["The live response matches the default fingerprint of %s: %s" % (takeover["service"], takeover["matched"]),
                                ("CNAME record: %s (matches the %s naming pattern)" % (cname, takeover["service"])) if cname_confirms
                                else ("CNAME record: %s" % cname) if cname else "No CNAME lookup was performed (DNS-over-HTTPS unavailable)."],
                               "Verify the DNS record points where intended. Re-claim the dangling resource with the service or remove the DNS record.",
                               status="probable" if cname_confirms else "lead",
                               test_case=test_case(["Resolve DNS for %s" % entry["name"],
                                                    "Fetch https://%s/ and compare with the vendor's default page" % entry["name"]],
                                                   curl_command("GET", "https://%s/" % entry["name"]),
                                                   "Vendor default page (" + takeover["matched"] + ")",
                                                   note="Never claimed as confirmed takeover without verifying you can claim the resource.")))
    live_count = sum(1 for entry in records if entry["live"])
    console.ok("Subdomains live: %d / %d resolving" % (live_count, sum(1 for e in records if e["addresses"])))
    report.data["subdomains"] = records
    report.data["ct_sources"] = ct_sources
    report.data["wildcard_dns"] = wildcard
    return records


def match_takeover(hostname, body, do_cname=True):
    for item in TAKEOVER_FINGERPRINTS:
        for pattern in item["body"]:
            if re.search(pattern, body or "", re.I):
                matched = re.search(pattern, body, re.I).group(0)
                return {"service": item["service"], "cname": item["cname"], "risk": item["risk"], "matched": matched}
    return None


def takeover_cname(hostname):
    result = doh_query(hostname, "CNAME")
    for answer in result["answers"]:
        if answer:
            return answer.rstrip(".")
    return ""


# ---------------------------------------------------------------------------
# Crawler
# ---------------------------------------------------------------------------

def crawl(ctx, client, start_list, phase):
    cfg, report, console = ctx.cfg, ctx.report, ctx.console
    queue = deque((url, 0) for url in start_list)
    seen = set()
    collected = {"scripts_first": set(), "scripts_third": set(), "inline_scripts": [],
                 "param_urls": [], "forms": []}
    tested_form_actions = set()
    while queue and len(seen) < cfg.max_pages:
        if ctx.budget.used >= ctx.budget.maximum:
            break
        url, depth = queue.popleft()
        clean = urllib.parse.urldefrag(url)[0]
        if clean in seen:
            continue
        response = client.get(clean, engine="crawl")
        if not response.status:
            if response.error not in ("out_of_scope", "session_restricted", "budget_exhausted"):
                report.observe("fetch_error", clean, response.error or "unknown error")
            continue
        if response.blocked_redirect:
            report.data.setdefault("out_of_scope_redirects", []).append(
                {"from": clean, "target": short(response.redirect_target, 300), "status": response.status})
            report.observe("out_of_scope_redirect", clean,
                           "redirected (HTTP %s) to %s - not followed" % (response.status, response.redirect_target))
        if response.status in (401, 403, 429, 503):
            ctx.waf_blocked(clean, response)
        seen.add(clean)
        record = {"url": response.url, "requested": clean, "status": response.status, "bytes": response.bytes,
                  "content_type": response.content_type, "title": title_of(response.body),
                  "session": client.label, "auth": client.label != "anonymous", "ms": response.ms,
                  "from_cache": response.from_cache}
        report.pages.append(record)
        if client.label == "anonymous":
            ctx.anon_status[clean] = response.hops[0][0] if response.hops else response.status
            if (response.hops and looks_like_login(response.body[:200_000])) or response.status in (401, 403):
                ctx.anon_login_wall.add(clean)
        auth_only = client.label != "anonymous" and (clean not in ctx.anon_seen
                                                     or ctx.anon_status.get(clean) in (401, 403)
                                                     or clean in ctx.anon_login_wall)
        if auth_only:
            ctx.auth_only_urls.add(clean)
        inspect_page(ctx, client, response, record)
        if not response.is_html():
            continue
        parsed = parse_page(response.body, response.url, cfg)
        fingerprint_page(ctx, response, parsed["scripts"])
        for form in parsed["forms"]:
            form["page"] = response.url
            form["session"] = client.label
            collected["forms"].append(form)
            report.data.setdefault("forms", []).append(form)
            if form["has_file"]:
                ctx.upload_surfaces.append(form)
            if form["has_password"]:
                ctx.login_surfaces.append(form)
            if form["method"] == "GET" and form["user_fields"] and form["action"] not in tested_form_actions:
                tested_form_actions.add(form["action"])
                fields = dict.fromkeys(form["user_fields"][: cfg.max_params], "buguard-warmup")
                form_url = form["action"] + ("&" if "?" in form["action"] else "?") + urllib.parse.urlencode(fields)
                collected["param_urls"].append({"url": form_url, "source": "form-get"})
        for script_url in parsed["scripts"]:
            if host_in_scope(urllib.parse.urlsplit(script_url).hostname, cfg.target):
                collected["scripts_first"].add(script_url)
            else:
                collected["scripts_third"].add(script_url)
        for inline in parsed["inline"][:4]:
            collected["inline_scripts"].append({"page": response.url, "body": inline[:120_000]})
        if depth < cfg.max_depth:
            for link in sorted(parsed["links"]):
                if link not in seen and len(queue) < 400:
                    queue.append((link, depth + 1))
    ctx.anon_seen |= seen if client.label == "anonymous" else set()
    ctx.all_seen |= seen
    for page_url in list(seen):
        try:
            parsed_q = urllib.parse.urlsplit(page_url)
        except Exception:
            continue
        if parsed_q.query:
            collected["param_urls"].append({"url": page_url, "source": "crawled"})
    console.dim("fetched %d pages (%s)" % (len(seen), client.label))
    return collected


# ---------------------------------------------------------------------------
# JavaScript analysis
# ---------------------------------------------------------------------------

JS_ENDPOINT_PATTERNS = [
    re.compile(r"""['"`](/api/[A-Za-z0-9_./?=&%\-{}$]+)['"`]"""),
    re.compile(r"""['"`](/v\d(?:\.\d)?+/[A-Za-z0-9_./?=&%\-{}$]+)['"`]"""),
    re.compile(r"""['"`](/graphql[^'"`]*)['"`]"""),
    re.compile(r"""(?:fetch|axios|\$\.(?:get|post|ajax)|\.open)\s*\(\s*['"`]([^'"`\s]{3,200})['"`]"""),
    re.compile(r"""['"`](https?://[A-Za-z0-9._\-]{3,}\.?[A-Za-z0-9._\-]*/[A-Za-z0-9_./?=&%\-{}$]{0,150})['"`]"""),
]
JS_METHOD_PATTERNS = [
    re.compile(r"""axios\.(get|post|put|patch|delete)\s*\(\s*['"`]([^'"`\s]+)['"`]"""),
    re.compile(r"""fetch\s*\(\s*['"`]([^'"`\s]+)['"`][^)]*?method\s*:\s*['"`](GET|POST|PUT|PATCH|DELETE)['"`]"""),
]


def normalize_endpoint(raw):
    endpoint = re.sub(r"\$\{[^}]*\}", "{}", raw)
    endpoint = endpoint.split("#")[0]
    if "?" in endpoint:
        base, query = endpoint.split("?", 1)
        keys = [key.split("=")[0] for key in query.split("&") if key]
        endpoint = base + ("?" + "&".join(key + "=" for key in keys) if keys else "")
    return endpoint[:300]


def collect_js_endpoints(body, base_url, cfg):
    endpoints = {}
    for pattern in JS_ENDPOINT_PATTERNS:
        for match in pattern.findall(body[:800_000])[:300]:
            raw = match if isinstance(match, str) else match[0]
            if not raw or raw.startswith("data:") or raw.startswith("#"):
                continue
            endpoint = normalize_endpoint(raw)
            if endpoint.startswith("/"):
                absolute = urllib.parse.urljoin(base_url, endpoint)
            elif endpoint.startswith("http"):
                absolute = endpoint
            else:
                continue
            parsed = urllib.parse.urlsplit(absolute)
            if not parsed.hostname:
                continue
            if parsed.scheme not in ("http", "https"):
                continue
            key = parsed.netloc + parsed.path
            item = endpoints.setdefault(key, {"url": urllib.parse.urlunsplit(
                (parsed.scheme, parsed.netloc, parsed.path, parsed.query, "")), "host": parsed.netloc,
                "path": parsed.path, "methods": set(), "in_scope": host_in_scope(parsed.hostname, cfg.target)})
            if item["url"] != absolute and "?" in absolute:
                item["url"] = absolute
    for pattern in JS_METHOD_PATTERNS:
        for match in pattern.findall(body[:800_000])[:200]:
            if not match or len(match) != 2:
                continue
            raw, method = (match[1], match[0].upper()) if pattern is JS_METHOD_PATTERNS[0] else (match[0], match[1].upper())
            joined = urllib.parse.urljoin(base_url, raw)
            parsed_method = urllib.parse.urlsplit(joined)
            key = parsed_method.netloc + parsed_method.path
            if key in endpoints:
                endpoints[key]["methods"].add(method)
    return endpoints


def analyze_javascript(ctx, client):
    cfg, report, console = ctx.cfg, ctx.report, ctx.console
    console.info("Fetching and analysing first-party JavaScript ...")
    js_files = list(ctx.js_first)[: cfg.max_js]
    endpoints = {}
    source_maps_checked = 0
    for index, script_url in enumerate(js_files, 1):
        response = client.get(script_url, engine="js")
        if not response.status or response.status >= 400:
            continue
        body = response.body
        parsed = urllib.parse.urlsplit(script_url)
        entry = {"url": script_url, "status": response.status, "bytes": response.bytes,
                 "sha256": sha256_text(body), "lines": body.count("\n") + 1,
                 "first_party": host_in_scope(parsed.hostname, cfg.target)}
        report.data.setdefault("javascript_files", []).append(entry)
        file_endpoints = collect_js_endpoints(body, script_url, cfg)
        for key, item in file_endpoints.items():
            if item["in_scope"] and item["path"] not in ("/", "") and \
                    not re.search(r"\.(js|css|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|map|html?|json)($|[?#])", item["path"], re.I):
                bucket = endpoints.setdefault(key, {"url": item["url"], "host": item["host"], "path": item["path"],
                                                    "methods": set(), "sources": set(), "in_scope": True})
                bucket["methods"] |= item["methods"]
                bucket["sources"].add(short(script_url, 160))
        hostname = parsed.hostname or ""
        if not host_in_scope(hostname, cfg.target):
            report.data.setdefault("third_party_hosts", {})
            host_bucket = report.data["third_party_hosts"].setdefault(hostname, {"scripts": [], "count": 0})
            host_bucket["count"] += 1
            host_bucket["scripts"].append(script_url)
        # Isolate each static-analysis pass so one detector failure cannot
        # prevent remaining scripts and detectors from being processed.
        passes = (("secrets", lambda: scan_secrets(ctx, script_url, body)),
                  ("dom", lambda: scan_dom_patterns(ctx, script_url, body)),
                  ("libraries", lambda: detect_library_versions(ctx, script_url, body)))
        for pass_name, pass_fn in passes:
            try:
                pass_fn()
            except Exception as exc:
                report.note_error("js_%s" % pass_name, "%s: %s" % (short(script_url, 100), exc))
                console.warn("JS %s analysis skipped for %s: %s" % (pass_name, short(script_url, 70), short(str(exc), 100)))
        if source_maps_checked < 5:
            try:
                source_maps_checked += scan_source_maps(ctx, client, script_url, body)
            except Exception as exc:
                report.note_error("js_source_maps", "%s: %s" % (short(script_url, 100), exc))
        console.dim("JS %d/%d %s (%d KB)" % (index, len(js_files), short(script_url, 90), response.bytes // 1024))
    for inline in ctx.inline_scripts[:8]:
        inline_source = inline["page"] + " (inline)"
        for pass_name, pass_fn in (("secrets", lambda: scan_secrets(ctx, inline_source, inline["body"])),
                                   ("dom", lambda: scan_dom_patterns(ctx, inline_source, inline["body"]))):
            try:
                pass_fn()
            except Exception as exc:
                report.note_error("js_inline_%s" % pass_name, "%s: %s" % (short(inline_source, 100), exc))
    report.data["api_candidates"] = {path: {"url": item["url"], "host": item["host"], "methods": sorted(item["methods"]),
                                            "sources": sorted(item["sources"])}
                                     for path, item in sorted(endpoints.items())[: cfg.max_apis]}
    console.ok("JS analysed: %d files, %d in-scope API endpoint candidates, %d third-party script hosts" % (
        len(js_files), len(report.data.get("api_candidates", {})), len(report.data.get("third_party_hosts", {}))))


def scan_source_maps(ctx, client, script_url, body):
    match = re.search(r"//[#@]\s*sourceMappingURL=([^\s'\"`]+)", body[-4000:])
    if not match:
        return 0
    map_url = urllib.parse.urljoin(script_url, match.group(1))
    parsed = urllib.parse.urlsplit(map_url)
    if not host_in_scope(parsed.hostname, ctx.cfg.target):
        return 0
    response = client.get(map_url, engine="js")
    if response.status == 200 and response.is_json():
        data = json_try_loads(response.body)
        if isinstance(data, dict) and ("sources" in data or "sourcesContent" in data):
            sources = data.get("sources") or []
            ctx.report.add(finding("js", "source-map-exposure", "Exposed JavaScript source map", "LOW", 75, map_url,
                                   ["The script publishes a source map containing %d source files (%s)." % (
                                       len(sources), ", ".join(str(s)[:60] for s in sources[:3]))],
                                   "Do not deploy .map files to production, or strip sourcesContent from them.",
                                   status="probable",
                                   test_case=test_case(["Fetch the source map URL"], curl_command("GET", map_url),
                                                       "HTTP 200 JSON containing 'sources'")))
            return 1
    return 0


def scan_secrets(ctx, source_url, body):
    report = ctx.report
    hits = {}
    for spec in SECRET_PATTERNS:
        # Define the per-pattern key before searching. A no-match pattern used
        # to leave `key` unbound and abort the entire JavaScript analysis phase.
        key = (spec["name"], source_url)
        for match_object in re.finditer(spec["regex"], body[:800_000]):
            value = match_object.group(0)
            line = body[: match_object.start()].count("\n") + 1
            fingerprint = sha256_text(value)[:16]
            bucket = hits.setdefault(key, {"name": spec["name"], "severity": spec["severity"], "source": source_url,
                                           "occurrences": 0, "samples": [], "fingerprints": set()})
            bucket["occurrences"] += 1
            bucket["fingerprints"].add(fingerprint)
            if len(bucket["samples"]) < 2:
                display = value if len(value) <= 12 else value[:6] + "…" + value[-4:]
                bucket["samples"].append({"redacted": display, "line": line, "fingerprint": fingerprint})
    for bucket in hits.values():
        report.data.setdefault("secret_hits", []).append({
            "name": bucket["name"], "severity": bucket["severity"], "source": bucket["source"],
            "occurrences": bucket["occurrences"], "samples": bucket["samples"][:2]})
        if bucket["severity"] in ("CRITICAL", "HIGH", "MEDIUM"):
            sample = bucket["samples"][0]
            report.add(finding("js", "secret-exposure", "%s embedded in %s" % (bucket["name"], short(bucket["source"], 120)),
                               bucket["severity"], confidence_score(80 if bucket["severity"] != "MEDIUM" else 65),
                               bucket["source"] if bucket["source"].startswith("http") else "https://" + ctx.cfg.target + "/",
                               ["Matched the standard %s format at line %d (value redacted, fingerprint %s)."
                                % (bucket["name"], sample["line"], sample["fingerprint"]),
                                "Occurrence count in this file: %d." % bucket["occurrences"]],
                               "Remove the secret from shipped code, rotate it, and load secrets from a server-side store.",
                               status="lead",
                               test_case=test_case(["Open the source file and search for the format", "Verify the value is live"],
                                                   curl_command("GET", bucket["source"]) if bucket["source"].startswith("http") else "",
                                                   "Secret format present; verify whether it is active before treating as a compromise")))


def scan_dom_patterns(ctx, source_url, body):
    leads = []
    lines = body.split("\n")
    for sink_regex, sink_name in DOM_SINKS:
        for match_object in re.finditer(sink_regex, body[:800_000]):
            line_number = body[: match_object.start()].count("\n") + 1
            window = "\n".join(lines[max(0, line_number - 2): line_number + 2])[:400]
            if any(re.search(source, window) for source in DOM_SOURCES):
                leads.append({"sink": sink_name, "line": line_number, "snippet": re.sub(r"\s+", " ", window).strip()[:300]})
            if len(leads) >= 4:
                break
        if len(leads) >= 4:
            break
    for lead in leads[:4]:
        ctx.report.data.setdefault("dom_leads", []).append({"source": source_url, **lead})
    if leads:
        ctx.report.add(finding("js", "dom-xss-pattern", "Potential DOM-based XSS pattern in JavaScript", "MEDIUM",
                               confidence_score(45, noisy=True), source_url if source_url.startswith("http") else "https://" + ctx.cfg.target + "/",
                               ["Sink '%s' at line %d receives data that appears to originate from a browser-controlled source "
                                "(location, postMessage or storage)." % (leads[0]["sink"], leads[0]["line"]),
                                "Snippet: %s" % leads[0]["snippet"]],
                               "Review the data flow manually: encode before inserting into HTML and avoid string-based sinks.",
                               status="lead",
                               test_case=test_case(["Open the source file at the reported line", "Trace the variable from source to sink"],
                                                   curl_command("GET", source_url) if source_url.startswith("http") else "",
                                                   "Confirm whether attacker-controlled text reaches the sink unencoded"),
                               checks=[check("static_analysis_only", "pass", "Heuristic source-to-sink co-occurrence; execution not attempted")]))


def detect_library_versions(ctx, script_url, body):
    lowered = script_url.lower()
    for name, token in (("jQuery", "jquery"), ("Bootstrap", "bootstrap"), ("Lodash", "lodash"),
                        ("Moment.js", "moment"), ("AngularJS 1.x", "angular")):
        if token not in lowered:
            continue
        version = None
        url_match = re.search(re.escape(token) + r"[\-.@]([\d.]+)", lowered)
        banner = re.search(re.escape(name.split()[0]) + r" v?([\d.]+)", body[:40_000], re.I)
        if url_match:
            version = url_match.group(1)
        elif banner:
            version = banner.group(1)
        if version and version_tuple(version):
            register_library(ctx, name, version, script_url)


def register_library(ctx, name, version, source):
    report = ctx.report
    tech = report.data.setdefault("technologies", {}).setdefault(name, {
        "name": name, "category": "JS library", "version": version, "score": 20, "evidence": [], "hosts": set()})
    if version and not tech.get("version"):
        tech["version"] = version
    tech["score"] = min(95, tech["score"] + 15)
    tech["evidence"].append("version %s in %s" % (version, short(source, 120)))
    for entry in JS_LIBRARIES.get(name, []):
        if lt_version(version, entry["below"]):
            report.add(finding("js", "vulnerable-library", "%s %s is affected by %s (fixed in %s)" % (
                name, version, ", ".join(entry["cves"]), entry["below"]), "MEDIUM", confidence_score(80, specific=True),
                source, ["Detected %s version %s, which is below the patched release %s." % (name, version, entry["below"]),
                         entry["summary"], "Reference in: %s" % short(source, 160)],
                               "Upgrade the library past the patched version and verify the vulnerable code path is not used.",
                               status="probable",
                               test_case=test_case(["Load %s in a browser" % source, "Confirm the version string"],
                                                   curl_command("GET", source), "Version string %s below %s" % (version, entry["below"]))))
    if name in EOL_LIBRARIES and version_tuple(version)[0] == (1 if name == "AngularJS 1.x" else 2):
        report.add(finding("js", "end-of-life-library", "%s %s has reached end of life" % (name, version), "LOW",
                           confidence_score(75, specific=True), source,
                           [EOL_LIBRARIES[name], "Reference in: %s" % short(source, 160)],
                           "Plan a migration to the supported major version; EOL libraries stop receiving security fixes.",
                           status="probable"))


# ---------------------------------------------------------------------------
# Technology fingerprinting
# ---------------------------------------------------------------------------

def fingerprint_page(ctx, response, script_urls, hostname=None):
    report = ctx.report
    cfg = ctx.cfg
    found = {}
    body_head = (response.body or "")[:600_000]
    cookies = "; ".join(response.set_cookie_headers())
    for spec in TECH_SIGNATURES:
        score, evidence = 0, []
        for header_name, pattern in spec.get("headers", []):
            value = response.header(header_name)
            if value and re.search(pattern, value, re.I):
                score += 25
                evidence.append("%s: %s" % (header_name, short(value, 100)))
        for pattern in spec.get("cookies", []):
            if re.search(pattern, cookies, re.I):
                score += 20
                evidence.append("cookie matches %s" % pattern)
        for pattern in spec.get("urls", []):
            if re.search(pattern, " ".join(list(script_urls)[:40]) + " " + (response.url or ""), re.I):
                score += 15
                evidence.append("URL matches %s" % pattern)
        for pattern in spec.get("html", []):
            match = re.search(pattern, body_head, re.I)
            if match:
                score += 15
                evidence.append("HTML matches %s" % short(match.group(0), 80))
        if score:
            version = None
            if spec.get("version_header"):
                header_match = re.search(spec.get("html", [""])[0] if False else spec.get("version_regex", r"([\d.]+)"),
                                         response.header(spec["version_header"]) or "")
                if header_match:
                    version = header_match.group(1)
            elif spec.get("version_html"):
                html_match = re.search(spec["version_html"], body_head, re.I)
                if html_match:
                    version = html_match.group(1)
            elif spec.get("version_url"):
                url_match = re.search(spec["version_url"], (response.url or "") + " " + " ".join(script_urls)[:2000], re.I)
                if url_match:
                    version = url_match.group(1)
            tech = found.setdefault(spec["name"], {"name": spec["name"], "category": spec["category"],
                                                   "score": min(95, score), "version": version, "evidence": evidence[:6],
                                                   "hosts": [hostname or urllib.parse.urlsplit(response.url).hostname or ""]})
            if version and not tech.get("version"):
                tech["version"] = version
    for tech in found.values():
        existing = report.data.setdefault("technologies", {}).setdefault(tech["name"], tech)
        existing["score"] = min(95, existing["score"] + tech["score"])
        host_name = hostname or urllib.parse.urlsplit(response.url).hostname or ""
        if host_name and host_name not in existing["hosts"]:
            existing["hosts"].append(host_name)
        if tech.get("version") and not existing.get("version"):
            existing["version"] = tech["version"]
        existing["evidence"] = list(dict.fromkeys(existing["evidence"] + tech["evidence"]))[:8]
    return list(found.values())


# ---------------------------------------------------------------------------
# API documentation probing
# ---------------------------------------------------------------------------

API_DOC_PATHS = [
    "/openapi.json", "/swagger.json", "/api/swagger.json", "/v1/swagger.json", "/v2/swagger.json",
    "/swagger/v1/swagger.json", "/api-docs", "/api/docs", "/v1/api-docs", "/openapi.yaml",
    "/.well-known/openid-configuration", "/docs", "/swagger", "/graphiql", "/playground",
]


def probe_api_docs(ctx, client):
    cfg, report, console = ctx.cfg, ctx.report, ctx.console
    console.info("Probing common API documentation endpoints ...")
    base = ctx.preferred_base or ("https://" + cfg.target + (":%d" % cfg.port if cfg.port and cfg.port not in (80, 443) else ""))
    control = client.get(base + "/.buguard-" + random_hex(10), engine="api")
    catch_all = control.status == 200 and control.is_html() and "404" not in control.body[:2000].lower()
    candidates = []
    for path in API_DOC_PATHS:
        url = base + path
        if ctx.budget.used >= ctx.budget.maximum:
            break
        response = client.get(url, engine="api")
        if not response.status or response.status >= 400:
            continue
        if catch_all and page_family(normalize_body(control.body), normalize_body(response.body)):
            report.observe("api-docs-catchall", url, "Identical response to a random path; skipped as a catch-all page")
            continue
        candidates.append((url, response))
    for url, response in candidates[: cfg.max_apis]:
        data = json_try_loads(response.body) if response.is_json() else None
        if isinstance(data, dict) and ("openapi" in data or "swagger" in data):
            paths = data.get("paths") or {}
            for path_key, methods in list(paths.items())[:40]:
                endpoint_url = urllib.parse.urljoin(url, path_key)
                ctx.api_doc_endpoints.append({"url": endpoint_url, "methods": sorted(m.upper() for m in methods if m.lower() in ("get", "post", "put", "patch", "delete")), "source": url})
            report.data.setdefault("api_docs", []).append({
                "type": "OpenAPI/Swagger", "url": url, "title": (data.get("info") or {}).get("title", ""),
                "version": (data.get("info") or {}).get("version", ""), "openapi_version": data.get("openapi") or data.get("swagger"),
                "path_count": len(paths), "servers": [s.get("url", "") if isinstance(s, dict) else str(s) for s in (data.get("servers") or [])][:5]})
            report.add(finding("api", "api-docs-exposure", "API documentation (OpenAPI/Swagger) is publicly readable", "LOW",
                               confidence_score(80, specific=True), url,
                               ["HTTP %s with a valid %s document describing %d paths." % (response.status, "OpenAPI", len(paths))],
                               "Keep API documentation behind authentication if it is not meant to be public, or accept and document the exposure.",
                               status="probable",
                               test_case=test_case(["Fetch the documentation URL"], curl_command("GET", url), "JSON document with 'openapi'/'swagger' key")))
        elif isinstance(data, dict) and "data" in data and isinstance(data["data"], dict) and "__schema" in data["data"]:
            report.data.setdefault("api_docs", []).append({"type": "GraphQL introspection", "url": url, "path_count": None})
            report.add(finding("api", "graphql-introspection", "GraphQL introspection is enabled", "LOW",
                               confidence_score(80, specific=True), url,
                               ["A GET introspection query returned schema data (types list available).",
                                "Introspection reveals the full API schema to anonymous visitors."],
                               "Disable introspection in production or require authentication for it.",
                               status="probable",
                               test_case=test_case(["Send the introspection query via GET"], curl_command(
                                   "GET", url + ("&" if "?" in url else "?") + "query=" + urllib.parse.quote("{__schema{types{name}}}")),
                                   "JSON response containing data.__schema.types")))
        elif response.is_html() and re.search(r"graphiql|graphql playground|altair", response.body[:200_000], re.I):
            report.data.setdefault("api_docs", []).append({"type": "GraphQL IDE", "url": url})
            report.add(finding("api", "graphql-ide-exposure", "GraphQL IDE is publicly reachable", "LOW",
                               confidence_score(75, specific=True), url,
                               ["The page identifies itself as a GraphQL IDE (GraphiQL/Playground/Altair)."],
                               "Restrict GraphQL IDEs to administrators or disable them in production.", status="probable"))
    report.data.setdefault("api_docs", [])
    console.ok("API documentation endpoints found: %d" % len(report.data["api_docs"]))

# ===========================================================================
# PART 5a - Page inspection, SQL injection engine, XSS engine
# ===========================================================================

SESSION_COOKIE_RE = re.compile(r"(?i)(sess|sid|auth|token|jwt|remember|laravel|phpsessid|jsessionid|aspxauth|connect\.sid|cf_clearance)")
VERBOSE_ERRORS = [
    ("Stack trace (Python)", r"Traceback \(most recent call last\)"),
    ("Stack trace (Java)", r"\bat [a-z]+\.[a-zA-Z0-9.]+\([A-Za-z0-9]+\.java:\d+\)"),
    ("Stack trace (.NET)", r"System\.\w+Exception:"),
    ("Stack trace (Node.js)", r"\bat [A-Za-z0-9_$.]+ \(.+:\d+:\d+\)"),
    ("PHP warning/notice", r"(Warning|Notice|Fatal error|Deprecated)\s*:"),
    ("Framework debug page", r"Whoops, looks like something went wrong|Debug page|django\.views\.debug|Laravel \d+ - "),
]


def looks_like_login(body):
    return bool(re.search(r"""<input[^>]*type=["']?password["']?""", body or "", re.I))


def add_once_per_host(report, kind, category, title, severity, score, url, evidence, recommendation, **extra):
    netloc = urllib.parse.urlsplit(url or "").netloc.lower()
    for existing in report.findings:
        if existing["kind"] == kind and existing["title"] == title and \
                urllib.parse.urlsplit(existing["url"] or "").netloc.lower() == netloc:
            if url and url not in existing["affected"] and url != existing["url"] and len(existing["affected"]) < 15:
                existing["affected"].append(url)
                existing["occurrences"] += 1
            return existing
    return report.add(finding(kind, category, title, severity, score, url, evidence, recommendation, **extra))


def collect_cookie_inventory(ctx, response):
    inventory = ctx.report.data.setdefault("cookie_inventory", [])
    host = urllib.parse.urlsplit(response.url).hostname or ""
    for header in response.set_cookie_headers():
        name_match = re.match(r"\s*([^=;\s]+)\s*=", header)
        if not name_match:
            continue
        name = name_match.group(1)
        # Set-Cookie values can be live session credentials; never store them.
        attributes = header.split(";", 1)[1] if ";" in header else ""
        safe_header = name + "=<redacted>" + (";" + attributes if attributes else "")
        inventory.append({
            "host": host, "name": name, "secure": bool(re.search(r"(?i);\s*Secure\b", header)),
            "httponly": bool(re.search(r"(?i);\s*HttpOnly\b", header)),
            "samesite": (re.search(r"(?i);\s*SameSite\s*=\s*(\w+)", header) or [None, ""])[1],
            "domain_attr": (re.search(r"(?i);\s*Domain\s*=\s*([^;]+)", header) or [None, ""])[1].strip(),
            "header": short(safe_header, 260), "session_like": bool(SESSION_COOKIE_RE.search(name)),
        })


def inspect_page(ctx, client, response, record):
    """Per-page checks: headers, CORS, cookies, verbose errors, basic auth."""
    report, cfg = ctx.report, ctx.cfg
    collect_cookie_inventory(ctx, response)
    url = response.url or record.get("url", "")
    host = urllib.parse.urlsplit(url).netloc.lower()
    if not response.is_html():
        fingerprint_page(ctx, response, [])
    # Security headers (once per host)
    lower_headers = {key.lower(): value for key, value in response.header_list}
    missing = [name for name, key in (("Strict-Transport-Security", "strict-transport-security"),
                                      ("Content-Security-Policy", "content-security-policy"),
                                      ("X-Content-Type-Options", "x-content-type-options"),
                                      ("Referrer-Policy", "referrer-policy"),
                                      ("Permissions-Policy", "permissions-policy"))
               if not lower_headers.get(key)]
    if missing and response.status and response.status < 400:
        score = 70 if "Content-Security-Policy" in missing else 55
        add_once_per_host(report, "headers", "configuration",
                          "Missing HTTP security headers (%s)" % (", ".join(missing[:3]) + ("…" if len(missing) > 3 else "")),
                          "LOW", score, url,
                          ["Response for %s did not include: %s." % (short(url, 120), ", ".join(missing))],
                          "Add the missing headers. Apply HSTS only once HTTPS is confirmed across the domain.",
                          checks=[check("response_ok", "pass", "HTTP %s" % response.status),
                                  check("header_list_parsed", "pass", "%d headers parsed" % len(response.header_list))],
                          status="probable", test_case=test_case(
                              ["Fetch the page and inspect response headers"], curl_command("GET", url),
                              "All recommended security headers present"))
    # CORS reflection (once per host)
    if "cors_tested" not in ctx.flags:
        ctx.flags.add("cors_tested")
        cors = client.get(url, {"Origin": MARKER_ORIGIN}, engine="headers")
        acao = cors.header("access-control-allow-origin")
        acac = (cors.header("access-control-allow-credentials") or "").lower()
        if acao == MARKER_ORIGIN and acac == "true":
            report.add(finding("headers", "cors", "CORS reflects arbitrary origin with credentials", "HIGH", 90, url,
                               ["With Origin: %s the response returned Access-Control-Allow-Origin: %s and "
                                "Access-Control-Allow-Credentials: true." % (MARKER_ORIGIN, acao),
                                "Any website can then read authenticated responses from this origin in a victim's browser."],
                               "Use an explicit origin allowlist; never reflect the Origin header when credentials are enabled.",
                               status="confirmed",
                               checks=[check("origin_reflected", "pass", "synthetic origin echoed"),
                                       check("credentials_allowed", "pass", "ACAC: true"),
                                       check("deterministic", "pass", "header-based, no inference")],
                               test_case=test_case(["Send a request with a foreign Origin header"],
                                                   curl_command("GET", url, {"Origin": MARKER_ORIGIN}),
                                                   "ACAO echoes the foreign origin and ACAC is true"),
                               parameter=None))
        elif acao == "*":
            report.observe("cors_wildcard", url, "Access-Control-Allow-Origin: * (no credentials)")
    # Verbose errors (once per host)
    for label, pattern in VERBOSE_ERRORS:
        match = re.search(pattern, response.body[:400_000])
        if match and response.status and response.status >= 400:
            add_once_per_host(report, "errors", "information-disclosure", "Verbose error output in HTTP %d response" % response.status,
                              "LOW", 65, url,
                              ["%s detected: %s" % (label, short(excerpt_around(response.body, match.group(0), 110), 300))],
                              "Disable verbose errors in production and log them server-side instead.", status="probable")
            break
    for dbms, regex in DB_COMPILE:
        match = regex.search(response.body[:400_000])
        if match:
            add_once_per_host(report, "errors", "information-disclosure", "Database error message exposed to users (%s)" % dbms,
                              "LOW", 70, url, ["%s error string present: %s" % (dbms, short(excerpt_around(response.body, match.group(0), 110), 300))],
                              "Return generic error pages; keep DB errors in server logs.", status="probable")
            break
    # HTTP Basic auth
    www_auth = response.header("www-authenticate")
    if response.status == 401 and www_auth and "basic" in www_auth.lower():
        scheme_http = urllib.parse.urlsplit(url).scheme == "http"
        add_once_per_host(report, "auth", "authentication",
                          "HTTP Basic authentication detected" + (" over unencrypted HTTP" if scheme_http else ""),
                          "MEDIUM" if scheme_http else "INFO", 65 if scheme_http else 45, url,
                          ["WWW-Authenticate: %s" % short(www_auth, 120),
                           "Basic auth sends base64-encoded credentials on every request." +
                           (" The connection is not TLS-protected." if scheme_http else "")],
                          "Prefer session/token auth over TLS; if Basic auth is required, restrict it to HTTPS.")


# ---------------------------------------------------------------------------
# Shared probe helpers
# ---------------------------------------------------------------------------

def query_pairs(url):
    parsed = urllib.parse.urlsplit(url)
    return parsed, urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)


def replace_param(url, key, value):
    parsed, pairs = query_pairs(url)
    replaced = False
    output = []
    for pair_key, pair_value in pairs:
        if pair_key == key and not replaced:
            output.append((pair_key, value))
            replaced = True
        else:
            output.append((pair_key, pair_value))
    if not replaced:
        output.append((key, value))
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                    urllib.parse.urlencode(output), parsed.fragment))


def unique_params(ctx, param_urls, per_path_cap=None):
    """Collapse crawled URLs into one probe item per (host, path, parameter)."""
    per_path_cap = per_path_cap or ctx.cfg.max_params
    seen_keys, per_path, items = set(), {}, []
    for entry in param_urls:
        try:
            parsed, pairs = query_pairs(entry["url"])
        except Exception:
            continue
        for key, value in pairs[: per_path_cap + 2]:
            if not key:
                continue
            dedupe = (parsed.netloc, parsed.path, key.lower())
            if dedupe in seen_keys:
                continue
            if per_path.get((parsed.netloc, parsed.path), 0) >= per_path_cap:
                continue
            seen_keys.add(dedupe)
            per_path[(parsed.netloc, parsed.path)] = per_path.get((parsed.netloc, parsed.path), 0) + 1
            items.append({"url": entry["url"], "param": key, "original": value,
                          "source": entry.get("source", "crawled"), "path": parsed.path,
                          "host": parsed.netloc})
    return items


def get_baseline(ctx, client, url, cache):
    if url in cache:
        return cache[url]
    first = client.get(url, engine="baseline")
    second = client.get(url, engine="baseline")
    if not first.ok or not second.ok:
        entry = {"ok": False, "error": first.error or second.error}
        cache[url] = entry
        return entry
    noise = 1.0 - text_similarity(normalize_body(first.body), normalize_body(second.body))
    entry = {"ok": True, "status": first.status, "body": first.body, "norm": normalize_body(first.body),
             "noise": noise, "cached": first.from_cache or second.from_cache, "response": first}
    cache[url] = entry
    return entry


# ---------------------------------------------------------------------------
# SQL injection engine
# ---------------------------------------------------------------------------

def engine_sqli(ctx, client, param_urls):
    cfg, report, console = ctx.cfg, ctx.report, ctx.console
    console.info("SQLi engine: bounded error/boolean screening on GET parameters ...")
    cache = {}
    items = unique_params(ctx, param_urls)
    candidates = []
    tested = 0
    for item in items:
        if ctx.budget.used >= ctx.budget.maximum:
            break
        baseline = get_baseline(ctx, client, item["url"], cache)
        if not baseline.get("ok"):
            continue
        tested += 1
        lead = probe_error_based(ctx, client, item, baseline)
        if not lead:
            lead = probe_boolean(ctx, client, item, baseline)
        if lead:
            candidates.append((item, baseline))
    if cfg.time_based and candidates:
        probe_time_based(ctx, client, candidates[:2])
    console.ok("SQLi engine: %d parameters screened, %d leads escalated" % (tested, len(candidates)))
    report.data.setdefault("engines", {})["sqli"] = {"parameters_screened": tested, "leads": len(candidates)}


def probe_error_based(ctx, client, item, baseline):
    report = ctx.report
    for quote in ("'", '"'):
        if ctx.budget.used >= ctx.budget.maximum:
            return False
        payload = item["original"] + quote
        probe_url = replace_param(item["url"], item["param"], payload)
        response = client.get(probe_url, engine="sqli")
        if not response.ok:
            continue
        if waf_blocked_response(response):
            ctx.waf_blocked(probe_url, response)
            report.observe("waf_blocked_sqli_probe", probe_url, "WAF-style response blocked the syntax probe")
            continue
        signature = None
        for dbms, regex in DB_COMPILE:
            match = regex.search(response.body[:400_000])
            if match and not regex.search(baseline["body"][:400_000]):
                signature = (dbms, match.group(0))
                break
        if not signature:
            continue
        # Reproduce the exact same probe once more before reporting
        repeat = client.get(probe_url, engine="sqli")
        reproduced = bool(repeat.ok and re.search(re.escape(signature[1]), repeat.body[:400_000], re.I))
        score = confidence_score(72, reproduced=2 if reproduced else 1, cached=response.from_cache, specific=True)
        dbms, matched = signature
        checks = [
            check("baseline_stability", "pass" if baseline["noise"] < 0.25 else "info",
                  "control-request noise %.2f" % baseline["noise"]),
            check("signature_absent_in_baseline", "pass", "%s signature not present without the probe" % dbms),
            check("response_not_cached", "pass" if not response.from_cache else "info", "cache header inspected"),
            check("reproduced", "pass" if reproduced else "info", "second identical request"),
        ]
        report.add(finding("sqli", "sqli", "Database error revealed by SQL syntax probe (%s)" % dbms, "MEDIUM", score,
                           probe_url,
                           ["Parameter '%s' with payload %s produced an HTTP %s response containing a %s error signature: %s"
                            % (item["param"], short(payload, 40), response.status, dbms, short(matched, 120)),
                            "The same signature is absent from the unmodified response (HTTP %s)." % baseline["status"],
                            short(excerpt_around(response.body, matched, 130), 500)],
                           "Review how this parameter reaches the database. Parameterise queries and return generic errors.",
                           parameter=item["param"], checks=checks,
                           status="probable" if reproduced else "lead",
                           test_case=test_case(
                               ["Repeat the probe request below", "Confirm the %s error string appears in the response" % dbms],
                               curl_command("GET", probe_url),
                               "HTTP %s with the %s error signature" % (response.status, dbms),
                               control=curl_command("GET", item["url"]),
                               note="The probe appends a single quote character to the original value.")))
        return True
    return False


def probe_boolean(ctx, client, item, baseline):
    report = ctx.report
    payload_pairs = [
        ("1' AND '1'='1", "1' AND '1'='2"),
        ("1 AND 1=1", "1 AND 1=2"),
    ]
    for true_payload, false_payload in payload_pairs:
        if ctx.budget.used >= ctx.budget.maximum:
            return False
        true_url = replace_param(item["url"], item["param"], true_payload)
        false_url = replace_param(item["url"], item["param"], false_payload)
        true_resp = client.get(true_url, engine="sqli")
        false_resp = client.get(false_url, engine="sqli")
        if not (true_resp.ok and false_resp.ok):
            continue
        blocked = waf_blocked_response(true_resp) or waf_blocked_response(false_resp)
        if blocked:
            ctx.waf_blocked(true_url, true_resp)
            report.observe("waf_blocked_sqli_probe", true_url, "WAF-style response on boolean probe pair")
            continue
        strip_terms = [true_payload, false_payload]
        norm_true = normalize_body(true_resp.body, strip_terms)
        norm_false = normalize_body(false_resp.body, strip_terms)
        d_tf = 1.0 - text_similarity(norm_true, norm_false)
        d_tb = 1.0 - text_similarity(norm_true, baseline["norm"])
        d_fb = 1.0 - text_similarity(norm_false, baseline["norm"])
        threshold = max(0.06, 4.0 * baseline["noise"])
        signal = d_tf >= threshold and d_tb <= 0.6 * d_tf and d_fb >= 0.5 * d_tf
        if not signal:
            continue
        # Second round: identical repeat to test reproducibility
        true2 = client.get(true_url, engine="sqli")
        false2 = client.get(false_url, engine="sqli")
        reproduced = False
        if true2.ok and false2.ok:
            norm_true2 = normalize_body(true2.body, strip_terms)
            norm_false2 = normalize_body(false2.body, strip_terms)
            d_tf2 = 1.0 - text_similarity(norm_true2, norm_false2)
            d_tb2 = 1.0 - text_similarity(norm_true2, baseline["norm"])
            d_fb2 = 1.0 - text_similarity(norm_false2, baseline["norm"])
            reproduced = d_tf2 >= threshold and d_tb2 <= 0.6 * d_tf2 and d_fb2 >= 0.5 * d_tf2
        score = confidence_score(60, reproduced=2 if reproduced else 1, noisy=baseline["noise"] > 0.15,
                                 cached=true_resp.from_cache or false_resp.from_cache)
        checks = [
            check("baseline_stability", "pass" if baseline["noise"] < 0.25 else "info",
                  "control-request noise %.2f; required difference %.2f" % (baseline["noise"], threshold)),
            check("payload_echo_removed", "pass", "payload strings stripped from both bodies before comparison"),
            check("true_matches_baseline", "pass", "true-probe differs from baseline by %.2f vs %.2f total" % (d_tb, d_tf)),
            check("false_differs", "pass", "false-probe differs from baseline by %.2f" % d_fb),
            check("reproduced", "pass" if reproduced else "info", "second identical probe round"),
        ]
        report.add(finding("sqli", "sqli", "Boolean-based SQL injection differential on parameter '%s'" % item["param"],
                           "MEDIUM", score, true_url,
                           ["True-condition probe (%s) stays close to the normal page (difference %.0f%%) while the "
                            "false-condition probe (%s) changes it materially (difference %.0f%%)."
                            % (true_payload, 100 * d_tb, false_payload, 100 * d_tf),
                            "Control requests vary by only %.0f%% (noise floor)." % (100 * baseline["noise"]),
                            "Page lengths: baseline %d B, true %d B, false %d B."
                            % (len(baseline["body"]), len(true_resp.body), len(false_resp.body))],
                           "The differential suggests the parameter is evaluated in a query. Verify manually in staging; "
                           "response differences can have benign causes.",
                           parameter=item["param"], checks=checks, status="probable" if reproduced else "lead",
                           test_case=test_case(
                               ["Send the true probe, then the false probe, then the original URL",
                                "Compare response bodies with the payload text removed"],
                               curl_command("GET", true_url),
                               "true-probe similar to baseline; false-probe clearly different",
                               control=curl_command("GET", false_url))))
        return True
    return False


TIME_PAYLOADS = [
    ("MySQL/MariaDB SLEEP", "1 AND (SELECT SLEEP(4))"),
    ("PostgreSQL pg_sleep", "1 AND (SELECT pg_sleep(4))"),
    ("MSSQL WAITFOR", "1'; WAITFOR DELAY '0:0:4'--"),
]


def probe_time_based(ctx, client, candidates):
    report, console = ctx.report, ctx.console
    console.info("Time-based confirmation (opt-in) on %d lead parameter(s) ..." % len(candidates))
    for item, baseline in candidates:
        control_url = replace_param(item["url"], item["param"], "1 AND 1=1")
        control = client.get(control_url, engine="sqli")
        control_ms = control.ms
        for label, payload in TIME_PAYLOADS:
            if ctx.budget.used >= ctx.budget.maximum:
                return
            probe_url = replace_param(item["url"], item["param"], payload)
            started = time.time()
            response = client.get(probe_url, engine="sqli")
            elapsed = time.time() - started
            if response.ok and waf_blocked_response(response):
                ctx.waf_blocked(probe_url, response)
                continue
            delayed = elapsed >= max(3.2, control_ms / 1000.0 + 2.5)
            repeat_delayed = False
            if delayed:
                started = time.time()
                repeat = client.get(probe_url, engine="sqli")
                repeat_elapsed = time.time() - started
                repeat_delayed = repeat.ok and repeat_elapsed >= max(3.2, control_ms / 1000.0 + 2.5)
            if delayed and repeat_delayed:
                score = confidence_score(80, reproduced=2, specific=True)
                report.add(finding("sqli", "sqli", "Time-based SQL injection response on parameter '%s'" % item["param"],
                                   "HIGH", score, probe_url,
                                   ["The %s payload delayed the response to %.1fs (control %.1fs), reproduced on a second request."
                                    % (label, elapsed, control_ms / 1000.0),
                                    "This is bounded: one 4-second sleep per request, two requests total."],
                                   "The parameter reaches a database interpreter. Investigate and parameterise immediately.",
                                   parameter=item["param"],
                                   checks=[check("control_request_fast", "pass", "%.1fs" % (control_ms / 1000.0)),
                                           check("delay_reproduced", "pass", "two consecutive delayed responses"),
                                           check("bounded_load", "pass", "4s sleep, single parameter")],
                                   status="confirmed",
                                   test_case=test_case(["Run the curl command twice with a stopwatch"],
                                                       curl_command("GET", probe_url),
                                                       "Response returns after ~4s both times",
                                                       control=curl_command("GET", control_url))))
                break
            console.dim("time-based %s on %s: %.1fs (not confirmed)" % (label, item["param"], elapsed))


# ---------------------------------------------------------------------------
# XSS engine
# ---------------------------------------------------------------------------

RAW_TEXT_TAGS = ("script", "style", "textarea", "title", "noscript", "xmp", "iframe")


def classify_context(body, index):
    """Classify where position `index` sits in the HTML: comment/rawtext/tag/attribute/html."""
    head = body[:index]
    comment_open = head.rfind("<!--")
    comment_close = head.rfind("-->")
    if comment_open > comment_close and comment_open != -1:
        return "comment"
    for tag in RAW_TEXT_TAGS:
        open_at = head.rfind("<" + tag)
        if open_at == -1:
            continue
        close_at = body.find("</" + tag, open_at)
        if close_at == -1 or close_at > index:
            return tag if tag in ("script", "style") else "rawtext"
    tag_open = head.rfind("<")
    tag_close = head.rfind(">")
    if tag_open > tag_close and tag_open != -1:
        inside = head[tag_open:index]
        quotes = [(m.start(), m.group(1)) for m in re.finditer(r"""=\s*(['"])""", inside)]
        if quotes:
            quote_start, quote_char = quotes[-1]
            remainder = inside[quote_start + 2:]
            if remainder.count(quote_char) % 2 == 0:
                return "attribute"
        return "tag"
    return "html"


def engine_xss(ctx, client, param_urls):
    cfg, report, console = ctx.cfg, ctx.report, ctx.console
    console.info("XSS engine: reflection analysis on GET parameters ...")
    cache = {}
    items = unique_params(ctx, param_urls)
    tested = 0
    for item in items:
        if ctx.budget.used >= ctx.budget.maximum:
            break
        baseline = get_baseline(ctx, client, item["url"], cache)
        if not baseline.get("ok"):
            continue
        tested += 1
        probe_reflection(ctx, client, item, baseline)
    console.ok("XSS engine: %d parameters screened for reflection" % tested)
    report.data.setdefault("engines", {})["xss"] = {"parameters_screened": tested}


def probe_reflection(ctx, client, item, baseline):
    """Two decisive probes: a <b>MARKER</b> wrapper proves markup survives; a quote
    probe proves quote characters survive. Escaped reflections never raise findings."""
    report = ctx.report
    marker = "BGX" + random_hex(8).upper()
    marker_url = replace_param(item["url"], item["param"], marker)
    marker_resp = client.get(marker_url, engine="xss")
    if not marker_resp.ok or marker not in marker_resp.body:
        return
    if marker in (baseline["body"] or ""):
        return  # marker present without being sent - never report
    occurrences = [m.start() for m in re.finditer(re.escape(marker), marker_resp.body)][:3]
    contexts = [classify_context(marker_resp.body, pos) for pos in occurrences]
    context = contexts[0] if contexts else "html"
    if context in ("comment", "rawtext", "style"):
        report.observe("xss_non_executable_context", marker_url,
                       "Marker reflected unescaped but inside a %s context; not executable there." % context)
        return

    if context in ("html", "tag"):
        tag_payload = "<b>" + marker + "</b>"
        tag_url = replace_param(item["url"], item["param"], tag_payload)
        tag_resp = client.get(tag_url, engine="xss")
        tag_raw = bool(tag_resp.ok and not waf_blocked_response(tag_resp)
                       and ("<b>" + marker + "</b>") in tag_resp.body
                       and ("&lt;b&gt;" + marker) not in tag_resp.body)
        if waf_blocked_response(tag_resp):
            ctx.waf_blocked(tag_url, tag_resp)
        if not tag_raw:
            report.observe("xss_escaped_reflection", marker_url,
                           "Marker reflected (context: %s) but markup is HTML-escaped or blocked; no finding." % context)
            return
        title = "Reflected HTML injection in GET parameter '%s' (%s context)" % (item["param"], context)
        severity, score = "HIGH", 78
        evidence = [
            "The wrapper <b>MARKER</b> built from the marker was reflected literally: %s appears raw in the HTML." % tag_payload,
            "Reflection context: %s (determined from the surrounding HTML)." % context,
            short(excerpt_around(tag_resp.body, marker, 90), 400),
            "No script execution payload was sent and no browser automation was used.",
        ]
        checks = [
            check("tag_probe_survived", "pass", "<b>MARKER</b> present unescaped"),
            check("escaped_variant_absent", "pass", "&lt;b&gt; form not present"),
            check("marker_unique_per_request", "pass", "random marker, absent from baseline"),
            check("baseline_absent", "pass", "control response contains no marker"),
            check("reproduced", "info", "marker re-requested"),
            check("waf", "pass" if not waf_blocked_response(tag_resp) else "info",
                  "edge protection response checked"),
        ]
        probe_for_curl = tag_url
    else:
        quote_payload = marker + "\"'"
        quote_url = replace_param(item["url"], item["param"], quote_payload)
        quote_resp = client.get(quote_url, engine="xss")
        quote_raw = bool(quote_resp.ok and not waf_blocked_response(quote_resp)
                         and quote_payload in quote_resp.body)
        if waf_blocked_response(quote_resp):
            ctx.waf_blocked(quote_url, quote_resp)
        if not quote_raw:
            report.observe("xss_escaped_reflection", marker_url,
                           "Marker reflected (context: %s) but quote characters are escaped or blocked; no finding." % context)
            return
        title = "Reflected value breaks out of %s context in GET parameter '%s'" % (context, item["param"])
        severity, score = "MEDIUM", 62
        evidence = [
            "The quote characters \" and ' were reflected unescaped inside a %s context." % context,
            short(excerpt_around(quote_resp.body, marker, 90), 400),
            "No script execution payload was sent and no browser automation was used.",
        ]
        checks = [
            check("quote_probe_survived", "pass", "raw quote characters present"),
            check("context", "pass", context),
            check("baseline_absent", "pass", "control response contains no marker"),
            check("reproduced", "info", "marker re-requested"),
        ]
        probe_for_curl = quote_url

    repeat_resp = client.get(marker_url, engine="xss")
    reproduced = bool(repeat_resp.ok and marker in repeat_resp.body)
    if reproduced:
        for entry in checks:
            if entry["name"] == "reproduced":
                entry["result"] = "pass"
    csp = marker_resp.header("content-security-policy") or ""
    csp_blocks_inline = bool(csp) and "unsafe-inline" not in csp and "unsafe-eval" not in csp
    if csp_blocks_inline:
        score = max(30, score - 20)
        checks.append(check("csp_inline", "info", "CSP appears to block inline script; severity reduced"))
    report.add(finding("xss", "xss", title, severity,
                       confidence_score(score, reproduced=2 if reproduced else 1,
                                        cached=marker_resp.from_cache, specific=True),
                       marker_url, evidence,
                       "Apply context-aware output encoding for this parameter and add allow-list validation.",
                       parameter=item["param"], checks=checks, status="probable" if reproduced else "lead",
                       test_case=test_case(
                           ["Open the probe URL in an authorized browser",
                            "View source and confirm the marker text appears without HTML escaping"],
                           curl_command("GET", probe_for_curl),
                           "Literal marker text present in the HTML source (not HTML-escaped)",
                           control=curl_command("GET", item["url"]),
                           note="This tool never sends executable payloads; confirm exploitability manually.")))

# ===========================================================================
# PART 5b - URL handling (open redirect / SSRF markers), authentication,
#           IDOR, API security, file-upload validation, exposure paths
# ===========================================================================

def engine_url_handling(ctx, client, param_urls):
    cfg, report, console = ctx.cfg, ctx.report, ctx.console
    console.info("URL-handling engine: open redirect + SSRF markers on URL-like parameters ...")
    items = [item for item in unique_params(ctx, param_urls) if item["param"].lower() in URL_PARAM_HINTS_SET]
    console.dim("%d URL-like parameter instance(s) selected" % len(items))
    for item in items[:8]:
        if ctx.budget.used >= ctx.budget.maximum:
            break
        probe_open_redirect(ctx, client, item)
        if cfg.callback_url:
            probe_ssrf_marker(ctx, client, item)
    report.data.setdefault("engines", {})["url_handling"] = {"url_like_params": min(len(items), 8)}
    if cfg.callback_url and ctx.oob_markers:
        console.ok("SSRF markers injected: %d (check your callback listener; confirm them in the report prompts)" % len(ctx.oob_markers))


def probe_open_redirect(ctx, client, item):
    report = ctx.report
    marker = random_hex(8)
    payload = "https://%s/%s" % (REDIRECT_MARKER_HOST, marker)
    probe_url = replace_param(item["url"], item["param"], payload)
    response = client.get(probe_url, engine="redirect")
    redirected_to = ""
    if response.ok and response.status in (301, 302, 303, 307, 308):
        redirected_to = response.header("location") or (response.hops[-1][1] if response.hops else "")
    elif response.blocked_redirect and response.redirect_target:
        redirected_to = response.redirect_target
    if redirected_to and REDIRECT_MARKER_HOST in redirected_to:
        meta_refresh = re.search(r"""http-equiv=["']?refresh["']?[^>]*url=([^"'>]+)""", response.body[:200_000], re.I)
        via = "Location header" if response.status in (301, 302, 303, 307, 308) else "meta refresh"
        if meta_refresh and REDIRECT_MARKER_HOST not in meta_refresh.group(1):
            return
        report.add(finding("redirect", "open-redirect",
                           "Open redirect via GET parameter '%s'" % item["param"], "MEDIUM", 85, probe_url,
                           ["The endpoint redirected (HTTP %s) to %s using the %s." % (response.status, payload, via),
                            "The redirect target is fully attacker-controlled."],
                           "Validate redirect targets against an allowlist of trusted destinations; avoid user-supplied URLs.",
                           parameter=item["param"],
                           checks=[check("redirect_target_external", "pass", redirected_to[:200]),
                                   check("reproducible", "pass", "header-based, deterministic"),
                                   check("out_of_scope_never_followed", "pass", "the scanner never fetched the marker host")],
                           status="confirmed",
                           test_case=test_case(["Send the probe request and inspect the Location header"],
                                               curl_command("GET", probe_url),
                                               "HTTP 3xx with Location pointing at %s" % REDIRECT_MARKER_HOST)))


def validate_callback_url(callback_url):
    """Only user-controlled public hosts are allowed. Local/private/metadata targets refused."""
    try:
        parsed = urllib.parse.urlsplit(callback_url)
    except Exception:
        return None, "unparseable callback URL"
    if parsed.scheme not in ("http", "https"):
        return None, "callback must be http(s)"
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return None, "callback has no hostname"
    for blocked in CALLBACK_BLOCKED_HOSTS:
        if host == blocked:
            return None, "loopback and metadata endpoints are refused"
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        octets = [int(octet) for octet in host.split(".")]
        if octets[0] in (10, 127) or (octets[0] == 192 and octets[1] == 168) or \
                (octets[0] == 172 and 16 <= octets[1] <= 31) or (octets[0] == 169 and octets[1] == 254):
            return None, "private-range callback refused; use a public host you control"
    return parsed, None


def probe_ssrf_marker(ctx, client, item):
    cfg, report = ctx.cfg, ctx.report
    parsed, error = validate_callback_url(cfg.callback_url)
    if error:
        report.observe("ssrf_callback_rejected", item["url"], "Callback not used: %s" % error)
        return
    marker = random_hex(10)
    callback = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "/" + marker, "", ""))
    probe_url = replace_param(item["url"], item["param"], callback)
    response = client.get(probe_url, engine="ssrf")
    ctx.oob_markers.append({
        "marker": marker, "parameter": item["param"], "url": probe_url, "callback": callback,
        "response_status": response.status, "host": parsed.netloc,
        "instruction": "A hit on %s (path /%s) proves the server fetched the URL: SSRF confirmed." % (parsed.netloc, marker),
    })


def confirm_oob_markers(ctx):
    """Interactive confirmation loop for out-of-band SSRF markers."""
    cfg, report, console = ctx.cfg, ctx.report, ctx.console
    if not ctx.oob_markers:
        return
    console.line()
    console.info("%d SSRF marker(s) were injected. Check the listener you provided (%s) for incoming requests."
                 % (len(ctx.oob_markers), cfg.callback_url))
    for index, entry in enumerate(ctx.oob_markers[:12], 1):
        console.dim("%d) marker %s  param %s  callback path /%s" % (index, entry["marker"], entry["parameter"], entry["marker"]))
    answer = input("Enter marker(s) that arrived, comma-separated (Enter = none arrived): ").strip()
    arrived = {token.strip() for token in answer.split(",") if token.strip()}
    if not arrived:
        report.note_limitation("SSRF markers were injected but no callback hits were confirmed during the session; "
                               "check the listener later and re-open the JSON report (section oob_markers).")
        return
    for entry in ctx.oob_markers:
        if entry["marker"] in arrived:
            report.add(finding("ssrf", "ssrf", "SSRF confirmed via out-of-band callback (parameter '%s')" % entry["parameter"],
                               "HIGH", 90, entry["url"],
                               ["The marker URL %s was injected into parameter '%s'." % (entry["callback"], entry["parameter"]),
                                "Your listener received a request for it, proving a server-side fetch."],
                               "Do not let the application fetch user-supplied URLs, or restrict fetches to an allowlist "
                               "resolving only to public addresses (block link-local and metadata ranges).",
                               parameter=entry["parameter"],
                               checks=[check("user_confirmed_callback", "pass", "marker %s seen on listener" % entry["marker"]),
                                       check("marker_unique", "pass", "single-use random marker")],
                               status="confirmed",
                               test_case=test_case(["Repeat the probe request", "Observe the callback arriving on your listener"],
                                                   curl_command("GET", entry["url"]),
                                                   "HTTP request for /%s appears on the listener" % entry["marker"])))


# ---------------------------------------------------------------------------
# Authentication engine
# ---------------------------------------------------------------------------

def engine_authentication(ctx, anon_client, auth_client=None):
    report, console = ctx.report, ctx.console
    console.info("Authentication engine: login surfaces, cookie flags, session tokens ...")
    probe_cookie_flags(ctx)
    probe_login_surfaces(ctx, anon_client)
    probe_basic_auth(ctx)
    if auth_client:
        probe_jwt(ctx, auth_client)
        probe_unauthenticated_access(ctx, anon_client, auth_client)
    else:
        report.note_limitation("Authentication deep checks (JWT analysis, missing-auth verification) need one or two "
                               "authorized test-account cookies; the anonymous scan cannot test them.")
    report.data.setdefault("engines", {})["authentication"] = {
        "login_surfaces": len(ctx.login_surfaces), "cookies": len(report.data.get("cookie_inventory", []))}


def probe_cookie_flags(ctx):
    report = ctx.report
    for cookie in report.data.get("cookie_inventory", []):
        if not cookie.get("session_like"):
            continue
        if not cookie.get("secure"):
            report.add(finding("auth", "session", "Session cookie '%s' set without Secure flag" % cookie["name"],
                               "MEDIUM", 70, "https://" + (cookie["host"] or ctx.cfg.target) + "/",
                               ["Set-Cookie: %s" % cookie["header"],
                                "Without Secure the cookie may be sent over plain HTTP."],
                               "Add the Secure attribute to session cookies.", status="probable",
                               checks=[check("session_like_name", "pass", cookie["name"]),
                                       check("flag_absent", "pass", "Secure missing from Set-Cookie")]))
        if not cookie.get("httponly"):
            report.add(finding("auth", "session", "Session cookie '%s' set without HttpOnly flag" % cookie["name"],
                               "LOW", 65, "https://" + (cookie["host"] or ctx.cfg.target) + "/",
                               ["Set-Cookie: %s" % cookie["header"],
                                "Without HttpOnly, JavaScript (including injected script) can read the cookie."],
                               "Add HttpOnly to session cookies.", status="probable"))
        if not cookie.get("samesite"):
            report.observe("cookie_samesite", "https://" + cookie["host"] + "/",
                           "Session cookie '%s' has no SameSite attribute (browsers default to Lax)" % cookie["name"])


def probe_login_surfaces(ctx, anon_client):
    report = ctx.report
    seen_login_pages = set()
    for form in ctx.login_surfaces[:2]:
        page = form.get("page", "")
        if page in seen_login_pages:
            continue
        seen_login_pages.add(page)
        action = form.get("action") or ""
        page = form.get("page", "")
        if action.startswith("http:") or (page.startswith("http:") and not action.startswith("https")):
            report.add(finding("auth", "authentication", "Login form submits over unencrypted HTTP", "HIGH", 85, page,
                               ["A form with a password field posts to %s (plaintext)." % short(action, 140)],
                               "Serve the login flow over HTTPS and redirect plain-HTTP requests.", status="probable"))
        if form.get("method") == "GET":
            report.add(finding("auth", "authentication", "Password field submitted via GET", "MEDIUM", 80, page,
                               ["The login form uses method GET; the password would appear in URLs, browser history and access logs."],
                               "Use POST for credential submission.", status="probable"))
        csrf_like = [name for name in form.get("hidden_fields", [])
                     if re.search(r"(?i)(csrf|_token|authenticity|requestverification|nonce)", name)]
        response = anon_client.get(page, engine="auth")
        body = response.body[:300_000] if response.ok else ""
        if not csrf_like:
            samesite = any(c.get("samesite", "").lower() in ("lax", "strict")
                           for c in report.data.get("cookie_inventory", []))
            report.add(finding("auth", "csrf", "Login form has no visible CSRF token", "LOW", 50,
                               page,
                               ["No hidden field matching common CSRF names was found on the form.",
                                "SameSite session cookie present: %s (mitigates most login CSRF)." % ("yes" if samesite else "no")],
                               "Add a CSRF token to the form or ensure SameSite=Lax/Strict session cookies.",
                               status="lead",
                               checks=[check("static_analysis_only", "pass", "framework may use header-based protection")]))
        mfa = bool(re.search(r"(?i)(two[- ]factor|2fa|otp|one[- ]time (code|password)|verification code|authenticator)", body))
        report.data.setdefault("login_surfaces", []).append({
            "page": page, "action": action, "method": form.get("method"),
            "fields": form.get("fields", []), "hidden_fields": form.get("hidden_fields", []),
            "csrf": bool(csrf_like), "mfa_indicators": mfa,
            "minlength": (re.search(r"""password[^>]*minlength=["']?(\d+)""", body, re.I) or [None, ""])[1],
        })


def probe_basic_auth(ctx):
    report = ctx.report
    for page in report.pages[:40]:
        if page.get("status") == 401:
            report.observe("basic_auth_challenge", page.get("url", ""), "HTTP 401 challenge observed during crawl")


def decode_jwt(token):
    try:
        head_b64, payload_b64, signature_b64 = token.split(".")
        pad = lambda part: part + "=" * (-len(part) % 4)
        header = json.loads(base64.urlsafe_b64decode(pad(head_b64)))
        payload = json.loads(base64.urlsafe_b64decode(pad(payload_b64)))
        return header, payload, (head_b64, payload_b64, signature_b64)
    except Exception:
        return None


def probe_jwt(ctx, auth_client):
    """Analyse the supplied session cookie if it is a JWT; test alg=none acceptance."""
    cfg, report = ctx.cfg, ctx.report
    if not cfg.cookie_a:
        return
    decoded = None
    token_name, token_value = None, None
    try:
        simple = http.cookies.SimpleCookie()
        simple.load(cfg.cookie_a)
    except Exception:
        simple = {}
    for key, morsel in simple.items():
        candidate = morsel.value
        if candidate.startswith("eyJ") and "." in candidate:
            decoded = decode_jwt(candidate)
            if decoded:
                token_name, token_value = key, candidate
                break
    if not decoded:
        for part in (cfg.cookie_a or "").split(";"):
            if "=" in part:
                name, value = part.split("=", 1)
                if value.strip().startswith("eyJ"):
                    decoded = decode_jwt(value.strip())
                    if decoded:
                        token_name, token_value = name.strip(), value.strip()
                        break
    if not decoded:
        return
    header, payload, _ = decoded
    report.data["jwt_analysis"] = {"cookie": token_name, "header": header, "payload_keys": sorted(payload.keys()),
                                   "alg": header.get("alg"), "has_exp": "exp" in payload}
    if "exp" not in payload:
        report.add(finding("auth", "session", "JWT session token has no expiry claim", "LOW", 70, "https://" + cfg.target + "/",
                           ["The supplied account-A cookie contains a JWT without an 'exp' claim; it cannot expire server-side."],
                           "Issue JWTs with short expiries and a refresh mechanism.", status="probable"))
    if str(header.get("alg", "")).lower().startswith("hs"):
        report.observe("jwt_hs256", "https://" + cfg.target + "/",
                       "JWT uses %s; secret strength was not tested (no secret brute-force)." % header.get("alg"))
    # alg=none acceptance test on one auth-only URL
    if ctx.auth_only_urls and token_name:
        target_url = sorted(ctx.auth_only_urls)[0]
        none_header = dict(header)
        none_header["alg"] = "none"
        forged = base64.urlsafe_b64encode(json.dumps(none_header).encode()).rstrip(b"=").decode() + "." + \
            base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode() + "."
        tampered_cookie = re.sub(r"(?i)(%s\s*=\s*)[^;]+" % re.escape(token_name),
                                 lambda m: m.group(1) + forged, cfg.cookie_a, count=1)
        tampered_client = WebClient(cfg, ctx.console, ctx.throttle, ctx.budget, ctx.ledger, "tampered",
                                    cookie_header=tampered_cookie,
                                    session_host=auth_client.restrict_host,
                                    session_secure=getattr(auth_client, "session_secure", True))
        anon = ctx.anon.get(target_url, engine="auth")
        real = auth_client.get(target_url, engine="auth")
        forged_resp = tampered_client.get(target_url, engine="auth")
        accepted = forged_resp.ok and real.ok and anon.ok and \
            text_similarity(normalize_body(forged_resp.body), normalize_body(real.body)) >= 0.92 and \
            text_similarity(normalize_body(forged_resp.body), normalize_body(anon.body)) < 0.92
        report.data["jwt_alg_none_test"] = {"url": target_url, "accepted": accepted,
                                            "forged_status": forged_resp.status, "real_status": real.status,
                                            "anon_status": anon.status}
        if accepted:
            report.add(finding("auth", "auth-bypass", "JWT signature not enforced (alg=none accepted)", "CRITICAL", 92,
                               target_url,
                               ["A token forged with header alg=none and an empty signature was accepted: HTTP %s, body matches "
                                "the authenticated response (similarity high)." % forged_resp.status,
                                "Anonymous response: HTTP %s. Authenticated response: HTTP %s." % (anon.status, real.status)],
                               "Reject unsigned JWTs; pin the algorithm server-side and verify signatures.",
                               checks=[check("forged_token_accepted", "pass", "HTTP %s like authenticated" % forged_resp.status),
                                       check("anonymous_differs", "pass", "anonymous body differs"),
                                       check("single_use_marker", "pass", "test token derived from account A only")],
                               status="confirmed",
                               test_case=test_case(["Forge a token by setting alg=none and an empty signature",
                                                    "Send it as the %s cookie" % token_name],
                                                   curl_command("GET", target_url, {"Cookie": "<forged alg=none token>"}),
                                                   "HTTP %s with authenticated content" % real.status,
                                                   note="Forged token derived from your own account-A session.")))


def probe_unauthenticated_access(ctx, anon_client, auth_client):
    report, console = ctx.report, ctx.console
    candidates = sorted(ctx.auth_only_urls)[:12]
    if not candidates:
        return
    console.dim("%d authenticated-only URL(s); checking anonymous reachability ..." % len(candidates))
    for url in candidates:
        if ctx.budget.used >= ctx.budget.maximum:
            break
        anon = anon_client.get(url, engine="auth")
        if not anon.ok or anon.status in (401, 403):
            continue
        if anon.blocked_redirect or (anon.hops and anon.status in (301, 302, 303, 307, 308)):
            continue
        if looks_like_login(anon.body[:200_000]):
            continue
        real = auth_client.get(url, engine="auth")
        similar = real.ok and text_similarity(normalize_body(anon.body), normalize_body(real.body)) >= 0.90
        if similar:
            report.add(finding("auth", "access-control", "Authenticated-only page reachable without authentication", "MEDIUM",
                               confidence_score(70, specific=True), url,
                               ["The page was discovered only inside the account-A session, but an anonymous request returns HTTP %s "
                                "with near-identical content (similarity high)." % anon.status],
                               "Verify this page is meant to be public; if not, enforce server-side authorization checks.",
                               checks=[check("found_in_authenticated_session_only", "pass", "absent from anonymous crawl"),
                                       check("anonymous_not_login_page", "pass", "no password input in response"),
                                       check("content_matches_authenticated", "pass", "similarity >= 0.90"),
                                       check("no_data_extraction", "pass", "bodies compared, not stored in the report")],
                               status="probable",
                               test_case=test_case(["Open the URL in a fresh incognito browser"],
                                                   curl_command("GET", url),
                                                   "Same content as the authenticated view"),
                               control=curl_command("GET", url)))
        else:
            report.observe("anonymous_page_differs", url, "Anonymous response differs from authenticated content (probably public shell)")


# ---------------------------------------------------------------------------
# IDOR engine (requires two test accounts)
# ---------------------------------------------------------------------------

OBJECT_ID_HINT = re.compile(r"(?i)(^|[/?#&_=])(id|uid|user_?id|account|account_?id|order|order_?id|invoice|doc|document|file|record|customer|member|ref|no|num)(=|/|$)|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def object_reference_urls(ctx):
    candidates, pattern_seen = [], {}
    for url in sorted(ctx.auth_only_urls):
        parsed = urllib.parse.urlsplit(url)
        haystack = parsed.path + "?" + parsed.query
        if not OBJECT_ID_HINT.search(haystack):
            continue
        normalized = re.sub(r"\d{2,}", "N", parsed.path + "|" + parsed.query)
        if pattern_seen.get(normalized, 0) >= 2:
            continue
        pattern_seen[normalized] = pattern_seen.get(normalized, 0) + 1
        candidates.append(url)
    return candidates[:12]


def engine_idor(ctx, anon_client, client_a, client_b):
    cfg, report, console = ctx.cfg, ctx.report, ctx.console
    console.info("IDOR engine: object-level authorization between the two test accounts ...")
    if not (cfg.cookie_a and cfg.cookie_b):
        report.note_limitation("IDOR testing requires two test-account cookies (account A and B). None were supplied, "
                               "so object-level authorization was not verified.")
        report.data.setdefault("engines", {})["idor"] = {"skipped": "no test accounts"}
        return
    candidates = object_reference_urls(ctx)
    console.dim("%d object-reference URL(s) from the authenticated crawl" % len(candidates))
    confirmed = 0
    for url in candidates:
        if ctx.budget.used >= ctx.budget.maximum:
            break
        response_a = client_a.get(url, engine="idor")
        response_b = client_b.get(url, engine="idor")
        response_anon = anon_client.get(url, engine="idor")
        if not (response_a.ok and response_b.ok and response_anon.ok):
            continue
        anon_login = response_anon.status in (401, 403) or looks_like_login(response_anon.body[:200_000]) or response_anon.blocked_redirect
        similarity = text_similarity(normalize_body(response_a.body), normalize_body(response_b.body))
        anon_similarity = text_similarity(normalize_body(response_a.body), normalize_body(response_anon.body))
        personalized = anon_similarity < 0.90
        if anon_login and similarity >= 0.90 and personalized:
            confirmed += 1
            report.add(finding("idor", "idor", "Object readable by an unrelated account (IDOR) - %s" % short(url, 110),
                               "HIGH", confidence_score(85, reproduced=2, specific=True), url,
                               ["Account A fetched this object normally (HTTP %d, %d bytes)." % (response_a.status, response_a.bytes),
                                "Account B fetched the SAME object URL without modification: HTTP %d, %d bytes, body similarity %.2f."
                                % (response_b.status, response_b.bytes, similarity),
                                "Anonymous request: HTTP %s (%s)." % (response_anon.status,
                                                                      "login/challenge" if anon_login else "public")],
                               "Enforce object-level authorization: check that the session owner matches the object owner on every request.",
                               checks=[check("requires_authentication", "pass", "anonymous request blocked"),
                                       check("second_account_reads_object", "pass", "similarity %.2f" % similarity),
                                       check("page_personalized", "pass", "anonymous body differs (similarity %.2f)" % anon_similarity),
                                       check("no_data_extraction", "pass", "response bodies are not stored in this report"),
                                       check("reproduced", "pass", "two independent reads")],
                               status="confirmed",
                               test_case=test_case(
                                   ["Log in as account B in a browser", "Open the object URL discovered under account A"],
                                   curl_command("GET", url, {"Cookie": "<account-B cookie>"}),
                                   "Object renders exactly as for account A",
                                   note="Only your own two test accounts were used; response contents were not recorded.")))
        elif not anon_login and response_anon.status == 200:
            report.observe("idor_public_object", url, "Object URL is publicly readable (not an IDOR case)")
    console.ok("IDOR: %d object(s) readable cross-account" % confirmed)
    report.data.setdefault("engines", {})["idor"] = {"objects_tested": len(candidates), "confirmed": confirmed}


# ---------------------------------------------------------------------------
# API security engine
# ---------------------------------------------------------------------------

def walk_json_keys(data, path="$", depth=0, out=None):
    out = out if out is not None else []
    if depth > 4 or len(out) > 200:
        return out
    if isinstance(data, dict):
        for key, value in data.items():
            out.append((str(key), value, path))
            walk_json_keys(value, path + "." + str(key), depth + 1, out)
    elif isinstance(data, list):
        for item in data[:10]:
            walk_json_keys(item, path + "[]", depth + 1, out)
    return out


def scan_json_sensitive(report, url, data):
    hits, seen = [], set()
    for key, value, path in walk_json_keys(data):
        lowered = key.lower()
        if lowered.startswith(("is_", "has_", "count_", "total_")):
            continue
        if isinstance(value, (bool, list, dict)) or value is None:
            continue
        text = str(value)
        if not text or text.lower() in ("", "null", "none", "true", "false", "***", "changeme", "redacted"):
            continue
        tier = None
        for candidate_tier in (1, 2, 3):
            for regex in SENSITIVE_KEY_RES[candidate_tier]:
                if regex.match(lowered) or lowered == regex.pattern.strip("^$").replace("(^|\\b|_)", "").replace("($|\\b|_)", ""):
                    tier = candidate_tier
                    break
            if tier:
                break
        if not tier:
            continue
        dedupe = (tier, lowered, path.split("[")[0])
        if dedupe in seen:
            continue
        seen.add(dedupe)
        hits.append({"tier": tier, "key": key, "path": path, "preview": (text[:4] + "…") if len(text) > 8 else "…" * len(text)})
        if len(hits) >= 8:
            break
    severity_map = {1: "HIGH", 2: "MEDIUM", 3: "LOW"}
    for hit in hits[:6]:
        title = "Sensitive field '%s' returned by API response (%s)" % (hit["key"], short(url, 110))
        report.add(finding("api", "data-exposure", title, severity_map[hit["tier"]],
                           confidence_score({1: 70, 2: 55, 3: 45}[hit["tier"]]), url,
                           ["JSON key '%s' at %s carries a non-empty value (shown truncated: %s)." % (hit["key"], hit["path"], hit["preview"]),
                            "Decide from the business context whether this endpoint should return it unauthenticated."],
                           "Mask or remove sensitive fields from API responses; enforce authentication and field-level filtering.",
                           checks=[check("key_matches_sensitive_list", "pass", "tier %d" % hit["tier"]),
                                   check("value_nonempty", "pass", "not null/boolean/placeholder"),
                                   check("manual_validation_needed", "info", "field may be intentionally public")],
                           status="lead",
                           test_case=test_case(["Fetch the endpoint"], curl_command("GET", url),
                                               "JSON containing key '%s'" % hit["key"])))


def engine_api_security(ctx, anon_client, auth_client=None):
    cfg, report, console = ctx.cfg, ctx.report, ctx.console
    console.info("API security engine: probing mapped endpoints (GET/OPTIONS only) ...")
    endpoints = {}
    for path, item in (report.data.get("api_candidates") or {}).items():
        endpoints.setdefault(path, {"url": item["url"], "methods": set(item.get("methods") or []),
                                    "sources": item.get("sources", []), "host": item.get("host", "")})
    for item in getattr(ctx, "api_doc_endpoints", []) or []:
        parsed = urllib.parse.urlsplit(item["url"])
        endpoints.setdefault(parsed.netloc + parsed.path, {"url": item["url"], "methods": set(item.get("methods") or []),
                                                           "sources": ["openapi-document"], "host": parsed.netloc})
    tested = 0
    for key, endpoint in list(endpoints.items())[: cfg.max_apis]:
        if ctx.budget.used >= ctx.budget.maximum:
            break
        url = endpoint["url"]
        if not cfg.in_scope(url):
            continue
        tested += 1
        record = {"url": url, "host": endpoint.get("host", ""), "methods": sorted(endpoint["methods"]),
                  "sources": [short(s, 120) for s in endpoint["sources"]][:3]}
        anon = anon_client.get(url, engine="api")
        record["anonymous_status"] = anon.status
        record["anonymous_ctype"] = anon.content_type
        if anon.ok and anon.is_json():
            data = json_try_loads(anon.body)
            if isinstance(data, dict):
                scan_json_sensitive(report, url, data)
                if any(key_part in key.lower() for key_part in ("admin", "internal", "private", "debug", "config", "user", "account", "order", "invoice")):
                    report.add(finding("api", "api-exposure", "API endpoint returns JSON without authentication (%s)" % short(url, 110),
                                       "LOW", 55, url,
                                       ["HTTP 200 with JSON from %s; the path suggests restricted data." % short(url, 120)],
                                       "Confirm the endpoint is intentionally public; otherwise require authentication.",
                                       checks=[check("referenced_in_first_party_js", "pass", "discovered via first-party JavaScript or API document"),
                                               check("response_is_json", "pass", anon.content_type)],
                                       status="lead",
                                       test_case=test_case(["Fetch the endpoint anonymously"], curl_command("GET", url),
                                                           "HTTP 200 JSON body")))
            if anon.status and anon.status >= 500:
                for label, pattern in VERBOSE_ERRORS:
                    if re.search(pattern, anon.body[:100_000]):
                        report.add(finding("api", "information-disclosure", "API error response discloses internals (%s)" % label,
                                           "LOW", 60, url, ["HTTP %s body matches: %s" % (anon.status, label)],
                                           "Return structured, generic API errors.", status="lead"))
                        break
        options = anon_client.options(url, engine="api")
        allow = (options.header("allow") or "") + " " + (options.header("access-control-allow-methods") or "")
        unsafe = [m for m in ("PUT", "DELETE", "PATCH") if m in allow.upper()]
        record["allow_header"] = short(allow, 120)
        if unsafe and anon.ok:
            report.observe("api_methods", url, "OPTIONS advertises %s (not exercised by this tool)" % ", ".join(unsafe))
        if auth_client and not anon.from_cache:
            authed = auth_client.get(url, engine="api")
            record["authenticated_status"] = authed.status
            if anon.status in (401, 403) and authed.status == 200:
                report.observe("api_auth_required", url, "Endpoint requires authentication for account A (good)")
            elif anon.ok and authed.ok and text_similarity(normalize_body(anon.body), normalize_body(authed.body)) >= 0.95 \
                    and any(part in key.lower() for part in ("admin", "user", "account", "order", "profile", "me")):
                add_once_per_host(report, "api", "access-control",
                                  "Personal-looking API endpoints return the same data anonymously", "MEDIUM", 60, url,
                                  ["Example: %s - anonymous and authenticated responses are near-identical (similarity high)."
                                   % short(url, 120)],
                                  "Require authentication and scope responses to the session owner.",
                                  checks=[check("anonymous_matches_authenticated", "pass", "similarity >= 0.95"),
                                          check("personal_endpoint_name", "pass", key)],
                                  status="lead")
        # CORS on API endpoints (once per host)
        cors = anon_client.get(url, {"Origin": MARKER_ORIGIN}, engine="api")
        acao = cors.header("access-control-allow-origin")
        acac = (cors.header("access-control-allow-credentials") or "").lower()
        if acao == MARKER_ORIGIN and acac == "true":
            add_once_per_host(report, "api", "cors", "CORS reflects arbitrary origin with credentials", "HIGH", 90, url,
                              ["With Origin: %s the endpoint returned Access-Control-Allow-Origin: %s with credentials enabled."
                               % (MARKER_ORIGIN, acao)],
                              "Use an explicit origin allowlist; never reflect the Origin header when credentials are enabled.",
                              checks=[check("origin_reflected", "pass", "synthetic origin echoed"),
                                      check("credentials_allowed", "pass", "ACAC: true")],
                              status="confirmed")
        report.data.setdefault("api_endpoints_probed", []).append(record)
    console.ok("API engine: %d endpoint(s) probed" % tested)
    report.data.setdefault("engines", {})["api"] = {"endpoints_probed": tested}


# ---------------------------------------------------------------------------
# File-upload validation engine
# ---------------------------------------------------------------------------

UPLOAD_MARKER_PREFIX = "BUGUARD upload validation marker"


def build_multipart(fields, files, boundary, file_field="file"):
    lines = []
    for name, value in fields.items():
        lines += ["--" + boundary, 'Content-Disposition: form-data; name="%s"' % name, "", str(value)]
    for filename, content_type, content in files:
        lines += ["--" + boundary,
                  'Content-Disposition: form-data; name="%s"; filename="%s"' % (file_field, filename),
                  "Content-Type: %s" % content_type, "", content]
    lines += ["--" + boundary + "--", ""]
    return ("\r\n".join(lines)).encode("utf-8", "replace")


def engine_file_upload(ctx, anon_client, auth_client=None):
    cfg, report, console = ctx.cfg, ctx.report, ctx.console
    console.info("File-upload engine: %d upload form(s) discovered" % len(ctx.upload_surfaces))
    client = auth_client or anon_client
    for form in ctx.upload_surfaces[:4]:
        report.data.setdefault("upload_surfaces", []).append({
            "page": form.get("page", ""), "action": form.get("action", ""), "method": form.get("method", "GET").upper(),
            "enctype": form.get("enctype", ""), "accept": form.get("file_accept", ""),
            "fields": form.get("fields", []), "hidden_fields": form.get("hidden_fields", []),
            "session": form.get("session", "anonymous")})
        if (form.get("action") or "").startswith("http:"):
            report.add(finding("upload", "transport", "File upload form served over plain HTTP", "MEDIUM", 70,
                               form.get("page", ""), ["Upload form on %s posts to %s without TLS." % (short(form.get("page", ""), 100), short(form.get("action", ""), 100))],
                               "Serve uploads over HTTPS.", status="probable"))
    if not cfg.upload_test:
        report.note_limitation("File-upload validation probe is opt-in and was not enabled; the server-side validation "
                               "of discovered upload forms was not exercised.")
        report.data.setdefault("engines", {})["upload"] = {"forms": len(ctx.upload_surfaces), "probed": False}
        return
    console.info("Upload probe (opt-in): uploading inert text files to discovered endpoints ...")
    probed = 0
    for form in ctx.upload_surfaces[:2]:
        if ctx.budget.used >= ctx.budget.maximum:
            break
        action = form.get("action") or ""
        if not action or not cfg.in_scope(action) or form.get("method", "POST").upper() == "GET":
            continue
        probed += 1
        marker = random_hex(8)
        fields = {}
        for name in form.get("hidden_fields", [])[:6]:
            fields[name] = (form.get("hidden_values") or {}).get(name, "")
        file_field = "file"
        for name in form.get("fields", []):
            if name not in fields:
                file_field = name
                break
        techs = " ".join((t.get("name", "") or "") for t in (report.data.get("technologies") or {}).values()).lower()
        probes = [("buguard-test-%s.txt" % marker, "text/plain")]
        if "php" in techs:
            probes += [("buguard-test-%s.php" % marker, "application/octet-stream")]
        if "asp" in techs:
            probes += [("buguard-test-%s.aspx" % marker, "application/octet-stream")]
        probes += [("buguard-test-%s.html" % marker, "text/html")]
        probes = probes[:3]
        for filename, content_type in probes:
            if ctx.budget.used >= ctx.budget.maximum:
                break
            content = "%s %s\nThis inert text file was uploaded during an authorized assessment.\nNo executable code is included.\n" % (UPLOAD_MARKER_PREFIX, marker)
            boundary = "BUGUARD" + random_hex(12)
            body = build_multipart(fields, [(filename, content_type, content)], boundary, file_field)
            response = client.request("POST", action, extra_headers={"Content-Type": "multipart/form-data; boundary=" + boundary,
                                                                     "Referer": form.get("page", "")},
                                      data=body, engine="upload")
            report.data.setdefault("upload_probe_log", []).append({
                "action": action, "file": filename, "status": response.status, "bytes": response.bytes,
                "location": short(response.header("location") or response.header("x-buguard-uploaded-url") or "", 200)})
            if not response.ok:
                continue
            if response.status in (400, 403, 415, 422):
                console.dim("  %s rejected (HTTP %s) - validation present" % (filename, response.status))
                continue
            # Look for a URL to the stored file in the response (HTML or JSON)
            stored_url = None
            patterns = (r"""https?://[^\s'"<>]+%s""" % re.escape(filename),
                        r"""(?:href|src|url)["']?\s*[:=]\s*["']([^"']*%s)["']""" % re.escape(filename),
                        r'"(?:url|location|path|file)"\s*:\s*"([^"]*%s)"' % re.escape(filename))
            for index, pattern in enumerate(patterns):
                match = re.search(pattern, response.body[:400_000], re.I)
                if match:
                    candidate = match.group(0) if index == 0 else match.group(1)
                    stored_url = urllib.parse.urljoin(action, candidate)
                    break
            if stored_url and cfg.in_scope(stored_url):
                stored = client.get(stored_url, engine="upload")
                inline = stored.ok and ("text/html" in stored.content_type or "svg" in stored.content_type)
                executes_marker = stored.ok and marker in stored.body
                if executes_marker:
                    executable = filename.endswith((".php", ".asp", ".aspx", ".jsp", ".jspx", ".phtml"))
                    inline_html = inline and filename.endswith((".html", ".htm", ".svg"))
                    if executable:
                        title = "Server accepted and serves an upload with an executable extension (%s)" % filename
                        severity, extra = "HIGH", ("Files with server-executable extensions are accepted and served. "
                                                   "Actual code execution was not tested (inert content only).")
                    elif inline_html:
                        title = "Server accepts HTML/SVG uploads served inline (stored XSS risk) (%s)" % filename
                        severity, extra = "MEDIUM", ("The stored file is served inline from the same origin, so uploaded "
                                                     "script content would execute in visitors' browsers. This probe contained no script.")
                    else:
                        title = "Server accepts arbitrary uploads and serves them from a public URL (%s)" % filename
                        severity, extra = "MEDIUM", "The probe file type was accepted without server-side rejection."
                    report.add(finding("upload", "file-upload", title, severity,
                                       confidence_score(80 if severity == "HIGH" else 70, specific=True), stored_url,
                                       ["The upload endpoint accepted %s and the stored file is retrievable (HTTP %s, %s)."
                                        % (filename, stored.status, stored.content_type or "unknown type"),
                                        "The uploaded content was inert text only - no code was executed by this tool.",
                                        extra],
                                       "Validate uploads server-side by content, store them outside the web root with random names, "
                                       "and serve them with Content-Disposition: attachment from a separate domain.",
                                       checks=[check("upload_accepted", "pass", "HTTP %s" % response.status),
                                               check("stored_file_retrievable", "pass", "HTTP %s" % stored.status),
                                               check("inert_content_only", "pass", "no executable code uploaded"),
                                               check("manual_confirmation_needed", "info", "actual execution was not tested")],
                                       status="probable",
                                       test_case=test_case(["Upload the inert file again", "Fetch the returned URL"],
                                                           curl_command("GET", stored_url),
                                                           "Stored marker text is returned"),
                                       control=curl_command("POST", action)))
            elif response.status == 200:
                console.dim("  %s accepted (HTTP 200) but no stored URL was returned in the response" % filename)
    report.data.setdefault("engines", {})["upload"] = {"forms": len(ctx.upload_surfaces), "endpoints_probed": probed}


# ---------------------------------------------------------------------------
# Exposure of common sensitive paths (with soft-404 control)
# ---------------------------------------------------------------------------

PATH_SIGNATURES = {
    "git-head": (r"ref:\s*refs/", "HIGH", "Exposed Git repository metadata (.git/HEAD)",
                 "Block public access to .git directories and purge repository metadata from deployments."),
    "env-file": (r"(?i)(APP_KEY|DB_PASSWORD|SECRET|API_KEY|PASSWORD|TOKEN)\s*=", "CRITICAL", "Exposed environment file (.env)",
                 "Restrict access immediately, rotate every exposed secret, and move .env out of the web root."),
    "aws-credentials": (r"(?i)aws_access_key_id\s*=", "CRITICAL", "Exposed cloud credentials file (.aws/credentials)",
                        "Revoke and rotate the keys now; remove credential files from the web root."),
    "svn-db": (r"SQLite format 3", "MEDIUM", "Exposed SVN metadata (.svn/wc.db)",
               "Remove .svn directories from deployments."),
    "phpinfo": (r"PHP Version|phpinfo\(\)", "MEDIUM", "Public PHP information page (phpinfo.php)",
                "Remove phpinfo pages from production."),
    "backup-archive": (r"PK\x03\x04|Rar!|\x1f\x8b", "HIGH", "Backup archive publicly downloadable",
                       "Remove archives from the web root; restrict and rotate anything inside them."),
    "htaccess": (r"RewriteRule|Deny from|Require all granted", "LOW", "Exposed .htaccess",
                 "Server configuration files should not be served."),
    "webconfig": (r"<configuration|connectionString", "HIGH", "Exposed web.config",
                  "Remove web.config from public serving; rotate any connection strings inside."),
    "apache-server-status": (r"Apache Server Status|Server Uptime", "MEDIUM", "Apache server-status is public",
                             "Restrict /server-status to internal networks."),
    "spring-actuator": (r"_links|\{ murder \}|\"health\"", "MEDIUM", "Spring Boot actuator is publicly reachable",
                        "Restrict actuator endpoints and never expose /env, /heapdump or /beans publicly."),
    "ds-store": (r"\x00\x00\x00\x01|Bud1", "LOW", "Exposed macOS .DS_Store",
                 "Remove .DS_Store files from deployments."),
}


def engine_exposure_paths(ctx, client):
    cfg, report, console = ctx.cfg, ctx.report, ctx.console
    console.info("Exposure engine: common sensitive paths with soft-404 control ...")
    base = ctx.preferred_base or ("https://" + cfg.target + (":%d" % cfg.port if cfg.port and cfg.port not in (80, 443) else ""))
    control = client.get(base + "/.buguard-" + random_hex(10), engine="exposure")
    catch_all = control.ok and control.status == 200 and control.is_html() and "404" not in control.body[:1500].lower()
    found = 0
    for path, signature_key in COMMON_PROBE_PATHS:
        if ctx.budget.used >= ctx.budget.maximum:
            break
        response = client.get(base + path, engine="exposure")
        if not response.ok or response.status != 200:
            continue
        if catch_all and page_family(normalize_body(control.body), normalize_body(response.body)):
            report.observe("exposure_catchall", base + path, "Response identical to random-path control; skipped")
            continue
        if signature_key in ("robots.txt", "sitemap.xml", "security.txt"):
            report.data.setdefault("public_files", []).append({
                "path": path, "preview": response.body[:1200],
                "disallow": re.findall(r"(?i)disallow:\s*(\S+)", response.body) if signature_key == "robots.txt" else [],
                "contacts": re.findall(r"(?i)contact:\s*(\S+)", response.body) if signature_key == "security.txt" else []})
            if signature_key == "sitemap.xml" and response.body.lstrip().startswith("<?xml"):
                for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", response.body)[:25]:
                    if cfg.in_scope(loc):
                        report.data.setdefault("sitemap_urls", []).append(loc)
            continue
        spec = PATH_SIGNATURES.get(signature_key)
        if not spec:
            continue
        pattern, severity, title, recommendation = spec
        if not re.search(pattern, response.body[:100_000], re.I):
            continue
        found += 1
        score = confidence_score(80 if severity in ("HIGH", "CRITICAL") else 70, specific=True)
        report.add(finding("exposure", "exposure", title, severity, score, base + path,
                           ["HTTP 200 for %s and the response matches the expected signature." % path,
                            "The random-path control returns HTTP %s, so this is a real file rather than a catch-all page."
                            % (control.status if control.ok else "n/a")],
                           recommendation,
                           checks=[check("signature_matched", "pass", "content signature present"),
                                   check("soft404_control", "pass" if control.ok else "unknown",
                                         "random path returns HTTP %s" % control.status if control.ok else "control unavailable"),
                                   check("response_not_cached", "pass" if not response.from_cache else "info")],
                           status="probable",
                           test_case=test_case(["Fetch the path and inspect the content"],
                                               curl_command("GET", base + path),
                                               "Content signature for %s" % signature_key)))
    console.ok("Exposure engine: %d sensitive path(s) confirmed" % found)
    for sitemap_url in (report.data.get("sitemap_urls") or [])[:8]:
        if ctx.budget.used >= ctx.budget.maximum:
            break
        response = client.get(sitemap_url, engine="exposure")
        if response.ok:
            report.pages.append({"url": response.url, "requested": sitemap_url, "status": response.status,
                                 "bytes": response.bytes, "content_type": response.content_type,
                                 "title": title_of(response.body), "session": "anonymous", "auth": False,
                                 "ms": response.ms, "from_cache": response.from_cache, "source": "sitemap.xml"})
            if response.status == 200 and response.is_html():
                parsed = parse_page(response.body, response.url, cfg)
                for link in parsed["links"]:
                        parsed_query = urllib.parse.urlsplit(link)
                        if parsed_query.query:
                            ctx.extra_param_urls.append({"url": link, "source": "sitemap"})
    report.data.setdefault("engines", {})["exposure"] = {"paths_confirmed": found}

# ===========================================================================
# PART 6 - WAF intelligence: provider identification, challenge analysis,
#          authorized effectiveness testing
# ===========================================================================

def identify_waf(response):
    candidates = {}
    cookies = "; ".join(response.set_cookie_headers())
    body_head = (response.body or "")[:200_000]
    for spec in WAF_SIGNATURES:
        score, evidence = 0, []
        for header_name, pattern in spec.get("headers", []):
            value = response.header(header_name)
            if value and re.search(pattern, value, re.I):
                score += 30
                evidence.append("%s: %s" % (header_name, short(value, 90)))
        for pattern in spec.get("cookies", []):
            if re.search(pattern, cookies, re.I):
                score += 25
                evidence.append("cookie matches %s" % pattern)
        for pattern in spec.get("body", []):
            match = re.search(pattern, body_head, re.I)
            if match:
                score += 20
                evidence.append("body matches %s" % short(match.group(0), 60))
        if score:
            candidates[spec["name"]] = {"name": spec["name"], "score": min(95, score),
                                        "evidence": evidence[:6]}
    return sorted(candidates.values(), key=lambda item: -item["score"])


def analyze_challenge(response):
    """Classify a WAF challenge / block response. Returns dict or None. Never solved."""
    header_mitigated = response.header("cf-mitigated")
    if header_mitigated and "challenge" in header_mitigated.lower():
        body = response.body[:200_000]
        if "cf-turnstile" in body:
            return {"type": "Cloudflare Turnstile CAPTCHA", "mitigates": True,
                    "evidence": ["cf-mitigated: challenge", "Turnstile widget in response"]}
        return {"type": "Cloudflare JS/managed challenge", "mitigates": True,
                "evidence": ["cf-mitigated: challenge"]}
    waf_action = response.header("x-amzn-waf-action")
    if waf_action:
        return {"type": "AWS WAF %s action" % waf_action.strip(), "mitigates": True,
                "evidence": ["x-amzn-waf-action: %s" % waf_action]}
    retry_after = response.header("retry-after")
    if response.status == 429 and retry_after:
        return {"type": "Rate limiting (HTTP 429, Retry-After %s)" % short(retry_after, 20), "mitigates": True,
                "evidence": ["HTTP 429", "Retry-After: %s" % retry_after]}
    body_head = response.body[:300_000]
    # Body markers are only mitigation evidence on error/challenge status codes: on a
    # normal 200 page, embedded widgets (e.g. Cloudflare's challenge-platform script)
    # are present but nothing is being mitigated.
    if response.status is None or response.status >= 400:
        for marker in CHALLENGE_MARKERS:
            for pattern in marker["patterns"]:
                match = re.search(pattern, body_head, re.I)
                if match:
                    return {"type": marker["type"], "mitigates": marker["mitigates"],
                            "evidence": ["body matches %s" % short(match.group(0), 60), "HTTP %s" % response.status]}
    cf_error = re.search(r"error\s*(10\d\d)", body_head, re.I)
    if cf_error and "cloudflare" in body_head.lower():
        code = cf_error.group(1)
        return {"type": "Cloudflare block page (Error %s: %s)" % (code, CLOUDFLARE_ERROR_CODES.get(code, "blocked")),
                "mitigates": True, "evidence": ["Cloudflare error %s in body" % code]}
    return None


def waf_blocked_response(response):
    """Heuristic: did an edge/WAF mitigation answer instead of the application?"""
    if not response.status:
        return False
    if response.status in WAF_BLOCK_STATUSES:
        return True
    if response.status in (200, 302) and analyze_challenge(response):
        return True
    return False


def engine_waf_intelligence(ctx, client):
    cfg, report, console = ctx.cfg, ctx.report, ctx.console
    console.info("WAF intelligence: provider identification, challenge analysis, effectiveness battery ...")
    sample_url = ctx.preferred_base or ("https://" + cfg.target + "/")
    sample = client.get(sample_url, engine="waf")
    if not sample.ok:
        sample = client.get("http://" + cfg.target + "/", engine="waf")
    if not sample.ok:
        report.data.setdefault("engines", {})["waf"] = {"identified": False}
        return
    candidates = identify_waf(sample)
    for candidate in candidates:
        console.dim("WAF candidate: %s (score %d)" % (candidate["name"], candidate["score"]))
    report.data["waf"] = {
        "candidates": candidates,
        "challenges": report.data.get("waf_challenges", []),
        "notes": report.data.get("waf_notes", []),
    }
    if not candidates:
        report.data["waf"]["candidates"] = []
        console.dim("No known WAF/edge provider signatures found")
    # Challenge analysis of events collected during the scan
    challenges = report.data.get("waf_challenges", [])
    if challenges:
        types = {}
        for event in challenges:
            types[event.get("type") or "unknown"] = types.get(event.get("type") or "unknown", 0) + 1
        report.data["waf"]["challenge_summary"] = [
            {"type": kind, "count": count} for kind, count in sorted(types.items(), key=lambda pair: -pair[1])]
        if candidates:
            unsolved = len(challenges)
            report.data["waf"]["notes"].append(
                "%d response(s) were answered by mitigation/challenge pages; no challenge was ever solved or evaded, "
                "so coverage behind those pages is limited." % unsolved)
    # Authorized effectiveness battery: canonical, non-obfuscated signatures
    separator = "&" if "?" in sample_url else "?"
    control_url = sample_url + separator + "buguard_probe=" + urllib.parse.quote(random_hex(8))
    control = client.get(control_url, engine="waf")
    matrix = []
    blocked_count = 0
    for payload_class, payload in WAF_TEST_PAYLOADS:
        if ctx.budget.used >= ctx.budget.maximum:
            break
        probe_url = sample_url + separator + "buguard_probe=" + urllib.parse.quote(payload, safe="")
        response = client.get(probe_url, engine="waf")
        challenge = analyze_challenge(response)
        blocked = response.ok and (response.status in WAF_BLOCK_STATUSES or bool(challenge))
        similar_to_control = response.ok and control.ok and \
            text_similarity(normalize_body(response.body), normalize_body(control.body)) >= 0.90
        if blocked:
            result = "blocked"
            blocked_count += 1
        elif response.ok and similar_to_control:
            result = "allowed"
        elif response.ok and challenge:
            result = "challenge"
        else:
            result = "inconclusive"
        matrix.append({
            "class": payload_class, "payload": payload, "status": response.status,
            "result": result, "ms": response.ms,
            "challenge": challenge["type"] if challenge else "",
            "evidence": "HTTP %s, %d bytes, %.0f ms" % (response.status, response.bytes, response.ms),
        })
        if result in ("blocked", "challenge"):
            report.data.setdefault("waf_challenges", []).append({
                "url": probe_url, "status": response.status,
                "type": challenge["type"] if challenge else "block-style response",
                "evidence": "effectiveness battery: %s payload" % payload_class})
        console.dim("  %-16s -> %s (HTTP %s)" % (payload_class, result, response.status))
    coverage = round(100.0 * blocked_count / max(1, len(matrix))) if matrix else 0
    report.data["waf"]["effectiveness"] = {"sample_url": sample_url, "matrix": matrix, "coverage_pct": coverage,
                                           "note": "Canonical unobfuscated signatures only; no evasion techniques are used. "
                                                   "'allowed' does not mean the application is vulnerable."}
    report.data.setdefault("engines", {})["waf"] = {
        "provider": candidates[0]["name"] if candidates else None,
        "challenge_events": len(challenges), "coverage_pct": coverage}
    if candidates:
        console.ok("WAF provider: %s; effectiveness coverage %d%% of canonical signatures blocked"
                   % (candidates[0]["name"], coverage))
    else:
        console.ok("No WAF provider identified; effectiveness coverage %d%%" % coverage)

# ===========================================================================
# PART 7 - Report assembly: JSON structure and responsive HTML report
# ===========================================================================

def h(text):
    return html.escape(str(text if text is not None else ""), quote=True)


def severity_badge(severity):
    return '<span class="badge sev-%s">%s</span>' % (h(severity).lower(), h(severity))


def build_engine_coverage(ctx):
    """Describe what actually ran, independently of the findings risk score."""
    data = ctx.report.data
    engines = data.get("engines", {})
    errors = [str(o.get("detail", "")) for o in ctx.report.observations if o.get("type") == "engine-error"]

    def has_error(prefix):
        return any(prefix.lower() in item.lower() for item in errors)

    def entry(tested, error_prefix=None, note="", leads=None):
        has_engine_error = bool(error_prefix and has_error(error_prefix))
        if has_engine_error and int(tested or 0) > 0:
            status = "partial"
        elif has_engine_error:
            status = "failed"
        elif int(tested or 0) > 0:
            status = "tested"
        else:
            status = "not_tested_no_candidates"
        return {"status": status, "items_tested": int(tested or 0), "leads": leads, "note": note}

    sqli = engines.get("sqli", {})
    xss = engines.get("xss", {})
    url = engines.get("url_handling", {})
    api_tested = len(data.get("api_endpoints_probed", []))
    js_count = len(data.get("javascript_files", []))
    upload_count = len(data.get("upload_surfaces", []))
    return {
        "javascript": entry(js_count, "js", "First-party script files fetched; individual detector errors are recorded in observations."),
        "sqli": entry(sqli.get("parameters_screened", 0), "sqli", "GET parameters screened; zero means no eligible parameters were discovered.", sqli.get("leads", 0)),
        "xss": entry(xss.get("parameters_screened", 0), "xss", "GET parameters screened; zero means no eligible parameters were discovered."),
        "url_handling": entry(url.get("url_like_params", 0), "url_handling", "URL-like parameters selected; SSRF markers require a callback listener."),
        "api_security": entry(api_tested, "api_security", "Mapped API endpoints probed anonymously."),
        "upload": entry(upload_count, "upload", "Upload forms discovered; active validation probes are separately opt-in."),
    }


def build_report_data(ctx):
    report, cfg = ctx.report, ctx.cfg
    findings = report.sorted()
    for index, item in enumerate(findings, 1):
        item["id"] = "F-%03d" % index
    technologies = sorted((report.data.get("technologies") or {}).values(),
                          key=lambda item: -item.get("score", 0))
    data = {
        "tool": TOOL, "version": VERSION, "target": cfg.target,
        "port": cfg.port, "profile": cfg.profile,
        "generated_at": utc_now(),
        "duration_seconds": round(time.time() - report.started_at, 1),
        "requests_sent": len(ctx.ledger),
        "requests_budget": cfg.max_requests,
        "user_agent": USER_AGENT,
        "authenticated_scan": bool(cfg.cookie_a),
        "two_accounts": bool(cfg.cookie_a and cfg.cookie_b),
        "interrupted": report.interrupted,
        "scope": {"root": cfg.target, "subdomains": "target domain and its subdomains only",
                  "third_party": "inventoried, never fetched",
                  "out_of_scope_redirects_followed": False},
        "risk": {"score": report.risk_score(), "counts": report.counts(),
                 "narrative": risk_narrative(report)},
        "summary": {
            "pages": len(report.pages), "forms": len(report.data.get("forms", [])),
            "findings": len(findings), "js_files": len(report.data.get("javascript_files", [])),
            "api_candidates": len(report.data.get("api_candidates", {})),
            "api_endpoints_probed": len(report.data.get("api_endpoints_probed", [])),
            "subdomains": len(report.data.get("subdomains", [])),
            "oob_markers": len(ctx.oob_markers),
        },
        "findings": findings,
        "pages": report.pages,
        "forms": report.data.get("forms", []),
        "login_surfaces": report.data.get("login_surfaces", []),
        "upload_surfaces": report.data.get("upload_surfaces", []),
        "upload_probe_log": report.data.get("upload_probe_log", []),
        "cookie_inventory": report.data.get("cookie_inventory", []),
        "dns_tls": report.data.get("dns_tls", {}),
        "subdomains": report.data.get("subdomains", []),
        "ct_sources": report.data.get("ct_sources", []),
        "wildcard_dns": report.data.get("wildcard_dns", False),
        "technologies": technologies,
        "javascript_files": report.data.get("javascript_files", []),
        "third_party_hosts": report.data.get("third_party_hosts", {}),
        "api_candidates": report.data.get("api_candidates", {}),
        "api_docs": report.data.get("api_docs", []),
        "api_endpoints_probed": report.data.get("api_endpoints_probed", []),
        "dom_leads": report.data.get("dom_leads", []),
        "secret_hits": report.data.get("secret_hits", []),
        "jwt_analysis": report.data.get("jwt_analysis"),
        "jwt_alg_none_test": report.data.get("jwt_alg_none_test"),
        "waf": report.data.get("waf", {}),
        "oob_markers": ctx.oob_markers,
        "public_files": report.data.get("public_files", []),
        "out_of_scope_redirects": report.data.get("out_of_scope_redirects", []),
        "engines": report.data.get("engines", {}),
        "coverage": build_engine_coverage(ctx),
        "observations": report.observations,
        "limitations": report.limitations,
        "request_ledger": ctx.ledger[:1500],
        "third_party_services": [
            "crt.sh and certspotter (passive certificate-transparency lookups)",
            "dns.google / cloudflare-dns.com (DNS-over-HTTPS record lookups)",
        ],
    }
    return data


def risk_narrative(report):
    counts = report.counts()
    parts = []
    if counts.get("CRITICAL"):
        parts.append("%d critical" % counts["CRITICAL"])
    if counts.get("HIGH"):
        parts.append("%d high" % counts["HIGH"])
    if counts.get("MEDIUM"):
        parts.append("%d medium" % counts["MEDIUM"])
    if counts.get("LOW"):
        parts.append("%d low" % counts["LOW"])
    confirmed = sum(1 for item in report.findings if item["status"] == "confirmed")
    if not parts:
        return "No findings above the reporting threshold. A clean bounded scan is not proof of security: it covers only " \
               "what an unauthenticated GET-based scan can see, and several checks need credentials or a listener you control."
    text = "The scan raised %s finding(s)" % ", ".join(parts) if parts else "no findings"
    return (text + ", of which %d %s reproduced during the scan and %d reached HIGH confidence. "
            "Every finding includes the false-positive checks that were run.") % (
        confirmed, "was" if confirmed == 1 else "were",
        sum(1 for item in report.findings if item["confidence"] == "HIGH"))


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def render_finding_card(item):
    parts = []
    parts.append('<div class="card finding" data-sev="%s">' % h(item["severity"]).lower())
    parts.append('<div class="card-head">%s <span class="fid">%s</span> %s</div>' % (
        severity_badge(item["severity"]), h(item["id"]), h(item["title"])))
    meta = ['<span class="pill c-%s">confidence: %s (%d/100)</span>' % (h(item["confidence"]).lower(), h(item["confidence"]), item.get("confidence_score", 0)),
            '<span class="pill s-%s">%s</span>' % (h(item["status"]).lower(), h(STATUS_LABEL.get(item["status"], item["status"])))]
    if item.get("parameter"):
        meta.append('<span class="pill">parameter: %s</span>' % h(item["parameter"]))
    if len(item.get("affected", [])) > 1:
        meta.append('<span class="pill">%d URLs affected</span>' % len(item["affected"]))
    parts.append('<div class="meta">%s</div>' % "".join(meta))
    parts.append('<div class="kv"><b>URL:</b> <code>%s</code></div>' % h(item["url"]))
    if item.get("evidence"):
        parts.append("<b>Observed</b><ul>%s</ul>" % "".join("<li>%s</li>" % h(line) for line in item["evidence"]))
    if item.get("checks"):
        rows = "".join('<li class="chk-%s"><span class="chk">%s</span> %s</li>' % (
            h(entry.get("result", "info")).lower(), h(entry.get("name", "")), h(entry.get("detail", "")))
                       for entry in item["checks"])
        parts.append('<details><summary>False-positive checks</summary><ul>%s</ul></details>' % rows)
    case = item.get("test_case") or {}
    if case:
        block = []
        if case.get("steps"):
            block.append("<b>Reproduce</b><ol>%s</ol>" % "".join("<li>%s</li>" % h(step) for step in case["steps"]))
        if case.get("curl"):
            block.append('<pre class="curl">%s</pre>' % h(case["curl"]))
        if case.get("control"):
            block.append('<div class="kv"><b>Control:</b> <code>%s</code></div>' % h(case["control"]))
        if case.get("expected"):
            block.append('<div class="kv"><b>Expected:</b> %s</div>' % h(case["expected"]))
        if case.get("note"):
            block.append('<div class="note">%s</div>' % h(case["note"]))
        parts.append('<details open><summary>Reproducible test case</summary>%s</details>' % "".join(block))
    parts.append('<div class="rem"><b>Remediation:</b> %s</div>' % h(item["recommendation"]))
    parts.append('<div class="muted small">reported at %s</div></div>' % h(item.get("timestamp", "")))
    return "".join(parts)


def write_html(path, data):
    findings_html = "".join(render_finding_card(item) for item in data["findings"]) or \
        '<p class="muted">No findings above the reporting threshold. See the limitations section: this scan is bounded ' \
        'and anonymous, so absence of findings is not proof of security.</p>'
    pages_rows = "".join(
        '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            h(page.get("status", "")), "auth" if page.get("auth") else "anon", h(short(page.get("url", ""), 90)),
            h(page.get("content_type", "")[:40]), h(page.get("bytes", "")), h(short(page.get("title", ""), 44)))
        for page in data["pages"][:200])
    forms_rows = "".join(
        '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            h(form.get("method", "")), h(short(form.get("action", ""), 80)),
            h(", ".join(form.get("fields", [])[:8])), "yes" if form.get("has_password") else "",
            "yes" if form.get("has_file") else "")
        for form in data["forms"][:60])
    sub_rows = "".join(
        '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            h(sub.get("name", "")), h(", ".join(sub.get("addresses", [])[:2]) or sub.get("dns_error", "") or "n/a"),
            "live" if sub.get("live") else "-", h(sub.get("status", "")), h(short(sub.get("title", ""), 40)),
            h(sub.get("takeover", "")))
        for sub in data["subdomains"][:100])
    tech_rows = "".join(
        '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            h(tech.get("name", "")), h(tech.get("category", "")), h(tech.get("version", "") or ""),
            h(tech.get("score", "")), h("; ".join(tech.get("evidence", [])[:3])))
        for tech in data["technologies"][:60])
    api_rows = "".join(
        '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            h(short(endpoint.get("url", ""), 90)), h(", ".join(endpoint.get("methods", [])) or "GET"),
            h(endpoint.get("anonymous_status", "")), h(endpoint.get("authenticated_status", "")),
            h(short(", ".join(endpoint.get("sources", [])[:2]), 70)))
        for endpoint in data["api_endpoints_probed"][:80])
    js_rows = "".join(
        '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            h(short(entry.get("url", ""), 90)), h(entry.get("bytes", "")), h(short(entry.get("sha256", ""), 16)),
            h(entry.get("status", "")))
        for entry in data["javascript_files"][:60])
    waf = data["waf"] or {}
    waf_candidates = "".join(
        '<tr><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            h(candidate.get("name", "")), h(candidate.get("score", "")),
            h("; ".join(candidate.get("evidence", [])[:4])))
        for candidate in waf.get("candidates", []))
    waf_matrix = "".join(
        '<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            h(row.get("class", "")), h(row.get("payload", "")), h(row.get("status", "")),
            h(row.get("result", "")), h(row.get("challenge", "") or ""))
        for row in (waf.get("effectiveness") or {}).get("matrix", []))
    challenge_rows = "".join(
        '<tr><td>%s</td><td>%s</td></tr>' % (h(entry.get("type", "unknown")), h(short(entry.get("url", ""), 80)))
        for entry in waf.get("challenges", [])[:40])
    dns = data["dns_tls"] or {}
    tls = dns.get("tls") or {}
    records_rows = "".join(
        '<tr><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            h(label), h(record.get("name", "")), h(", ".join(str(a) for a in record.get("answers", [])[:6]) or "-"))
        for label, record in (dns.get("records") or {}).items())
    obs_rows = "".join('<li><b>%s</b> — %s</li>' % (h(obs.get("type", "")), h(obs.get("detail", "")))
                       for obs in data["observations"][:120])
    limit_rows = "".join("<li>%s</li>" % h(item) for item in data["limitations"])
    ledger_rows = "".join(
        '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            h(index), h(entry.get("session", "")), h(entry.get("engine", "")),
            h(entry.get("method", "")), h(short(entry.get("url", ""), 110)), h(entry.get("status", "") or h(entry.get("error", ""))))
        for index, entry in enumerate(data["request_ledger"][:1500], 1))
    oob_rows = "".join(
        '<tr><td><code>%s</code></td><td>%s</td><td><code>%s</code></td></tr>' % (
            h(marker.get("marker", "")), h(marker.get("parameter", "")), h(short(marker.get("callback", ""), 90)))
        for marker in data["oob_markers"])
    secret_rows = "".join(
        '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            h(hit.get("name", "")), h(hit.get("severity", "")), h(short(hit.get("source", ""), 80)),
            h(", ".join("line %s" % s.get("line") for s in hit.get("samples", [])[:3])))
        for hit in data["secret_hits"][:40])
    dom_rows = "".join(
        '<tr><td>%s</td><td>%s</td><td>%s</td><td><code>%s</code></td></tr>' % (
            h(lead.get("sink", "")), h(short(lead.get("source", ""), 70)), h(lead.get("line", "")),
            h(short(lead.get("snippet", ""), 110)))
        for lead in data["dom_leads"][:40])
    filter_buttons = "".join(
        '<button class="filter" data-sev="%s">%s (%d)</button>' % (name.lower(), name, data["risk"]["counts"].get(name, 0))
        for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))
    summary_cards = "".join(
        '<div class="stat"><div class="stat-n">%s</div><div class="stat-l">%s</div></div>' % (
            value, label) for label, value in (
            ("Pages", data["summary"]["pages"]), ("Findings", data["summary"]["findings"]),
            ("Requests", data["requests_sent"]), ("Risk", data["risk"]["score"]),
            ("JS files", data["summary"]["js_files"]), ("API endpoints", data["summary"]["api_candidates"]),
            ("Subdomains", data["summary"]["subdomains"])))
    doc = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hooudinii V10 report - %TARGET%</title>
<style>
:root{--ink:#1a2233;--muted:#5b6577;--line:#dde3ec;--bg:#f6f7fa;--card:#fff;--crit:#8b1e3f;--high:#b3261e;--med:#9a6b00;--low:#0b6e99;--info:#4a5568;--ok:#1a7f37}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif}
main{max-width:1080px;margin:0 auto;padding:clamp(12px,3vw,32px)}
h1{font-size:clamp(1.4rem,5vw,2rem);margin:.2em 0}h2{font-size:clamp(1.15rem,4vw,1.5rem);margin:1.6em 0 .6em;border-bottom:2px solid var(--line);padding-bottom:.25em}
h3{font-size:1.05rem;margin:1.2em 0 .4em}
header.top{background:#101a2c;color:#fff;padding:clamp(16px,4vw,40px) clamp(12px,3vw,32px)}header.top main{padding:0;max-width:1080px;margin:0 auto}
header.top .muted{color:#b9c2d4}.statgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:10px;margin-top:14px}
.stat{background:rgba(255,255,255,.08);border-radius:10px;padding:10px 12px}.stat-n{font-size:1.4rem;font-weight:700}.stat-l{font-size:.75rem;color:#b9c2d4;text-transform:uppercase;letter-spacing:.04em}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:12px 0;min-width:0;overflow-wrap:anywhere}
.card-head{font-weight:700;font-size:1.02rem;display:flex;gap:8px;align-items:center;flex-wrap:wrap;overflow-wrap:anywhere;min-width:0}
.fid{color:var(--muted);font-weight:600;font-size:.8rem}.meta{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0}
.pill,.badge{border-radius:999px;padding:2px 10px;font-size:.75rem;font-weight:600;background:#eef1f6;border:1px solid var(--line)}
.badge.sev-critical{background:var(--crit);color:#fff;border:0}.badge.sev-high{background:var(--high);color:#fff;border:0}
.badge.sev-medium{background:#fff3cd;color:#7a5200;border:0}.badge.sev-low{background:#e3f2fb;color:#0b6e99;border:0}
.badge.sev-info{background:#e8ebf1;color:#4a5568;border:0}
.pill.c-high{background:#fdecea;color:var(--high)}.pill.c-medium{background:#fff7e0;color:var(--med)}.pill.c-low{background:#e8f4fb;color:var(--low)}
.pill.s-confirmed{background:#e6f4ea;color:var(--ok)}.pill.s-probable{background:#fff3cd;color:#7a5200}.pill.s-lead{background:#eef1f6;color:var(--muted)}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.85rem}code{overflow-wrap:anywhere;background:#f1f3f8;padding:1px 5px;border-radius:4px}
pre.curl{background:#101a2c;color:#d7e3ff;padding:10px 12px;border-radius:8px;overflow-x:auto;white-space:pre-wrap;word-break:break-all;margin:8px 0}
table{border-collapse:collapse;width:100%;font-size:.85rem;margin:8px 0}
.scroll{overflow-x:auto;border:1px solid var(--line);border-radius:8px;background:var(--card)}
th,td{border-bottom:1px solid var(--line);padding:7px 10px;text-align:left;vertical-align:top;white-space:nowrap}
th{background:#eef1f6;position:sticky;top:0}tbody tr:nth-child(even){background:#fafbfc}
ul,ol{margin:.4em 0 .4em 1.3em;padding:0}li{margin:.25em 0}
.chk{display:inline-block;min-width:180px;font-weight:600}.chk-pass{color:var(--ok)}.chk-fail{color:var(--high)}.chk-info,.chk-unknown{color:var(--muted)}
.rem{background:#f2f7f3;border-left:3px solid var(--ok);padding:8px 12px;border-radius:0 6px 6px 0;margin-top:10px}
.note{background:#fff7e0;border-left:3px solid #d9a406;padding:8px 12px;border-radius:0 6px 6px 0;margin-top:8px}
.muted{color:var(--muted)}.small{font-size:.8rem}.kv{margin:6px 0}
details{margin:8px 0;border:1px dashed var(--line);border-radius:8px;padding:6px 10px}summary{cursor:pointer;font-weight:600;color:var(--muted)}
.filter{border:1px solid var(--line);background:#fff;border-radius:999px;padding:4px 12px;font-weight:600;cursor:pointer;margin:2px 4px 2px 0}
.filter.active{background:#101a2c;color:#fff}.filters{margin:10px 0}
.finding{border-left:4px solid var(--line)}.finding[data-sev="critical"]{border-left-color:var(--crit)}.finding[data-sev="high"]{border-left-color:var(--high)}
.finding[data-sev="medium"]{border-left-color:#d9a406}.finding[data-sev="low"]{border-left-color:var(--low)}.finding[data-sev="info"]{border-left-color:var(--info)}
footer{margin:40px 0 20px;color:var(--muted);font-size:.8rem}
@media(max-width:640px){th,td{padding:6px 8px}pre.curl{font-size:.78rem}}
@media print{header.top{background:#fff;color:#000}.card,.scroll{break-inside:avoid}body{background:#fff}}
</style></head><body>
<header class="top"><main>
<h1>Hooudinii V10 — authorized assessment report</h1>
<p class="muted">Target <b>%TARGET%</b> &middot; profile <b>%PROFILE%</b> &middot; generated %WHEN% &middot; duration %DURATION% s &middot; %REQS% requests sent &middot; %AUTH%</p>
<p class="muted">Single-target, bounded, GET-based assessment. No WAF evasion. Third-party scripts inventoried, never fetched. Out-of-scope redirects never followed.</p>
<div class="statgrid">%STATS%</div>
</main></header>
<main>
<h2>Executive summary</h2>
<p>%NARRATIVE%</p>
<p class="muted">Risk score %RISK%/100 is a weighted count of findings by severity and confidence — it is a triage aid, not a measure of exploitability.</p>
<h2>Findings</h2>
<div class="filters"><button class="filter active" data-sev="all">All</button>%FILTERS%</div>
%FINDINGS%
<h2>Engine coverage</h2><p class="muted">A low finding count is not evidence of a clean scan when engines had no eligible inputs or failed.</p>%COVERAGE%
<h2>Attack surface</h2>
<h3>Pages fetched (%PAGECOUNT%)</h3>
<div class="scroll"><table><thead><tr><th>Status</th><th>Session</th><th>URL</th><th>Type</th><th>Bytes</th><th>Title</th></tr></thead><tbody>%PAGES%</tbody></table></div>
<h3>Forms (%FORMS%)</h3>
<div class="scroll"><table><thead><tr><th>Method</th><th>Action</th><th>Fields</th><th>Password</th><th>Upload</th></tr></thead><tbody>%FORMS%</tbody></table></div>
%UPLOADS%
<h2>API map</h2>
<h3>Endpoints probed</h3>
<div class="scroll"><table><thead><tr><th>URL</th><th>Methods (JS)</th><th>Anon</th><th>Auth</th><th>Discovered in</th></tr></thead><tbody>%API%</tbody></table></div>
<h3>API documentation found</h3>
%APIDOCS%
<h2>JavaScript analysis</h2>
<h3>First-party files</h3>
<div class="scroll"><table><thead><tr><th>URL</th><th>Bytes</th><th>SHA-256 (prefix)</th><th>Status</th></tr></thead><tbody>%JS%</tbody></table></div>
<h3>Secrets matched (redacted)</h3>%SECRETS%
<h3>DOM source-to-sink leads (static heuristics)</h3>%DOM%
<h3>Third-party script hosts (never fetched)</h3><p>%THIRDPARTY%</p>
<h2>Subdomain intelligence</h2>
<p class="muted">Sources: %CTSOURCES% &middot; wildcard DNS: %WILD%</p>
<div class="scroll"><table><thead><tr><th>Host</th><th>DNS</th><th>Live</th><th>Status</th><th>Title</th><th>Takeover hint</th></tr></thead><tbody>%SUBS%</tbody></table></div>
<h2>Technology fingerprint</h2>
<div class="scroll"><table><thead><tr><th>Technology</th><th>Category</th><th>Version</th><th>Score</th><th>Evidence</th></tr></thead><tbody>%TECH%</tbody></table></div>
<h2>WAF intelligence</h2>
<h3>Provider candidates</h3>%WAFCAND%
<h3>Challenge / mitigation events during scan</h3>%WAFCHAL%
<h3>Authorized effectiveness battery (canonical signatures, no evasion)</h3>%WAFMAT%
<h2>DNS, TLS and email security</h2>
<p class="kv">TLS: <b>%TLSVER%</b> &middot; issuer: <b>%TLSISS%</b> &middot; expires: <b>%TLSEXP%</b> &middot; legacy protocol accepted: <b>%TLSLEGACY%</b></p>
<p class="kv">DNS provider: <b>%DNSPROV%</b> &middot; SPF: <b>%SPF%</b> &middot; DMARC: <b>%DMARC%</b> &middot; addresses: <b>%ADDRS%</b></p>
<div class="scroll"><table><thead><tr><th>Record</th><th>Name</th><th>Answers</th></tr></thead><tbody>%RECORDS%</tbody></table></div>
<h2>Out-of-band SSRF markers</h2>%OOB%
<h2>Observations</h2><ul>%OBS%</ul>
<h2>Limitations</h2><ul>%LIMITS%</ul>
<h2>Request ledger (first %LEDGERN%, values of sensitive parameters redacted)</h2>
<div class="scroll"><table><thead><tr><th>#</th><th>Session</th><th>Engine</th><th>Method</th><th>URL</th><th>Status</th></tr></thead><tbody>%LEDGER%</tbody></table></div>
<h2>Method</h2>
<p class="muted">Tool: %TOOLVER% &middot; user agent: <code>%UA%</code> &middot; authorization confirmed at scan start &middot; third-party services contacted: %THIRD%</p>
<footer>Hooudinii is an assessment aid, not a replacement for a professional penetration test. Every finding carries its own evidence, false-positive checks and reproducible test case; validate them manually in an authorized environment.</footer>
</main>
<script>
document.querySelectorAll('.filter').forEach(function(btn){btn.addEventListener('click',function(){
document.querySelectorAll('.filter').forEach(function(b){b.classList.remove('active')});btn.classList.add('active');
var sev=btn.dataset.sev;document.querySelectorAll('.finding').forEach(function(card){
card.style.display=(sev==='all'||card.dataset.sev===sev)?'':'none';});});});
</script></body></html>"""
    third_party = ", ".join(sorted(data["third_party_hosts"].keys())) or "none referenced"
    coverage_rows = "".join(
        '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            h(name.replace("_", " ").title()), h(item.get("status", "unknown").replace("_", " ")),
            h(item.get("items_tested", 0)), h(item.get("note", "")))
        for name, item in data.get("coverage", {}).items())
    coverage_html = '<div class="scroll"><table><thead><tr><th>Engine</th><th>Status</th><th>Items tested</th><th>Notes</th></tr></thead><tbody>%s</tbody></table></div>' % coverage_rows
    api_docs_html = "".join(
        '<div class="card"><b>%s</b><div class="kv">%s</div><div class="muted small">%s</div></div>' % (
            h(doc.get("type", "")), h(doc.get("url", "")),
            h("title: %s, version: %s, paths: %s" % (doc.get("title", ""), doc.get("version", ""), doc.get("path_count")))
        ) for doc in data["api_docs"]) or '<p class="muted">No public API documentation discovered.</p>'
    uploads_html = ""
    if data["upload_surfaces"]:
        uploads_html = '<h3>Upload surfaces</h3><div class="scroll"><table><thead><tr><th>Page</th><th>Action</th><th>Accept</th><th>Fields</th></tr></thead><tbody>%s</tbody></table></div>' % "".join(
            '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
                h(short(surface.get("page", ""), 70)), h(short(surface.get("action", ""), 70)),
                h(surface.get("accept", "") or "*"), h(", ".join(surface.get("fields", [])[:6])))
            for surface in data["upload_surfaces"])
    if data["oob_markers"]:
        oob_html = ('<p class="muted">Markers were injected into URL-like parameters. A hit on the listener proves '
                    'server-side fetch (SSRF). This report was generated after the confirmation step.</p>'
                    '<div class="scroll"><table><thead><tr><th>Marker</th><th>Parameter</th><th>Callback URL</th></tr></thead><tbody>%s</tbody></table></div>' % oob_rows)
    else:
        oob_html = '<p class="muted">No SSRF markers were injected (no callback listener supplied or no URL-like parameters found).</p>'
    secrets_html = ('<div class="scroll"><table><thead><tr><th>Type</th><th>Severity</th><th>Source</th><th>Lines</th></tr></thead><tbody>%s</tbody></table></div>' % secret_rows) if secret_rows else '<p class="muted">No secret patterns matched in first-party JavaScript.</p>'
    dom_html = ('<div class="scroll"><table><thead><tr><th>Sink</th><th>Source</th><th>Line</th><th>Snippet</th></tr></thead><tbody>%s</tbody></table></div>' % dom_rows) if dom_rows else '<p class="muted">No source-to-sink co-occurrences found (static heuristic only).</p>'
    tls_ver = tls.get("version") or tls.get("error") or "not reachable over TLS"
    values = {
        "%TARGET%": h(data["target"]), "%PROFILE%": h(data["profile"]), "%WHEN%": h(data["generated_at"]),
        "%DURATION%": h(data["duration_seconds"]), "%REQS%": h(data["requests_sent"]),
        "%AUTH%": "authenticated (account A)" if data["authenticated_scan"] else "anonymous",
        "%STATS%": summary_cards, "%NARRATIVE%": h(data["risk"]["narrative"]), "%RISK%": h(data["risk"]["score"]),
        "%FILTERS%": filter_buttons, "%FINDINGS%": findings_html, "%COVERAGE%": coverage_html,
        "%PAGECOUNT%": h(len(data["pages"])), "%PAGES%": pages_rows or "", "%FORMS%": h(len(data["forms"])), "%UPLOADS%": uploads_html,
        "%API%": api_rows or "", "%APIDOCS%": api_docs_html, "%JS%": js_rows or "",
        "%SECRETS%": secrets_html, "%DOM%": dom_html, "%THIRDPARTY%": h(third_party),
        "%CTSOURCES%": h("; ".join(data["ct_sources"]) or "unavailable"), "%WILD%": "yes" if data["wildcard_dns"] else "no",
        "%SUBS%": sub_rows or "", "%TECH%": tech_rows or "",
        "%WAFCAND%": ('<div class="scroll"><table><thead><tr><th>Provider</th><th>Score</th><th>Evidence</th></tr></thead><tbody>%s</tbody></table></div>' % waf_candidates) if waf_candidates else '<p class="muted">No known WAF/edge signatures found.</p>',
        "%WAFCHAL%": ('<div class="scroll"><table><thead><tr><th>Challenge type</th><th>URL</th></tr></thead><tbody>%s</tbody></table></div>' % challenge_rows) if challenge_rows else '<p class="muted">No challenge pages were encountered during the scan.</p>',
        "%WAFMAT%": (('div-scroll-matrix') if False else ('<p class="muted">%s</p><div class="scroll"><table><thead><tr><th>Class</th><th>Payload</th><th>Status</th><th>Result</th><th>Challenge</th></tr></thead><tbody>%s</tbody></table></div>' % (h((waf.get("effectiveness") or {}).get("note", "")), waf_matrix))) if waf_matrix else '<p class="muted">Effectiveness battery was not executed (page sample unavailable).</p>',
        "%TLSVER%": h(tls_ver), "%TLSISS%": h(tls.get("issuer") or "-"), "%TLSEXP%": h(tls.get("not_after") or "-"),
        "%TLSLEGACY%": h(tls.get("legacy_protocol_accepted") or "no"),
        "%DNSPROV%": h(dns.get("dns_provider") or "-"), "%SPF%": "present" if dns.get("spf_present") else "missing",
        "%DMARC%": "present" if dns.get("dmarc_present") else "missing",
        "%ADDRS%": h(", ".join(dns.get("addresses") or []) or "-"),
        "%RECORDS%": records_rows or "", "%OOB%": oob_html, "%OBS%": obs_rows or '<li>None.</li>',
        "%LIMITS%": limit_rows, "%LEDGERN%": h(min(len(data["request_ledger"]), 1500)), "%LEDGER%": ledger_rows or "",
        "%TOOLVER%": h("%s V%s" % (TOOL, VERSION)), "%UA%": h(USER_AGENT),
        "%THIRD%": h("; ".join(data["third_party_services"])),
    }
    values["%PAGECOUNT%"] = h(len(data["pages"]))
    for key, value in values.items():
        doc = doc.replace(key, value)
    path.write_text(doc, encoding="utf-8")

# ===========================================================================
# PART 8 - Scan context, orchestration pipeline, interactive and CLI entry
# ===========================================================================

class ScanContext:
    """Holds sessions, shared budget and every collected attack-surface item."""

    def __init__(self, cfg, console):
        self.cfg = cfg
        self.console = console
        self.throttle = Throttle(cfg.delay)
        self.budget = Budget(cfg.max_requests, console)
        self.ledger = []
        self.report = Report(cfg)
        self.anon = WebClient(cfg, console, self.throttle, self.budget, self.ledger, "anonymous")
        self.autha = None
        self.authb = None
        self.anon_seen = set()
        self.anon_status = {}
        self.anon_login_wall = set()
        self.all_seen = set()
        self.auth_only_urls = set()
        self.js_first = set()
        self.inline_scripts = []
        self.param_urls = []
        self.extra_param_urls = []
        self.upload_surfaces = []
        self.login_surfaces = []
        self.api_doc_endpoints = []
        self.oob_markers = []
        self.flags = set()
        self.preferred_base = None
        self.report.data = {}

    def auth_client(self):
        return self.autha or self.anon

    def waf_blocked(self, url, response):
        challenge = analyze_challenge(response) if response.status else None
        entry = {"url": url, "status": response.status,
                 "type": challenge["type"] if challenge else "blocked-style response (HTTP %s)" % response.status,
                 "evidence": challenge["evidence"] if challenge else ""}
        bucket = self.report.data.setdefault("waf_challenges", [])
        if entry not in bucket and len(bucket) < 60:
            bucket.append(entry)
        self.console.dim("  edge/WAF response on %s (%s)" % (short(url, 80), entry["type"]))


def run_scan(ctx):
    cfg, report, console = ctx.cfg, ctx.report, ctx.console
    total = 14
    console.phase(1, total, "DNS/TLS", "records, certificate and legacy-protocol checks ...")
    try:
        dns_tls_assessment(ctx)
    except Exception as exc:
        report.note_error("dns_tls", exc)
        console.warn("DNS/TLS assessment failed: %s" % short(str(exc), 120))

    console.phase(2, total, "SUBDOMAINS", "passive certificate-transparency intelligence ...")
    if cfg.include_subdomains:
        try:
            subdomain_intelligence(ctx)
        except Exception as exc:
            report.note_error("subdomains", exc)
            console.warn("Subdomain intelligence failed: %s" % short(str(exc), 120))
    else:
        console.dim("skipped (--include-subdomains not set)")

    console.phase(3, total, "CRAWL", "anonymous crawl, max %d pages, depth %d ..." % (cfg.max_pages, cfg.max_depth))
    collected = {}
    try:
        collected = crawl(ctx, ctx.anon, start_urls(cfg.target, cfg.port), "anonymous")
    except Exception as exc:
        report.note_error("crawl", exc)
        console.warn("Anonymous crawl failed early: %s" % short(str(exc), 120))
    for url in ctx.all_seen:
        if not ctx.preferred_base and (url.startswith("https://") or url.startswith("http://")):
            parsed = urllib.parse.urlsplit(url)
            ctx.preferred_base = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
            break
    ctx.js_first |= collected.get("scripts_first", set())
    ctx.inline_scripts.extend(collected.get("inline_scripts", []))
    ctx.param_urls.extend(collected.get("param_urls", []))

    if cfg.cookie_a:
        console.phase(4, total, "AUTH-CRAWL", "crawling with the account-A session ...")
        try:
            auth_starts = [cfg.session_base] if cfg.session_base else ["https://" + cfg.target + "/"]
            auth_collected = crawl(ctx, ctx.autha, auth_starts, "account-a")
            ctx.js_first |= auth_collected.get("scripts_first", set())
            ctx.inline_scripts.extend(auth_collected.get("inline_scripts", []))
            ctx.param_urls.extend(auth_collected.get("param_urls", []))
            console.ok("%d URL(s) seen only with authentication" % len(ctx.auth_only_urls))
        except Exception as exc:
            report.note_error("auth_crawl", exc)
            console.warn("Authenticated crawl failed early: %s" % short(str(exc), 120))

    console.phase(5, total, "JAVASCRIPT", "first-party scripts, endpoints, secrets, DOM sinks ...")
    try:
        analyze_javascript(ctx, ctx.anon)
    except Exception as exc:
        report.note_error("js", exc)
        console.warn("JavaScript analysis failed: %s" % short(str(exc), 120))

    console.phase(6, total, "API-DOCS", "OpenAPI / Swagger / GraphQL discovery ...")
    try:
        probe_api_docs(ctx, ctx.anon)
    except Exception as exc:
        report.note_error("api_docs", exc)

    ctx.param_urls.extend(ctx.extra_param_urls)
    console.phase(7, total, "SQLI", "error/boolean screening of GET parameters ...")
    try:
        engine_sqli(ctx, ctx.anon, ctx.param_urls)
    except Exception as exc:
        report.note_error("sqli", exc)
        console.warn("SQLi engine failed: %s" % short(str(exc), 120))

    console.phase(8, total, "XSS", "reflection and context analysis ...")
    try:
        engine_xss(ctx, ctx.anon, ctx.param_urls)
    except Exception as exc:
        report.note_error("xss", exc)
        console.warn("XSS engine failed: %s" % short(str(exc), 120))

    console.phase(9, total, "URL-HANDLING", "open redirect + SSRF markers ...")
    try:
        engine_url_handling(ctx, ctx.anon, ctx.param_urls)
    except Exception as exc:
        report.note_error("url_handling", exc)

    console.phase(10, total, "AUTH", "login surfaces, cookie flags, session tokens ...")
    try:
        engine_authentication(ctx, ctx.anon, ctx.autha)
    except Exception as exc:
        report.note_error("auth", exc)

    if cfg.cookie_a and cfg.cookie_b:
        console.phase(11, total, "IDOR", "object-level authorization between test accounts ...")
        try:
            engine_idor(ctx, ctx.anon, ctx.autha, ctx.authb)
        except Exception as exc:
            report.note_error("idor", exc)

    console.phase(12, total, "API-SECURITY", "mapped endpoints, sensitive fields, methods ...")
    try:
        engine_api_security(ctx, ctx.anon, ctx.autha)
    except Exception as exc:
        report.note_error("api", exc)

    console.phase(13, total, "UPLOAD+EXPOSURE", "upload validation and common sensitive paths ...")
    try:
        engine_file_upload(ctx, ctx.anon, ctx.autha)
    except Exception as exc:
        report.note_error("upload", exc)
    try:
        engine_exposure_paths(ctx, ctx.anon)
    except Exception as exc:
        report.note_error("exposure", exc)

    console.phase(14, total, "WAF", "provider, challenges, authorized effectiveness battery ...")
    try:
        engine_waf_intelligence(ctx, ctx.anon)
    except Exception as exc:
        report.note_error("waf", exc)


def write_reports(ctx):
    cfg, console = ctx.cfg, ctx.console
    data = build_report_data(ctx)
    report_dir = Path(cfg.report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    stem = "%s_hooudinii_v10_%s" % (cfg.target.replace(".", "_"), stamp)
    json_path = report_dir / (stem + ".json")
    html_path = report_dir / (stem + ".html")
    write_json(json_path, data)
    write_html(html_path, data)
    return json_path, html_path, data


def finalize_scan(ctx):
    console = ctx.console
    console.line()
    counts = ctx.report.counts()
    console.line(console.paint("Scan complete - summary", "BOLD"))
    console.ok("Pages: %d | Forms: %d | Requests: %d" % (len(ctx.report.pages), len(ctx.report.data.get("forms", [])), len(ctx.ledger)))
    console.ok("Findings: %s | Risk score: %d/100" % (
        ", ".join("%d %s" % (count, name) for name, count in counts.items() if count) or "0", ctx.report.risk_score()))
    for item in ctx.report.sorted()[:12]:
        console.finding(item["severity"], "%s %s" % (item["id"], item["title"]))
    return counts


def parse_args():
    parser = argparse.ArgumentParser(prog="hooudinii", description="Authorized single-target web security assessment (v10)")
    parser.add_argument("--target", help="target domain (interactive prompt if omitted)")
    parser.add_argument("--profile", choices=list(PROFILES), default="standard")
    parser.add_argument("--authorized", action="store_true", help="declare authorization non-interactively (use only with explicit permission)")
    parser.add_argument("--cookie-a", help="account-A session cookie header (or paste when prompted)")
    parser.add_argument("--cookie-b", help="account-B session cookie header")
    parser.add_argument("--session-host", help="host where the session cookies are valid (default: target)")
    parser.add_argument("--session-base", help="full URL to start the authenticated crawl (e.g. https://app.example.com/)")
    parser.add_argument("--callback", help="your out-of-band listener base URL for SSRF markers")
    parser.add_argument("--time-based", action="store_true", help="opt-in to bounded time-based SQLi confirmation")
    parser.add_argument("--upload-test", action="store_true", help="opt-in to inert file-upload validation probes")
    parser.add_argument("--include-subdomains", action="store_true", default=True, help="probe discovered subdomains for liveness (default on)")
    parser.add_argument("--delay", type=float, help="seconds between requests (default per profile)")
    parser.add_argument("--max-pages", type=int, help="override max pages for the profile")
    parser.add_argument("--report-dir", help="directory for JSON/HTML reports")
    parser.add_argument("--ipv4", action="store_true", help="force A-record resolution (helps some mobile networks)")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("--quiet", action="store_true", help="minimal console output")
    return parser.parse_args()


def prompt_optional_modules(cfg):
    console = cfg.console if hasattr(cfg, "console") else None
    print()
    print("Optional modules - enter numbers separated by commas, or press Enter for none:")
    print("  [1] Authenticated testing: crawl + IDOR with two test-account cookies")
    print("  [2] OOB callback URL for SSRF markers (your listener)")
    print("  [3] Time-based SQLi confirmation (adds up to a few 4s delays)")
    print("  [4] Inert file-upload validation probes (uploads tiny harmless text files)")
    choice = input("Modules: ").strip()
    picked = {token.strip() for token in choice.split(",") if token.strip()}
    if "1" in picked:
        base = input("Session base URL [default: https://%s/]: " % cfg.target).strip() or ("https://" + cfg.target + "/")
        cfg.session_base = base
        session_host = urllib.parse.urlsplit(base).hostname or cfg.target
        cookie_a = input("Cookie header for account A (Enter to skip): ").strip()
        cookie_b = input("Cookie header for account B (Enter to skip): ").strip()
        cfg.cookie_a, cfg.cookie_b = cookie_a or None, cookie_b or None
        return base, session_host, cfg.cookie_a, cfg.cookie_b
    if "2" in picked:
        cfg.callback_url = input("Callback base URL (e.g. https://cb.yourdomain.example): ").strip() or None
    if "3" in picked:
        cfg.time_based = True
    if "4" in picked:
        cfg.upload_test = True
    return None


def main():
    console = Console(color=not "--no-color" in sys.argv, quiet="--quiet" in sys.argv)
    args = parse_args()
    if args.no_color:
        console.color = False
    console.banner()
    cfg = Config()
    cfg.apply_profile(args.profile)
    if args.delay:
        cfg.delay = args.delay
    if args.max_pages:
        cfg.max_pages = args.max_pages
    cfg.report_dir = Path(args.report_dir) if args.report_dir else Path(__file__).resolve().parent / "reports"
    cfg.time_based = args.time_based
    cfg.upload_test = args.upload_test
    cfg.ipv4 = args.ipv4
    if args.ipv4:
        enable_ipv4_mode()

    try:
        target_input = args.target or input("Enter target domain (e.g. example.com or localhost:8080): ")
        cfg.target, cfg.port = normalize_target(target_input)
    except ValueError as exc:
        console.error(str(exc))
        return 2
    except (KeyboardInterrupt, EOFError):
        console.line()
        return 2
    console.line()
    console.info("Target : %s%s" % (cfg.target, ":%d" % cfg.port if cfg.port else ""))
    console.info("Scope  : %s and its subdomains; out-of-scope redirects are never followed" % cfg.target)
    try:
        confirm = input("Do you own this website or have explicit written authorization to test it? (yes/no): ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        console.line()
        return 2
    if args.authorized:
        confirm = "yes"
    if confirm not in ("yes", "y"):
        console.error("Authorization not confirmed. Exiting without scanning.")
        return 2

    profile_label = PROFILES[cfg.profile]["label"]
    console.info("Profile: %s - %s" % (profile_label, PROFILES[cfg.profile]["note"]))
    try:
        profile_choice = input("Profile [1] Quick, [2] Standard, [3] Thorough (Enter = keep %s): " % profile_label).strip()
        if profile_choice in ("1", "2", "3"):
            cfg.apply_profile({"1": "quick", "2": "standard", "3": "thorough"}[profile_choice])
            console.info("Profile set to %s" % PROFILES[cfg.profile]["label"])
    except (KeyboardInterrupt, EOFError):
        pass

    # Interactive optional modules (CLI flags already applied win)
    if not args.quiet:
        try:
            modules = prompt_optional_modules(cfg)
            if modules:
                base, session_host, cookie_a, cookie_b = modules
                cfg.cookie_a, cfg.cookie_b = cookie_a, cookie_b
                cfg.session_base = base if cookie_a else cfg.session_base
            if not cfg.callback_url:
                callback = input("OOB callback URL for SSRF markers (Enter to skip): ").strip()
                cfg.callback_url = callback or None
        except (KeyboardInterrupt, EOFError):
            pass

    ctx = ScanContext(cfg, console)
    if cfg.cookie_a:
        session_host = args.session_host or (urllib.parse.urlsplit(cfg.session_base).hostname if cfg.session_base else cfg.target)
        session_secure = (cfg.session_base or "https://" + cfg.target + "/").startswith("https")
        ctx.autha = WebClient(cfg, console, ctx.throttle, ctx.budget, ctx.ledger, "account-a",
                              cookie_header=cfg.cookie_a, session_host=session_host, session_secure=session_secure)
        if cfg.cookie_b:
            ctx.authb = WebClient(cfg, console, ctx.throttle, ctx.budget, ctx.ledger, "account-b",
                                  cookie_header=cfg.cookie_b, session_host=session_host, session_secure=session_secure)
        ctx.report.authenticated = True

    console.line()
    for line in cfg.summary():
        console.info(line)
    try:
        go = input("Start assessment? (yes/no): ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        console.line()
        return 2
    if go not in ("yes", "y"):
        console.error("Cancelled. Nothing was sent.")
        return 2

    started = time.time()
    try:
        run_scan(ctx)
    except KeyboardInterrupt:
        ctx.report.interrupted = True
        console.warn("Interrupted - writing a partial report with everything collected so far ...")

    try:
        if not ctx.report.interrupted and not args.quiet and ctx.oob_markers:
            confirm_oob_markers(ctx)
    except (KeyboardInterrupt, EOFError):
        ctx.report.interrupted = True

    try:
        json_path, html_path, data = write_reports(ctx)
    except Exception as exc:
        console.error("Report writing failed: %s" % exc)
        return 3
    finalize_scan(ctx)
    console.line()
    console.ok("JSON report: %s" % json_path.resolve())
    console.ok("HTML report: %s" % html_path.resolve())
    termux_open = shutil.which("termux-open")
    if termux_open:
        try:
            if input("Open the HTML report? (y/N): ").strip().lower() in ("y", "yes"):
                subprocess.Popen([termux_open, str(html_path.resolve())])
        except (KeyboardInterrupt, EOFError):
            pass
    console.line()
    console.dim("Duration %.1fs. Remember: a clean scan is not proof that the site is secure." % (time.time() - started))
    console.dim("Cookies/tokens were never written to the reports. Findings need manual validation.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
