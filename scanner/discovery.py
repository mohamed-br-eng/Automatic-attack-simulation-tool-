"""
Auto-discovery of attack surfaces on a target website.

Crawls the target starting from the homepage, collects links and forms,
and identifies targets for each P4 plugin:
  - Login pages (HTML forms with password fields or REST API endpoints)
  - URLs with numeric IDs (potential IDOR)
  - Endpoints returning 401 (HTTP Basic/Digest auth)
  - Endpoints accepting dangerous HTTP methods

This is a lightweight discovery layer for P4. The full crawler is P3's job.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx


@dataclass
class DiscoveryResult:
    login_urls: list[str] = field(default_factory=list)
    api_login_urls: list[str] = field(default_factory=list)
    idor_urls: list[str] = field(default_factory=list)
    auth_401_urls: list[str] = field(default_factory=list)
    all_urls: list[str] = field(default_factory=list)


_LOGIN_PATTERNS = re.compile(
    r"login|signin|sign-in|sign_in|auth|authenticate|session|logon|connect",
    re.I,
)
_API_PATTERNS = re.compile(r"/api/|/rest/|/v\d+/|/auth/", re.I)
_ID_PATTERN = re.compile(r"/(\d+)(?:/|$|\?)")


class _LinkExtractor(HTMLParser):
    """Extract href, src, action attributes from HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.forms: list[dict] = []
        self._in_form = False
        self._cur_form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        if tag == "form":
            self._in_form = True
            self._cur_form = {
                "action": a.get("action", ""),
                "method": a.get("method", "get").lower(),
                "has_password": False,
            }
        if tag == "input" and self._in_form and self._cur_form is not None:
            if a.get("type", "").lower() == "password":
                self._cur_form["has_password"] = True

    def handle_endtag(self, tag):
        if tag == "form" and self._cur_form is not None:
            self.forms.append(self._cur_form)
            self._cur_form = None
            self._in_form = False


def _same_origin(base: str, url: str) -> bool:
    """Check if url belongs to the same host as base."""
    b = urlparse(base)
    u = urlparse(url)
    return u.hostname == b.hostname or not u.hostname


def _normalize(base: str, href: str) -> str | None:
    """Resolve a relative URL and filter out non-HTTP ones."""
    if href.startswith(("javascript:", "mailto:", "tel:", "#", "data:")):
        return None
    full = urljoin(base, href)
    if not full.startswith(("http://", "https://")):
        return None
    return full.split("#")[0]


async def discover(base_url: str, timeout: float = 10.0,
                   max_pages: int = 50) -> DiscoveryResult:
    """Crawl the target and find attack surfaces."""
    result = DiscoveryResult()
    visited: set[str] = set()
    queue: list[str] = [base_url]
    target_host = urlparse(base_url).hostname

    async with httpx.AsyncClient(timeout=timeout,
                                 follow_redirects=True) as client:
        while queue and len(visited) < max_pages:
            url = queue.pop(0)
            if url in visited:
                continue
            visited.add(url)

            try:
                r = await client.get(url)
            except httpx.HTTPError:
                continue

            result.all_urls.append(url)

            if r.status_code == 401:
                result.auth_401_urls.append(url)
                continue

            ct = r.headers.get("content-type", "")

            if "json" in ct and _LOGIN_PATTERNS.search(url):
                result.api_login_urls.append(url)
                continue

            if "html" not in ct:
                continue

            parser = _LinkExtractor()
            try:
                parser.feed(r.text)
            except Exception:
                continue

            for form in parser.forms:
                if form["has_password"]:
                    action = form["action"]
                    form_url = _normalize(url, action) if action else url
                    if form_url:
                        result.login_urls.append(form_url)

            for href in parser.links:
                full = _normalize(url, href)
                if full is None:
                    continue
                if not _same_origin(base_url, full):
                    continue

                parsed = urlparse(full)
                if parsed.hostname != target_host:
                    continue

                if full not in visited:
                    queue.append(full)

                if _LOGIN_PATTERNS.search(full):
                    if _API_PATTERNS.search(full):
                        result.api_login_urls.append(full)
                    else:
                        result.login_urls.append(full)

                if _ID_PATTERN.search(parsed.path):
                    result.idor_urls.append(full)

        # Deduplicate
        result.login_urls = list(dict.fromkeys(result.login_urls))
        result.api_login_urls = list(dict.fromkeys(result.api_login_urls))
        result.idor_urls = list(dict.fromkeys(result.idor_urls))
        result.auth_401_urls = list(dict.fromkeys(result.auth_401_urls))
        result.all_urls = list(dict.fromkeys(result.all_urls))

        # Try common API login paths if nothing was found
        if not result.api_login_urls and not result.login_urls:
            common_paths = [
                "/rest/user/login", "/api/login", "/api/auth/login",
                "/auth/login", "/api/v1/login", "/login",
            ]
            for path in common_paths:
                url = urljoin(base_url, path)
                try:
                    r = await client.post(url, json={}, timeout=5)
                    if r.status_code in (200, 400, 401, 422):
                        ct = r.headers.get("content-type", "")
                        if "json" in ct or "html" in ct:
                            result.api_login_urls.append(url)
                except httpx.HTTPError:
                    pass

        # Build IDOR template URLs from discovered URLs with IDs
        idor_templates: list[str] = []
        for url in result.idor_urls:
            tpl = _ID_PATTERN.sub("/{id}/", urlparse(url).path).rstrip("/")
            full_tpl = urljoin(base_url, tpl)
            if full_tpl not in idor_templates:
                idor_templates.append(full_tpl)
        result.idor_urls = idor_templates

    return result
