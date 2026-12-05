"""
CLI entry point for the Automatic Attacks Simulation Tool.

Usage (auto-discovery mode):
    python -m scanner --target 127.0.0.1 --port 3000 --i-have-authorization

Usage (manual mode - specify URLs):
    python -m scanner --target 127.0.0.1 --port 3000 --i-have-authorization \
        --login-url http://localhost:3000/rest/user/login \
        --idor-url "http://localhost:3000/api/Users/{id}"

When no --login-url or --idor-url is given, the scanner crawls the target
to discover login pages, API endpoints, and URLs with IDs automatically.
"""
from __future__ import annotations

import argparse
import asyncio
import re
import sys
import time
from datetime import datetime
from pathlib import Path

import httpx

from core import Context, Finding, Target, get_registry
from reporting import ReportBuilder
from scoring import score as cvss_score, CvssError
from scanner.discovery import discover

# Force plugin registration by importing the packages.
import plugins.p4_auth  # noqa: F401


def _enrich_cvss(findings: list[Finding]) -> list[Finding]:
    """Recompute cvss_score from cvss_vector when a vector is present."""
    for f in findings:
        if f.cvss_vector:
            try:
                result = cvss_score(f.cvss_vector)
                f.cvss_score = result.base_score
                f.severity = result.severity
            except CvssError:
                pass
    return findings


def _try_get_token(findings: list[Finding], login_url: str,
                    user_field: str, pass_field: str) -> str | None:
    """If brute force found valid credentials, login and get a JWT token."""
    for f in findings:
        if f.plugin != "bruteforce" or f.severity.value == "INFO":
            continue
        parts = f.title.split(": ", 1)
        if len(parts) < 2:
            continue
        creds = parts[1]
        if ":" not in creds:
            continue
        user, password = creds.split(":", 1)
        try:
            r = httpx.post(login_url,
                           json={user_field: user, pass_field: password},
                           timeout=10)
            if r.status_code == 200:
                data = r.json()
                token = (data.get("authentication", {}).get("token")
                         or data.get("token")
                         or data.get("access_token"))
                if token:
                    print(f"  [auth] got JWT token from {user}")
                    return token
        except Exception:
            pass
    return None


async def _run(target: Target, ctx: Context) -> list[Finding]:
    ctx.ethics_gate(target)
    registry = get_registry()
    if not registry:
        print("No plugins registered.", file=sys.stderr)
        return []

    all_findings: list[Finding] = []
    for name, plugin_cls in registry.items():
        plugin = plugin_cls()
        print(f"  [{plugin.name}] running ...", end=" ", flush=True)
        t0 = time.perf_counter()
        try:
            findings = await plugin.run(target, ctx)
            elapsed = time.perf_counter() - t0
            print(f"{len(findings)} finding(s) in {elapsed:.1f}s")
            all_findings.extend(findings)
        except Exception as exc:
            elapsed = time.perf_counter() - t0
            print(f"ERROR ({elapsed:.1f}s): {exc}", file=sys.stderr)

        if plugin.name == "bruteforce" and ctx.extra.get("login_url"):
            token = _try_get_token(
                findings,
                ctx.extra["login_url"],
                ctx.extra.get("user_field", "email"),
                ctx.extra.get("pass_field", "password"),
            )
            if token:
                ctx.extra["auth_token"] = token

    return _enrich_cvss(all_findings)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="scanner",
        description="Automatic Attacks Simulation Tool (ISEP PFE)")
    parser.add_argument("--target", required=True,
                        help="Target IP or hostname (must be private/lab)")
    parser.add_argument("--port", type=int, default=80)
    parser.add_argument("--login-url",
                        help="Login page URL (brute force)")
    parser.add_argument("--idor-url",
                        help="IDOR URL with {id} placeholder")
    parser.add_argument("--methods-url",
                        help="URL to probe for dangerous HTTP methods")
    parser.add_argument("--ssrf-url",
                        help="SSRF endpoint URL")
    parser.add_argument("--ssrf-param", default="url",
                        help="SSRF query parameter name (default: url)")
    parser.add_argument("--auth-url",
                        help="HTTP Basic/Digest protected URL")
    parser.add_argument("--api-login", action="store_true",
                        help="Force JSON API login mode (auto-detected otherwise)")
    parser.add_argument("--user-field", default="email",
                        help="JSON field name for username (default: email)")
    parser.add_argument("--pass-field", default="password",
                        help="JSON field name for password (default: password)")
    parser.add_argument("--no-discovery", action="store_true",
                        help="Skip auto-discovery (use only manually provided URLs)")
    parser.add_argument("--max-pages", type=int, default=50,
                        help="Max pages to crawl during discovery (default: 50)")
    parser.add_argument("--rate-limit", type=float, default=10.0)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--concurrency", type=int, default=10)
    parser.add_argument("--output-dir", default="reports")
    parser.add_argument("--scan-id", default="")
    parser.add_argument("--i-have-authorization", action="store_true",
                        required=True,
                        help="Confirm you are authorized to scan this target")
    args = parser.parse_args()

    target = Target(host=args.target, port=args.port)

    extra: dict = {}
    if args.login_url:
        extra["login_url"] = args.login_url
    if args.idor_url:
        extra["idor_url"] = args.idor_url
    if args.methods_url:
        extra["methods_url"] = args.methods_url
    if args.ssrf_url:
        extra["ssrf_url"] = args.ssrf_url
        extra["ssrf_param"] = args.ssrf_param
    if args.auth_url:
        extra["auth_url"] = args.auth_url
    if args.api_login:
        extra["api_login"] = True
    extra["user_field"] = args.user_field
    extra["pass_field"] = args.pass_field

    print(f"\n=== Automatic Attacks Simulation Tool ===")
    print(f"Target : {target.base_url}")

    # Auto-discovery when no specific URLs are provided
    needs_discovery = (
        not args.no_discovery
        and not args.login_url
        and not args.idor_url
        and not args.methods_url
        and not args.auth_url
    )
    if needs_discovery:
        print(f"\n  [discovery] crawling {target.base_url} (max {args.max_pages} pages) ...",
              end=" ", flush=True)
        t0 = time.perf_counter()
        disco = asyncio.run(discover(target.base_url, timeout=args.timeout,
                                     max_pages=args.max_pages))
        elapsed = time.perf_counter() - t0
        print(f"done in {elapsed:.1f}s ({len(disco.all_urls)} pages)")

        if disco.api_login_urls:
            extra["login_url"] = disco.api_login_urls[0]
            extra["api_login"] = True
            print(f"  [discovery] API login found: {extra['login_url']}")
        elif disco.login_urls:
            extra["login_url"] = disco.login_urls[0]
            print(f"  [discovery] login form found: {extra['login_url']}")

        if disco.idor_urls:
            extra["idor_url"] = disco.idor_urls[0]
            print(f"  [discovery] IDOR candidate: {extra['idor_url']}")

        if disco.auth_401_urls:
            extra["auth_url"] = disco.auth_401_urls[0]
            print(f"  [discovery] HTTP auth (401): {extra['auth_url']}")

        if disco.all_urls:
            extra["methods_url"] = disco.all_urls[0]

        if not disco.login_urls and not disco.api_login_urls and not disco.auth_401_urls:
            print("  [discovery] no login pages or protected endpoints found")

    ctx = Context(
        authorized=True,
        rate_limit=args.rate_limit,
        timeout=args.timeout,
        max_concurrency=args.concurrency,
        extra=extra,
    )

    print(f"  Plugins: {len(get_registry())}\n")

    findings = asyncio.run(_run(target, ctx))

    out = Path(args.output_dir)
    out.mkdir(exist_ok=True)

    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    safe_host = re.sub(r"[^a-zA-Z0-9._-]", "_", args.target)
    scan_id = args.scan_id or f"{safe_host}-{args.port}-{ts}"
    rb = ReportBuilder(findings, target=args.target, scan_id=scan_id)

    json_path = out / f"{scan_id}.json"
    html_path = out / f"{scan_id}.html"
    rb.to_json(json_path)
    rb.to_html(html_path)

    crit = sum(1 for f in findings if f.severity.value == "CRITICAL")
    high = sum(1 for f in findings if f.severity.value == "HIGH")
    med = sum(1 for f in findings if f.severity.value == "MEDIUM")
    low = sum(1 for f in findings if f.severity.value == "LOW")
    info = sum(1 for f in findings if f.severity.value == "INFO")

    print(f"\n=== Results: {len(findings)} finding(s) ===")
    print(f"  CRITICAL {crit}  |  HIGH {high}  |  MEDIUM {med}  |  LOW {low}  |  INFO {info}")
    print(f"\nReports:")
    print(f"  JSON : {json_path}")
    print(f"  HTML : {html_path}")
    print(f"\nOpen {html_path} in a browser to view the full report.")


if __name__ == "__main__":
    main()
