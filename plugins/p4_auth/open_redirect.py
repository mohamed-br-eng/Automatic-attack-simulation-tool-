"""
P4 - Open Redirect detection.
Category: A01:2025 Broken Access Control.

Many apps use a redirect parameter (next, redirect_to, url, return, goto...)
to send users back to a page after login. If the value is not validated,
an attacker crafts a trusted link that redirects the victim to a phishing site.

Detection: inject a unique canary external URL into common redirect parameters
and check whether the Location header in the 3xx response reflects the canary.
"""
from __future__ import annotations

import httpx

from core import AttackPlugin, Context, Finding, Severity, Target, register

REDIRECT_PARAMS = [
    "next", "redirect", "redirect_to", "redirect_url", "url",
    "return", "return_to", "returnTo", "goto", "dest", "destination",
    "continue", "callback", "target", "redir", "location", "forward",
]

CANARY = "https://evil.example.com/phishing"


@register
class OpenRedirectPlugin(AttackPlugin):
    name = "open_redirect"
    owasp_category = "A01:2025 Broken Access Control"

    async def run(self, target: Target, ctx: Context) -> list[Finding]:
        base = ctx.extra.get("login_url") or target.base_url
        findings: list[Finding] = []

        async with httpx.AsyncClient(timeout=ctx.timeout, follow_redirects=False) as client:
            for param in REDIRECT_PARAMS:
                try:
                    r = await client.get(base, params={param: CANARY})
                except httpx.HTTPError:
                    continue

                location = r.headers.get("location", "")
                if "evil.example.com" in location:
                    findings.append(Finding(
                        category=self.owasp_category,
                        title=f"Open Redirect via parameter '{param}'",
                        severity=Severity.MEDIUM,
                        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
                        cvss_score=5.3,
                        evidence=(f"GET {base}?{param}={CANARY} returned HTTP {r.status_code} "
                                  f"with Location: {location}. "
                                  f"An attacker can craft a legitimate-looking link that redirects "
                                  f"the victim to a phishing site after login."),
                        recommendation=("Validate redirect targets against a strict allow-list of "
                                        "trusted domains. Reject any value that is not a relative path "
                                        "on the same origin."),
                        target=base, plugin=self.name,
                        request=f"GET {base}?{param}={CANARY}",
                        response=f"HTTP {r.status_code}  Location: {location}",
                    ))

        if not findings:
            findings.append(Finding(
                category=self.owasp_category,
                title="Open Redirect: no vulnerable redirect parameter found",
                severity=Severity.INFO,
                evidence=f"Tested {len(REDIRECT_PARAMS)} common redirect parameters on {base}. None reflected the canary.",
                recommendation="Keep validating redirect targets against an allow-list.",
                target=base, plugin=self.name,
            ))
        return findings
