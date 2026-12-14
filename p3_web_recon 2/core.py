from __future__ import annotations
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse
import ipaddress

@dataclass
class Finding:
    id: str
    category: str
    severity: str
    cvss_vector: str
    evidence: str
    recommendation: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

@dataclass
class Target:
    url: str

@dataclass
class Context:
    authorized: bool = False
    max_requests: int = 60
    timeout: float = 4.0
    discovered_urls: set[str] = field(default_factory=set)
    forms: list[dict] = field(default_factory=list)
    request_count: int = 0
    def check(self, url: str):
        if not self.authorized:
            raise PermissionError('Autorisation explicite requise')
        parsed = urlparse(url)
        if parsed.scheme not in ('http','https') or not parsed.hostname:
            raise ValueError('URL HTTP(S) requise')
        try:
            local = ipaddress.ip_address(parsed.hostname).is_loopback
        except ValueError:
            local = False
        if not local:
            raise PermissionError('Cette version de démonstration accepte uniquement les IP de loopback')
        if self.request_count >= self.max_requests:
            raise RuntimeError('Quota de requêtes atteint')
        self.request_count += 1

class AttackPlugin(ABC):
    name: str
    owasp_category: str
    @abstractmethod
    async def run(self, target: Target, ctx: Context) -> list[Finding]: ...

def finding(name, category, severity, evidence, recommendation):
    return Finding(name, category, severity, 'N/A — score CVSS non calculé', evidence[:1200], recommendation)
