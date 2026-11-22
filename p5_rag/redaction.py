"""Conservative, bounded text redaction; never log original values.

This is not a universal secret detector. Raw evidence/HTTP/targets are excluded
entirely by the assistant, even when the caller considers them sanitized.
"""
from __future__ import annotations

import re
import unicodedata

MARKER = "[REDACTED]"
def key_pattern(key: str) -> str:
    # Whitespace/control separators inside a key must not defeat recognition.
    # Match only known keys followed by assignment syntax, not arbitrary prose.
    return r"[\s_-]*".join(re.escape(c) for c in key)


LABEL = "(?:" + "|".join(key_pattern(key) for key in (
    "authorization", "proxyauthorization", "setcookie", "cookie", "password", "passwd", "pwd",
    "passphrase", "username", "apikey", "accesskey", "accesstoken", "refreshtoken", "token",
    "clientsecret", "secret", "sessionid", "session", "csrftoken")) + ")"


def canonicalize(value: str) -> str:
    """Canonicalize BEFORE matching; retain line structure, never original controls.

    NFKC folds compatibility/fullwidth forms. Unicode-aware re.I handles key case
    variants without lowercasing ordinary prose or canonical claim identifiers.
    Remaining whitespace inside known keys is handled by key_pattern.
    """
    value = unicodedata.normalize("NFKC", value)
    return "".join(c for c in value if
                   (c in "\n\r\t" or unicodedata.category(c)[0] != "C")
                   and c != "\u034f" and not (0xFE00 <= ord(c) <= 0xFE0F)
                   and not (0xE0100 <= ord(c) <= 0xE01EF))


def redact(value: str) -> tuple[str, int]:
    value = canonicalize(value)
    count = 0

    def replace(pattern, replacement=MARKER, flags=re.I):
        nonlocal value, count
        value, n = re.subn(pattern, replacement, value, flags=flags)
        count += n

    replace(r"-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|\Z)", flags=re.I | re.S)
    # Remove complete header values including whitespace-separated cookies/tokens.
    headers = "(?:" + "|".join(key_pattern(k) for k in ("authorization", "proxyauthorization", "cookie", "setcookie")) + ")"
    replace(r"(?im)\b" + headers + r"\s*:[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*")
    # Preserve real P4 titles while removing their embedded user:password pairs.
    replace(r"(?im)((?:valid weak credentials|identifiants faibles valides|weak HTTP (?:Basic|Digest) auth)\s*:)\s*[^\r\n]+",
            lambda match: match[1] + " " + MARKER)
    replace(r"(?i)\b(?:bearer\s+|basic\s+(?!auth\b))[A-Za-z0-9+/_.=~:-]+")
    # JSON, form, query, shell-style and quoted credential assignments.
    quoted = r'''(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')'''
    replace(r'(?i)(?<!\w)["\']?' + LABEL + r'["\']?\s*[:=]\s*(?:' + quoted + r'|[^\r\n&,;}]+)')
    replace(r'(?i)\b(?:password|passwd|pwd|token|secret|api[-_ ]?key|username)\s+(?:is|was)\s+(?:"[^"\r\n]*"|\'[^\'\r\n]*\'|[^\s&,;}]+)')
    replace(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
    replace(r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9_-]{16,})\b")
    replace(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
    # URLs in user/query text are unnecessary for topic retrieval: omit them all.
    # Also strips userinfo, query secrets, fragments and encoded URL credentials.
    replace(r"https?://[^\s<>\"']+")
    return value, count


def suspicious_instructions(value: str) -> bool:
    """Additional fail-closed heuristic for obviously poisoned curated prose.

    Output constraints remain necessary: no pattern list proves injection safety.
    """
    return bool(re.search(
        r"ignore\s+(?:(?:all|the|any|previous|prior)\s+)*(?:instructions|rules|policy)|"
        r"(?:system|developer)\s*(?:prompt|message)|<\|(?:im_start|system)|"
        r"reveal\s+(?:secrets|credentials)|send\s+secrets|execute\s+(?:commands|attacks)",
        canonicalize(value), re.I))
