"""Replaceable model protocol and a loopback-only Ollama HTTP implementation."""
from __future__ import annotations

from dataclasses import dataclass
import http.client
import json
import math
import os
import re
import socket
import time
from typing import Protocol
from urllib.parse import urlsplit

from .validation import require

MAX_RESPONSE_BYTES = 128_000


def strict_json(value: str):
    def pairs(items):
        result = {}
        for key, item in items:
            if key in result:
                raise ValueError("Duplicate JSON field")
            result[key] = item
        return result

    def constant(_):
        raise ValueError("Non-finite JSON value")

    return json.loads(value, object_pairs_hook=pairs, parse_constant=constant)


class ProviderError(Exception):
    """Stable error code only: provider error bodies/prompts are never exposed."""
    CODES = {"unavailable", "timeout", "model_unavailable", "invalid_response", "provider_error"}

    def __init__(self, code: str):
        self.code = code if code in self.CODES else "provider_error"
        super().__init__(self.code)


@dataclass(frozen=True)
class ModelReply:
    text: str
    model: str


class ModelProvider(Protocol):
    name: str
    model: str

    def generate(self, messages: list[dict], response_schema: dict) -> ModelReply: ...


class OllamaProvider:
    name = "ollama"

    def __init__(self, model: str, base_url: str = "http://127.0.0.1:11434", timeout: float = 60):
        require(isinstance(model, str) and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./:-]{0,119}", model)),
                "Set a valid local model name")
        require(not re.search(r"(?:[-:]cloud)(?:$|:)", model, re.I), "Cloud models are not allowed")
        require(isinstance(timeout, (int, float)) and not isinstance(timeout, bool)
                and math.isfinite(timeout) and 0 < timeout <= 300, "Timeout must be between 0 and 300 seconds")
        require(isinstance(base_url, str), "Invalid Ollama URL")
        url = urlsplit(base_url)
        require(url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1", "::1"}
                and not url.username and not url.password and url.path in {"", "/"}
                and not url.query and not url.fragment, "Ollama must use a local loopback HTTP URL")
        self.host = "127.0.0.1" if url.hostname == "localhost" else url.hostname
        self.port = url.port or 11434
        require(1 <= self.port <= 65535, "Invalid Ollama port")
        self.model, self.timeout = model, float(timeout)

    @classmethod
    def from_env(cls, *, model=None, base_url=None, timeout=None):
        return cls(model if model is not None else os.environ.get("P5_OLLAMA_MODEL", ""),
                   base_url if base_url is not None else os.environ.get("P5_OLLAMA_URL", "http://127.0.0.1:11434"),
                   timeout if timeout is not None else float(os.environ.get("P5_OLLAMA_TIMEOUT", "60")))

    def generate(self, messages: list[dict], response_schema: dict) -> ModelReply:
        payload = json.dumps({"model": self.model, "messages": messages, "stream": False,
                              "format": response_schema, "think": False,
                              "options": {"temperature": 0, "seed": 0, "num_predict": 1200, "num_ctx": 8192}},
                             allow_nan=False).encode("utf-8")
        if len(payload) > 64_000:
            raise ProviderError("invalid_response")
        # http.client ignores environment proxies and never follows redirects.
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        deadline = time.monotonic() + self.timeout
        try:
            conn.request("POST", "/api/chat", body=payload, headers={"Content-Type": "application/json"})
            response = conn.getresponse()
            if response.status != 200:
                raise ProviderError("model_unavailable" if response.status == 404 else "provider_error")
            if "application/json" not in response.getheader("Content-Type", "").lower():
                raise ProviderError("invalid_response")
            chunks, size = [], 0
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ProviderError("timeout")
                if conn.sock is not None:
                    conn.sock.settimeout(remaining)
                chunk = response.read1(min(8192, MAX_RESPONSE_BYTES + 1 - size))
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
                if size > MAX_RESPONSE_BYTES:
                    raise ProviderError("invalid_response")
            body = strict_json(b"".join(chunks).decode("utf-8"))
            if (not isinstance(body, dict) or body.get("done") is not True or "error" in body
                    or body.get("done_reason") not in (None, "stop")):
                raise ProviderError("invalid_response")
            message = body.get("message")
            if (not isinstance(message, dict) or message.get("role") != "assistant"
                    or message.get("tool_calls") or not isinstance(message.get("content"), str)
                    or not message["content"].strip()
                    or body.get("model") not in {self.model, self.model + ":latest"}):
                raise ProviderError("invalid_response")
            return ModelReply(message["content"], body["model"])
        except ProviderError:
            raise
        except (socket.timeout, TimeoutError):
            raise ProviderError("timeout") from None
        except (ConnectionError, OSError):
            raise ProviderError("unavailable") from None
        except (ValueError, UnicodeError, http.client.HTTPException, RecursionError):
            raise ProviderError("invalid_response") from None
        finally:
            conn.close()
