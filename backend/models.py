from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field, model_serializer


SeverityLiteral = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
ScanStatusLiteral = Literal["queued", "running", "completed", "failed"]


class FindingOut(BaseModel):
    id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    title: str = Field(min_length=1)
    severity: SeverityLiteral
    evidence: str
    recommendation: str
    cvss_vector: str = ""
    cvss_score: float = Field(default=0.0, ge=0.0, le=10.0)
    epss: float | None = Field(default=None, ge=0.0, le=1.0)
    target: str = ""
    plugin: str = ""
    request: str = ""
    response: str = ""
    timestamp: str


class ReportMetaOut(BaseModel):
    target: str
    scan_id: str
    tool: str
    generated_at: str


class TopRiskOut(BaseModel):
    title: str
    severity: SeverityLiteral
    cvss_score: float = Field(ge=0.0, le=10.0)
    category: str


class ReportSummaryOut(BaseModel):
    total: int = Field(ge=0)
    by_severity: dict[SeverityLiteral, int]
    posture: SeverityLiteral
    top_risks: list[TopRiskOut]


class ReportOut(BaseModel):
    meta: ReportMetaOut
    summary: ReportSummaryOut
    findings: list[FindingOut]


class ScanSnapshotOut(BaseModel):
    id: str = Field(min_length=1)
    name: str
    target: str
    status: ScanStatusLiteral
    progress: float | None = Field(default=None, ge=0.0, le=100.0)
    startedAt: str | None = None
    finishedAt: str | None = None
    source: Literal["api"] = "api"
    report: ReportOut
    event_sequence: int = Field(default=0, ge=0)
    error: str | None = None

    @model_serializer(mode="wrap")
    def serialize_snapshot(self, handler):
        data = handler(self)
        # P5 accepts an absent error or a string; other nullable fields stay null.
        if self.error is None:
            data.pop("error", None)
        return data


class CreateScanRequest(BaseModel):
    name: str | None = None
    target: str = Field(min_length=1)
    port: int = Field(default=80, ge=1, le=65535)
    base_url: str = ""
    authorized: bool = False
    rate_limit: float = Field(default=10.0, gt=0.0, le=100.0)
    timeout: float = Field(default=10.0, gt=0.0, le=120.0)
    max_concurrency: int = Field(default=10, ge=1, le=50)
    extra: dict[str, Any] = Field(default_factory=dict)


class ErrorDetailOut(BaseModel):
    code: str
    message: str
    request_id: str
    details: list[Any] = Field(default_factory=list)


class ErrorResponseOut(BaseModel):
    error: ErrorDetailOut
