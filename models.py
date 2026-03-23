"""Pydantic models for Authorization Gate MCP Server."""

from typing import Literal, Optional, List
from datetime import datetime, timezone
from pydantic import BaseModel, Field


Verdict = Literal["AUTHORIZED", "DENIED", "FLAGGED"]
ReasonCode = Literal[
    "ALLOWLIST_OVERRIDE",
    "ALLOWLIST_AND_LOW_RISK",
    "VERIFIED_IDENTITY_LOW_RISK",
    "ALLOWLIST_HIGH_RISK_REVIEW",
    "MAPPING_CONFLICT",
    "SCORE_UNAVAILABLE",
    "SCORE_STALE",
    "MEDIUM_RISK_REVIEW",
    "MISSING_GITHUB",
    "LOW_CONFIDENCE_SCORE",
    "MANUAL_REVIEW_REQUIRED",
    "HIGH_RISK_SCORE",
    "INVALID_INPUT",
    "REVOKED_ALLOWLIST_ENTRY",
    "UNVERIFIED_IDENTITY_REQUIRED",
    "GITHUB_REQUIRED",
    "EXPIRED_ALLOWLIST_ENTRY",
]
AuthorizationLevel = Literal["basic", "elevated", "admin", "partner"]
MappingStatus = Literal["verified", "unverified", "disputed", "revoked"]
SybilRiskBand = Literal["low", "medium", "high", "critical"]
SybilScoreStatus = Literal["fresh", "stale", "unavailable", "error"]
AllowlistStatus = Literal["active", "revoked", "expired"]


class AllowlistEntry(BaseModel):
    """An entry in the authorization allowlist."""
    wallet_address: str
    github_username: Optional[str] = None
    status: AllowlistStatus = "active"
    authorization_level: AuthorizationLevel = "basic"
    added_at: datetime
    expires_at: Optional[datetime] = None
    added_by: str = "system"
    note: Optional[str] = None


class WalletGitHubMapping(BaseModel):
    """A mapping between a wallet address and GitHub username."""
    wallet_address: str
    github_username: str
    status: MappingStatus = "unverified"
    verified_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    note: Optional[str] = None


class SybilScoreRecord(BaseModel):
    """A Sybil resistance score record for a wallet or identity."""
    wallet_address: str
    github_username: Optional[str] = None
    score: float  # 0.0 = no Sybil, 1.0 = Sybil
    risk_band: SybilRiskBand
    confidence: float = 0.85  # 0.0-1.0
    status: SybilScoreStatus = "fresh"
    assessed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: Optional[datetime] = None
    provider: str = "internal"


class AuthorizationResponse(BaseModel):
    """Response from an authorization evaluation."""
    verdict: Verdict
    reason_code: ReasonCode
    wallet_address: str
    github_username: Optional[str] = None
    requested_level: Optional[AuthorizationLevel] = None
    authorized_level: Optional[AuthorizationLevel] = None
    sybil_score: Optional[float] = None
    sybil_risk_band: Optional[SybilRiskBand] = None
    confidence: Optional[float] = None
    message: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    allowlist_override: bool = False
    details: Optional[dict] = None


class EvaluationRequest(BaseModel):
    """Request to evaluate authorization for a wallet."""
    wallet_address: str
    github_username: Optional[str] = None
    requested_level: AuthorizationLevel = "basic"


class UpsertAllowlistRequest(BaseModel):
    """Request to upsert an allowlist entry."""
    wallet_address: str
    github_username: Optional[str] = None
    status: AllowlistStatus = "active"
    authorization_level: AuthorizationLevel = "basic"
    added_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    added_by: str = "system"
    note: Optional[str] = None


class UpsertMappingRequest(BaseModel):
    """Request to upsert a wallet-GitHub mapping."""
    wallet_address: str
    github_username: str
    status: MappingStatus = "unverified"
    verified_at: Optional[datetime] = None
    note: Optional[str] = None


class ConfigValidationResult(BaseModel):
    """Result of validating the authorization gate configuration."""
    valid: bool
    errors: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)


class GetAllowlistResult(BaseModel):
    """Result of getting an allowlist entry."""
    found: bool
    entry: Optional[AllowlistEntry] = None


class GetMappingResult(BaseModel):
    """Result of getting a wallet-GitHub mapping."""
    found: bool
    mapping: Optional[WalletGitHubMapping] = None
