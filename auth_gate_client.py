"""Core authorization gate decision engine and in-memory stores."""

import re
import hashlib
from datetime import datetime, timezone
from typing import Optional, Callable

from models import (
    AllowlistEntry,
    WalletGitHubMapping,
    SybilScoreRecord,
    AuthorizationResponse,
    AuthorizationLevel,
    Verdict,
    ReasonCode,
    SybilRiskBand,
    SybilScoreStatus,
    AllowlistStatus,
    MappingStatus,
    UpsertAllowlistRequest,
    UpsertMappingRequest,
)
from config_schema import ThresholdConfig, SybilConfig, AllowlistConfig


# ---------------------------------------------------------------------------
# In-memory stores
# ---------------------------------------------------------------------------

_allowlist_by_wallet: dict[str, AllowlistEntry] = {}
_allowlist_by_github: dict[str, AllowlistEntry] = {}
_mappings_by_wallet: dict[str, WalletGitHubMapping] = {}
_mappings_by_github: dict[str, WalletGitHubMapping] = {}


def _normalize_github(github: str) -> str:
    """Normalize GitHub username: lowercase, stripped."""
    return github.lower().strip()


# ---------------------------------------------------------------------------
# Validators
# ---------------------------------------------------------------------------

WALLET_REGEX = re.compile(r"^0x[a-fA-F0-9]{40}$")
GITHUB_REGEX = re.compile(r"^[a-zA-Z\d](?:[a-zA-Z\d]|-(?=[a-zA-Z\d])){0,38}$")


def is_valid_wallet(wallet: str) -> bool:
    """Check if a wallet address matches 0x + 40 hex chars."""
    return bool(WALLET_REGEX.match(wallet))


def is_valid_github(github: str) -> bool:
    """Check if a GitHub username is valid."""
    return bool(GITHUB_REGEX.match(github))


# ---------------------------------------------------------------------------
# Default SybilScorer stub (deterministic, no external calls)
# ---------------------------------------------------------------------------

def default_sybil_scorer(
    wallet: str,
    github: Optional[str] = None,
) -> SybilScoreRecord:
    """
    Deterministic Sybil scoring stub using SHA-256.

    The score is derived from the wallet+github string so the same identity
    always gets the same score. Real deployments replace this with an
    actual Sybil scoring service.
    """
    raw = f"{wallet.lower()}:{_normalize_github(github) if github else ''}"
    digest = hashlib.sha256(raw.encode()).hexdigest()
    # First 8 hex chars as a big-endian uint32 → normalize to 0.0-1.0
    score = int(digest[:8], 16) / 0xFFFFFFFF
    # Map score to risk band via thresholds
    risk_band: SybilRiskBand = "low"
    if score >= 0.8:
        risk_band = "critical"
    elif score >= 0.6:
        risk_band = "high"
    elif score >= 0.3:
        risk_band = "medium"

    return SybilScoreRecord(
        wallet_address=wallet,
        github_username=github,
        score=score,
        risk_band=risk_band,
        confidence=0.85,
        status="fresh",
        provider="internal-stub",
    )


# ---------------------------------------------------------------------------
# Decision engine
# ---------------------------------------------------------------------------

def evaluate_authorization(
    wallet_address: str,
    github_username: Optional[str],
    requested_level: AuthorizationLevel,
    thresholds: ThresholdConfig,
    sybil_config: SybilConfig,
    allowlist_config: AllowlistConfig,
    scorer: Callable[[str, Optional[str]], SybilScoreRecord] = default_sybil_scorer,
) -> AuthorizationResponse:
    """
    Evaluate authorization for a wallet address.

    Implements all 9 decision paths in precedence order:
      A  Invalid wallet → DENIED, INVALID_INPUT
      B  GitHub required but missing → FLAGGED, MISSING_GITHUB
      C  Revoked allowlist → DENIED, REVOKED_ALLOWLIST_ENTRY
      D  Bypass level (admin/partner) → AUTHORIZED, ALLOWLIST_OVERRIDE
      E  Mapping conflict → FLAGGED, MAPPING_CONFLICT
      F  Low risk → AUTHORIZED
      G  Medium risk → FLAGGED, MEDIUM_RISK_REVIEW
      H  High risk: allowlisted → FLAGGED; unlisted → DENIED
      I  Score unavailable/stale → FLAGGED/DENIED per config fallback
    """
    ts = datetime.now(timezone.utc)

    # ── Path A: Invalid wallet ────────────────────────────────────────────
    if not is_valid_wallet(wallet_address):
        return AuthorizationResponse(
            verdict="DENIED",
            reason_code="INVALID_INPUT",
            wallet_address=wallet_address,
            github_username=github_username,
            requested_level=requested_level,
            message=f"Invalid wallet address format: '{wallet_address}'. "
                    f"Expected 0x followed by 40 hex characters.",
            timestamp=ts,
        )

    # ── Lookup allowlist entry ───────────────────────────────────────────
    allowlist_entry = _allowlist_by_wallet.get(wallet_address.lower())

    # ── Lookup mapping ───────────────────────────────────────────────────
    mapping = _mappings_by_wallet.get(wallet_address.lower())
    github_normalized = _normalize_github(github_username) if github_username else None

    # ── Path B: GitHub required but missing ─────────────────────────────
    github_required_levels = _levels_below(requested_level, allowlist_config.bypass_sybil_for_levels)
    requires_github = (
        allowlist_config.require_github_for_basic and
        requested_level in ("basic", "elevated")
    )
    if requires_github and not github_normalized:
        return AuthorizationResponse(
            verdict="FLAGGED",
            reason_code="MISSING_GITHUB",
            wallet_address=wallet_address,
            github_username=None,
            requested_level=requested_level,
            message="GitHub username is required for this authorization level but was not provided.",
            timestamp=ts,
        )

    # ── Path C: Revoked allowlist entry ─────────────────────────────────
    if allowlist_entry and allowlist_entry.status == "revoked":
        return AuthorizationResponse(
            verdict="DENIED",
            reason_code="REVOKED_ALLOWLIST_ENTRY",
            wallet_address=wallet_address,
            github_username=github_username,
            requested_level=requested_level,
            authorized_level=allowlist_entry.authorization_level,
            message=f"Wallet {wallet_address} is on the allowlist but the entry has been revoked.",
            timestamp=ts,
        )

    # ── Path D: Bypass level (admin/partner) ─────────────────────────────
    if allowlist_entry and allowlist_entry.authorization_level in allowlist_config.bypass_sybil_for_levels:
        # Check expiry first
        if allowlist_entry.expires_at and allowlist_entry.expires_at < ts:
            return AuthorizationResponse(
                verdict="DENIED",
                reason_code="EXPIRED_ALLOWLIST_ENTRY",
                wallet_address=wallet_address,
                github_username=github_username,
                requested_level=requested_level,
                message=f"Allowlist entry expired at {allowlist_entry.expires_at.isoformat()}.",
                timestamp=ts,
            )
        return AuthorizationResponse(
            verdict="AUTHORIZED",
            reason_code="ALLOWLIST_OVERRIDE",
            wallet_address=wallet_address,
            github_username=github_username,
            requested_level=requested_level,
            authorized_level=allowlist_entry.authorization_level,
            message=f"Authorized via allowlist bypass for level '{allowlist_entry.authorization_level}'.",
            timestamp=ts,
            allowlist_override=True,
        )

    # ── Path E: Mapping conflict ────────────────────────────────────────
    if mapping and github_normalized:
        mapped_github = _normalize_github(mapping.github_username)
        if mapped_github != github_normalized:
            return AuthorizationResponse(
                verdict="FLAGGED",
                reason_code="MAPPING_CONFLICT",
                wallet_address=wallet_address,
                github_username=github_username,
                requested_level=requested_level,
                message=f"GitHub username '{github_username}' does not match the registered "
                        f"mapping for this wallet ('{mapping.github_username}').",
                timestamp=ts,
            )

    # ── Sybil scoring ───────────────────────────────────────────────────
    try:
        score_record = scorer(wallet_address, github_username)
    except Exception:
        score_record = SybilScoreRecord(
            wallet_address=wallet_address,
            github_username=github_username,
            score=0.5,
            risk_band="medium",
            confidence=0.0,
            status="unavailable",
        )

    score = score_record.score
    risk_band = score_record.risk_band
    confidence = score_record.confidence
    score_status = score_record.status

    # ── Score unavailable / stale ──────────────────────────────────────
    if score_status in ("unavailable", "error"):
        return AuthorizationResponse(
            verdict="FLAGGED",
            reason_code="SCORE_UNAVAILABLE",
            wallet_address=wallet_address,
            github_username=github_username,
            requested_level=requested_level,
            sybil_score=score if score_status == "error" else None,
            sybil_risk_band=risk_band,
            message="Sybil score is unavailable; manual review required.",
            timestamp=ts,
        )

    if score_status == "stale":
        return AuthorizationResponse(
            verdict="FLAGGED",
            reason_code="SCORE_STALE",
            wallet_address=wallet_address,
            github_username=github_username,
            requested_level=requested_level,
            sybil_score=score,
            sybil_risk_band=risk_band,
            confidence=confidence,
            message="Sybil score is stale; refresh recommended.",
            timestamp=ts,
        )

    # ── Low confidence score ─────────────────────────────────────────────
    if confidence < sybil_config.confidence_threshold:
        return AuthorizationResponse(
            verdict="FLAGGED",
            reason_code="LOW_CONFIDENCE_SCORE",
            wallet_address=wallet_address,
            github_username=github_username,
            requested_level=requested_level,
            sybil_score=score,
            sybil_risk_band=risk_band,
            confidence=confidence,
            message=f"Low confidence ({confidence:.2f}) in Sybil score; manual review recommended.",
            timestamp=ts,
        )

    # ── Path F: Low risk → AUTHORIZED ──────────────────────────────────
    if score <= thresholds.authorize_max:
        reason: ReasonCode
        if allowlist_entry:
            reason = "ALLOWLIST_AND_LOW_RISK"
        elif mapping and mapping.status == "verified":
            reason = "VERIFIED_IDENTITY_LOW_RISK"
        else:
            reason = "LOW_CONFIDENCE_SCORE"
        return AuthorizationResponse(
            verdict="AUTHORIZED",
            reason_code=reason,
            wallet_address=wallet_address,
            github_username=github_username,
            requested_level=requested_level,
            sybil_score=score,
            sybil_risk_band=risk_band,
            confidence=confidence,
            message="Authorized: Sybil risk score is within acceptable range.",
            timestamp=ts,
        )

    # ── Path G: Medium risk → FLAGGED ───────────────────────────────────
    if score <= thresholds.flag_max:
        return AuthorizationResponse(
            verdict="FLAGGED",
            reason_code="MEDIUM_RISK_REVIEW",
            wallet_address=wallet_address,
            github_username=github_username,
            requested_level=requested_level,
            sybil_score=score,
            sybil_risk_band=risk_band,
            confidence=confidence,
            message="Flagged: Sybil risk score is in the medium range; manual review required.",
            timestamp=ts,
        )

    # ── Path H: High/critical risk ─────────────────────────────────────
    if allowlist_entry:
        return AuthorizationResponse(
            verdict="FLAGGED",
            reason_code="HIGH_RISK_SCORE",
            wallet_address=wallet_address,
            github_username=github_username,
            requested_level=requested_level,
            authorized_level=allowlist_entry.authorization_level,
            sybil_score=score,
            sybil_risk_band=risk_band,
            confidence=confidence,
            message="High Sybil risk but allowlisted; manual review required.",
            timestamp=ts,
        )
    else:
        return AuthorizationResponse(
            verdict="DENIED",
            reason_code="HIGH_RISK_SCORE",
            wallet_address=wallet_address,
            github_username=github_username,
            requested_level=requested_level,
            sybil_score=score,
            sybil_risk_band=risk_band,
            confidence=confidence,
            message=f"Denied: Sybil risk score {score:.4f} exceeds deny threshold ({thresholds.deny_min}).",
            timestamp=ts,
        )


def _levels_below(level: str, bypass_levels: list[str]) -> bool:
    """Return True if the level is not in bypass_levels (i.e. it requires GitHub)."""
    return level not in bypass_levels


# ---------------------------------------------------------------------------
# Upsert / Remove / Get helpers
# ---------------------------------------------------------------------------

def upsert_allowlist_entry(req: UpsertAllowlistRequest) -> AllowlistEntry:
    """Upsert an allowlist entry (add or update)."""
    entry = AllowlistEntry(
        wallet_address=req.wallet_address.lower(),
        github_username=_normalize_github(req.github_username) if req.github_username else None,
        status=req.status,
        authorization_level=req.authorization_level,
        added_at=req.added_at or datetime.now(timezone.utc),
        expires_at=req.expires_at,
        added_by=req.added_by,
        note=req.note,
    )
    _allowlist_by_wallet[entry.wallet_address] = entry
    if entry.github_username:
        _allowlist_by_github[entry.github_username] = entry
    return entry


def remove_allowlist_entry(
    wallet_address: str,
    removed_by: str,
    reason: str = "",
) -> dict:
    """Soft-delete an allowlist entry (mark as revoked)."""
    addr = wallet_address.lower()
    entry = _allowlist_by_wallet.get(addr)
    if not entry:
        return {"ok": False, "status": "not_found"}
    entry.status = "revoked"
    if entry.github_username and entry.github_username in _allowlist_by_github:
        _allowlist_by_github[entry.github_username] = entry
    return {"ok": True, "status": "revoked"}


def get_allowlist_entry(
    wallet_address: Optional[str] = None,
    github_username: Optional[str] = None,
) -> dict:
    """Get an allowlist entry by wallet or GitHub."""
    if wallet_address:
        entry = _allowlist_by_wallet.get(wallet_address.lower())
        if entry:
            return {"found": True, "entry": entry}
    if github_username:
        gh = _normalize_github(github_username)
        entry = _allowlist_by_github.get(gh)
        if entry:
            return {"found": True, "entry": entry}
    return {"found": False, "entry": None}


def upsert_mapping(req: UpsertMappingRequest) -> WalletGitHubMapping:
    """Upsert a wallet-GitHub mapping."""
    now = datetime.now(timezone.utc)
    mapping = WalletGitHubMapping(
        wallet_address=req.wallet_address.lower(),
        github_username=_normalize_github(req.github_username),
        status=req.status,
        verified_at=req.verified_at,
        created_at=now,
        updated_at=now,
        note=req.note,
    )
    _mappings_by_wallet[mapping.wallet_address] = mapping
    _mappings_by_github[mapping.github_username] = mapping
    return mapping


def get_mapping(
    wallet_address: Optional[str] = None,
    github_username: Optional[str] = None,
) -> dict:
    """Get a mapping by wallet or GitHub."""
    if wallet_address:
        mapping = _mappings_by_wallet.get(wallet_address.lower())
        if mapping:
            return {"found": True, "mapping": mapping}
    if github_username:
        gh = _normalize_github(github_username)
        mapping = _mappings_by_github.get(gh)
        if mapping:
            return {"found": True, "mapping": mapping}
    return {"found": False, "mapping": None}


def clear_stores():
    """Clear all in-memory stores. For testing only."""
    _allowlist_by_wallet.clear()
    _allowlist_by_github.clear()
    _mappings_by_wallet.clear()
    _mappings_by_github.clear()
