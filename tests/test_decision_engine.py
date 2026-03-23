"""Tests for all 9 decision paths in the authorization engine."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from auth_gate_client import (
    evaluate_authorization,
    default_sybil_scorer,
    upsert_allowlist_entry,
    upsert_mapping,
)
from models import (
    UpsertAllowlistRequest,
    UpsertMappingRequest,
    SybilScoreRecord,
    AuthorizationLevel,
)


# ---------------------------------------------------------------------------
# Helper: fixed-score scorer for deterministic tests
# ---------------------------------------------------------------------------

def fixed_scorer(score: float, risk_band: str = "low", status: str = "fresh", confidence: float = 0.85):
    """Return a scorer that always returns the given score."""
    def scorer(wallet, github):
        return SybilScoreRecord(
            wallet_address=wallet,
            github_username=github,
            score=score,
            risk_band=risk_band,
            confidence=confidence,
            status=status,
        )
    return scorer


class TestPathA_InvalidWallet:
    """Path A: Invalid wallet address format → DENIED, INVALID_INPUT."""

    def test_invalid_wallet_too_short(self, thresholds, sybil_config, allowlist_config):
        result = evaluate_authorization(
            wallet_address="0x123",
            github_username="test",
            requested_level="basic",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
        )
        assert result.verdict == "DENIED"
        assert result.reason_code == "INVALID_INPUT"

    def test_invalid_wallet_no_0x_prefix(self, thresholds, sybil_config, allowlist_config):
        result = evaluate_authorization(
            wallet_address="ABC123DEF456ABC123DEF456ABC123DEF456ABC1",
            github_username="test",
            requested_level="basic",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
        )
        assert result.verdict == "DENIED"
        assert result.reason_code == "INVALID_INPUT"

    def test_invalid_wallet_bad_chars(self, thresholds, sybil_config, allowlist_config):
        result = evaluate_authorization(
            wallet_address="0xGHIJKLMNOPGHIJKLMNOPGHIJKLMNOPGHIJKLMNOP",
            github_username="test",
            requested_level="basic",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
        )
        assert result.verdict == "DENIED"
        assert result.reason_code == "INVALID_INPUT"


class TestPathB_MissingGitHub:
    """Path B: GitHub required but missing → FLAGGED, MISSING_GITHUB."""

    def test_missing_github_basic_level(self, thresholds, sybil_config, allowlist_config):
        result = evaluate_authorization(
            wallet_address="0xABC123DEF456ABC123DEF456ABC123DEF456ABC1",
            github_username=None,
            requested_level="basic",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
        )
        assert result.verdict == "FLAGGED"
        assert result.reason_code == "MISSING_GITHUB"


class TestPathC_RevokedAllowlist:
    """Path C: Revoked allowlist entry → DENIED, REVOKED_ALLOWLIST_ENTRY."""

    def test_revoked_allowlist(self, seed_all_entries, revoked_wallet,
                                thresholds, sybil_config, allowlist_config):
        result = evaluate_authorization(
            wallet_address=revoked_wallet,
            github_username="revoked-user",
            requested_level="basic",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
        )
        assert result.verdict == "DENIED"
        assert result.reason_code == "REVOKED_ALLOWLIST_ENTRY"


class TestPathD_BypassLevel:
    """Path D: Admin/partner bypass → AUTHORIZED, ALLOWLIST_OVERRIDE."""

    def test_admin_bypass(self, seed_all_entries, admin_wallet,
                          thresholds, sybil_config, allowlist_config):
        result = evaluate_authorization(
            wallet_address=admin_wallet,
            github_username="alice-dev",
            requested_level="admin",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
        )
        assert result.verdict == "AUTHORIZED"
        assert result.reason_code == "ALLOWLIST_OVERRIDE"
        assert result.allowlist_override is True

    def test_partner_bypass(self, seed_all_entries, partner_wallet,
                             thresholds, sybil_config, allowlist_config):
        result = evaluate_authorization(
            wallet_address=partner_wallet,
            github_username="bob-ops",
            requested_level="partner",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
        )
        assert result.verdict == "AUTHORIZED"
        assert result.reason_code == "ALLOWLIST_OVERRIDE"

    def test_admin_expired(self, admin_wallet, thresholds, sybil_config, allowlist_config):
        """Expired admin entry → DENIED, EXPIRED_ALLOWLIST_ENTRY."""
        upsert_allowlist_entry(UpsertAllowlistRequest(
            wallet_address=admin_wallet,
            github_username="alice-dev",
            status="active",
            authorization_level="admin",
            added_at=datetime.now(timezone.utc) - timedelta(days=30),
            expires_at=datetime.now(timezone.utc) - timedelta(days=1),  # expired
            added_by="founder",
        ))
        result = evaluate_authorization(
            wallet_address=admin_wallet,
            github_username="alice-dev",
            requested_level="admin",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
        )
        assert result.verdict == "DENIED"
        assert result.reason_code == "EXPIRED_ALLOWLIST_ENTRY"


class TestPathE_MappingConflict:
    """Path E: Mapping conflict → FLAGGED, MAPPING_CONFLICT."""

    def test_mapping_conflict(self, seed_all_entries, unverified_mapping_wallet,
                               thresholds, sybil_config, allowlist_config):
        result = evaluate_authorization(
            wallet_address=unverified_mapping_wallet,
            github_username="wrong-user",  # doesn't match "carol-test"
            requested_level="elevated",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
        )
        assert result.verdict == "FLAGGED"
        assert result.reason_code == "MAPPING_CONFLICT"


class TestPathF_LowRisk:
    """Path F: Low risk score → AUTHORIZED."""

    def test_low_risk_no_allowlist(self, thresholds, sybil_config, allowlist_config):
        result = evaluate_authorization(
            wallet_address="0x1111111111111111111111111111111111111111",
            github_username="new-user",
            requested_level="basic",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
            scorer=fixed_scorer(0.1),
        )
        assert result.verdict == "AUTHORIZED"
        assert result.sybil_score is not None
        assert result.sybil_risk_band == "low"

    def test_low_risk_with_allowlist(self, seed_all_entries, basic_no_github_wallet,
                                      thresholds, sybil_config, allowlist_config):
        result = evaluate_authorization(
            wallet_address=basic_no_github_wallet,
            github_username="basic-user",
            requested_level="basic",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
            scorer=fixed_scorer(0.1),
        )
        assert result.verdict == "AUTHORIZED"
        assert result.reason_code == "ALLOWLIST_AND_LOW_RISK"


class TestPathG_MediumRisk:
    """Path G: Medium risk score → FLAGGED, MEDIUM_RISK_REVIEW."""

    def test_medium_risk(self, thresholds, sybil_config, allowlist_config):
        result = evaluate_authorization(
            wallet_address="0x2222222222222222222222222222222222222222",
            github_username="mid-risk-user",
            requested_level="basic",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
            scorer=fixed_scorer(0.5, risk_band="medium"),
        )
        assert result.verdict == "FLAGGED"
        assert result.reason_code == "MEDIUM_RISK_REVIEW"


class TestPathH_HighRisk:
    """Path H: High/critical risk → FLAGGED if allowlisted, DENIED if unlisted."""

    def test_high_risk_allowlisted(self, seed_all_entries, basic_no_github_wallet,
                                    thresholds, sybil_config, allowlist_config):
        result = evaluate_authorization(
            wallet_address=basic_no_github_wallet,
            github_username="basic-user",
            requested_level="basic",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
            scorer=fixed_scorer(0.9, risk_band="critical"),
        )
        assert result.verdict == "FLAGGED"
        assert result.reason_code == "HIGH_RISK_SCORE"

    def test_high_risk_unlisted(self, thresholds, sybil_config, allowlist_config):
        result = evaluate_authorization(
            wallet_address="0x3333333333333333333333333333333333333333",
            github_username="bad-actor",
            requested_level="basic",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
            scorer=fixed_scorer(0.95, risk_band="critical"),
        )
        assert result.verdict == "DENIED"
        assert result.reason_code == "HIGH_RISK_SCORE"


class TestPathI_ScoreUnavailable:
    """Path I: Score unavailable/stale → FLAGGED/DENIED."""

    def test_score_unavailable(self, thresholds, sybil_config, allowlist_config):
        result = evaluate_authorization(
            wallet_address="0x4444444444444444444444444444444444444444",
            github_username="unknown-user",
            requested_level="basic",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
            scorer=fixed_scorer(0.5, status="unavailable"),
        )
        assert result.verdict == "FLAGGED"
        assert result.reason_code == "SCORE_UNAVAILABLE"

    def test_score_stale(self, thresholds, sybil_config, allowlist_config):
        result = evaluate_authorization(
            wallet_address="0x5555555555555555555555555555555555555555",
            github_username="stale-user",
            requested_level="basic",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
            scorer=fixed_scorer(0.2, status="stale"),
        )
        assert result.verdict == "FLAGGED"
        assert result.reason_code == "SCORE_STALE"

    def test_low_confidence(self, thresholds, sybil_config, allowlist_config):
        result = evaluate_authorization(
            wallet_address="0x6666666666666666666666666666666666666666",
            github_username="low-conf-user",
            requested_level="basic",
            thresholds=thresholds,
            sybil_config=sybil_config,
            allowlist_config=allowlist_config,
            scorer=fixed_scorer(0.1, confidence=0.3),
        )
        assert result.verdict == "FLAGGED"
        assert result.reason_code == "LOW_CONFIDENCE_SCORE"


class TestUpsertRemoveGet:
    """Tests for upsert/remove/get helpers."""

    def test_upsert_and_get_allowlist(self):
        req = UpsertAllowlistRequest(
            wallet_address="0x7777777777777777777777777777777777777777",
            github_username="test-user",
            status="active",
            authorization_level="elevated",
        )
        entry = upsert_allowlist_entry(req)
        assert entry.wallet_address == "0x7777777777777777777777777777777777777777"
        assert entry.github_username == "test-user"

        from auth_gate_client import get_allowlist_entry
        result = get_allowlist_entry(wallet_address="0x7777777777777777777777777777777777777777")
        assert result["found"] is True
        assert result["entry"].github_username == "test-user"

    def test_upsert_and_get_mapping(self):
        req = UpsertMappingRequest(
            wallet_address="0x8888888888888888888888888888888888888888",
            github_username="map-user",
            status="verified",
        )
        mapping = upsert_mapping(req)
        assert mapping.wallet_address == "0x8888888888888888888888888888888888888888"

        from auth_gate_client import get_mapping
        result = get_mapping(wallet_address="0x8888888888888888888888888888888888888888")
        assert result["found"] is True
        assert result["mapping"].github_username == "map-user"

    def test_remove_allowlist_entry(self, seed_all_entries, revoked_wallet):
        from auth_gate_client import remove_allowlist_entry, get_allowlist_entry
        result = remove_allowlist_entry(
            wallet_address=revoked_wallet,
            removed_by="test",
            reason="testing",
        )
        assert result["ok"] is True
        assert result["status"] == "revoked"

        # Re-fetch
        entry = get_allowlist_entry(wallet_address=revoked_wallet)["entry"]
        assert entry.status == "revoked"
