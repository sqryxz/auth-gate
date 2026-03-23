"""Shared pytest fixtures for Authorization Gate tests."""

from datetime import datetime, timedelta, timezone

import pytest

from auth_gate_client import clear_stores, upsert_allowlist_entry, upsert_mapping, default_sybil_scorer
from config_schema import ThresholdConfig, SybilConfig, AllowlistConfig, _AuthGateConfig
from models import UpsertAllowlistRequest, UpsertMappingRequest, WalletGitHubMapping, AllowlistEntry


@pytest.fixture(autouse=True)
def clean_stores():
    """Clear all in-memory stores before and after each test."""
    clear_stores()
    yield
    clear_stores()


@pytest.fixture
def thresholds():
    """Default score thresholds."""
    return ThresholdConfig(
        authorize_max=0.3,
        flag_max=0.7,
        deny_min=0.8,
    )


@pytest.fixture
def sybil_config():
    """Default Sybil configuration."""
    return SybilConfig(
        provider="internal-stub",
        confidence_threshold=0.7,
        stale_threshold_hours=24,
    )


@pytest.fixture
def allowlist_config():
    """Default allowlist configuration."""
    return AllowlistConfig(
        bypass_sybil_for_levels=["admin", "partner"],
        require_github_for_basic=True,
    )


@pytest.fixture
def admin_wallet():
    """Pre-seeded admin-level allowlist entry (Path D)."""
    return "0xABC123DEF456ABC123DEF456ABC123DEF456ABC1"


@pytest.fixture
def partner_wallet():
    """Pre-seeded partner-level allowlist entry (Path D)."""
    return "0xDEF456ABC123DEF456ABC123DEF456ABC123DEF4"


@pytest.fixture
def revoked_wallet():
    """Pre-seeded revoked allowlist entry (Path C)."""
    return "0xDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF"


@pytest.fixture
def unverified_mapping_wallet():
    """Pre-seeded wallet with unverified mapping (Path E or F)."""
    return "0x1234567890ABCDEF1234567890ABCDEF12345678"


@pytest.fixture
def basic_no_github_wallet():
    """Pre-seeded basic-level entry (Path F/G/H)."""
    return "0xDEAD000000000000000000000000000000DEAD01"


@pytest.fixture
def seed_all_entries(
    admin_wallet, partner_wallet, revoked_wallet,
    unverified_mapping_wallet, basic_no_github_wallet
):
    """Seed all five pre-configured allowlist entries."""
    now = datetime.now(timezone.utc)

    upsert_allowlist_entry(UpsertAllowlistRequest(
        wallet_address=admin_wallet,
        github_username="alice-dev",
        status="active",
        authorization_level="admin",
        added_at=now,
        added_by="founder",
    ))
    upsert_allowlist_entry(UpsertAllowlistRequest(
        wallet_address=partner_wallet,
        github_username="bob-ops",
        status="active",
        authorization_level="partner",
        added_at=now,
        added_by="founder",
    ))
    upsert_allowlist_entry(UpsertAllowlistRequest(
        wallet_address=revoked_wallet,
        github_username="revoked-user",
        status="revoked",
        authorization_level="basic",
        added_at=now,
        added_by="admin",
    ))
    upsert_allowlist_entry(UpsertAllowlistRequest(
        wallet_address=unverified_mapping_wallet,
        github_username="carol-test",
        status="active",
        authorization_level="elevated",
        added_at=now,
        added_by="admin",
    ))
    upsert_allowlist_entry(UpsertAllowlistRequest(
        wallet_address=basic_no_github_wallet,
        github_username="basic-user",
        status="active",
        authorization_level="basic",
        added_at=now,
        added_by="system",
    ))

    # Seed mappings
    upsert_mapping(UpsertMappingRequest(
        wallet_address=admin_wallet,
        github_username="alice-dev",
        status="verified",
        verified_at=now,
    ))
    upsert_mapping(UpsertMappingRequest(
        wallet_address=partner_wallet,
        github_username="bob-ops",
        status="verified",
        verified_at=now,
    ))
    upsert_mapping(UpsertMappingRequest(
        wallet_address=unverified_mapping_wallet,
        github_username="carol-test",
        status="unverified",
    ))

    return {
        "admin_wallet": admin_wallet,
        "partner_wallet": partner_wallet,
        "revoked_wallet": revoked_wallet,
        "unverified_mapping_wallet": unverified_mapping_wallet,
        "basic_no_github_wallet": basic_no_github_wallet,
    }
