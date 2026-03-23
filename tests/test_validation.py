"""Tests for wallet/GitHub validation, threshold invariants, and config validation."""

import pytest

from auth_gate_client import is_valid_wallet, is_valid_github
from config_schema import ThresholdConfig, SybilConfig, AllowlistConfig, _AuthGateConfig
from models import AuthorizationLevel


class TestWalletValidation:
    """Wallet address validation tests."""

    @pytest.mark.parametrize("wallet", [
        "0x" + "a" * 40,
        "0x" + "A" * 40,
        "0x" + "0" * 40,
        "0x" + "F" * 40,
        "0x" + "1" * 40,
        "0xABC123DEF456ABC123DEF456ABC123DEF456ABC1",
    ])
    def test_valid_wallets(self, wallet):
        assert is_valid_wallet(wallet) is True

    @pytest.mark.parametrize("wallet", [
        "0x1",  # too short
        "0x" + "a" * 39,  # 39 chars
        "0x" + "a" * 41,  # 41 chars
        "0xGHIJKLMNOPGHIJKLMNOPGHIJKLMNOPGHIJKLMNOP",  # invalid chars
        "a" * 40,  # missing 0x
        "0x" + "g" * 40,  # lowercase g is valid
        "",  # empty
        "0x" + " " * 40,  # spaces
    ])
    def test_invalid_wallets(self, wallet):
        assert is_valid_wallet(wallet) is False


class TestGitHubValidation:
    """GitHub username validation tests."""

    @pytest.mark.parametrize("github", [
        "a",
        "ab",
        "user-name",
        "a1",
        "abc123",
        "a" * 39,  # max length
        "octocat",
        "a-b-c",
        "ABC",
        "Abc123",
    ])
    def test_valid_github(self, github):
        assert is_valid_github(github) is True

    @pytest.mark.parametrize("github", [
        "",  # empty
        "-foo",  # starts with hyphen
        "foo-",  # ends with hyphen
        "a" * 40,  # too long (max 39)
        "foo--bar",  # consecutive hyphens
        "foo!bar",  # invalid char
        "foo bar",  # space
        "foo.bar",  # dot
    ])
    def test_invalid_github(self, github):
        assert is_valid_github(github) is False


class TestThresholdInvariants:
    """Threshold ordering invariant tests."""

    def test_valid_thresholds(self):
        t = ThresholdConfig(authorize_max=0.3, flag_max=0.7, deny_min=0.8)
        assert t.authorize_max <= t.flag_max <= t.deny_min

    def test_edge_case_equal_thresholds(self):
        t = ThresholdConfig(authorize_max=0.5, flag_max=0.5, deny_min=0.5)
        assert t.authorize_max == t.flag_max == t.deny_min

    def test_invalid_thresholds_reverse_order(self):
        with pytest.raises(ValueError):
            ThresholdConfig(authorize_max=0.7, flag_max=0.3, deny_min=0.8)

    def test_invalid_thresholds_out_of_range(self):
        with pytest.raises(ValueError):
            ThresholdConfig(authorize_max=-0.1, flag_max=0.7, deny_min=0.8)

    def test_invalid_thresholds_exceed_one(self):
        with pytest.raises(ValueError):
            ThresholdConfig(authorize_max=0.3, flag_max=0.7, deny_min=1.5)


class TestConfigValidation:
    """Full config validation tests."""

    def test_valid_full_config(self):
        cfg = _AuthGateConfig(
            thresholds={"authorize_max": 0.2, "flag_max": 0.6, "deny_min": 0.9},
            sybil={
                "bypass_sybil_for_levels": ["admin", "partner"],
                "confidence_threshold": 0.7,
            },
            allowlist={"require_github_for_basic": True},
        )
        assert cfg.sybil.bypass_sybil_for_levels == ["admin", "partner"]

    def test_basic_not_in_bypass_levels(self):
        with pytest.raises(ValueError, match="must not be in bypass_sybil_for_levels"):
            _AuthGateConfig(
                sybil={"bypass_sybil_for_levels": ["admin", "basic"]},
            )

    def test_invalid_authorization_level_in_bypass(self):
        with pytest.raises(ValueError, match="Invalid authorization level"):
            _AuthGateConfig(
                sybil={"bypass_sybil_for_levels": ["admin", "superuser"]},
            )

    def test_default_values(self):
        cfg = _AuthGateConfig()
        assert cfg.thresholds.authorize_max == 0.3
        assert cfg.sybil.confidence_threshold == 0.7
        assert "basic" not in cfg.sybil.bypass_sybil_for_levels


class TestSybilScoreRecord:
    """Tests for the Sybil scorer stub."""

    def test_deterministic_same_wallet(self):
        from auth_gate_client import default_sybil_scorer
        record1 = default_sybil_scorer("0x1111111111111111111111111111111111111111", "testuser")
        record2 = default_sybil_scorer("0x1111111111111111111111111111111111111111", "testuser")
        assert record1.score == record2.score

    def test_different_wallets_different_scores(self):
        from auth_gate_client import default_sybil_scorer
        record1 = default_sybil_scorer("0x1111111111111111111111111111111111111111", "testuser")
        record2 = default_sybil_scorer("0x2222222222222222222222222222222222222222", "testuser")
        assert record1.score != record2.score

    def test_score_in_range(self):
        from auth_gate_client import default_sybil_scorer
        record = default_sybil_scorer("0x3333333333333333333333333333333333333333", None)
        assert 0.0 <= record.score <= 1.0

    def test_risk_band_assignment(self):
        from auth_gate_client import default_sybil_scorer
        record = default_sybil_scorer("0x4444444444444444444444444444444444444444", None)
        assert record.risk_band in ("low", "medium", "high", "critical")
        assert record.confidence == 0.85
        assert record.status == "fresh"
