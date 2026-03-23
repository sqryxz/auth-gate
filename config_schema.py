"""Configuration schema and loader for Authorization Gate."""

import os
from typing import Optional, List, Dict, Any
from datetime import datetime

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

from models import AuthorizationLevel


class ThresholdConfig(BaseModel):
    """Score thresholds for authorization decisions."""
    authorize_max: float = 0.3
    flag_max: float = 0.7
    deny_min: float = 0.8

    @model_validator(mode="after")
    def check_order(self):
        if not (0.0 <= self.authorize_max <= self.flag_max <= self.deny_min <= 1.0):
            raise ValueError(
                f"Threshold ordering violated: 0.0 <= authorize_max ({self.authorize_max}) "
                f"<= flag_max ({self.flag_max}) <= deny_min ({self.deny_min}) <= 1.0"
            )
        return self


class SybilConfig(BaseModel):
    """Sybil scoring configuration."""
    provider: str = "internal"
    confidence_threshold: float = 0.7
    stale_threshold_hours: int = 24


class AllowlistConfig(BaseModel):
    """Allowlist-specific configuration."""
    bypass_sybil_for_levels: List[str] = ["admin", "partner"]
    require_github_for_basic: bool = True


class ConfigThresholds(BaseModel):
    """Top-level thresholds section."""
    authorize_max: float = 0.3
    flag_max: float = 0.7
    deny_min: float = 0.8

    @model_validator(mode="after")
    def check_order(self):
        if not (0.0 <= self.authorize_max <= self.flag_max <= self.deny_min <= 1.0):
            raise ValueError(
                f"Threshold ordering violated: 0.0 <= authorize_max ({self.authorize_max}) "
                f"<= flag_max ({self.flag_max}) <= deny_min ({self.deny_min}) <= 1.0"
            )
        return self


class ConfigSybil(BaseModel):
    """Top-level sybil section."""
    provider: str = "internal"
    confidence_threshold: float = 0.7
    stale_threshold_hours: int = 24
    bypass_sybil_for_levels: List[str] = ["admin", "partner"]


class ConfigAllowlist(BaseModel):
    """Top-level allowlist section."""
    require_github_for_basic: bool = True


class ConfigDefaults(BaseModel):
    """Default settings section."""
    authorization_level: AuthorizationLevel = "basic"


class ConfigAllowlistEntry(BaseModel):
    """An allowlist entry loaded from config.yaml."""
    wallet_address: str
    github_username: Optional[str] = None
    status: str = "active"
    authorization_level: AuthorizationLevel = "basic"
    added_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    added_by: str = "system"
    note: Optional[str] = None


class ConfigMapping(BaseModel):
    """A mapping loaded from config.yaml."""
    wallet_address: str
    github_username: str
    status: str = "unverified"
    verified_at: Optional[datetime] = None


class _AuthGateConfig(BaseModel):
    """Full configuration model mirroring config.yaml structure."""
    version: str = "1.0"
    service_name: str = "auth-gate"
    thresholds: ConfigThresholds = Field(default_factory=ConfigThresholds)
    sybil: ConfigSybil = Field(default_factory=ConfigSybil)
    allowlist: ConfigAllowlist = Field(default_factory=ConfigAllowlist)
    defaults: ConfigDefaults = Field(default_factory=ConfigDefaults)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    allowlist_entries: List[ConfigAllowlistEntry] = Field(default_factory=list)
    mappings: List[ConfigMapping] = Field(default_factory=list)

    @model_validator(mode="after")
    def check_authorization_levels(self):
        """Ensure authorization_levels contains 'basic'."""
        levels = self.sybil.bypass_sybil_for_levels
        if "basic" in levels:
            raise ValueError(
                "'basic' must not be in bypass_sybil_for_levels; only elevated privilege "
                "levels (admin, partner) should bypass Sybil checks."
            )
        valid_levels = {"basic", "elevated", "admin", "partner"}
        for lvl in levels:
            if lvl not in valid_levels:
                raise ValueError(
                    f"Invalid authorization level in bypass_sybil_for_levels: '{lvl}'. "
                    f"Must be one of: {sorted(valid_levels)}"
                )
        return self


def load_config(path: str) -> _AuthGateConfig:
    """
    Load and validate configuration from a YAML file.

    Args:
        path: Path to the config.yaml file

    Returns:
        Validated _AuthGateConfig instance

    Raises:
        FileNotFoundError: If config file doesn't exist
        ValueError: If config validation fails
    """
    if not os.path.exists(path):
        raise FileNotFoundError(f"Config file not found: {path}")

    with open(path, "r") as f:
        raw = yaml.safe_load(f)

    if raw is None:
        raise ValueError(f"Config file is empty: {path}")

    return _AuthGateConfig(**raw)


def config_to_thresholds(cfg: _AuthGateConfig) -> ThresholdConfig:
    """Convert full config to threshold+sybil+allowlist subsets."""
    return ThresholdConfig(
        authorize_max=cfg.thresholds.authorize_max,
        flag_max=cfg.thresholds.flag_max,
        deny_min=cfg.thresholds.deny_min,
    )


def config_to_sybil_config(cfg: _AuthGateConfig) -> SybilConfig:
    """Convert full config to SybilConfig."""
    return SybilConfig(
        provider=cfg.sybil.provider,
        confidence_threshold=cfg.sybil.confidence_threshold,
        stale_threshold_hours=cfg.sybil.stale_threshold_hours,
    )


def config_to_allowlist_config(cfg: _AuthGateConfig) -> AllowlistConfig:
    """Convert full config to AllowlistConfig."""
    return AllowlistConfig(
        bypass_sybil_for_levels=cfg.sybil.bypass_sybil_for_levels,
        require_github_for_basic=cfg.allowlist.require_github_for_basic,
    )
