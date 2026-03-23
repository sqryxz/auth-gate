# Authorization Gate MCP Server

Authorization enforcement for the PFT Ledger network. Task Node integrations call this before issuing rewards to validate that a wallet is authorized.

## Features

- **9 decision paths** covering all authorization scenarios from invalid input to high-risk denial
- **Deterministic Sybil scoring** via SHA-256 stub (swap in a real provider for production)
- **In-memory allowlist & wallet-GitHub mapping stores** with upsert/remove/get
- **YAML configuration** with threshold validation and cross-field invariants
- **7 MCP tools** for evaluation, config management, and allowlist administration
- **FastAPI HTTP mode** with `/health` and `/evaluate` endpoints
- **65 passing tests** covering all decision paths, validation, and CRUD

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run in stdio mode (default — use with MCP clients)
python mcp_server.py

# Run in HTTP mode
python mcp_server.py --http --port 8000
```

## Configuration

Copy the example env file (optional — the server works with defaults):

```bash
cp .env.example .env
```

Edit `config.yaml` to configure:

| Setting | Default | Description |
|---------|---------|-------------|
| `thresholds.authorize_max` | `0.3` | Score ≤ this → AUTHORIZED |
| `thresholds.flag_max` | `0.7` | Score ≤ this → FLAGGED (medium risk) |
| `thresholds.deny_min` | `0.8` | Score ≥ this → DENIED (high risk) |
| `sybil.bypass_sybil_for_levels` | `["admin", "partner"]` | Levels that bypass Sybil scoring |
| `allowlist.require_github_for_basic` | `true` | Require GitHub for basic/elevated |

Set the config path via `AUTH_GATE_CONFIG` env var if not using the default `config.yaml`.

## MCP Tools

### `authorization.evaluate`

Evaluate authorization for a wallet address. Returns `AUTHORIZED`, `DENIED`, or `FLAGGED`.

```
Inputs:
  wallet_address: string     # 0x + 40 hex chars (required)
  github_username: string    # GitHub username (optional)
  requested_level: string   # basic | elevated | admin | partner (default: basic)

Response:
  verdict: AUTHORIZED | DENIED | FLAGGED
  reason_code: <specific code>
  authorized_level: string
  sybil_score: float        # 0.0–1.0
  sybil_risk_band: low | medium | high | critical
  message: string
```

### `authorization.validate_config`

Validate the current config file. Returns any errors or warnings.

```
Inputs: (none)
```

### `authorization.upsert_allowlist_entry`

Add or update an allowlist entry. Supports admin/partner bypass levels.

```
Inputs:
  wallet_address: string     # required
  github_username: string    # optional
  status: active | revoked | expired
  authorization_level: basic | elevated | admin | partner
  added_by: string
  note: string
```

### `authorization.remove_allowlist_entry`

Soft-delete (revoke) an allowlist entry.

```
Inputs:
  wallet_address: string     # required
  removed_by: string         # required
  reason: string
```

### `authorization.get_allowlist_entry`

Retrieve an allowlist entry by wallet address or GitHub username.

```
Inputs:
  wallet_address: string     # optional
  github_username: string    # optional (at least one required)
```

### `authorization.upsert_mapping`

Add or update a wallet-to-GitHub identity mapping.

```
Inputs:
  wallet_address: string     # required
  github_username: string    # required
  status: verified | unverified | disputed | revoked
  note: string
```

### `authorization.get_mapping`

Retrieve a mapping by wallet address or GitHub username.

```
Inputs:
  wallet_address: string     # optional
  github_username: string    # optional (at least one required)
```

## Decision Paths

Evaluated in precedence order:

| # | Scenario | Verdict | Reason Code |
|---|----------|---------|-------------|
| A | Invalid wallet address | DENIED | INVALID_INPUT |
| B | GitHub required but missing | FLAGGED | MISSING_GITHUB |
| C | Revoked allowlist entry | DENIED | REVOKED_ALLOWLIST_ENTRY |
| D | Admin/partner bypass (not expired) | AUTHORIZED | ALLOWLIST_OVERRIDE |
| E | GitHub doesn't match registered mapping | FLAGGED | MAPPING_CONFLICT |
| F | Score ≤ `authorize_max` | AUTHORIZED | ALLOWLIST_AND_LOW_RISK / VERIFIED_IDENTITY_LOW_RISK |
| G | Score ≤ `flag_max` | FLAGGED | MEDIUM_RISK_REVIEW |
| H | Score > `flag_max` — allowlisted | FLAGGED | HIGH_RISK_SCORE |
| H | Score > `flag_max` — not allowlisted | DENIED | HIGH_RISK_SCORE |
| I | Sybil score unavailable/stale | FLAGGED | SCORE_UNAVAILABLE / SCORE_STALE |

## Sybil Scoring

The default scorer is a deterministic SHA-256 stub. For production, replace `default_sybil_scorer` with a real Sybil resistance provider by passing a custom `scorer` callable to `evaluate_authorization`:

```python
def my_scorer(wallet: str, github: str | None) -> SybilScoreRecord:
    # call your Sybil API here
    return SybilScoreRecord(...)

result = evaluate_authorization(
    wallet_address=wallet,
    github_username=github,
    requested_level="basic",
    thresholds=thresholds,
    sybil_config=sybil_cfg,
    allowlist_config=allowlist_cfg,
    scorer=my_scorer,  # replace the default
)
```

## HTTP Endpoints

When running with `--http`:

- `GET /health` — Health check
- `POST /evaluate?wallet_address=...&github_username=...&requested_level=...` — Evaluate

## Testing

```bash
pip install pytest
python -m pytest tests/ -v
```

All 65 tests pass.

## Architecture

```
mcp_server.py          # Entry point: MCP Server + FastAPI app
auth_gate_client.py    # Decision engine, in-memory stores, SybilScorer stub
models.py              # All Pydantic types (Verdict, ReasonCode, etc.)
config_schema.py       # YAML config loader + validation
config.yaml            # Sample config (5 allowlist entries, 3 mappings)
tests/
  conftest.py          # Shared fixtures
  test_decision_engine.py   # 19 tests for all 9 decision paths + CRUD
  test_validation.py        # 46 tests for wallet/GitHub/threshold validation
```
