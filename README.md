# Authorization Gate MCP Server

Authorization enforcement component for the PFT Ledger network. Task Node integrations call this before issuing rewards.

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Copy and configure
cp .env.example .env

# Run in stdio mode (default)
python mcp_server.py

# Run in HTTP mode
python mcp_server.py --http --port 8000
```

## Configuration

Edit `config.yaml` to set thresholds and pre-load allowlist entries.

## MCP Tools

| Tool | Description |
|------|-------------|
| `authorization.evaluate` | Evaluate authorization for a wallet |
| `authorization.validate_config` | Validate the config file |
| `authorization.upsert_allowlist_entry` | Add/update an allowlist entry |
| `authorization.remove_allowlist_entry` | Revoke an allowlist entry |
| `authorization.get_allowlist_entry` | Get an allowlist entry |
| `authorization.upsert_mapping` | Add/update a wallet-GitHub mapping |
| `authorization.get_mapping` | Get a mapping |

## Decision Paths

1. **A** Invalid wallet → DENIED (INVALID_INPUT)
2. **B** GitHub required but missing → FLAGGED (MISSING_GITHUB)
3. **C** Revoked allowlist → DENIED (REVOKED_ALLOWLIST_ENTRY)
4. **D** Admin/partner bypass → AUTHORIZED (ALLOWLIST_OVERRIDE)
5. **E** Mapping conflict → FLAGGED (MAPPING_CONFLICT)
6. **F** Low risk score → AUTHORIZED
7. **G** Medium risk score → FLAGGED (MEDIUM_RISK_REVIEW)
8. **H** High risk: allowlisted → FLAGGED; unlisted → DENIED
9. **I** Score unavailable/stale → FLAGGED/DENIED

## Testing

```bash
pip install pytest
python -m pytest tests/ -v
```
