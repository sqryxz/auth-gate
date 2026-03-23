#!/usr/bin/env python3
"""Authorization Gate MCP Server entry point."""

import argparse
import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import FastAPI, HTTPException
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent
from mcp.server import InitializationOptions

from auth_gate_client import (
    evaluate_authorization,
    upsert_allowlist_entry,
    remove_allowlist_entry,
    get_allowlist_entry,
    upsert_mapping,
    get_mapping,
    clear_stores,
)
from config_schema import load_config, config_to_thresholds, config_to_sybil_config, config_to_allowlist_config, _AuthGateConfig
from models import (
    UpsertAllowlistRequest,
    UpsertMappingRequest,
    AuthorizationLevel,
)


# ---------------------------------------------------------------------------
# Configuration (loaded once at startup)
# ---------------------------------------------------------------------------

_config: Optional[_AuthGateConfig] = None
_stores_seeded: bool = False


def _load_config() -> _AuthGateConfig:
    """Load config from CONFIG_PATH env var or default path."""
    global _config
    if _config is None:
        config_path = os.environ.get(
            "AUTH_GATE_CONFIG",
            os.path.join(os.path.dirname(__file__), "config.yaml")
        )
        try:
            _config = load_config(config_path)
        except FileNotFoundError:
            # Fall back to defaults
            from config_schema import _AuthGateConfig
            _config = _AuthGateConfig()
    return _config


def _seed_stores_from_config(cfg: _AuthGateConfig):
    """Seed in-memory stores with entries from config.yaml."""
    global _stores_seeded
    if _stores_seeded:
        return
    from auth_gate_client import upsert_allowlist_entry, upsert_mapping
    from models import UpsertAllowlistRequest, UpsertMappingRequest

    for entry in cfg.allowlist_entries:
        upsert_allowlist_entry(UpsertAllowlistRequest(
            wallet_address=entry.wallet_address,
            github_username=entry.github_username,
            status=entry.status,
            authorization_level=entry.authorization_level,
            added_at=entry.added_at or datetime.utcnow(),
            expires_at=entry.expires_at,
            added_by=entry.added_by,
            note=entry.note,
        ))
    for mapping in cfg.mappings:
        upsert_mapping(UpsertMappingRequest(
            wallet_address=mapping.wallet_address,
            github_username=mapping.github_username,
            status=mapping.status,
            verified_at=mapping.verified_at,
        ))
    _stores_seeded = True


def _get_thresholds():
    cfg = _load_config()
    return config_to_thresholds(cfg)


def _get_sybil_config():
    cfg = _load_config()
    return config_to_sybil_config(cfg)


def _get_allowlist_config():
    cfg = _load_config()
    return config_to_allowlist_config(cfg)


# ---------------------------------------------------------------------------
# FastAPI app (for HTTP mode)
# ---------------------------------------------------------------------------

app = FastAPI(title="Authorization Gate MCP Server")


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": "auth-gate", "timestamp": datetime.now(timezone.utc).isoformat()}


@app.post("/evaluate")
async def evaluate(wallet_address: str, github_username: Optional[str] = None, requested_level: str = "basic"):
    """HTTP endpoint for authorization evaluation."""
    cfg = _load_config()
    _seed_stores_from_config(cfg)
    from auth_gate_client import default_sybil_scorer

    thresholds = _get_thresholds()
    sybil_cfg = _get_sybil_config()
    allowlist_cfg = _get_allowlist_config()

    requested: AuthorizationLevel = AuthorizationLevel(requested_level)
    result = evaluate_authorization(
        wallet_address=wallet_address,
        github_username=github_username,
        requested_level=requested,
        thresholds=thresholds,
        sybil_config=sybil_cfg,
        allowlist_config=allowlist_cfg,
        scorer=default_sybil_scorer,
    )
    return result.model_dump(mode="json")


# ---------------------------------------------------------------------------
# MCP Server
# ---------------------------------------------------------------------------

mcp_server = Server("auth-gate")


@mcp_server.list_tools()
async def list_tools() -> list[Tool]:
    """List available MCP tools."""
    return [
        Tool(
            name="authorization.evaluate",
            description="Evaluate authorization for a wallet address. Returns AUTHORIZED, DENIED, or FLAGGED with a reason code and detailed message.",
            inputSchema={
                "type": "object",
                "properties": {
                    "wallet_address": {
                        "type": "string",
                        "description": "Ethereum-style wallet address (0x followed by 40 hex chars)"
                    },
                    "github_username": {
                        "type": "string",
                        "description": "Optional GitHub username for identity verification"
                    },
                    "requested_level": {
                        "type": "string",
                        "description": "Requested authorization level: basic, elevated, admin, or partner (default: basic)"
                    }
                },
                "required": ["wallet_address"]
            }
        ),
        Tool(
            name="authorization.validate_config",
            description="Validate the authorization gate configuration file. Returns any validation errors or warnings.",
            inputSchema={
                "type": "object",
                "properties": {},
                "required": []
            }
        ),
        Tool(
            name="authorization.upsert_allowlist_entry",
            description="Add or update an allowlist entry. Supports admin/partner bypass levels.",
            inputSchema={
                "type": "object",
                "properties": {
                    "wallet_address": {"type": "string"},
                    "github_username": {"type": "string"},
                    "status": {"type": "string", "enum": ["active", "revoked", "expired"]},
                    "authorization_level": {"type": "string", "enum": ["basic", "elevated", "admin", "partner"]},
                    "added_by": {"type": "string"},
                    "note": {"type": "string"},
                },
                "required": ["wallet_address"]
            }
        ),
        Tool(
            name="authorization.remove_allowlist_entry",
            description="Soft-delete (revoke) an allowlist entry.",
            inputSchema={
                "type": "object",
                "properties": {
                    "wallet_address": {"type": "string"},
                    "removed_by": {"type": "string"},
                    "reason": {"type": "string"}
                },
                "required": ["wallet_address", "removed_by"]
            }
        ),
        Tool(
            name="authorization.get_allowlist_entry",
            description="Retrieve an allowlist entry by wallet address or GitHub username.",
            inputSchema={
                "type": "object",
                "properties": {
                    "wallet_address": {"type": "string"},
                    "github_username": {"type": "string"}
                }
            }
        ),
        Tool(
            name="authorization.upsert_mapping",
            description="Add or update a wallet-to-GitHub mapping.",
            inputSchema={
                "type": "object",
                "properties": {
                    "wallet_address": {"type": "string"},
                    "github_username": {"type": "string"},
                    "status": {"type": "string", "enum": ["verified", "unverified", "disputed", "revoked"]},
                    "note": {"type": "string"}
                },
                "required": ["wallet_address", "github_username"]
            }
        ),
        Tool(
            name="authorization.get_mapping",
            description="Retrieve a wallet-to-GitHub mapping by wallet address or GitHub username.",
            inputSchema={
                "type": "object",
                "properties": {
                    "wallet_address": {"type": "string"},
                    "github_username": {"type": "string"}
                }
            }
        ),
    ]


@mcp_server.call_tool()
async def call_tool(name: str, arguments: Any) -> list[TextContent]:
    """Handle MCP tool calls."""
    from auth_gate_client import default_sybil_scorer

    try:
        if name == "authorization.evaluate":
            wallet = arguments.get("wallet_address", "")
            github = arguments.get("github_username")
            level_str = arguments.get("requested_level", "basic")
            level: AuthorizationLevel = AuthorizationLevel(level_str)

            result = evaluate_authorization(
                wallet_address=wallet,
                github_username=github,
                requested_level=level,
                thresholds=_get_thresholds(),
                sybil_config=_get_sybil_config(),
                allowlist_config=_get_allowlist_config(),
                scorer=default_sybil_scorer,
            )
            return [TextContent(type="text", text=json.dumps(result.model_dump(mode="json"), indent=2, default=str))]

        elif name == "authorization.validate_config":
            cfg = _load_config()
            from config_schema import _AuthGateConfig
            errors = []
            warnings = []
            # Re-validate manually to collect all errors
            try:
                _AuthGateConfig.model_validate(cfg.model_dump())
            except Exception as e:
                errors.append(str(e))
            return [TextContent(type="text", text=json.dumps({
                "valid": len(errors) == 0,
                "errors": errors,
                "warnings": warnings,
            }, indent=2))]

        elif name == "authorization.upsert_allowlist_entry":
            req = UpsertAllowlistRequest(
                wallet_address=arguments.get("wallet_address", ""),
                github_username=arguments.get("github_username"),
                status=arguments.get("status", "active"),
                authorization_level=arguments.get("authorization_level", "basic"),
                added_by=arguments.get("added_by", "system"),
                note=arguments.get("note"),
            )
            entry = upsert_allowlist_entry(req)
            return [TextContent(type="text", text=json.dumps(entry.model_dump(mode="json"), indent=2, default=str))]

        elif name == "authorization.remove_allowlist_entry":
            result = remove_allowlist_entry(
                wallet_address=arguments.get("wallet_address", ""),
                removed_by=arguments.get("removed_by", "system"),
                reason=arguments.get("reason", ""),
            )
            return [TextContent(type="text", text=json.dumps(result, indent=2))]

        elif name == "authorization.get_allowlist_entry":
            result = get_allowlist_entry(
                wallet_address=arguments.get("wallet_address"),
                github_username=arguments.get("github_username"),
            )
            out = {"found": result["found"]}
            if result["entry"]:
                out["entry"] = result["entry"].model_dump(mode="json")
            return [TextContent(type="text", text=json.dumps(out, indent=2, default=str))]

        elif name == "authorization.upsert_mapping":
            req = UpsertMappingRequest(
                wallet_address=arguments.get("wallet_address", ""),
                github_username=arguments.get("github_username", ""),
                status=arguments.get("status", "unverified"),
                note=arguments.get("note"),
            )
            mapping = upsert_mapping(req)
            return [TextContent(type="text", text=json.dumps(mapping.model_dump(mode="json"), indent=2, default=str))]

        elif name == "authorization.get_mapping":
            result = get_mapping(
                wallet_address=arguments.get("wallet_address"),
                github_username=arguments.get("github_username"),
            )
            out = {"found": result["found"]}
            if result["mapping"]:
                out["mapping"] = result["mapping"].model_dump(mode="json")
            return [TextContent(type="text", text=json.dumps(out, indent=2, default=str))]

        else:
            return [TextContent(type="text", text=json.dumps({
                "error": f"Unknown tool: {name}"
            }, indent=2))]

    except Exception as e:
        return [TextContent(type="text", text=json.dumps({
            "error": str(e)
        }, indent=2))]


# ---------------------------------------------------------------------------
# Server runners
# ---------------------------------------------------------------------------

async def run_stdio():
    """Run MCP server in stdio mode."""
    cfg = _load_config()
    _seed_stores_from_config(cfg)
    async with stdio_server() as (read_stream, write_stream):
        await mcp_server.run(
            read_stream,
            write_stream,
            InitializationOptions(
                server_name="auth-gate",
                server_version="1.0.0",
                capabilities={}
            )
        )


async def run_http(host: str, port: int):
    """Run MCP server with HTTP endpoints."""
    cfg = _load_config()
    _seed_stores_from_config(cfg)
    import uvicorn
    config = uvicorn.Config(app, host=host, port=port, log_level="info")
    server = uvicorn.Server(config)
    await server.serve()


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(description="Authorization Gate MCP Server")
    parser.add_argument("--http", action="store_true", help="Run as HTTP server")
    parser.add_argument("--host", default="0.0.0.0", help="Host to bind to (HTTP mode)")
    parser.add_argument("--port", type=int, default=8000, help="Port to bind to (HTTP mode)")
    args = parser.parse_args()

    # Pre-load config
    try:
        _load_config()
    except Exception as e:
        print(f"Warning: Could not load config: {e}", file=sys.stderr)

    if args.http:
        print(f"Starting Authorization Gate HTTP server on {args.host}:{args.port}", file=sys.stderr)
        asyncio.run(run_http(args.host, args.port))
    else:
        print("Starting Authorization Gate MCP server in stdio mode...", file=sys.stderr)
        asyncio.run(run_stdio())


if __name__ == "__main__":
    main()
