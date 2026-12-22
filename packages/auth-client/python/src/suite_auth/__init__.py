"""suite-auth: OIDC sign-in and ToolLocker MCP verification for suite FastAPI apps (docs/auth.md, docs/ai.md)."""

__version__ = "0.2.0"

from .fastapi import AdminUser, CurrentUser, SuiteAuth, SuiteUser, UserToken
from .issuer import Issuer, IssuerError, TokenSet
from .mcp import McpAssertion, McpCaller, McpGateway, reject_identity_override, verify_mcp_caller, verify_mcp_gateway
from .sessions import SessionRow, SessionStore

__all__ = [
    "AdminUser",
    "CurrentUser",
    "Issuer",
    "IssuerError",
    "McpAssertion",
    "McpCaller",
    "McpGateway",
    "SessionRow",
    "SessionStore",
    "SuiteAuth",
    "SuiteUser",
    "TokenSet",
    "UserToken",
    "reject_identity_override",
    "verify_mcp_caller",
    "verify_mcp_gateway",
]
