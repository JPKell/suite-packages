"""Suite settings (docs/config.md). Reads env vars once; *_FILE variables are read from files."""

from __future__ import annotations

from functools import cached_property
from pathlib import Path
from typing import Literal

from pydantic import AnyHttpUrl, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

SECRET_HINTS = ("SECRET", "PASSWORD", "TOKEN", "API_KEY", "PRIVATE_KEY")


def read_secret(path: Path | None) -> SecretStr | None:
    if path is None:
        return None
    return SecretStr(Path(path).read_text().strip())


class SuiteSettings(BaseSettings):
    """Fixed suite variables. Subclass it and give app settings an `<APP>_` name with `alias=`,
    e.g. `max_file_bytes: int = Field(5_242_880, alias="JOT_MAX_FILE_BYTES")`. Do not set an env
    prefix on the subclass: it would rename the suite variables too (`JOT_APP_NAME`)."""

    model_config = SettingsConfigDict(extra="ignore", case_sensitive=False)

    app_name: str = Field(pattern=r"^[a-z][a-z0-9-]*$")
    app_version: str = "0.0.0"
    public_url: AnyHttpUrl
    port: int = 8080
    env: Literal["prod", "dev", "test"] = "prod"
    log_level: Literal["debug", "info", "warning", "error"] = "info"
    data_dir: Path = Path("/data")

    database_url_file: Path | None = None
    oidc_issuer: AnyHttpUrl = AnyHttpUrl("https://auth.jpk.sh")
    oidc_client_id: str | None = None
    oidc_client_secret_file: Path | None = None
    oidc_scopes: str = "openid profile email groups"
    suite_api_url: AnyHttpUrl | None = None
    suite_tools_url: AnyHttpUrl | None = None
    suite_events_url: str | None = None
    suite_events_creds_file: Path | None = None
    suite_ca_file: Path | None = None
    session_secret_file: Path | None = None
    service_token_file: Path | None = None
    mcp_gateway_token_file: Path | None = None
    log_prompts_until: str | None = None  # ISO time, set by Weight Room's 24 h switch

    @field_validator("oidc_scopes")
    @classmethod
    def _openid_first(cls, v: str) -> str:
        if "openid" not in v.split():
            raise ValueError("OIDC_SCOPES must include openid")
        return v

    @model_validator(mode="after")
    def _no_plain_secrets(self) -> SuiteSettings:
        """CFG-003: a secret must come from a *_FILE variable, never a plain variable."""
        import os

        fixed = {"DATABASE_URL", "OIDC_CLIENT_SECRET", "SESSION_SECRET", "SERVICE_TOKEN", "MCP_GATEWAY_TOKEN"}
        app = self.app_name.upper().replace("-", "_") + "_"
        bad = sorted(
            k
            for k in os.environ
            if k.upper() in fixed
            or (k.upper().startswith(app) and not k.upper().endswith("_FILE") and any(h in k.upper() for h in SECRET_HINTS))
        )
        if bad:
            raise ValueError(f"pass secrets as *_FILE variables, not: {', '.join(bad)}")
        return self

    # Secrets are read lazily so a missing optional file only matters when it is used.
    @cached_property
    def database_url(self) -> SecretStr | None:
        return read_secret(self.database_url_file)

    @cached_property
    def oidc_client_secret(self) -> SecretStr | None:
        return read_secret(self.oidc_client_secret_file)

    @cached_property
    def session_secret(self) -> SecretStr | None:
        return read_secret(self.session_secret_file)

    @cached_property
    def service_token(self) -> SecretStr | None:
        return read_secret(self.service_token_file)

    @cached_property
    def mcp_gateway_token(self) -> SecretStr | None:
        return read_secret(self.mcp_gateway_token_file)

    @property
    def is_prod(self) -> bool:
        return self.env == "prod"

    @staticmethod
    def config(app_prefix: str = "") -> SettingsConfigDict:
        return SettingsConfigDict(extra="ignore", case_sensitive=False, env_prefix=app_prefix)
