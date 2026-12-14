"""OIDC/JWKS bearer-token authentication for production API reads.

No local passwords or API-key-as-human-identity shortcut is provided. Production
access fails closed unless an operator configures a trusted HTTPS issuer, audience
and JWKS endpoint. Mutating endpoints remain separately disabled by write_guard.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import os
import re
from urllib.parse import urlsplit

import jwt
from jwt import PyJWKClient, PyJWKClientError


ALLOWED_ROLES = frozenset({
    "citizen", "analyst", "reviewer", "privacy_officer",
    "security_officer", "auditor", "bank_operator", "system_admin",
})


class AuthenticationError(Exception):
    """Bearer token is absent, invalid, expired or lacks required identity claims."""


class AuthenticationConfigurationError(Exception):
    """Trusted OIDC configuration is missing or unsafe."""


@dataclass(frozen=True)
class Principal:
    subject: str
    tenant_id: str
    roles: tuple[str, ...]
    issuer: str
    audience: str


def _https_url(value: str, setting: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise AuthenticationConfigurationError(f"{setting} must be an HTTPS URL.")
    return value


def oidc_configuration_status() -> dict[str, object]:
    issuer = os.getenv("FINZANJIR_OIDC_ISSUER", "").strip()
    audience = os.getenv("FINZANJIR_OIDC_AUDIENCE", "").strip()
    jwks_url = os.getenv("FINZANJIR_OIDC_JWKS_URL", "").strip()
    configured = (
        issuer.startswith("https://")
        and bool(audience)
        and jwks_url.startswith("https://")
    )
    return {
        "oidc_provider_configured": configured,
        "configuration_state": "configured_connectivity_not_verified" if configured else "not_configured",
        "issuer_configured": bool(issuer),
        "audience_configured": bool(audience),
        "jwks_url_configured": bool(jwks_url),
        "production_writes_enabled": False,
    }



@lru_cache(maxsize=4)
def _jwks_client(jwks_url: str) -> PyJWKClient:
    # Keep the JWKS client per configured endpoint so its five-minute key cache
    # is shared across requests instead of being discarded after every token.
    return PyJWKClient(jwks_url, cache_keys=True, lifespan=300, timeout=5)


def verify_access_token(token: str) -> Principal:
    if not isinstance(token, str) or not token or len(token) > 8192:
        raise AuthenticationError("Bearer token is empty or exceeds the 8 KiB safety limit.")
    issuer = os.getenv("FINZANJIR_OIDC_ISSUER", "").strip()
    audience = os.getenv("FINZANJIR_OIDC_AUDIENCE", "").strip()
    jwks_url = os.getenv("FINZANJIR_OIDC_JWKS_URL", "").strip()
    tenant_claim = os.getenv("FINZANJIR_OIDC_TENANT_CLAIM", "tenant_id").strip()
    roles_claim = os.getenv("FINZANJIR_OIDC_ROLES_CLAIM", "roles").strip()
    if not issuer or not audience or not jwks_url or not tenant_claim or not roles_claim:
        raise AuthenticationConfigurationError(
            "OIDC issuer, audience and JWKS URL must be configured before production reads are enabled."
        )
    issuer = _https_url(issuer, "FINZANJIR_OIDC_ISSUER")
    jwks_url = _https_url(jwks_url, "FINZANJIR_OIDC_JWKS_URL")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", tenant_claim):
        raise AuthenticationConfigurationError("OIDC tenant claim name is invalid.")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", roles_claim):
        raise AuthenticationConfigurationError("OIDC roles claim name is invalid.")

    try:
        signing_key = _jwks_client(jwks_url).get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256", "ES256"],
            issuer=issuer,
            audience=audience,
            leeway=30,
            options={"require": ["exp", "iat", "sub", "iss", "aud"]},
        )
    except AuthenticationConfigurationError:
        raise
    except (jwt.PyJWTError, PyJWKClientError, OSError, ValueError) as exc:
        raise AuthenticationError("Bearer token validation failed.") from exc

    subject = claims.get("sub")
    tenant = claims.get(tenant_claim)
    raw_roles = claims.get(roles_claim)
    if not isinstance(subject, str) or not subject.strip() or len(subject) > 255:
        raise AuthenticationError("Bearer token subject is missing or invalid.")
    if not isinstance(tenant, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", tenant):
        raise AuthenticationError("Bearer token tenant claim is missing or invalid.")
    if isinstance(raw_roles, str):
        raw_roles = [raw_roles]
    if not isinstance(raw_roles, list) or any(not isinstance(role, str) for role in raw_roles):
        raise AuthenticationError("Bearer token roles claim is missing or invalid.")
    roles = tuple(sorted({role.strip().lower() for role in raw_roles if role.strip().lower() in ALLOWED_ROLES}))
    return Principal(subject=subject, tenant_id=tenant, roles=roles, issuer=issuer, audience=audience)
