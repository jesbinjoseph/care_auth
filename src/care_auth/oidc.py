"""
OpenID Connect relying-party steps, provider-agnostic: discovery, the
authorization request (with PKCE), the code exchange and ID token validation.

Everything goes through authlib, which care already depends on. State is kept
by the callers in Redis, not in a cookie session: the frontend starts a
sign-in with a cross-origin fetch that carries no cookies.
"""

import logging
from urllib.parse import urlencode, urlsplit

import requests
from authlib.integrations.requests_client import OAuth2Session
from authlib.jose import JsonWebKey, JsonWebToken
from authlib.jose.errors import JoseError
from authlib.oauth2.rfc7636 import create_s256_code_challenge
from authlib.oidc.core import CodeIDToken
from django.core.cache import cache

from care_auth.providers import Provider, is_secure_url
from care_auth.settings import plugin_settings

logger = logging.getLogger(__name__)

METADATA_CACHE_KEY = "care_auth:metadata:{}"
JWKS_CACHE_KEY = "care_auth:jwks:{}"
# Clock skew allowed between CARE and the provider when checking exp/iat.
LEEWAY_SECONDS = 60


class SSOError(Exception):
    """A sign-in failure. `code` is safe to show to the user; details are logged."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def _get_json(url: str) -> dict:
    try:
        response = requests.get(url, timeout=plugin_settings.SSO_HTTP_TIMEOUT_SECONDS)
        response.raise_for_status()
        return response.json()
    except (requests.RequestException, ValueError) as e:
        raise SSOError("provider_unavailable", f"GET {url}: {e}") from None


def get_metadata(provider: Provider) -> dict:
    key = METADATA_CACHE_KEY.format(provider.slug)
    metadata = cache.get(key)
    if metadata is not None:
        return metadata

    metadata = _get_json(provider.discovery_url)
    # OIDC Discovery 1.0 §4.3: the issuer in the document must be the one we
    # asked for; otherwise tokens could come from someone else.
    if metadata.get("issuer", "").rstrip("/") != provider.issuer.rstrip("/"):
        raise SSOError(
            "provider_misconfigured",
            f"discovery issuer {metadata.get('issuer')!r} != {provider.issuer!r}",
        )
    for endpoint in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        url = metadata.get(endpoint)
        if not isinstance(url, str) or not is_secure_url(url):
            raise SSOError("provider_misconfigured", f"bad {endpoint}: {url!r}")

    cache.set(key, metadata, timeout=plugin_settings.SSO_METADATA_CACHE_SECONDS)
    return metadata


def get_jwks(provider: Provider, metadata: dict, refresh: bool = False) -> dict:
    key = JWKS_CACHE_KEY.format(provider.slug)
    jwks = None if refresh else cache.get(key)
    if jwks is None:
        jwks = _get_json(metadata["jwks_uri"])
        if not isinstance(jwks.get("keys"), list):
            raise SSOError("provider_misconfigured", "jwks_uri has no keys")
        cache.set(key, jwks, timeout=plugin_settings.SSO_METADATA_CACHE_SECONDS)
    return jwks


def authorization_url(
    provider: Provider,
    metadata: dict,
    *,
    redirect_uri: str,
    state: str,
    nonce: str,
    code_verifier: str,
) -> str:
    params = {
        "response_type": "code",
        "client_id": provider.client_id,
        "redirect_uri": redirect_uri,
        "scope": " ".join(provider.scopes),
        "state": state,
        "nonce": nonce,
        "code_challenge": create_s256_code_challenge(code_verifier),
        "code_challenge_method": "S256",
    }
    endpoint = metadata["authorization_endpoint"]
    separator = "&" if urlsplit(endpoint).query else "?"
    return f"{endpoint}{separator}{urlencode(params)}"


def exchange_code(
    provider: Provider,
    metadata: dict,
    *,
    code: str,
    redirect_uri: str,
    code_verifier: str,
) -> dict:
    session = OAuth2Session(
        client_id=provider.client_id,
        client_secret=provider.client_secret or None,
        token_endpoint_auth_method=provider.auth_method,
        redirect_uri=redirect_uri,
    )
    try:
        token = session.fetch_token(
            metadata["token_endpoint"],
            grant_type="authorization_code",
            code=code,
            code_verifier=code_verifier,
            timeout=plugin_settings.SSO_HTTP_TIMEOUT_SECONDS,
        )
    except Exception as e:
        raise SSOError("token_exchange_failed", str(e)) from None
    if not token.get("id_token"):
        raise SSOError("token_exchange_failed", "no id_token in token response")
    return token


def validate_id_token(
    provider: Provider,
    metadata: dict,
    *,
    id_token: str,
    nonce: str,
    access_token: str | None = None,
) -> dict:
    # Only the configured asymmetric algorithms; never "none" or HMAC.
    jwt = JsonWebToken(provider.allowed_algorithms)
    claims_options = {
        "iss": {"essential": True, "value": metadata["issuer"]},
        "aud": {"essential": True, "value": provider.client_id},
        "sub": {"essential": True},
        "exp": {"essential": True},
        "iat": {"essential": True},
    }
    claims_params = {
        "nonce": nonce,
        "client_id": provider.client_id,
        "access_token": access_token,
    }

    def decode(jwks: dict):
        return jwt.decode(
            id_token,
            key=JsonWebKey.import_key_set(jwks),
            claims_cls=CodeIDToken,
            claims_options=claims_options,
            claims_params=claims_params,
        )

    try:
        try:
            claims = decode(get_jwks(provider, metadata))
        except (ValueError, KeyError):
            # Unknown key id: the provider may have rotated its keys.
            claims = decode(get_jwks(provider, metadata, refresh=True))
        claims.validate(leeway=LEEWAY_SECONDS)
    except (JoseError, ValueError, KeyError) as e:
        raise SSOError("invalid_id_token", f"{type(e).__name__}: {e}") from None
    return dict(claims)
