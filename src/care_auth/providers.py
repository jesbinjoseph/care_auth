import os
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from care_auth.settings import plugin_settings

SLUG_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,49}$")
LINK_FIELDS = ("email", "username")
TOKEN_AUTH_METHODS = ("client_secret_basic", "client_secret_post", "none")
# Asymmetric only: the provider's public keys verify the ID token. "none" and
# HMAC (signed with the client secret) are never accepted.
SUPPORTED_ALGORITHMS = (
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
)
DEFAULT_ALGORITHMS = ["RS256", "PS256", "ES256"]
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


class ProviderConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Provider:
    """
    One OpenID Connect provider. Nothing here is provider-specific: any
    provider with discovery, the authorization code flow and signed ID tokens
    works, configured only through these keys.
    """

    slug: str
    name: str
    issuer: str
    client_id: str
    # Name of the environment variable holding the client secret. Empty for a
    # public client, which then relies on PKCE alone.
    client_secret_env: str = ""
    scopes: list[str] = field(default_factory=lambda: ["openid", "email", "profile"])
    # ID token claim used to find the CARE account on first sign-in, and the
    # CARE user field it is compared with. Later sign-ins match by `sub`.
    link_claim: str = "email"
    link_field: str = "email"
    # Only link on an email the provider marks as verified.
    require_email_verified: bool = True
    # The provider's sign-in (and its own 2FA) counts as MFA for CARE users
    # with TOTP on. When False they also complete CARE's TOTP step.
    satisfies_mfa: bool = True
    allowed_algorithms: list[str] = field(
        default_factory=lambda: list(DEFAULT_ALGORITHMS)
    )
    token_auth_method: str = ""

    @property
    def client_secret(self) -> str:
        if not self.client_secret_env:
            return ""
        return os.environ.get(self.client_secret_env, "")

    @property
    def auth_method(self) -> str:
        if self.token_auth_method:
            return self.token_auth_method
        return "client_secret_basic" if self.client_secret_env else "none"

    @property
    def discovery_url(self) -> str:
        return f"{self.issuer.rstrip('/')}/.well-known/openid-configuration"


def is_secure_url(url: str) -> bool:
    parts = urlsplit(url)
    if not parts.hostname:
        return False
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and parts.hostname in LOCAL_HOSTS


def parse_provider(raw: dict) -> Provider:
    if not isinstance(raw, dict):
        raise ProviderConfigError("each SSO_PROVIDERS entry must be an object")
    unknown = set(raw) - set(Provider.__dataclass_fields__)
    if unknown:
        raise ProviderConfigError(f"unknown keys {sorted(unknown)}")
    for key in ("slug", "name", "issuer", "client_id"):
        if not isinstance(raw.get(key), str) or not raw[key].strip():
            raise ProviderConfigError(f"{key!r} is required")

    provider = Provider(**raw)
    where = f"provider {provider.slug!r}"
    if not SLUG_PATTERN.match(provider.slug):
        raise ProviderConfigError(
            f"{where}: slug must be lowercase letters, digits, '-' or '_'"
        )
    if not is_secure_url(provider.issuer):
        raise ProviderConfigError(
            f"{where}: issuer must be an https URL (http only on localhost)"
        )
    if "openid" not in provider.scopes:
        raise ProviderConfigError(f"{where}: scopes must include 'openid'")
    if provider.link_field not in LINK_FIELDS:
        raise ProviderConfigError(f"{where}: link_field must be one of {LINK_FIELDS}")
    if provider.auth_method not in TOKEN_AUTH_METHODS:
        raise ProviderConfigError(
            f"{where}: token_auth_method must be one of {TOKEN_AUTH_METHODS}"
        )
    if provider.auth_method != "none" and not provider.client_secret_env:
        raise ProviderConfigError(
            f"{where}: {provider.auth_method} needs client_secret_env"
        )
    bad = set(provider.allowed_algorithms) - set(SUPPORTED_ALGORITHMS)
    if bad or not provider.allowed_algorithms:
        raise ProviderConfigError(
            f"{where}: allowed_algorithms must be a non-empty subset of "
            f"{SUPPORTED_ALGORITHMS}"
        )
    return provider


def get_providers() -> list[Provider]:
    """All configured providers. Raises ProviderConfigError on bad config."""
    raw = plugin_settings.SSO_PROVIDERS or []
    if not isinstance(raw, list | tuple):
        raise ProviderConfigError("SSO_PROVIDERS must be a list")
    providers = [parse_provider(entry) for entry in raw]
    slugs = [provider.slug for provider in providers]
    duplicates = {slug for slug in slugs if slugs.count(slug) > 1}
    if duplicates:
        raise ProviderConfigError(f"duplicate provider slugs {sorted(duplicates)}")
    return providers


def get_provider(slug: str) -> Provider | None:
    try:
        providers = get_providers()
    except ProviderConfigError:
        return None
    return next((p for p in providers if p.slug == slug), None)
