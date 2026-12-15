import logging

from care.users.models import User
from django.db import IntegrityError

from care_auth.models import SSOIdentity
from care_auth.oidc import SSOError
from care_auth.providers import Provider

logger = logging.getLogger(__name__)


def _email_verified(claims: dict) -> bool:
    # Some providers send the boolean as a string.
    return claims.get("email_verified") in (True, "true", "True")


def find_identity(claims: dict) -> SSOIdentity | None:
    return (
        SSOIdentity.objects.select_related("user")
        .filter(issuer=claims["iss"], subject=claims["sub"])
        .first()
    )


def find_user_to_link(provider: Provider, claims: dict) -> User:
    """
    First sign-in with this provider: find the one existing CARE account the
    configured claim points to. No accounts are created.
    """
    value = claims.get(provider.link_claim)
    if not isinstance(value, str) or not value.strip():
        raise SSOError("no_account", f"claim {provider.link_claim!r} missing")
    value = value.strip()

    uses_email = "email" in (provider.link_claim, provider.link_field)
    if uses_email and provider.require_email_verified and not _email_verified(claims):
        raise SSOError("email_not_verified", f"{value!r} not verified by provider")

    if provider.link_field == "email":
        users = User.objects.filter(email__iexact=value, deleted=False)
    else:
        users = User.objects.filter(username=value, deleted=False)
    users = list(users[:2])
    if len(users) != 1:
        # None, or ambiguous: never guess which account someone owns.
        raise SSOError("no_account", f"{len(users)} accounts match {value!r}")
    return users[0]


def link_identity(provider: Provider, claims: dict, user: User) -> SSOIdentity:
    """Call inside lock_user_auth(user.external_id)."""
    other = SSOIdentity.objects.filter(user=user, provider=provider.slug).first()
    if other is not None:
        # The account is already linked to a different person at this
        # provider (e.g. an email reassigned there). Refuse rather than move it.
        raise SSOError(
            "account_already_linked",
            f"user {user.external_id} already linked to {other.subject!r}",
        )
    try:
        identity = SSOIdentity.objects.create(
            user=user,
            provider=provider.slug,
            issuer=claims["iss"],
            subject=claims["sub"],
            linked_by=str(claims.get(provider.link_claim, ""))[:255],
        )
    except IntegrityError:
        raise SSOError("account_already_linked", "concurrent link") from None
    logger.info(
        "SSO identity linked: user %s provider %s subject %s by %s=%s",
        user.external_id,
        provider.slug,
        identity.subject,
        provider.link_claim,
        identity.linked_by,
    )
    return identity
