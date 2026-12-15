import logging
import secrets
from datetime import timedelta
from urllib.parse import urlencode, urlsplit

from care.emr.api.viewsets.base import EMRBaseViewSet
from care.emr.utils.mfa import create_auth_response
from care.users.locks import UserAuthLockUnavailable, lock_user_auth
from care.users.models import User
from care.utils.lock import ObjectLocked
from care.utils.shortcuts import get_object_or_404
from config.ratelimit import ratelimit
from django.core.cache import cache
from django.http import HttpResponseRedirect
from django.utils.timezone import localtime, now
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import action
from rest_framework.exceptions import Throttled, ValidationError
from rest_framework.response import Response
from rest_framework_simplejwt.tokens import RefreshToken

from care_auth import oidc
from care_auth.api.spec import (
    ExchangeRequest,
    ProviderRead,
    SSOIdentityRead,
    StartRequest,
)
from care_auth.apps import PLUGIN_NAME
from care_auth.linking import find_identity, find_user_to_link, link_identity
from care_auth.models import SSOIdentity
from care_auth.oidc import SSOError
from care_auth.providers import ProviderConfigError, get_provider, get_providers
from care_auth.settings import plugin_settings

logger = logging.getLogger(__name__)

STATE_CACHE_KEY = "care_auth:state:{}"
TICKET_CACHE_KEY = "care_auth:ticket:{}"
CALLBACK_PATH = f"/api/{PLUGIN_NAME}/sso/callback/"

TOO_MANY_REQUESTS = "Too Many Requests. Please try again later."
SIGN_IN_FAILED = "Single sign-on failed, try again"


def pop_cached(key: str) -> dict | None:
    """Read and consume a value; only the caller whose delete succeeds gets it."""
    value = cache.get(key)
    if value is None or not cache.delete(key):
        return None
    return value


def is_rate_limited(request, group: str) -> bool:
    return ratelimit(request, group, ["ip"], rate=plugin_settings.SSO_LOGIN_RATE_LIMIT)


def frontend_origin() -> str:
    parts = urlsplit(plugin_settings.SSO_FRONTEND_URL)
    return f"{parts.scheme}://{parts.netloc}"


def safe_redirect(redirect: str | None) -> str | None:
    """Keep ?redirect= only when it points back into the CARE frontend."""
    if not redirect:
        return None
    parts = urlsplit(redirect)
    if f"{parts.scheme}://{parts.netloc}" != frontend_origin():
        return None
    return redirect


def to_frontend(fragment: dict, redirect: str | None = None) -> HttpResponseRedirect:
    """
    Back to the CARE login page. The ticket or error goes in the fragment, which
    browsers never send to a server, so it can't end up in access logs.
    """
    url = f"{frontend_origin()}/login"
    if redirect:
        url += "?" + urlencode({"redirect": redirect})
    return HttpResponseRedirect(f"{url}#{urlencode(fragment)}")


def create_temp_token_response(user: User) -> Response:
    """Same `temp_token` the password login returns for users with TOTP on."""
    temp_token = RefreshToken.for_user(user)
    temp_token["temp_token"] = True
    temp_token.set_exp(lifetime=timedelta(minutes=5))
    return Response({"temp_token": str(temp_token)})


class SSOViewSet(EMRBaseViewSet):
    authentication_classes = []
    permission_classes = []

    @extend_schema(responses={200: ProviderRead})
    @action(detail=False, methods=["GET"], url_path="providers")
    def providers(self, request):
        try:
            providers = get_providers()
        except ProviderConfigError:
            logger.exception("SSO_PROVIDERS is invalid")
            providers = []
        return Response(
            [ProviderRead(slug=p.slug, name=p.name).model_dump() for p in providers]
        )

    @extend_schema(request=StartRequest)
    @action(detail=False, methods=["POST"], url_path="start")
    def start(self, request):
        if is_rate_limited(request, "sso-start"):
            raise Throttled(detail=TOO_MANY_REQUESTS)
        request_data = StartRequest(**request.data)
        provider = get_provider(request_data.provider)
        if provider is None:
            raise ValidationError("Unknown sign-in provider")

        try:
            metadata = oidc.get_metadata(provider)
        except SSOError as e:
            logger.warning("SSO start failed for %s: %s", provider.slug, e)
            raise ValidationError(
                "The sign-in provider is unavailable, try again later"
            ) from None

        callback_url = plugin_settings.SSO_CALLBACK_URL or (
            request.build_absolute_uri(CALLBACK_PATH)
        )
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        code_verifier = secrets.token_urlsafe(64)
        cache.set(
            STATE_CACHE_KEY.format(state),
            {
                "provider": provider.slug,
                "nonce": nonce,
                "code_verifier": code_verifier,
                "callback_url": callback_url,
                "redirect": safe_redirect(request_data.redirect),
            },
            timeout=plugin_settings.SSO_STATE_TTL_SECONDS,
        )
        return Response(
            {
                "authorization_url": oidc.authorization_url(
                    provider,
                    metadata,
                    redirect_uri=callback_url,
                    state=state,
                    nonce=nonce,
                    code_verifier=code_verifier,
                )
            }
        )

    @action(detail=False, methods=["GET"], url_path="callback")
    def callback(self, request):
        """
        The provider redirects the browser here. Every outcome redirects back
        to the CARE login page: a one-time ticket on success, an error code
        otherwise. Details are only logged.
        """
        if is_rate_limited(request, "sso-callback"):
            return to_frontend({"sso_error": "too_many_attempts"})

        state = pop_cached(STATE_CACHE_KEY.format(request.GET.get("state", "")))
        if state is None:
            return to_frontend({"sso_error": "expired"})
        redirect = state["redirect"]

        error = request.GET.get("error")
        if error:
            logger.info(
                "SSO provider %s returned error %s: %s",
                state["provider"],
                error,
                request.GET.get("error_description", ""),
            )
            code = "cancelled" if error == "access_denied" else "provider_error"
            return to_frontend({"sso_error": code}, redirect)

        provider = get_provider(state["provider"])
        try:
            if provider is None:
                raise SSOError("provider_misconfigured", "provider removed")
            code = request.GET.get("code")
            if not code:
                raise SSOError("provider_error", "no code in callback")
            metadata = oidc.get_metadata(provider)
            token = oidc.exchange_code(
                provider,
                metadata,
                code=code,
                redirect_uri=state["callback_url"],
                code_verifier=state["code_verifier"],
            )
            claims = oidc.validate_id_token(
                provider,
                metadata,
                id_token=token["id_token"],
                nonce=state["nonce"],
                access_token=token.get("access_token"),
            )
            identity = find_identity(claims)
            if identity is None:
                user = find_user_to_link(provider, claims)
                with lock_user_auth(user.external_id):
                    identity = link_identity(provider, claims, user)
            elif identity.provider != provider.slug:
                raise SSOError("account_already_linked", "issuer under other slug")
        except SSOError as e:
            logger.warning("SSO sign-in failed via %s: %s", state["provider"], e)
            return to_frontend({"sso_error": e.code}, redirect)
        except (ObjectLocked, UserAuthLockUnavailable):
            # Another sign-in or account change for this user is in progress.
            return to_frontend({"sso_error": "busy"}, redirect)

        ticket = secrets.token_urlsafe(32)
        cache.set(
            TICKET_CACHE_KEY.format(ticket),
            {"identity": str(identity.external_id), "provider": provider.slug},
            timeout=plugin_settings.SSO_TICKET_TTL_SECONDS,
        )
        return to_frontend({"sso_ticket": ticket}, redirect)

    @extend_schema(request=ExchangeRequest)
    @action(detail=False, methods=["POST"], url_path="exchange")
    def exchange(self, request):
        if is_rate_limited(request, "sso-exchange"):
            raise Throttled(detail=TOO_MANY_REQUESTS)
        request_data = ExchangeRequest(**request.data)
        ticket = pop_cached(TICKET_CACHE_KEY.format(request_data.ticket))
        if ticket is None:
            raise ValidationError(SIGN_IN_FAILED)

        owner_id = (
            SSOIdentity.objects.filter(external_id=ticket["identity"])
            .values_list("user__external_id", flat=True)
            .first()
        )
        if owner_id is None:
            raise ValidationError(SIGN_IN_FAILED)

        # Same lock core's logins take: re-read inside it so a concurrent
        # deactivation or unlink can't race this sign-in.
        with lock_user_auth(owner_id):
            identity = (
                SSOIdentity.objects.select_for_update(of=("self",))
                .select_related("user")
                .filter(external_id=ticket["identity"])
                .first()
            )
            if identity is None:
                raise ValidationError(SIGN_IN_FAILED)
            user = identity.user
            if not user.is_active or user.deleted:
                logger.warning(
                    "SSO sign-in rejected for inactive or deleted user %s",
                    user.external_id,
                )
                raise ValidationError(SIGN_IN_FAILED)

            identity.last_used_at = now()
            identity.save(update_fields=["last_used_at"])
            logger.info(
                "SSO login: user %s provider %s", user.external_id, identity.provider
            )

            provider = get_provider(identity.provider)
            satisfies_mfa = provider.satisfies_mfa if provider else False
            if user.is_mfa_enabled() and not satisfies_mfa:
                return create_temp_token_response(user)

            User.objects.filter(id=user.id).update(last_login=localtime(now()))
            return create_auth_response(user)


class SSOIdentityViewSet(EMRBaseViewSet):
    lookup_field = "external_id"

    def get_queryset(self):
        return SSOIdentity.objects.filter(user=self.request.user)

    def get_object(self):
        return get_object_or_404(
            self.get_queryset(), external_id=self.kwargs["external_id"]
        )

    @extend_schema(responses={200: SSOIdentityRead})
    def list(self, request):
        try:
            names = {p.slug: p.name for p in get_providers()}
        except ProviderConfigError:
            names = {}
        return Response(
            [SSOIdentityRead.serialize(obj, names) for obj in self.get_queryset()]
        )

    def destroy(self, request, external_id=None):
        with lock_user_auth(request.user.external_id):
            identity = self.get_object()
            identity.delete()
        logger.info(
            "SSO identity unlinked: user %s provider %s",
            request.user.external_id,
            identity.provider,
        )
        return Response(status=status.HTTP_204_NO_CONTENT)
