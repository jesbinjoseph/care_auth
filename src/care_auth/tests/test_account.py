import os
from contextlib import contextmanager
from unittest import mock

from django.core.cache import cache
from django.test import SimpleTestCase, override_settings

from care_auth.checks import check_sso_settings
from care_auth.models import SSOIdentity
from care_auth.tests.base import PROVIDER, SECRET_ENV, SSOTestBase, sso_settings


@contextmanager
def held_auth_lock(user):
    """Hold core's per-user auth lock, as a concurrent login would."""
    lock = cache.lock(f"lock:user_auth:{user.external_id}", timeout=60)
    assert lock.acquire(blocking=False)
    try:
        yield
    finally:
        lock.release()


class IdentityTests(SSOTestBase):
    def test_list_own_identities(self):
        self.assertEqual(self.sign_in().status_code, 200)
        other = self.create_user_with_password(self.password)

        self.client.force_authenticate(self.user)
        response = self.client.get(f"{self.base_url}/identities/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.data), 1)
        self.assertEqual(response.data[0]["provider_name"], "Company SSO")
        self.assertEqual(response.data[0]["linked_by"], "nurse@example.org")

        self.client.force_authenticate(other)
        self.assertEqual(self.client.get(f"{self.base_url}/identities/").data, [])

    def test_unlink_own_identity_only(self):
        self.assertEqual(self.sign_in().status_code, 200)
        identity = SSOIdentity.objects.get()
        other = self.create_user_with_password(self.password)
        url = f"{self.base_url}/identities/{identity.external_id}/"

        self.client.force_authenticate(other)
        self.assertEqual(self.client.delete(url).status_code, 404)

        self.client.force_authenticate(self.user)
        self.assertEqual(self.client.delete(url).status_code, 204)
        self.assertFalse(SSOIdentity.objects.exists())

    def test_identities_need_authentication(self):
        self.client.force_authenticate(None)
        response = self.client.get(f"{self.base_url}/identities/")
        self.assertIn(response.status_code, (401, 403))


class LockTests(SSOTestBase):
    def test_callback_while_locked_redirects_with_busy(self):
        with held_auth_lock(self.user):
            _, fragment = self.landing(self.sign_in_at_provider())
        self.assertEqual(fragment, {"sso_error": "busy"})
        self.assertFalse(SSOIdentity.objects.exists())

    def test_exchange_while_locked_is_423(self):
        _, fragment = self.landing(self.sign_in_at_provider())
        with held_auth_lock(self.user):
            response = self.exchange(fragment["sso_ticket"])
        self.assertEqual(response.status_code, 423)

    def test_unlink_while_locked_is_423(self):
        self.assertEqual(self.sign_in().status_code, 200)
        identity = SSOIdentity.objects.get()
        self.client.force_authenticate(self.user)
        with held_auth_lock(self.user):
            response = self.client.delete(
                f"{self.base_url}/identities/{identity.external_id}/"
            )
        self.assertEqual(response.status_code, 423)


@override_settings(DISABLE_RATELIMIT=False)
class RateLimitTests(SSOTestBase):
    def test_start_is_rate_limited(self):
        with sso_settings(SSO_LOGIN_RATE_LIMIT="2/m"):
            codes = [self.start().status_code for _ in range(3)]
        self.assertEqual(codes, [200, 200, 429])

    def test_callback_is_rate_limited(self):
        with sso_settings(SSO_LOGIN_RATE_LIMIT="1/m"):
            self.landing(self.callback(state="x"))
            _, fragment = self.landing(self.callback(state="y"))
        self.assertEqual(fragment, {"sso_error": "too_many_attempts"})


class CheckTests(SimpleTestCase):
    def ids(self):
        return [error.id for error in check_sso_settings(None)]

    def test_no_providers_is_fine(self):
        with sso_settings(providers=[]):
            self.assertEqual(self.ids(), [])

    @mock.patch.dict(os.environ, {SECRET_ENV: "x"})
    def test_valid_config(self):
        with sso_settings():
            self.assertEqual(self.ids(), [])

    def test_invalid_provider_entries(self):
        bad_entries = [
            {**PROVIDER, "issuer": "http://idp.example.org"},
            {**PROVIDER, "scopes": ["email"]},
            {**PROVIDER, "slug": "Has Spaces"},
            {**PROVIDER, "link_field": "phone"},
            {**PROVIDER, "allowed_algorithms": ["HS256"]},
            {**PROVIDER, "allowed_algorithms": ["none"]},
            {**PROVIDER, "surprise": True},
            {k: v for k, v in PROVIDER.items() if k != "issuer"},
            {
                **PROVIDER,
                "token_auth_method": "client_secret_post",
                "client_secret_env": "",
            },
        ]
        for entry in bad_entries:
            with self.subTest(entry=entry), sso_settings(providers=[entry]):
                self.assertEqual(self.ids(), ["care_auth.E101"])

    def test_duplicate_slugs(self):
        with sso_settings(providers=[PROVIDER, PROVIDER]):
            self.assertEqual(self.ids(), ["care_auth.E101"])

    @mock.patch.dict(os.environ, {SECRET_ENV: "x"})
    def test_frontend_url_required_and_secure(self):
        with sso_settings(SSO_FRONTEND_URL=""):
            self.assertEqual(self.ids(), ["care_auth.E102"])
        with sso_settings(SSO_FRONTEND_URL="http://care.example.org"):
            self.assertEqual(self.ids(), ["care_auth.E103"])

    @mock.patch.dict(os.environ, {SECRET_ENV: "x"})
    def test_callback_url_must_be_secure(self):
        with sso_settings(SSO_CALLBACK_URL="http://api.example.org/cb/"):
            self.assertEqual(self.ids(), ["care_auth.E104"])

    def test_missing_secret_env(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(SECRET_ENV, None)
            with sso_settings():
                self.assertEqual(self.ids(), ["care_auth.E105"])

    def test_localhost_http_allowed_for_development(self):
        local = {
            **PROVIDER,
            "issuer": "http://localhost:8080/realms/dev",
            "client_secret_env": "",
        }
        with sso_settings(providers=[local], SSO_FRONTEND_URL="http://localhost:4000"):
            self.assertEqual(self.ids(), [])
