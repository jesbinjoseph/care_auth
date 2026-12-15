import os
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from care.utils.tests.base import CareAPITestBase
from django.core.cache import cache
from django.test import override_settings

from care_auth.tests.fake_provider import CLIENT_ID, CLIENT_SECRET, ISSUER, FakeProvider

FRONTEND = "http://localhost:4000"
SECRET_ENV = "CARE_AUTH_TEST_SECRET"  # noqa: S105

PROVIDER = {
    "slug": "corp",
    "name": "Company SSO",
    "issuer": ISSUER,
    "client_id": CLIENT_ID,
    "client_secret_env": SECRET_ENV,
}


def sso_settings(providers=None, **overrides):
    """override_settings for this plug's config; reloads plugin_settings."""
    config = {
        "SSO_FRONTEND_URL": FRONTEND,
        "SSO_PROVIDERS": [PROVIDER] if providers is None else providers,
        **overrides,
    }
    return override_settings(PLUGIN_CONFIGS={"care_auth": config})


@sso_settings()
class SSOTestBase(CareAPITestBase):
    base_url = "/api/care_auth"
    password = "Ohcn@123-test"

    def setUp(self):
        super().setUp()
        cache.clear()
        env_patcher = mock.patch.dict(os.environ, {SECRET_ENV: CLIENT_SECRET})
        env_patcher.start()
        self.addCleanup(env_patcher.stop)
        self.provider = FakeProvider()
        patcher = self.provider.patch()
        patcher.start()
        self.addCleanup(patcher.stop)
        self.user = self.create_user_with_password(self.password, is_active=True)
        self.user.email = "nurse@example.org"
        self.user.save(update_fields=["email"])

        # Run on_commit hooks (which release core's lock_user_auth) after every
        # request, as a real request's commit would.
        send_request = self.client.request

        def request_and_commit(**kwargs):
            with self.captureOnCommitCallbacks(execute=True):
                return send_request(**kwargs)

        self.client.request = request_and_commit

    # helpers ---------------------------------------------------------------

    def start(self, provider="corp", redirect=None):
        self.client.force_authenticate(None)
        body = {"provider": provider}
        if redirect:
            body["redirect"] = redirect
        return self.client.post(f"{self.base_url}/sso/start/", body, format="json")

    def callback(self, **params):
        self.client.force_authenticate(None)
        return self.client.get(f"{self.base_url}/sso/callback/", params)

    def sign_in_at_provider(self, redirect=None, **claims):
        """start → provider → callback. Returns the callback response."""
        response = self.start(redirect=redirect)
        self.assertEqual(response.status_code, 200, response.data)
        code, state = self.provider.authorize(
            response.data["authorization_url"], **claims
        )
        return self.callback(code=code, state=state)

    def landing(self, response):
        """Split the callback's redirect into (url without fragment, fragment)."""
        self.assertEqual(response.status_code, 302)
        location = response["Location"]
        url, _, fragment = location.partition("#")
        return url, {k: v[0] for k, v in parse_qs(fragment).items()}

    def query_of(self, url):
        return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}

    def exchange(self, ticket):
        self.client.force_authenticate(None)
        return self.client.post(
            f"{self.base_url}/sso/exchange/", {"ticket": ticket}, format="json"
        )

    def sign_in(self, **claims):
        """Full flow; returns the exchange response."""
        _, fragment = self.landing(self.sign_in_at_provider(**claims))
        self.assertIn("sso_ticket", fragment, fragment)
        return self.exchange(fragment["sso_ticket"])
