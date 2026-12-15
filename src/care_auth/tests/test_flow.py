from urllib.parse import parse_qs, urlsplit

from django.core.cache import cache
from pyotp import random_base32

from care_auth.models import SSOIdentity
from care_auth.tests.base import FRONTEND, SSOTestBase, sso_settings
from care_auth.tests.fake_provider import new_key


class SignInTests(SSOTestBase):
    def test_providers_lists_slug_and_name_only(self):
        response = self.client.get(f"{self.base_url}/sso/providers/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, [{"slug": "corp", "name": "Company SSO"}])

    def test_start_builds_pkce_authorization_request(self):
        response = self.start()
        self.assertEqual(response.status_code, 200, response.data)
        url = response.data["authorization_url"]
        self.assertTrue(url.startswith(f"{self.provider.issuer}/auth?"))
        query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        self.assertEqual(query["code_challenge_method"], "S256")
        self.assertEqual(query["scope"], "openid email profile")
        self.assertTrue(query["redirect_uri"].endswith("/api/care_auth/sso/callback/"))
        for key in ("state", "nonce", "code_challenge"):
            self.assertGreaterEqual(len(query[key]), 40)

    def test_first_sign_in_links_by_verified_email_and_returns_tokens(self):
        response = self.sign_in()
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(set(response.data), {"access", "refresh"})

        identity = SSOIdentity.objects.get()
        self.assertEqual(identity.user, self.user)
        self.assertEqual(identity.subject, "user-123")
        self.assertEqual(identity.linked_by, "nurse@example.org")
        self.assertIsNotNone(identity.last_used_at)

        # The CARE token works for the API.
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {response.data['access']}")
        me = self.client.get("/api/v1/users/getcurrentuser/")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.data["username"], self.user.username)

    def test_later_sign_ins_match_by_subject_not_email(self):
        self.assertEqual(self.sign_in().status_code, 200)
        # The provider now reports a different email: still the same person.
        response = self.sign_in(email="renamed@example.org")
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(SSOIdentity.objects.count(), 1)

    def test_link_by_username_claim(self):
        provider = {
            **self.provider_config(),
            "link_claim": "preferred_username",
            "link_field": "username",
        }
        with sso_settings(providers=[provider]):
            response = self.sign_in(preferred_username=self.user.username)
        self.assertEqual(response.status_code, 200, response.data)

    def test_unverified_email_is_not_linked(self):
        _, fragment = self.landing(self.sign_in_at_provider(email_verified=False))
        self.assertEqual(fragment, {"sso_error": "email_not_verified"})
        self.assertFalse(SSOIdentity.objects.exists())

    def test_email_verified_as_string_is_accepted(self):
        self.assertEqual(self.sign_in(email_verified="true").status_code, 200)

    def test_no_matching_account(self):
        _, fragment = self.landing(
            self.sign_in_at_provider(email="stranger@example.org")
        )
        self.assertEqual(fragment, {"sso_error": "no_account"})

    def test_ambiguous_email_is_refused(self):
        other = self.create_user_with_password(self.password)
        other.email = "NURSE@example.org"
        other.save(update_fields=["email"])
        _, fragment = self.landing(self.sign_in_at_provider())
        self.assertEqual(fragment, {"sso_error": "no_account"})

    def test_deleted_users_are_not_linked(self):
        self.user.deleted = True
        self.user.save(update_fields=["deleted"])
        _, fragment = self.landing(self.sign_in_at_provider())
        self.assertEqual(fragment, {"sso_error": "no_account"})

    def test_inactive_user_gets_no_tokens(self):
        self.assertEqual(self.sign_in().status_code, 200)
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])
        response = self.sign_in()
        self.assertEqual(response.status_code, 400)

    def test_account_linked_to_another_subject_is_refused(self):
        self.assertEqual(self.sign_in().status_code, 200)
        _, fragment = self.landing(self.sign_in_at_provider(sub="someone-else"))
        self.assertEqual(fragment, {"sso_error": "account_already_linked"})
        self.assertEqual(SSOIdentity.objects.get().subject, "user-123")

    def test_redirect_is_kept_only_within_the_frontend(self):
        inside = f"{FRONTEND}/facility/abc?tab=1"
        url, fragment = self.landing(self.sign_in_at_provider(redirect=inside))
        self.assertEqual(self.query_of(url), {"redirect": inside})
        self.assertIn("sso_ticket", fragment)

        url, _ = self.landing(
            self.sign_in_at_provider(redirect="https://evil.example/phish")
        )
        self.assertEqual(url, f"{FRONTEND}/login")

    def test_lands_on_frontend_login_with_ticket_in_fragment(self):
        url, fragment = self.landing(self.sign_in_at_provider())
        self.assertEqual(url, f"{FRONTEND}/login")
        self.assertEqual(set(fragment), {"sso_ticket"})

    def test_totp_users_get_tokens_when_provider_satisfies_mfa(self):
        self.enable_totp()
        self.assertEqual(set(self.sign_in().data), {"access", "refresh"})

    def test_totp_users_get_temp_token_when_provider_does_not_satisfy_mfa(self):
        self.enable_totp()
        provider = {**self.provider_config(), "satisfies_mfa": False}
        with sso_settings(providers=[provider]):
            response = self.sign_in()
        self.assertEqual(set(response.data), {"temp_token"})

    # helpers ---------------------------------------------------------------

    def provider_config(self):
        from care_auth.tests.base import PROVIDER

        return dict(PROVIDER)

    def enable_totp(self):
        self.user.totp_secret = random_base32()
        self.user.mfa_settings = {"totp": {"enabled": True, "backup_codes": []}}
        self.user.save(update_fields=["totp_secret", "mfa_settings"])


class ReplayAndStateTests(SSOTestBase):
    def test_state_is_single_use(self):
        response = self.start()
        code, state = self.provider.authorize(response.data["authorization_url"])
        _, fragment = self.landing(self.callback(code=code, state=state))
        self.assertIn("sso_ticket", fragment)
        _, fragment = self.landing(self.callback(code=code, state=state))
        self.assertEqual(fragment, {"sso_error": "expired"})

    def test_unknown_state(self):
        _, fragment = self.landing(self.callback(code="x", state="made-up"))
        self.assertEqual(fragment, {"sso_error": "expired"})

    def test_expired_state(self):
        response = self.start()
        code, state = self.provider.authorize(response.data["authorization_url"])
        cache.delete(f"care_auth:state:{state}")
        _, fragment = self.landing(self.callback(code=code, state=state))
        self.assertEqual(fragment, {"sso_error": "expired"})

    def test_ticket_is_single_use(self):
        _, fragment = self.landing(self.sign_in_at_provider())
        self.assertEqual(self.exchange(fragment["sso_ticket"]).status_code, 200)
        self.assertEqual(self.exchange(fragment["sso_ticket"]).status_code, 400)

    def test_unknown_ticket(self):
        self.assertEqual(self.exchange("made-up").status_code, 400)

    def test_user_cancelling_at_provider(self):
        response = self.start()
        _, state = self.provider.authorize(response.data["authorization_url"])
        _, fragment = self.landing(self.callback(error="access_denied", state=state))
        self.assertEqual(fragment, {"sso_error": "cancelled"})

    def test_provider_error(self):
        response = self.start()
        _, state = self.provider.authorize(response.data["authorization_url"])
        _, fragment = self.landing(self.callback(error="server_error", state=state))
        self.assertEqual(fragment, {"sso_error": "provider_error"})

    def test_unknown_provider(self):
        self.assertEqual(self.start(provider="nope").status_code, 400)

    def test_unlinked_identity_ticket_fails(self):
        _, fragment = self.landing(self.sign_in_at_provider())
        SSOIdentity.objects.all().delete()
        self.assertEqual(self.exchange(fragment["sso_ticket"]).status_code, 400)


class IdTokenValidationTests(SSOTestBase):
    def assert_rejected(self, **claims):
        _, fragment = self.landing(self.sign_in_at_provider(**claims))
        self.assertEqual(fragment, {"sso_error": "invalid_id_token"})
        self.assertFalse(SSOIdentity.objects.exists())

    def test_wrong_audience(self):
        self.assert_rejected(aud="another-app")

    def test_wrong_issuer(self):
        self.assert_rejected(iss="https://evil.example")

    def test_expired(self):
        self.assert_rejected(exp=1, iat=0)

    def test_wrong_nonce(self):
        self.assert_rejected(nonce="replayed")

    def test_missing_nonce(self):
        self.assert_rejected(nonce=None)

    def test_missing_subject(self):
        self.assert_rejected(sub=None)

    def test_signed_with_unknown_key(self):
        self.assert_rejected(_key=new_key())

    def test_disallowed_algorithm(self):
        rsa_key = self.provider.key
        self.assert_rejected(_header={"alg": "RS512"}, _key=rsa_key)

    def test_hmac_with_client_secret_is_refused(self):
        from authlib.jose import OctKey

        self.assert_rejected(
            _header={"alg": "HS256"},
            _key=OctKey.import_key(self.provider.client_secret),
        )

    def test_multiple_audiences_need_matching_azp(self):
        self.assert_rejected(aud=["care", "other"], azp="other")

    def test_key_rotation_is_picked_up(self):
        self.assertEqual(self.sign_in().status_code, 200)  # caches the keys
        self.provider.rotate_key()
        self.assertEqual(self.sign_in().status_code, 200)


class TokenRequestTests(SSOTestBase):
    def test_confidential_client_uses_basic_auth_and_pkce(self):
        self.assertEqual(self.sign_in().status_code, 200)
        request = self.provider.token_requests[-1]
        self.assertTrue(request["headers"]["Authorization"].startswith("Basic "))
        self.assertIn("code_verifier", request["data"])
        self.assertNotIn("client_secret", request["data"])

    def test_public_client_uses_pkce_only(self):
        from care_auth.tests.base import PROVIDER

        self.provider.client_secret = ""
        provider = {k: v for k, v in PROVIDER.items() if k != "client_secret_env"}
        with sso_settings(providers=[provider]):
            self.assertEqual(self.sign_in().status_code, 200)
        request = self.provider.token_requests[-1]
        self.assertNotIn("Authorization", request["headers"])
        self.assertEqual(request["data"]["client_id"], "care")

    def test_failed_code_exchange(self):
        response = self.start()
        _, state = self.provider.authorize(response.data["authorization_url"])
        _, fragment = self.landing(self.callback(code="wrong-code", state=state))
        self.assertEqual(fragment, {"sso_error": "token_exchange_failed"})

    def test_discovery_issuer_mismatch_blocks_start(self):
        self.provider.discovery_overrides = {"issuer": "https://other.example"}
        self.assertEqual(self.start().status_code, 400)

    def test_insecure_discovered_endpoint_blocks_start(self):
        self.provider.discovery_overrides = {
            "token_endpoint": "http://idp.example.test/token"
        }
        self.assertEqual(self.start().status_code, 400)
