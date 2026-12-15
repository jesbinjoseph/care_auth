"""
A minimal OpenID Connect provider for tests: discovery, JWKS, and a token
endpoint that checks the authorization code, PKCE verifier, redirect URI and
client authentication like a real provider would. ID tokens are really signed,
so validation runs end to end.
"""

import base64
import hashlib
import json
import secrets
import time
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import requests
from authlib.jose import JsonWebKey, jwt

ISSUER = "https://idp.example.test/realms/staff"
CLIENT_ID = "care"
CLIENT_SECRET = "s3cret-for-tests"  # noqa: S105


def s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def json_response(url: str, payload: dict, status: int = 200) -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response._content = json.dumps(payload).encode()
    response.headers["Content-Type"] = "application/json"
    response.url = url
    return response


def new_key():
    return JsonWebKey.generate_key(
        "RSA", 2048, options={"kid": secrets.token_hex(8)}, is_private=True
    )


class FakeProvider:
    def __init__(self, issuer=ISSUER, client_id=CLIENT_ID, client_secret=CLIENT_SECRET):
        self.issuer = issuer
        self.client_id = client_id
        self.client_secret = client_secret
        self.key = new_key()
        self.codes = {}
        self.token_requests = []
        self.discovery_overrides = {}

    def rotate_key(self):
        self.key = new_key()

    # endpoints -------------------------------------------------------------

    def discovery(self) -> dict:
        return {
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.issuer}/auth",
            "token_endpoint": f"{self.issuer}/token",
            "jwks_uri": f"{self.issuer}/jwks",
            **self.discovery_overrides,
        }

    def jwks(self) -> dict:
        return {"keys": [self.key.as_dict(is_private=False)]}

    def authorize(self, authorization_url: str, **claims) -> tuple[str, str]:
        """What the browser does at the provider. Returns (code, state)."""
        query = {
            k: v[0] for k, v in parse_qs(urlsplit(authorization_url).query).items()
        }
        assert query["response_type"] == "code"
        assert query["code_challenge_method"] == "S256"
        assert query["client_id"] == self.client_id
        code = secrets.token_urlsafe(16)
        self.codes[code] = {
            "challenge": query["code_challenge"],
            "redirect_uri": query["redirect_uri"],
            "nonce": query["nonce"],
            "claims": claims,
        }
        return code, query["state"]

    def id_token(self, nonce: str, claims: dict) -> str:
        """Claims prefixed `_` adjust the token itself (header, signing key)."""
        now = int(time.time())
        header = {"alg": "RS256", "kid": self.key.as_dict()["kid"]}
        header.update(claims.pop("_header", {}))
        signing_key = claims.pop("_key", self.key)
        payload = {
            "iss": self.issuer,
            "aud": self.client_id,
            "sub": "user-123",
            "iat": now,
            "exp": now + 300,
            "nonce": nonce,
            "email": "nurse@example.org",
            "email_verified": True,
            "preferred_username": "care-nurse",
            **claims,
        }
        payload = {k: v for k, v in payload.items() if v is not None}
        return jwt.encode(header, payload, signing_key).decode()

    def token(self, data: dict, headers: dict) -> tuple[int, dict]:
        self.token_requests.append({"data": data, "headers": headers})
        grant = self.codes.pop(data.get("code"), None)
        if grant is None or data.get("grant_type") != "authorization_code":
            return 400, {"error": "invalid_grant"}
        if s256(data.get("code_verifier", "")) != grant["challenge"]:
            return 400, {"error": "invalid_grant", "error_description": "PKCE"}
        if data.get("redirect_uri") != grant["redirect_uri"]:
            return 400, {"error": "invalid_grant", "error_description": "redirect"}
        if self.client_secret:
            expected = base64.b64encode(
                f"{self.client_id}:{self.client_secret}".encode()
            ).decode()
            if headers.get("Authorization") != f"Basic {expected}":
                return 401, {"error": "invalid_client"}
        elif data.get("client_id") != self.client_id:
            return 401, {"error": "invalid_client"}
        return 200, {
            "access_token": secrets.token_urlsafe(16),
            "token_type": "Bearer",
            "expires_in": 300,
            "id_token": self.id_token(grant["nonce"], dict(grant["claims"])),
        }

    # transport -------------------------------------------------------------

    def handle(self, method: str, url: str, **kwargs) -> requests.Response:
        if url == f"{self.issuer}/.well-known/openid-configuration":
            return json_response(url, self.discovery())
        if url == f"{self.issuer}/jwks":
            return json_response(url, self.jwks())
        if url == f"{self.issuer}/token" and method.upper() == "POST":
            # Prepare it as requests would, so client auth hooks (Basic header,
            # client_secret_post body) apply: we see what the wire would carry.
            prepared = requests.Request(
                method,
                url,
                data=kwargs.get("data"),
                headers=kwargs.get("headers"),
                auth=kwargs.get("auth"),
            ).prepare()
            body = prepared.body or ""
            if isinstance(body, bytes):
                body = body.decode()
            data = {k: v[0] for k, v in parse_qs(body).items()}
            status, payload = self.token(data, dict(prepared.headers))
            return json_response(url, payload, status)
        return json_response(url, {"error": "not_found"}, 404)

    def patch(self):
        """Route every outgoing `requests` call to this provider."""
        provider = self

        def fake_request(session, method, url, **kwargs):
            return provider.handle(method, url, **kwargs)

        return mock.patch.object(requests.Session, "request", fake_request)
