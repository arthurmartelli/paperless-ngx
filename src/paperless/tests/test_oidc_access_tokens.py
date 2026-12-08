import time
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.test import override_settings
from rest_framework import status
from rest_framework.test import APIClient

from paperless import auth
from paperless_testing.factories import UserFactory

ISSUER = "https://sso.example/application/o/mcp/"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def api(mocker):
    """An API client whose requests the OIDC class can sign in, with the
    issuer's keys served from KEY rather than fetched."""
    keys = SimpleNamespace(
        get_signing_key_from_jwt=lambda token: SimpleNamespace(key=KEY.public_key()),
    )
    mocker.patch.object(auth, "_oidc_keys", return_value=keys)
    with override_settings(OIDC_ACCESS_TOKEN_ISSUERS=[ISSUER]):
        yield APIClient()


def token(username="ana", *, issuer=ISSUER, key=KEY, expires_in=300):
    claims = {
        "iss": issuer,
        "aud": "some-client",
        "exp": int(time.time()) + expires_in,
        "preferred_username": username,
    }
    return jwt.encode(claims, key, algorithm="RS256")


def whoami(api, bearer):
    return api.get("/api/ui_settings/", HTTP_AUTHORIZATION=f"Bearer {bearer}")


@pytest.mark.django_db
def test_a_token_signs_in_its_existing_user(api):
    UserFactory(username="ana", is_superuser=True)  # Allowed to read ui_settings.

    response = whoami(api, token())

    assert response.status_code == status.HTTP_200_OK
    assert response.data["user"]["username"] == "ana"


@pytest.mark.django_db
@pytest.mark.parametrize(
    "bearer",
    [
        pytest.param(lambda: token("nobody"), id="unknown user"),
        pytest.param(
            lambda: token(issuer="https://other.example/"),
            id="untrusted issuer",
        ),
        pytest.param(lambda: token(key=OTHER_KEY), id="wrong key"),
        pytest.param(lambda: token(expires_in=-60), id="expired"),
        pytest.param(lambda: "not-a-jwt", id="not a jwt"),
    ],
)
def test_other_tokens_are_refused(api, bearer):
    UserFactory(username="ana")

    response = whoami(api, bearer())

    assert response.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.django_db
def test_an_inactive_user_is_refused(api):
    UserFactory(username="ana", is_active=False)

    assert whoami(api, token()).status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.django_db
def test_tokens_are_refused_when_no_issuer_is_trusted(api):
    UserFactory(username="ana", is_superuser=True)

    with override_settings(OIDC_ACCESS_TOKEN_ISSUERS=[]):
        response = whoami(api, token())

    assert response.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.django_db
def test_no_user_is_created(api):
    whoami(api, token("newcomer"))

    assert not auth.User.objects.filter(username="newcomer").exists()


def test_the_keys_come_from_the_discovery_document(httpx_mock):
    auth._oidc_keys.cache_clear()
    httpx_mock.add_response(
        url=f"{ISSUER}.well-known/openid-configuration",
        json={"issuer": ISSUER, "jwks_uri": f"{ISSUER}jwks/"},
    )

    assert auth._oidc_keys(ISSUER).uri == f"{ISSUER}jwks/"
    auth._oidc_keys.cache_clear()
