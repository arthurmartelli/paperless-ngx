import logging
from functools import cache

import httpx
import jwt
from allauth.mfa.adapter import get_adapter as get_mfa_adapter
from django.conf import settings
from django.contrib import auth
from django.contrib.auth.middleware import PersistentRemoteUserMiddleware
from django.contrib.auth.models import User
from django.http import HttpRequest
from django.utils.deprecation import MiddlewareMixin
from rest_framework import authentication
from rest_framework import exceptions

logger = logging.getLogger("paperless.auth")


class AutoLoginMiddleware(MiddlewareMixin):
    def process_request(self, request: HttpRequest) -> None:
        # Dont use auto-login with token request
        if request.path_info.startswith("/api/token/") and request.method == "POST":
            return None
        try:
            request.user = User.objects.get(
                username=settings.AUTO_LOGIN_USERNAME,
                is_active=True,
            )
            auth.login(
                request=request,
                user=request.user,
                backend="django.contrib.auth.backends.ModelBackend",
            )
        except User.DoesNotExist:
            pass


class AngularApiAuthenticationOverride(authentication.BaseAuthentication):
    """This class is here to provide authentication to the angular dev server
    during development. This is disabled in production.
    """

    def authenticate(self, request):
        if (
            settings.DEBUG
            and "Referer" in request.headers
            and request.headers["Referer"].startswith("http://localhost:4200/")
        ):
            user = User.objects.filter(is_staff=True).first()
            logger.debug(f"Auto-Login with user {user}")
            return (user, None)
        else:
            return None


class HttpRemoteUserMiddleware(PersistentRemoteUserMiddleware):
    """This class allows authentication via HTTP_REMOTE_USER which is set for
    example by certain SSO applications.
    """

    header = settings.HTTP_REMOTE_USER_HEADER_NAME

    def __call__(self, request: HttpRequest) -> None:
        # If remote user auth is enabled only for the frontend, not the API,
        # then we need dont want to authenticate the user for API requests.
        if (
            "/api/" in request.path
            and "paperless.auth.PaperlessRemoteUserAuthentication"
            not in settings.REST_FRAMEWORK["DEFAULT_AUTHENTICATION_CLASSES"]
        ):
            return self.get_response(request)
        return super().__call__(request)


class PaperlessRemoteUserAuthentication(authentication.RemoteUserAuthentication):
    """
    REMOTE_USER authentication for DRF which overrides the default header.
    """

    header = settings.HTTP_REMOTE_USER_HEADER_NAME


class PaperlessBasicAuthentication(authentication.BasicAuthentication):
    def authenticate(self, request):
        user_tuple = super().authenticate(request)
        user = user_tuple[0] if user_tuple else None
        mfa_adapter = get_mfa_adapter()
        if user and mfa_adapter.is_mfa_enabled(user):
            raise exceptions.AuthenticationFailed("MFA required")

        return user_tuple

    def authenticate_header(self, request):
        auth_header = request.META.get("HTTP_AUTHORIZATION", "")
        if auth_header.lower().startswith("basic "):
            return super().authenticate_header(request)

        # Still 401 for anonymous API access
        return authentication.TokenAuthentication.keyword


# Asymmetric only: a symmetric key would be the issuer's secret.
_OIDC_ALGORITHMS = [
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
]


@cache
def _oidc_keys(issuer: str) -> jwt.PyJWKClient:
    """The signing keys of *issuer*, found through its discovery document."""
    discovery = httpx.get(
        f"{issuer.rstrip('/')}/.well-known/openid-configuration",
        timeout=10,
    )
    discovery.raise_for_status()
    return jwt.PyJWKClient(discovery.json()["jwks_uri"], cache_keys=True, timeout=10)


class OIDCAccessTokenAuthentication(authentication.BaseAuthentication):
    """
    Signs an API request in as the existing user an OIDC access token names,
    for services that act on someone's behalf with the token they signed in
    with, such as an MCP server. The token must be a JWT from one of
    PAPERLESS_OIDC_ACCESS_TOKEN_ISSUERS. It never creates a user.
    """

    keyword = "Bearer"

    def authenticate(self, request):
        if not settings.OIDC_ACCESS_TOKEN_ISSUERS:
            return None
        header = authentication.get_authorization_header(request).split()
        if not header or header[0].lower() != self.keyword.lower().encode():
            return None
        if len(header) != 2:
            raise exceptions.AuthenticationFailed("Invalid bearer token header.")

        token = header[1].decode(errors="replace")
        try:
            issuer = jwt.decode(token, options={"verify_signature": False}).get("iss")
            if issuer not in settings.OIDC_ACCESS_TOKEN_ISSUERS:
                raise exceptions.AuthenticationFailed("Untrusted token issuer.")
            key = _oidc_keys(issuer).get_signing_key_from_jwt(token).key
            claims = jwt.decode(
                token,
                key,
                algorithms=_OIDC_ALGORITHMS,
                issuer=issuer,
                # The issuer is what's trusted, whichever client the token
                # went to.
                options={"require": ["exp", "iss"], "verify_aud": False},
            )
        except (jwt.PyJWTError, httpx.HTTPError, KeyError, ValueError) as e:
            logger.info(f"Refused an OIDC access token: {e}")
            raise exceptions.AuthenticationFailed("Invalid access token.") from e

        username = claims.get(settings.OIDC_ACCESS_TOKEN_USERNAME_CLAIM)
        try:
            user = User.objects.get(username=username, is_active=True)
        except User.DoesNotExist:
            raise exceptions.AuthenticationFailed(
                "No active user for this token; sign in to Paperless once first.",
            )
        return (user, None)

    def authenticate_header(self, request):
        return self.keyword
