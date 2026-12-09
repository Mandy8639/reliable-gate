"""OAuth 2.1 authorization server for the Reliable Gate MCP server.

v0.4 addition, server layer only (the ``reliable_gate/`` core is
untouched). Anthropic's directory review of v0.3 required the server
to sit behind sign-in: an unguessable ``vault_id`` is a bearer
secret, not an owner account. This module makes the server its own
authorization server, using the official MCP Python SDK's provider
protocol, so the SDK serves the standard endpoints:

- ``/.well-known/oauth-authorization-server`` (RFC 8414 metadata)
- ``/.well-known/oauth-protected-resource/mcp`` (RFC 9728 metadata)
- ``/register``: Dynamic Client Registration (RFC 7591)
- ``/authorize``: authorization code flow with PKCE S256 (RFC 7636)
- ``/token``: code exchange + refresh-token exchange
- ``/revoke``: token revocation (RFC 7009)

The SDK's handlers validate the PKCE verifier, the redirect URI,
and code expiry; this provider stores clients, codes, and tokens
(in memory: a restart means clients re-register and users sign in
again; holds and vault records persist on disk as before) and mints
tokens whose ``subject`` is the signed-in user.

Sign-in is single-tenant: exactly one owner account, configured
through the environment (``RELIABLE_GATE_OWNER_USERNAME`` /
``RELIABLE_GATE_OWNER_PASSWORD``, set as host secrets, never
hardcoded, never logged). The ``/authorize`` step redirects the
browser to this server's own login page (``/oauth/login``, wired up
in server.py); a correct sign-in completes the authorization and
redirects back to the client's redirect_uri with a code.

Every token carries ``resource`` bound to this server's MCP URL
(the client's RFC 8707 indicator when it sends one, the configured
resource URL otherwise), so tokens issued for a different resource
are refused by the SDK's bearer middleware.
"""
from __future__ import annotations

import hmac
import secrets
import time

from mcp.server.auth.provider import (
    AccessToken, AuthorizationCode, AuthorizationParams,
    RefreshToken, TokenError, construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

ACCESS_TOKEN_TTL_SECONDS = 3600          # 1 hour
REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 3600  # 30 days
AUTH_CODE_TTL_SECONDS = 600              # 10 minutes
LOGIN_STATE_TTL_SECONDS = 600            # 10 minutes to finish sign-in


class GateOAuthProvider:
    """In-memory OAuth provider implementing the MCP SDK protocol."""

    def __init__(self, issuer_url: str, resource_url: str,
                 owner_username: str, owner_password: str):
        self.issuer_url = issuer_url.rstrip("/")
        self.resource_url = resource_url
        self._owner_username = owner_username
        self._owner_password = owner_password
        self._clients: dict[str, OAuthClientInformationFull] = {}
        # login state -> (AuthorizationParams, client_id, expiry)
        self._pending: dict[str, tuple[AuthorizationParams, str, float]] = {}
        self._codes: dict[str, AuthorizationCode] = {}
        self._access: dict[str, AccessToken] = {}
        self._refresh: dict[str, RefreshToken] = {}
        # access token string <-> refresh token string, so revoking
        # one side of a grant revokes the other.
        self._grant_pair: dict[str, str] = {}

    # -- client registration (RFC 7591) ----------------------------------
    async def get_client(self, client_id: str):
        return self._clients.get(client_id)

    async def register_client(self, client_info: OAuthClientInformationFull):
        self._clients[client_info.client_id] = client_info

    # -- authorization (RFC 6749 + PKCE) ---------------------------------
    async def authorize(self, client: OAuthClientInformationFull,
                        params: AuthorizationParams) -> str:
        """Stash the request and send the browser to the login page."""
        state = secrets.token_urlsafe(32)
        self._pending[state] = (
            params, client.client_id, time.time() + LOGIN_STATE_TTL_SECONDS)
        return f"{self.issuer_url}/oauth/login?state={state}"

    def complete_login(self, state: str, username: str,
                       password: str) -> str | None:
        """Finish sign-in: verify the owner credentials and, on
        success, return the client redirect URL carrying a fresh
        authorization code. Returns None for a bad state or bad
        credentials (the caller re-renders the form with one generic
        error, so the two cases are indistinguishable to the browser).
        """
        entry = self._pending.get(state)
        if entry is None:
            return None
        params, client_id, expiry = entry
        if expiry < time.time():
            self._pending.pop(state, None)
            return None
        # Compare both fields either way, so a wrong username and a
        # wrong password take the same path.
        user_ok = hmac.compare_digest(username, self._owner_username)
        pass_ok = hmac.compare_digest(password, self._owner_password)
        if not (user_ok and pass_ok):
            return None
        self._pending.pop(state, None)
        code = AuthorizationCode(
            code=secrets.token_urlsafe(32),
            scopes=params.scopes or ["gate"],
            expires_at=time.time() + AUTH_CODE_TTL_SECONDS,
            client_id=client_id,
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=(
                params.redirect_uri_provided_explicitly),
            resource=params.resource or self.resource_url,
            subject=self._owner_username,
        )
        self._codes[code.code] = code
        return construct_redirect_uri(
            str(params.redirect_uri), code=code.code, state=params.state)

    async def load_authorization_code(
            self, client: OAuthClientInformationFull,
            authorization_code: str):
        return self._codes.get(authorization_code)

    # -- token issuance ----------------------------------------------------
    def _issue_tokens(self, client_id: str, scopes: list[str],
                      subject: str | None, resource: str | None,
                      ) -> OAuthToken:
        access = AccessToken(
            token=secrets.token_urlsafe(32),
            client_id=client_id,
            scopes=scopes,
            expires_at=int(time.time()) + ACCESS_TOKEN_TTL_SECONDS,
            resource=resource or self.resource_url,
            subject=subject,
        )
        refresh = RefreshToken(
            token=secrets.token_urlsafe(32),
            client_id=client_id,
            scopes=scopes,
            expires_at=int(time.time()) + REFRESH_TOKEN_TTL_SECONDS,
            resource=access.resource,
            subject=subject,
        )
        self._access[access.token] = access
        self._refresh[refresh.token] = refresh
        self._grant_pair[access.token] = refresh.token
        self._grant_pair[refresh.token] = access.token
        return OAuthToken(
            access_token=access.token,
            token_type="Bearer",
            expires_in=ACCESS_TOKEN_TTL_SECONDS,
            scope=" ".join(scopes),
            refresh_token=refresh.token,
        )

    async def exchange_authorization_code(
            self, client: OAuthClientInformationFull,
            authorization_code: AuthorizationCode) -> OAuthToken:
        # Codes are single-use: burn the code before issuing.
        stored = self._codes.pop(authorization_code.code, None)
        if stored is None:
            raise TokenError("invalid_grant",
                             "authorization code does not exist")
        return self._issue_tokens(
            client.client_id, authorization_code.scopes,
            authorization_code.subject, authorization_code.resource)

    async def load_refresh_token(self, client: OAuthClientInformationFull,
                                 refresh_token: str):
        return self._refresh.get(refresh_token)

    async def exchange_refresh_token(
            self, client: OAuthClientInformationFull,
            refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        # Rotate: the old refresh token dies; a fresh pair is issued.
        # The old access token is left to expire on its own (<= 1h).
        self._refresh.pop(refresh_token.token, None)
        self._grant_pair.pop(refresh_token.token, None)
        return self._issue_tokens(
            client.client_id, scopes or refresh_token.scopes,
            refresh_token.subject, refresh_token.resource)

    async def load_access_token(self, token: str):
        access = self._access.get(token)
        if access is None:
            return None
        if access.expires_at is not None and access.expires_at < time.time():
            self._access.pop(token, None)
            return None
        return access

    async def revoke_token(self, token) -> None:
        pair = self._grant_pair.pop(token.token, None)
        self._access.pop(token.token, None)
        self._refresh.pop(token.token, None)
        if pair is not None:
            self._grant_pair.pop(pair, None)
            self._access.pop(pair, None)
            self._refresh.pop(pair, None)
