"""OAuth 2.1 authorization server for the Reliable Gate MCP server.

Server layer only (the ``reliable_gate/`` core is untouched). The
server is its own authorization server, using the official MCP
Python SDK's provider protocol, so the SDK serves the standard
endpoints:

- ``/.well-known/oauth-authorization-server`` (RFC 8414 metadata)
- ``/.well-known/oauth-protected-resource/mcp`` (RFC 9728 metadata)
- ``/register``: Dynamic Client Registration (RFC 7591)
- ``/authorize``: authorization code flow with PKCE S256 (RFC 7636)
- ``/token``: code exchange + refresh-token exchange
- ``/revoke``: token revocation (RFC 7009)

The SDK's handlers validate the PKCE verifier, the redirect URI,
and code expiry. This provider mints tokens whose ``subject`` is the
signed-in user.

v0.5 (multi-user, ADR-0006): sign-in checks real accounts in the
``AccountStore`` (``mcp/accounts.py``) instead of one environment
pair, and registered clients plus access/refresh tokens persist in
that store (tokens by SHA-256 hash only), so a restart or deploy no
longer drops a client's registration or signs everyone out.
Authorization codes and in-flight sign-in state remain in memory
(ten-minute lifetimes).

Every token carries ``resource`` bound to this server's MCP URL
(the client's RFC 8707 indicator when it sends one, the configured
resource URL otherwise), so tokens issued for a different resource
are refused by the SDK's bearer middleware.
"""
from __future__ import annotations

import secrets
import time

from mcp.server.auth.provider import (
    AccessToken, AuthorizationCode, AuthorizationParams,
    RefreshToken, RegistrationError, TokenError, construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from accounts import AccountStore

ACCESS_TOKEN_TTL_SECONDS = 3600          # 1 hour
REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 3600  # 30 days
AUTH_CODE_TTL_SECONDS = 600              # 10 minutes
LOGIN_STATE_TTL_SECONDS = 600            # 10 minutes to finish sign-in
MAX_REGISTERED_CLIENTS = 10_000          # bounds an open /register


class GateOAuthProvider:
    """OAuth provider implementing the MCP SDK protocol, backed by
    the persistent AccountStore."""

    def __init__(self, issuer_url: str, resource_url: str,
                 accounts: AccountStore):
        self.issuer_url = issuer_url.rstrip("/")
        self.resource_url = resource_url
        self.accounts = accounts
        # login state -> (AuthorizationParams, client_id, expiry)
        self._pending: dict[str, tuple[AuthorizationParams, str, float]] = {}
        self._codes: dict[str, AuthorizationCode] = {}

    # -- client registration (RFC 7591) ----------------------------------
    async def get_client(self, client_id: str):
        info = self.accounts.load_client(client_id)
        if info is None:
            return None
        return OAuthClientInformationFull.model_validate_json(info)

    async def register_client(self, client_info: OAuthClientInformationFull):
        if self.accounts.count_clients() >= MAX_REGISTERED_CLIENTS:
            raise RegistrationError(
                error="invalid_client_metadata",
                error_description="Client registration is temporarily "
                                  "unavailable on this server.")
        self.accounts.save_client(client_info.client_id,
                                  client_info.model_dump_json())

    # -- authorization (RFC 6749 + PKCE) ---------------------------------
    async def authorize(self, client: OAuthClientInformationFull,
                        params: AuthorizationParams) -> str:
        """Stash the request and send the browser to the login page."""
        self._purge_pending()
        state = secrets.token_urlsafe(32)
        self._pending[state] = (
            params, client.client_id, time.time() + LOGIN_STATE_TTL_SECONDS)
        return f"{self.issuer_url}/oauth/login?state={state}"

    def _purge_pending(self) -> None:
        now = time.time()
        for key in [k for k, v in self._pending.items() if v[2] < now]:
            self._pending.pop(key, None)
        for key in [k for k, c in self._codes.items() if c.expires_at < now]:
            self._codes.pop(key, None)

    def pending_state_valid(self, state: str) -> bool:
        """True when ``state`` names a live, unexpired authorization
        request. Sign-in and sign-up forms are only usable inside one,
        which also binds them to a real client (CSRF guard)."""
        entry = self._pending.get(state)
        return entry is not None and entry[2] >= time.time()

    def complete_login(self, state: str, username: str,
                       password: str) -> str | None:
        """Finish sign-in: verify the account credentials and, on
        success, return the client redirect URL carrying a fresh
        authorization code. Returns None for a bad state or bad
        credentials (the caller re-renders the form with one generic
        error, so the two cases are indistinguishable to the browser).
        """
        if not self.pending_state_valid(state):
            return None
        subject = self.accounts.authenticate(username, password)
        if subject is None:
            return None
        return self.complete_for_subject(state, subject)

    def complete_for_subject(self, state: str, subject: str) -> str | None:
        """Mint the authorization code for an already-verified subject
        (after sign-in, or right after a successful sign-up)."""
        entry = self._pending.pop(state, None)
        if entry is None or entry[2] < time.time():
            return None
        params, client_id, _ = entry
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
            subject=subject,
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
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(32)
        now = int(time.time())
        self.accounts.save_grant(
            access=access, refresh=refresh, client_id=client_id,
            subject=subject, scopes=scopes,
            resource=resource or self.resource_url,
            access_expires=now + ACCESS_TOKEN_TTL_SECONDS,
            refresh_expires=now + REFRESH_TOKEN_TTL_SECONDS)
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=ACCESS_TOKEN_TTL_SECONDS,
            scope=" ".join(scopes),
            refresh_token=refresh,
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
        row = self.accounts.load_refresh(refresh_token)
        if row is None or row["client_id"] != client.client_id:
            return None
        if row["expires_at"] is not None and row["expires_at"] < time.time():
            self.accounts.delete_refresh(refresh_token)
            return None
        if row["subject"] and self.accounts.get_user(row["subject"]) is None:
            return None  # account deleted: its grants are dead
        return RefreshToken(
            token=refresh_token, client_id=row["client_id"],
            scopes=row["scopes"], expires_at=row["expires_at"],
            resource=row["resource"], subject=row["subject"])

    async def exchange_refresh_token(
            self, client: OAuthClientInformationFull,
            refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        # Rotate: the old refresh token dies; a fresh pair is issued.
        # The old access token is left to expire on its own (<= 1h).
        self.accounts.delete_refresh(refresh_token.token)
        return self._issue_tokens(
            client.client_id, scopes or refresh_token.scopes,
            refresh_token.subject, refresh_token.resource)

    async def load_access_token(self, token: str):
        row = self.accounts.load_access(token)
        if row is None:
            return None
        if row["expires_at"] is not None and row["expires_at"] < time.time():
            self.accounts.delete_access(token)
            return None
        if row["subject"] and self.accounts.get_user(row["subject"]) is None:
            return None  # account deleted
        return AccessToken(
            token=token, client_id=row["client_id"], scopes=row["scopes"],
            expires_at=row["expires_at"], resource=row["resource"],
            subject=row["subject"])

    async def revoke_token(self, token) -> None:
        self.accounts.revoke_grant(token.token)
