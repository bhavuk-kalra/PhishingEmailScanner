"""Getting into Gmail: OAuth (personal accounts), service account (Workspace) or
app password. Google libraries are imported only when needed, so scanning
.eml files works without them."""

from __future__ import annotations

import logging
import os
import sys

from .config import Settings

log = logging.getLogger(__name__)

# IMAP access needs the full mail scope. There is no read-only IMAP scope.
SCOPES = ["https://mail.google.com/"]


class AuthError(Exception):
    pass


def xoauth2_string(user: str, access_token: str) -> bytes:
    """The SASL XOAUTH2 initial response Gmail expects. imaplib base64-encodes it."""
    return f"user={user}\x01auth=Bearer {access_token}\x01\x01".encode()


def access_token(settings: Settings, interactive: bool | None = None) -> str:
    if settings.auth_method == "service_account":
        return _service_account_token(settings)
    if settings.auth_method == "oauth":
        if interactive is None:
            interactive = sys.stdin.isatty()
        return _oauth_token(settings, interactive)
    raise AuthError(f"{settings.auth_method} does not use access tokens")


def _service_account_token(settings: Settings) -> str:
    try:
        from google.auth.transport.requests import Request
        from google.oauth2 import service_account
    except ImportError as exc:
        raise AuthError("Install the Google libraries: pip install -r requirements.txt") from exc

    if not os.path.exists(settings.service_account_file):
        raise AuthError(f"Service account file not found: {settings.service_account_file}")
    credentials = service_account.Credentials.from_service_account_file(
        settings.service_account_file, scopes=SCOPES
    ).with_subject(settings.email_address)
    try:
        credentials.refresh(Request())  # a fresh token every connection, never None
    except Exception as exc:
        raise AuthError(
            "Google refused the service account. Check that domain-wide delegation "
            f"is set up for scope {SCOPES[0]} ({exc})"
        ) from exc
    return credentials.token


def _oauth_token(settings: Settings, interactive: bool) -> str:
    try:
        from google.auth.exceptions import RefreshError
        from google.auth.transport.requests import Request
        from google.oauth2.credentials import Credentials
    except ImportError as exc:
        raise AuthError("Install the Google libraries: pip install -r requirements.txt") from exc

    credentials = None
    if os.path.exists(settings.oauth_token_file):
        credentials = Credentials.from_authorized_user_file(settings.oauth_token_file, SCOPES)

    if credentials and credentials.valid:
        return credentials.token

    if credentials and credentials.expired and credentials.refresh_token:
        try:
            credentials.refresh(Request())
            _save_token(settings.oauth_token_file, credentials.to_json())
            return credentials.token
        except RefreshError as exc:
            log.warning("Saved Google login no longer works (%s). Logging in again.", exc)

    if not interactive:
        raise AuthError(
            "No valid Google login saved. Run `python -m phishing_scanner login` once "
            "on a computer with a web browser, then copy the token file here."
        )
    return login(settings)


def login(settings: Settings) -> str:
    """Open the Google consent screen in a browser and save the token for next time."""
    try:
        from google_auth_oauthlib.flow import InstalledAppFlow
    except ImportError as exc:
        raise AuthError("Install the Google libraries: pip install -r requirements.txt") from exc

    if not os.path.exists(settings.oauth_client_file):
        raise AuthError(
            f"OAuth client file not found: {settings.oauth_client_file}. Download it from "
            "Google Cloud Console (OAuth client ID, type Desktop app)."
        )
    flow = InstalledAppFlow.from_client_secrets_file(settings.oauth_client_file, SCOPES)
    credentials = flow.run_local_server(port=0)
    _save_token(settings.oauth_token_file, credentials.to_json())
    log.info("Google login saved to %s", settings.oauth_token_file)
    return credentials.token


def _save_token(path: str, content: str) -> None:
    """Write the token so only the current user can read it."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(content)
