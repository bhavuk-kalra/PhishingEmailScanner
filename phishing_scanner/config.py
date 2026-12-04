"""Settings, read from environment variables (or a .env file)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Mapping

AUTH_METHODS = ("oauth", "service_account", "app_password")

# Brands that phishing emails pretend to be most often. Used for lookalike and
# impersonation checks. Add your own company and bank with PROTECTED_DOMAINS.
DEFAULT_PROTECTED_DOMAINS = (
    "paypal.com",
    "apple.com",
    "microsoft.com",
    "amazon.com",
    "netflix.com",
    "docusign.com",
    "docusign.net",
    "dhl.com",
    "fedex.com",
    "ups.com",
    "usps.com",
    "linkedin.com",
    "dropbox.com",
    "adobe.com",
    "chase.com",
    "wellsfargo.com",
    "bankofamerica.com",
    "coinbase.com",
)


def _str(env: Mapping[str, str], name: str, default: str = "") -> str:
    return env.get(name, default).strip()


def _int(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        raise ValueError(f"{name} must be a whole number, got {raw!r}") from None


def _bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"{name} must be true or false, got {raw!r}")


def _list(env: Mapping[str, str], name: str) -> tuple[str, ...]:
    raw = env.get(name, "")
    return tuple(item.strip() for item in raw.split(",") if item.strip())


@dataclass(frozen=True)
class Settings:
    # Mailbox
    auth_method: str = "oauth"
    email_address: str = ""
    imap_server: str = "imap.gmail.com"
    imap_port: int = 993
    mailbox: str = "INBOX"
    spam_folder: str = ""  # empty means "find it automatically"
    app_password: str = field(default="", repr=False)
    service_account_file: str = ""
    oauth_client_file: str = "credentials.json"
    oauth_token_file: str = "token.json"

    # VirusTotal
    virustotal_api_key: str = field(default="", repr=False)
    vt_requests_per_minute: int = 4
    vt_submit_unknown_urls: bool = False
    vt_malicious_threshold: int = 2
    max_lookups_per_email: int = 4

    # Detection
    quarantine_score: int = 70
    suspicious_score: int = 40
    suspicious_label: str = "Phishing-Suspect"
    protected_domains: tuple[str, ...] = DEFAULT_PROTECTED_DOMAINS
    trusted_domains: tuple[str, ...] = ()
    protected_names: tuple[str, ...] = ()
    authserv_id: str = "mx.google.com"

    # Running
    poll_interval: int = 60
    initial_lookback_days: int = 1
    max_message_mb: int = 25
    state_file: str = "scanner_state.json"
    verdict_log: str = "verdicts.jsonl"
    dry_run: bool = False

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if env is None else env
        extra_protected = tuple(d.lower() for d in _list(env, "PROTECTED_DOMAINS"))
        return cls(
            auth_method=_str(env, "AUTH_METHOD", "oauth").lower(),
            email_address=_str(env, "GMAIL_ADDRESS"),
            imap_server=_str(env, "IMAP_SERVER", "imap.gmail.com"),
            imap_port=_int(env, "IMAP_PORT", 993),
            mailbox=_str(env, "IMAP_MAILBOX", "INBOX"),
            spam_folder=_str(env, "SPAM_FOLDER"),
            # Google shows app passwords in groups of four: "abcd efgh ijkl mnop".
            app_password=_str(env, "GMAIL_APP_PASSWORD").replace(" ", ""),
            service_account_file=_str(env, "GOOGLE_SERVICE_ACCOUNT_FILE"),
            oauth_client_file=_str(env, "GOOGLE_OAUTH_CLIENT_FILE", "credentials.json"),
            oauth_token_file=_str(env, "GOOGLE_OAUTH_TOKEN_FILE", "token.json"),
            virustotal_api_key=_str(env, "VIRUSTOTAL_API_KEY"),
            vt_requests_per_minute=_int(env, "VT_REQUESTS_PER_MINUTE", 4),
            vt_submit_unknown_urls=_bool(env, "VT_SUBMIT_UNKNOWN_URLS", False),
            vt_malicious_threshold=_int(env, "VT_MALICIOUS_THRESHOLD", 2),
            max_lookups_per_email=_int(env, "MAX_LOOKUPS_PER_EMAIL", 4),
            quarantine_score=_int(env, "QUARANTINE_SCORE", 70),
            suspicious_score=_int(env, "SUSPICIOUS_SCORE", 40),
            suspicious_label=_str(env, "SUSPICIOUS_LABEL", "Phishing-Suspect"),
            protected_domains=tuple(dict.fromkeys(DEFAULT_PROTECTED_DOMAINS + extra_protected)),
            trusted_domains=tuple(d.lower() for d in _list(env, "TRUSTED_DOMAINS")),
            protected_names=_list(env, "PROTECTED_NAMES"),
            authserv_id=_str(env, "AUTHSERV_ID", "mx.google.com").lower(),
            poll_interval=_int(env, "POLL_INTERVAL_SECONDS", 60),
            initial_lookback_days=_int(env, "INITIAL_LOOKBACK_DAYS", 1),
            max_message_mb=_int(env, "MAX_MESSAGE_MB", 25),
            state_file=_str(env, "STATE_FILE", "scanner_state.json"),
            verdict_log=_str(env, "VERDICT_LOG", "verdicts.jsonl"),
            dry_run=_bool(env, "DRY_RUN", False),
        )

    def problems(self, need_mailbox: bool) -> list[str]:
        """Return a list of human-readable config problems (empty means OK)."""
        issues: list[str] = []
        if not 0 < self.suspicious_score <= self.quarantine_score <= 100:
            issues.append("Scores must satisfy 0 < SUSPICIOUS_SCORE <= QUARANTINE_SCORE <= 100.")
        if self.vt_requests_per_minute < 1:
            issues.append("VT_REQUESTS_PER_MINUTE must be at least 1.")
        if self.poll_interval < 10:
            issues.append("POLL_INTERVAL_SECONDS must be at least 10.")
        if not need_mailbox:
            return issues
        if self.auth_method not in AUTH_METHODS:
            issues.append(f"AUTH_METHOD must be one of {', '.join(AUTH_METHODS)}.")
        if not self.email_address:
            issues.append("GMAIL_ADDRESS is not set.")
        if self.auth_method == "app_password" and not self.app_password:
            issues.append("AUTH_METHOD=app_password needs GMAIL_APP_PASSWORD.")
        if self.auth_method == "service_account" and not self.service_account_file:
            issues.append("AUTH_METHOD=service_account needs GOOGLE_SERVICE_ACCOUNT_FILE.")
        return issues
