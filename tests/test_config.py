import pytest

from phishing_scanner.config import DEFAULT_PROTECTED_DOMAINS, Settings


def test_defaults_and_extras_from_env():
    s = Settings.from_env({"GMAIL_ADDRESS": "me@x.test", "PROTECTED_DOMAINS": "MyBank.test, ,",
                           "GMAIL_APP_PASSWORD": "abcd efgh ijkl mnop", "DRY_RUN": "yes"})
    assert s.protected_domains == DEFAULT_PROTECTED_DOMAINS + ("mybank.test",)
    assert s.app_password == "abcdefghijklmnop"
    assert s.dry_run is True
    assert s.quarantine_score == 70 and s.auth_method == "oauth"


def test_bad_values_are_explained():
    with pytest.raises(ValueError, match="POLL_INTERVAL_SECONDS"):
        Settings.from_env({"POLL_INTERVAL_SECONDS": "soon"})
    with pytest.raises(ValueError, match="DRY_RUN"):
        Settings.from_env({"DRY_RUN": "maybe"})


def test_problems():
    assert "GMAIL_ADDRESS is not set." in Settings().problems(need_mailbox=True)
    assert Settings(auth_method="app_password", email_address="a@b.test").problems(True) == \
        ["AUTH_METHOD=app_password needs GMAIL_APP_PASSWORD."]
    assert Settings(quarantine_score=30, suspicious_score=50).problems(False)
