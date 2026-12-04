from phishing_scanner import domains
from phishing_scanner.config import DEFAULT_PROTECTED_DOMAINS as P


def test_registrable_domain():
    assert domains.registrable_domain("mail.login.example.com") == "example.com"
    assert domains.registrable_domain("shop.example.co.uk") == "example.co.uk"
    assert domains.registrable_domain("198.51.100.7") == "198.51.100.7"


def test_lookalikes_are_caught():
    assert domains.lookalike_of("paypa1.com", P) == "paypal.com"          # digit swap
    assert domains.lookalike_of("rnicrosoft.com", P) == "microsoft.com"   # rn looks like m
    assert domains.lookalike_of("amazom.com", P) == "amazon.com"          # one letter off
    assert domains.lookalike_of("paypal-secure-login.com", P) == "paypal.com"
    assert domains.lookalike_of("paypal.com.account-check.net", P) == "paypal.com"
    # "pаypal.com" with a Cyrillic а, as it arrives in punycode
    cyrillic = "pаypal.com".encode("idna").decode()
    assert cyrillic.startswith("xn--")
    assert domains.lookalike_of(cyrillic, P) == "paypal.com"


def test_real_domains_and_unrelated_ones_are_left_alone():
    assert domains.lookalike_of("paypal.com", P) is None
    assert domains.lookalike_of("www.paypal.com", P) is None
    assert domains.lookalike_of("paypal.de", P) is None     # same brand, other country
    assert domains.lookalike_of("apply.com", P) is None     # short names need an exact trick
    assert domains.lookalike_of("groups.example.com", P) is None
    assert domains.lookalike_of("paypal-community.com", P, trusted=("paypal-community.com",)) is None


def test_levenshtein():
    assert domains.levenshtein("kitten", "sitting") == 3
    assert domains.levenshtein("same", "same") == 0
