"""Small helpers for working with hostnames and spotting lookalike domains."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

# Two-part public suffixes we care about. This is not the full Public Suffix List,
# just the common ones, so "shop.example.co.uk" becomes "example.co.uk".
MULTI_PART_SUFFIXES = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
        "com.au", "net.au", "org.au",
        "co.in", "net.in", "org.in", "gov.in",
        "co.jp", "co.nz", "co.za", "co.kr",
        "com.br", "com.mx", "com.sg", "com.cn", "com.tr", "com.ar",
    }
)

FREEMAIL_DOMAINS = frozenset(
    {
        "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
        "yahoo.com", "ymail.com", "aol.com", "icloud.com", "me.com", "proton.me",
        "protonmail.com", "gmx.com", "mail.com", "zoho.com", "yandex.com",
    }
)

# Endings that make "something.xyz" in a sender name look like a real domain.
COMMON_TLDS = frozenset(
    {
        "com", "net", "org", "io", "co", "info", "biz", "us", "uk", "in", "de", "ca",
        "au", "fr", "app", "dev", "xyz", "top", "online", "site", "shop", "store",
        "me", "ru", "cn", "support", "help", "live", "link", "click", "email", "gov",
        "edu", "test",
    }
)

URL_SHORTENERS = frozenset(
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
        "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc",
    }
)

# Newsletter and marketing platforms rewrite every link through their own click
# tracker, so "text says example.com, link goes to tracker.net" is normal there.
LINK_TRACKERS = frozenset(
    {
        "list-manage.com", "mailchimp.com", "sendgrid.net", "mailgun.org",
        "hubspotlinks.com", "hs-sites.com", "mandrillapp.com", "rs6.net",
        "exacttarget.com", "mcsv.net", "createsend.com", "cmail19.com",
        "cmail20.com", "klclick.com", "klclick1.com", "sparkpostmail.com",
        "awstrack.me", "substack.com", "beehiiv.com", "convertkit-mail.com",
        "google.com", "safelinks.protection.outlook.com", "outlook.com",
    }
)

# Characters from other alphabets that look like Latin letters. Enough to catch
# the classic "pаypal" (Cyrillic а) trick, not a full confusables table.
_CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
        "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ɡ": "g",
        "α": "a", "ο": "o", "ν": "v", "ρ": "p", "τ": "t", "ι": "i", "κ": "k",
    }
)

# Digit and letter swaps used in typosquats.
_LOOKALIKE_SEQUENCES = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"),
                        ("3", "e"), ("4", "a"), ("5", "s"), ("7", "t"))


def host_of(url: str) -> str:
    """Lowercased hostname of a URL, or '' if it can't be parsed."""
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    return host.rstrip(".").lower()


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def registrable_domain(host: str) -> str:
    """'mail.login.example.co.uk' -> 'example.co.uk'. IPs come back unchanged."""
    host = host.lower().rstrip(".")
    if not host or is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def same_organisation(host_a: str, host_b: str) -> bool:
    return registrable_domain(host_a) == registrable_domain(host_b)


def domain_matches(host: str, domains: tuple[str, ...] | frozenset[str]) -> bool:
    """True if host is one of the domains or a subdomain of one."""
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


def decode_idna(host: str) -> str:
    """Turn 'xn--pypal-4ve.com' back into the Unicode it shows to the user."""
    if "xn--" not in host:
        return host
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except UnicodeError:
                pass
        labels.append(label)
    return ".".join(labels)


def is_punycode(host: str) -> bool:
    return any(label.startswith("xn--") for label in host.split("."))


def _fold(text: str) -> str:
    text = text.lower().translate(_CONFUSABLES)
    for fake, real in _LOOKALIKE_SEQUENCES:
        text = text.replace(fake, real)
    return text


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1,
                               previous[j - 1] + (char_a != char_b)))
        previous = current
    return previous[-1]


def lookalike_of(host: str, protected: tuple[str, ...],
                 trusted: tuple[str, ...] = ()) -> str | None:
    """Return the protected domain that `host` imitates, or None.

    Flags three patterns:
      * typosquats and swapped characters: paypa1.com, rnicrosoft.com, amazom.com
      * homoglyphs from other alphabets: pаypal.com written with a Cyrillic "а"
      * the brand used as a word inside someone else's domain:
        paypal-secure-login.com, paypal.com.account-check.net
    The real domains and their subdomains are never flagged.
    """
    host = decode_idna(host.lower().rstrip("."))
    if not host or is_ip(host):
        return None
    if domain_matches(host, protected) or domain_matches(host, trusted):
        return None

    reg = registrable_domain(host)
    name = reg.split(".")[0]
    folded = _fold(name)
    tokens = set(re.split(r"[.\-_]", host))

    for real in protected:
        brand = registrable_domain(real).split(".")[0]
        if name == brand:
            # Same name on another TLD (paypal.de) is usually the brand itself.
            continue
        if folded == brand:
            return real
        if len(brand) >= 6 and levenshtein(name, brand) == 1:
            return real
        if len(brand) >= 3 and brand in tokens:
            return real
    return None
