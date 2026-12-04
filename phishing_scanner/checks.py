"""The detection checks. Each returns a list of Findings with points and a reason.

Points are added up per email (only the highest finding of each kind counts) to
give a 0 to 100 risk score. The numbers are judgement calls, not science: they
are set so that one weak signal never quarantines an email on its own, while
a known-bad link or file always does.
"""

from __future__ import annotations

import io
import re
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from . import domains
from .config import Settings
from .parsing import Attachment, ParsedEmail


@dataclass(frozen=True)
class Finding:
    code: str
    points: int
    detail: str
    indicator: str = ""  # the URL, host or file this is about


# ---------------------------------------------------------------------------
# 1. Sender checks: SPF / DKIM / DMARC, reply-to tricks and impersonation
# ---------------------------------------------------------------------------

_COMMENT_RE = re.compile(r"\([^()]*\)")
_RESULT_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
_DOMAIN_IN_TEXT_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b",
                                re.IGNORECASE)


def parse_auth_results(headers: list[str], authserv_id: str) -> dict[str, str] | None:
    """Read SPF, DKIM and DMARC results from the Authentication-Results header that
    YOUR mail server added.

    Anyone can put a fake "dmarc=pass" header in an email they send, so we only
    trust the top-most header whose first field is our own server's id (Gmail
    uses "mx.google.com"). Returns None if there isn't one.
    """
    for header in headers:
        server, _, rest = header.partition(";")
        if server.strip().lower() != authserv_id:
            continue
        text = rest
        while _COMMENT_RE.search(text):  # drop "(google.com: domain of ...)" notes
            text = _COMMENT_RE.sub("", text)
        results: dict[str, str] = {}
        for method, result in _RESULT_RE.findall(text):
            method, result = method.lower(), result.lower()
            # Several DKIM signatures are common. One good one is enough.
            if method == "dkim" and results.get("dkim") == "pass":
                continue
            results[method] = result
        return results
    return None


def check_sender(mail: ParsedEmail, settings: Settings) -> list[Finding]:
    findings: list[Finding] = []
    from_domain = mail.from_domain

    auth = parse_auth_results(mail.auth_results, settings.authserv_id)
    if auth is not None:
        dmarc, spf, dkim = auth.get("dmarc", "none"), auth.get("spf", "none"), auth.get("dkim", "none")
        if dmarc == "fail":
            findings.append(Finding("dmarc_fail", 45,
                                    f"DMARC failed: {from_domain or 'the sender domain'} did not "
                                    "authorise whoever sent this", from_domain))
        if spf == "fail":
            findings.append(Finding("spf_fail", 20, "SPF failed: the sending server is not "
                                    "allowed to send for this domain", from_domain))
        elif spf == "softfail":
            findings.append(Finding("spf_softfail", 10, "SPF soft-failed: the sending server is "
                                    "probably not allowed to send for this domain", from_domain))
        if dkim in ("fail", "permerror"):
            findings.append(Finding("dkim_fail", 15, "DKIM signature is broken, so the email "
                                    "may have been changed or forged", from_domain))
        if spf in ("none", "neutral") and dkim == "none" and dmarc == "none":
            findings.append(Finding("no_authentication", 10,
                                    "No SPF, DKIM or DMARC at all for this sender", from_domain))

    if mail.reply_to_address and from_domain and \
            not domains.same_organisation(mail.reply_to_domain, from_domain):
        freemail = mail.reply_to_domain in domains.FREEMAIL_DOMAINS and \
            from_domain not in domains.FREEMAIL_DOMAINS
        findings.append(Finding(
            "reply_to_mismatch", 30 if freemail else 20,
            f"Replies go to {mail.reply_to_address}, not to the sender's domain {from_domain}"
            + (" (a free webmail account)" if freemail else ""),
            mail.reply_to_address))

    name = mail.from_name
    if name and from_domain:
        for shown in _DOMAIN_IN_TEXT_RE.findall(name):
            shown = shown.lower()
            # "J.Smith" is a name, "paypal.com" is a domain: check the ending.
            if shown.rpartition(".")[2] not in domains.COMMON_TLDS:
                continue
            if not domains.same_organisation(shown, from_domain):
                findings.append(Finding(
                    "display_name_spoof", 30,
                    f'Sender name shows "{shown}" but the email really came from {from_domain}',
                    from_domain))
                break

        if not domains.domain_matches(from_domain, settings.protected_domains) and \
                not domains.domain_matches(from_domain, settings.trusted_domains):
            for real in settings.protected_domains:
                brand = real.split(".")[0]
                if len(brand) >= 4 and re.search(rf"\b{re.escape(brand)}\b", name, re.IGNORECASE):
                    findings.append(Finding(
                        "brand_in_display_name", 25,
                        f'Sender name says "{name}" but the address is at {from_domain}, '
                        f"not {real}", from_domain))
                    break

        own_domains = settings.trusted_domains + (
            (settings.email_address.rpartition("@")[2].lower(),) if settings.email_address else ())
        if not domains.domain_matches(from_domain, own_domains):
            for vip in settings.protected_names:
                if vip.lower() in name.lower():
                    findings.append(Finding(
                        "vip_impersonation", 35,
                        f'Uses the name "{vip}" but comes from outside address '
                        f"{mail.from_address}", from_domain))
                    break

    lookalike = domains.lookalike_of(from_domain, settings.protected_domains,
                                     settings.trusted_domains)
    if lookalike:
        findings.append(Finding("lookalike_sender_domain", 40,
                                f"Sender domain {domains.decode_idna(from_domain)} imitates "
                                f"{lookalike}", from_domain))
    return findings


# ---------------------------------------------------------------------------
# 2. Deceptive links
# ---------------------------------------------------------------------------

def _domain_shown_in_text(text: str) -> str:
    """If the visible link text looks like a URL or domain, return its host."""
    text = text.strip().lower()
    if not text or " " in text:
        return ""
    if not text.startswith(("http://", "https://")):
        text = "http://" + text
    host = domains.host_of(text)
    return host if "." in host and _DOMAIN_IN_TEXT_RE.fullmatch(host) else ""


def check_links(mail: ParsedEmail, settings: Settings) -> list[Finding]:
    findings: list[Finding] = []
    for link in mail.links:
        host = domains.host_of(link.url)
        if not host:
            continue

        try:
            has_userinfo = urlsplit(link.url).username is not None
        except ValueError:
            has_userinfo = False
        if has_userinfo:
            findings.append(Finding("url_userinfo_trick", 25,
                                    f"Link hides its real destination ({host}) behind an @ sign",
                                    link.url))

        if domains.is_ip(host):
            findings.append(Finding("ip_address_link", 20,
                                    f"Link points to a bare IP address ({host})", link.url))
        else:
            if domains.is_punycode(host):
                findings.append(Finding("punycode_link", 15,
                                        "Link uses an encoded international domain that "
                                        f"displays as {domains.decode_idna(host)}", link.url))

            if domains.registrable_domain(host) in domains.URL_SHORTENERS:
                findings.append(Finding("url_shortener", 10,
                                        f"Link uses a URL shortener ({host}) that hides the "
                                        "destination", link.url))

            lookalike = domains.lookalike_of(host, settings.protected_domains,
                                             settings.trusted_domains)
            if lookalike:
                findings.append(Finding("lookalike_link_domain", 35,
                                        f"Link goes to {domains.decode_idna(host)}, which "
                                        f"imitates {lookalike}", link.url))

        shown = _domain_shown_in_text(link.text)
        if shown and not domains.same_organisation(shown, host) and \
                domains.registrable_domain(host) not in domains.LINK_TRACKERS and \
                not domains.domain_matches(host, domains.LINK_TRACKERS):
            findings.append(Finding("link_text_mismatch", 30,
                                    f'Link text says "{shown}" but it actually goes to {host}',
                                    link.url))
    return findings


# ---------------------------------------------------------------------------
# 3. Attachments
# ---------------------------------------------------------------------------

DANGEROUS_EXTENSIONS = frozenset({
    ".exe", ".scr", ".com", ".pif", ".cpl", ".msi", ".msp", ".bat", ".cmd", ".ps1",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".jar", ".reg",
    ".iso", ".img", ".vhd", ".vhdx", ".appx", ".msix", ".chm", ".xll",
})
MACRO_EXTENSIONS = frozenset({".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm", ".ppam"})
HTML_EXTENSIONS = frozenset({".htm", ".html", ".shtml", ".xhtml", ".svg", ".mht", ".mhtml"})
DECOY_EXTENSIONS = frozenset({".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg",
                              ".jpeg", ".png", ".csv", ".rtf", ".zip"})
EXECUTABLE_LIKE = DANGEROUS_EXTENSIONS | {".dll", ".sys", ".bin"}
RTLO = "\u202e"


def _encrypted_zip(data: bytes) -> bool:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return any(info.flag_bits & 0x1 for info in archive.infolist())
    except (zipfile.BadZipFile, ValueError, OSError):
        return False


def check_attachment(attachment: Attachment) -> list[Finding]:
    findings: list[Finding] = []
    name = attachment.filename
    suffixes = [s.lower() for s in PurePosixPath(name.replace("\\", "/")).suffixes]
    ext = suffixes[-1] if suffixes else ""

    if RTLO in name:
        findings.append(Finding("rtlo_filename", 40,
                                f'File name "{name}" uses a hidden character that reverses text '
                                "so the real extension is disguised", name))
    if ext in DANGEROUS_EXTENSIONS:
        findings.append(Finding("dangerous_attachment", 50,
                                f'"{name}" is a {ext} file, which can run code when opened', name))
        if len(suffixes) >= 2 and suffixes[-2] in DECOY_EXTENSIONS:
            findings.append(Finding("double_extension", 20,
                                    f'"{name}" pretends to be a {suffixes[-2]} file', name))
    elif ext in MACRO_EXTENSIONS:
        findings.append(Finding("macro_attachment", 30,
                                f'"{name}" is an Office file that can contain macros', name))
    elif ext in HTML_EXTENSIONS:
        findings.append(Finding("html_attachment", 30,
                                f'"{name}" is a web page attachment, a common way to deliver '
                                "fake login pages", name))

    if attachment.data.startswith(b"MZ") and ext not in EXECUTABLE_LIKE:
        findings.append(Finding("disguised_executable", 45,
                                f'"{name}" is really a Windows program, whatever its name says',
                                name))
    if ext == ".zip" and _encrypted_zip(attachment.data):
        findings.append(Finding("encrypted_archive", 30,
                                f'"{name}" is password protected, which stops scanners from '
                                "looking inside", name))
    return findings


def check_attachments(mail: ParsedEmail, settings: Settings) -> list[Finding]:
    findings: list[Finding] = []
    for attachment in mail.attachments:
        findings.extend(check_attachment(attachment))
    return findings
