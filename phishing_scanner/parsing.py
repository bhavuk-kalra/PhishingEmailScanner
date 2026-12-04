"""Turn raw email bytes into the pieces the checks need."""

from __future__ import annotations

import email
import email.policy
import hashlib
import re
from dataclasses import dataclass, field
from email.message import Message
from email.utils import parseaddr
from html.parser import HTMLParser

URL_RE = re.compile(r"""https?://[^\s<>"'`]+""", re.IGNORECASE)
_TRAILING_PUNCTUATION = ".,;:!?'\"]}>"


@dataclass(frozen=True)
class Link:
    url: str
    text: str = ""  # what the reader sees, for HTML links


@dataclass(frozen=True)
class Attachment:
    filename: str
    content_type: str
    data: bytes = field(repr=False)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


@dataclass
class ParsedEmail:
    message_id: str = ""
    subject: str = ""
    from_name: str = ""
    from_address: str = ""
    reply_to_address: str = ""
    auth_results: list[str] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)

    @property
    def from_domain(self) -> str:
        return self.from_address.rpartition("@")[2].lower()

    @property
    def reply_to_domain(self) -> str:
        return self.reply_to_address.rpartition("@")[2].lower()

    def unique_urls(self) -> list[str]:
        return list(dict.fromkeys(link.url for link in self.links))


def clean_url(url: str) -> str:
    """Trim punctuation that a sentence wrapped around a URL."""
    url = url.strip()
    while url and url[-1] in _TRAILING_PUNCTUATION:
        url = url[:-1]
    # Keep ")" only when the URL itself opened one, like a Wikipedia link.
    while url.endswith(")") and url.count(")") > url.count("("):
        url = url[:-1]
    return url


def urls_in_text(text: str) -> list[str]:
    return [u for u in (clean_url(m.group(0)) for m in URL_RE.finditer(text)) if u]


class _HTMLLinkParser(HTMLParser):
    """Collects <a href> targets with their visible text, plus URLs typed as text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self._href: str | None = None
        self._anchor_text: list[str] = []
        self._skip_depth = 0  # inside <script> or <style>

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("script", "style"):
            self._skip_depth += 1
            return
        if tag in ("a", "area"):
            href = dict(attrs).get("href") or ""
            if href.strip().lower().startswith(("http://", "https://")):
                if tag == "area":
                    self.links.append(Link(href.strip()))
                else:
                    self._href = href.strip()
                    self._anchor_text = []

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style") and self._skip_depth:
            self._skip_depth -= 1
        elif tag == "a" and self._href is not None:
            text = " ".join("".join(self._anchor_text).split())
            self.links.append(Link(self._href, text))
            self._href = None

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        if self._href is not None:
            self._anchor_text.append(data)
        else:
            self.links.extend(Link(u) for u in urls_in_text(data))

    def close(self) -> None:
        super().close()
        if self._href is not None:  # unclosed <a> at the end of the body
            self.handle_endtag("a")


def links_in_html(html: str) -> list[Link]:
    parser = _HTMLLinkParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # broken HTML should never stop a scan
        return parser.links + [Link(u) for u in urls_in_text(html)]
    return parser.links


def _decode_text_part(part: Message) -> str:
    payload = part.get_payload(decode=True)
    if not isinstance(payload, bytes):
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:  # unknown or made-up charset name
        return payload.decode("utf-8", errors="replace")


def _header(msg: Message, name: str) -> str:
    try:
        value = msg.get(name)
    except Exception:  # malformed header the parser can't handle
        return ""
    return " ".join(str(value).split()) if value is not None else ""


def parse_email(raw: bytes) -> ParsedEmail:
    msg = email.message_from_bytes(raw, policy=email.policy.default)

    from_name, from_address = parseaddr(_header(msg, "From"))
    _, reply_to = parseaddr(_header(msg, "Reply-To"))
    try:
        auth_results = [str(h) for h in (msg.get_all("Authentication-Results") or [])]
    except Exception:
        auth_results = []

    parsed = ParsedEmail(
        message_id=_header(msg, "Message-ID"),
        subject=_header(msg, "Subject"),
        from_name=from_name.strip(),
        from_address=from_address.strip().lower(),
        reply_to_address=reply_to.strip().lower(),
        auth_results=auth_results,
    )

    seen_links: set[Link] = set()
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        is_attachment = bool(filename) or part.get_content_disposition() == "attachment"
        content_type = part.get_content_type()

        if is_attachment:
            data = part.get_payload(decode=True)
            parsed.attachments.append(
                Attachment(filename or "(no name)", content_type,
                           data if isinstance(data, bytes) else b"")
            )
            continue

        if content_type == "text/plain":
            found = [Link(u) for u in urls_in_text(_decode_text_part(part))]
        elif content_type == "text/html":
            found = links_in_html(_decode_text_part(part))
        else:
            continue
        for link in found:
            link = Link(clean_url(link.url), link.text)
            if link.url and link not in seen_links:
                seen_links.add(link)
                parsed.links.append(link)

    return parsed
