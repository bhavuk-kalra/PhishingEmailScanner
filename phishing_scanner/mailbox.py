"""IMAP access to the inbox. Everything works on UIDs, which stay the same when
other messages are moved, so acting on one email never hits the wrong one."""

from __future__ import annotations

import datetime as dt
import imaplib
import logging
import re
import ssl
from typing import Callable

from . import auth
from .config import Settings

log = logging.getLogger(__name__)

_LIST_RE = re.compile(r'\((?P<flags>[^)]*)\)\s+(?:"[^"]*"|NIL)\s+(?P<name>.+)$')
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


class MailboxError(Exception):
    pass


def quote(name: str) -> str:
    """IMAP quoted string. Needed for names like "[Gmail]/Spam" or with spaces."""
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def imap_date(day: dt.date) -> str:
    # IMAP wants English month names whatever the computer's language is.
    return f"{day.day:02d}-{_MONTHS[day.month - 1]}-{day.year}"


def parse_list_line(line: bytes | str) -> tuple[set[str], str] | None:
    text = line.decode("utf-8", "replace") if isinstance(line, bytes) else line
    match = _LIST_RE.match(text.strip())
    if not match:
        return None
    flags = {f.lower() for f in match.group("flags").split()}
    name = match.group("name").strip()
    if len(name) >= 2 and name[0] == name[-1] == '"':
        name = name[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return flags, name


class Mailbox:
    def __init__(self, settings: Settings,
                 connect: Callable[[], imaplib.IMAP4] | None = None) -> None:
        self.settings = settings
        self._connect = connect or self._default_connect
        self.conn: imaplib.IMAP4 | None = None
        self.uidvalidity: int | None = None
        self._spam_folder: str | None = None
        self._labels_created: set[str] = set()

    # -- connection --------------------------------------------------------

    def _default_connect(self) -> imaplib.IMAP4:
        s = self.settings
        # imaplib does not check the server's certificate unless given a context.
        conn = imaplib.IMAP4_SSL(s.imap_server, s.imap_port,
                                 ssl_context=ssl.create_default_context(), timeout=60)
        if s.auth_method == "app_password":
            conn.login(s.email_address, s.app_password)
        else:
            token = auth.access_token(s)
            sent = False

            def respond(_challenge: bytes) -> bytes:
                # First call: send the token. If Gmail answers with an error
                # challenge, SASL says to reply with an empty line.
                nonlocal sent
                if sent:
                    return b""
                sent = True
                return auth.xoauth2_string(s.email_address, token)

            conn.authenticate("XOAUTH2", respond)
        return conn

    def __enter__(self) -> "Mailbox":
        self.conn = self._connect()
        typ, _ = self.conn.select(quote(self.settings.mailbox))
        if typ != "OK":
            raise MailboxError(f"Could not open mailbox {self.settings.mailbox}")
        _, data = self.conn.response("UIDVALIDITY")
        try:
            self.uidvalidity = int(data[0]) if data and data[0] else None
        except (TypeError, ValueError):
            self.uidvalidity = None
        return self

    def __exit__(self, *exc_info) -> None:
        if self.conn is None:
            return
        try:
            self.conn.close()
            self.conn.logout()
        except (imaplib.IMAP4.error, OSError):
            pass
        self.conn = None

    @property
    def capabilities(self) -> set[str]:
        return {c.upper() for c in getattr(self.conn, "capabilities", ())}

    def _ok(self, result: tuple[str, list], what: str) -> list:
        typ, data = result
        if typ != "OK":
            raise MailboxError(f"{what} failed: {data!r}")
        return data

    # -- reading -----------------------------------------------------------

    def new_uids(self, last_uid: int | None, today: dt.date | None = None) -> list[int]:
        """UIDs we haven't scanned yet. First run: everything from the last few days."""
        if last_uid:
            data = self._ok(self.conn.uid("SEARCH", None, f"UID {last_uid + 1}:*"), "SEARCH")
        else:
            today = today or dt.date.today()
            since = today - dt.timedelta(days=self.settings.initial_lookback_days)
            data = self._ok(self.conn.uid("SEARCH", None, f"SINCE {imap_date(since)}"), "SEARCH")
        uids = sorted(int(u) for u in (data[0] or b"").split())
        # "UID 501:*" always returns the newest message, even if it is older than 501.
        return [u for u in uids if not last_uid or u > last_uid]

    def fetch(self, uid: int) -> bytes | None:
        """Raw email, or None if it's gone or bigger than MAX_MESSAGE_MB.

        BODY.PEEK means reading the email does NOT mark it as read.
        """
        data = self._ok(self.conn.uid("FETCH", str(uid), "(RFC822.SIZE)"), "FETCH size")
        size_match = re.search(rb"RFC822\.SIZE (\d+)", data[0] or b"") if data else None
        if not size_match:
            return None
        if int(size_match.group(1)) > self.settings.max_message_mb * 1024 * 1024:
            log.info("UID %s is larger than %s MB, skipped", uid, self.settings.max_message_mb)
            return None

        data = self._ok(self.conn.uid("FETCH", str(uid), "(BODY.PEEK[])"), "FETCH body")
        for item in data:
            if isinstance(item, tuple) and len(item) == 2 and b"BODY[]" in item[0]:
                return item[1]
        return None

    # -- acting ------------------------------------------------------------

    def spam_folder(self) -> str:
        if self.settings.spam_folder:
            return self.settings.spam_folder
        if self._spam_folder is None:
            found = None
            typ, lines = self.conn.list()
            if typ == "OK":
                for line in lines or []:
                    parsed = parse_list_line(line) if line else None
                    if parsed and "\\junk" in parsed[0]:
                        found = parsed[1]
                        break
            gmail = "X-GM-EXT-1" in self.capabilities
            self._spam_folder = found or ("[Gmail]/Spam" if gmail else "Junk")
        return self._spam_folder

    def quarantine(self, uid: int) -> None:
        """Move the email to Spam, using MOVE if the server has it."""
        target = quote(self.spam_folder())
        if "MOVE" in self.capabilities:
            self._ok(self.conn.uid("MOVE", str(uid), target), "MOVE to spam")
            return
        self._ok(self.conn.uid("COPY", str(uid), target), "COPY to spam")
        self._ok(self.conn.uid("STORE", str(uid), "+FLAGS", "(\\Deleted)"), "STORE \\Deleted")
        if "UIDPLUS" in self.capabilities:
            # Only expunge this message, not anything else the user deleted.
            self._ok(self.conn.uid("EXPUNGE", str(uid)), "UID EXPUNGE")
        else:
            self._ok(self.conn.expunge(), "EXPUNGE")

    def label(self, uid: int, label: str) -> None:
        """Tag the email so you can see it was suspicious, without moving it."""
        if label not in self._labels_created:
            self.conn.create(quote(label))  # answers NO if it exists, that's fine
            self._labels_created.add(label)
        if "X-GM-EXT-1" in self.capabilities:
            self._ok(self.conn.uid("STORE", str(uid), "+X-GM-LABELS", f"({quote(label)})"),
                     "add label")
        else:
            # Other servers have no labels, so put a copy in a folder of that name.
            self._ok(self.conn.uid("COPY", str(uid), quote(label)), "COPY to label folder")
