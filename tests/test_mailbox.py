import datetime as dt

from helpers import settings

from phishing_scanner.auth import xoauth2_string
from phishing_scanner.mailbox import Mailbox, imap_date, parse_list_line, quote


class FakeIMAP:
    def __init__(self, capabilities=("IMAP4REV1", "MOVE", "UIDPLUS", "X-GM-EXT-1"),
                 messages=None, uidvalidity=b"42"):
        self.capabilities = capabilities
        self.messages = messages or {}
        self.uidvalidity = uidvalidity
        self.commands = []

    def select(self, mailbox):
        self.commands.append(("SELECT", mailbox))
        return "OK", [b"3"]

    def response(self, code):
        return code, [self.uidvalidity]

    def list(self):
        return "OK", [b'(\\HasNoChildren) "/" "INBOX"',
                      b'(\\HasNoChildren \\Junk) "/" "[Gmail]/Spam"']

    def create(self, name):
        self.commands.append(("CREATE", name))
        return "NO", [b"exists"]

    def expunge(self):
        self.commands.append(("EXPUNGE",))
        return "OK", [None]

    def uid(self, command, *args):
        self.commands.append((command, *args))
        if command == "SEARCH":
            return "OK", [b" ".join(str(u).encode() for u in sorted(self.messages))]
        if command == "FETCH":
            uid, parts = args
            raw = self.messages.get(int(uid))
            if raw is None:
                return "OK", [None]
            if parts == "(RFC822.SIZE)":
                return "OK", [f"1 (UID {uid} RFC822.SIZE {len(raw)})".encode()]
            return "OK", [(f"1 (UID {uid} BODY[] {{{len(raw)}}}".encode(), raw), b")"]
        return "OK", [None]

    def close(self):
        pass

    def logout(self):
        pass


def open_box(fake, **overrides):
    return Mailbox(settings(**overrides), connect=lambda: fake).__enter__()


def test_select_reads_uidvalidity():
    assert open_box(FakeIMAP()).uidvalidity == 42


def test_fetch_uses_peek_so_mail_stays_unread():
    fake = FakeIMAP(messages={7: b"Subject: hi\r\n\r\nbody"})
    box = open_box(fake)
    assert box.fetch(7) == b"Subject: hi\r\n\r\nbody"
    assert ("FETCH", "7", "(BODY.PEEK[])") in fake.commands
    assert not any("RFC822)" in str(c) or "\\Seen" in str(c) for c in fake.commands)


def test_oversized_messages_are_skipped():
    fake = FakeIMAP(messages={7: b"x" * 2048})
    box = open_box(fake, max_message_mb=0)
    assert box.fetch(7) is None


def test_new_uids_filters_the_star_quirk():
    fake = FakeIMAP(messages={5: b"", 9: b""})
    box = open_box(fake)
    assert box.new_uids(last_uid=9) == []  # server returns 9 for "10:*", ignore it
    assert box.new_uids(last_uid=5) == [9]
    assert box.new_uids(None, today=dt.date(2026, 3, 2)) == [5, 9]
    assert fake.commands[-1] == ("SEARCH", None, "SINCE 01-Mar-2026")


def test_quarantine_uses_move_into_the_real_spam_folder():
    fake = FakeIMAP()
    open_box(fake).quarantine(12)
    assert fake.commands[-1] == ("MOVE", "12", '"[Gmail]/Spam"')


def test_quarantine_without_move_only_expunges_that_message():
    fake = FakeIMAP(capabilities=("IMAP4REV1", "UIDPLUS"))
    open_box(fake).quarantine(12)
    assert fake.commands[-3:] == [
        ("COPY", "12", '"[Gmail]/Spam"'),
        ("STORE", "12", "+FLAGS", "(\\Deleted)"),
        ("EXPUNGE", "12"),
    ]


def test_label_uses_gmail_labels():
    fake = FakeIMAP()
    open_box(fake).label(3, "Phishing-Suspect")
    assert ("CREATE", '"Phishing-Suspect"') in fake.commands
    assert fake.commands[-1] == ("STORE", "3", "+X-GM-LABELS", '("Phishing-Suspect")')


def test_helpers():
    assert quote('[Gmail]/Spam') == '"[Gmail]/Spam"'
    assert quote('a"b') == '"a\\"b"'
    assert imap_date(dt.date(2026, 12, 4)) == "04-Dec-2026"
    assert parse_list_line(b'(\\HasNoChildren \\Junk) "/" "[Gmail]/Spam"') == \
        ({"\\hasnochildren", "\\junk"}, "[Gmail]/Spam")
    assert xoauth2_string("me@x.test", "tok") == b"user=me@x.test\x01auth=Bearer tok\x01\x01"
