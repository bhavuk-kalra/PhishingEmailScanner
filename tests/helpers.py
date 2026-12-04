from __future__ import annotations

from email.message import EmailMessage

from phishing_scanner.config import Settings


def make_email(
    from_="Alice <alice@example.com>",
    subject="Hello",
    text="Hi there",
    html=None,
    reply_to=None,
    auth=None,
    attachments=(),
    extra_headers=(),
) -> bytes:
    msg = EmailMessage()
    for name, value in extra_headers:
        msg[name] = value
    if auth is not None:
        msg["Authentication-Results"] = auth
    msg["From"] = from_
    msg["To"] = "me@example.org"
    msg["Subject"] = subject
    msg["Message-ID"] = "<test@example.com>"
    if reply_to:
        msg["Reply-To"] = reply_to
    msg.set_content(text)
    if html is not None:
        msg.add_alternative(html, subtype="html")
    for filename, data, mime in attachments:
        maintype, subtype = mime.split("/")
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)
    return bytes(msg)


def settings(**overrides) -> Settings:
    base = dict(email_address="me@example.org", state_file="", verdict_log="")
    base.update(overrides)
    return Settings(**base)


GOOD_AUTH = ("mx.google.com; dkim=pass header.i=@example.com; "
             "spf=pass (google.com: domain of a@example.com designates 192.0.2.1 as permitted "
             "sender) smtp.mailfrom=a@example.com; dmarc=pass (p=REJECT) header.from=example.com")
