from helpers import make_email

from phishing_scanner.parsing import Link, clean_url, links_in_html, parse_email, urls_in_text


def test_full_url_is_kept_including_path_and_query():
    # The old regex stopped at the first "/" and only ever scanned the domain.
    assert urls_in_text("go to https://evil.test/login.php?u=1&x=2 now") == [
        "https://evil.test/login.php?u=1&x=2"
    ]


def test_sentence_punctuation_is_trimmed():
    assert urls_in_text("See https://example.com/page.") == ["https://example.com/page"]
    assert urls_in_text("(https://example.com/a)") == ["https://example.com/a"]
    assert clean_url("https://en.wikipedia.org/wiki/Foo_(bar)") == \
        "https://en.wikipedia.org/wiki/Foo_(bar)"


def test_html_links_keep_visible_text_and_decode_entities():
    links = links_in_html('<a href="https://x.test/?a=1&amp;b=2">Click <b>here</b></a>'
                          "<script>var u='https://not-a-link.test'</script>"
                          '<a href="mailto:a@b.test">mail</a>')
    assert links == [Link("https://x.test/?a=1&b=2", "Click here")]


def test_parse_email_reads_headers_links_and_attachments():
    raw = make_email(
        from_='"Bank Support" <help@bank.test>',
        reply_to="other@elsewhere.test",
        text="Visit https://bank.test/a",
        html='<a href="https://bank.test/b">bank.test</a>',
        attachments=[("report.pdf", b"%PDF-1.7", "application/pdf")],
    )
    mail = parse_email(raw)
    assert mail.from_name == "Bank Support"
    assert mail.from_address == "help@bank.test"
    assert mail.reply_to_domain == "elsewhere.test"
    assert mail.unique_urls() == ["https://bank.test/a", "https://bank.test/b"]
    assert [a.filename for a in mail.attachments] == ["report.pdf"]
    assert len(mail.attachments[0].sha256) == 64


def test_non_utf8_and_bogus_charsets_do_not_crash():
    raw = (b"From: a@example.com\r\nSubject: hi\r\nContent-Type: text/plain; charset=latin-1\r\n"
           b"\r\nCaf\xe9 https://example.com/caf\xe9\r\n")
    assert parse_email(raw).unique_urls()[0].startswith("https://example.com/caf")

    raw = (b"From: a@example.com\r\nSubject: hi\r\nContent-Type: text/plain; charset=made-up\r\n"
           b"\r\nhttps://example.com/x\r\n")
    assert parse_email(raw).unique_urls() == ["https://example.com/x"]


def test_text_attachments_are_not_scanned_as_body():
    raw = make_email(text="nothing here",
                     attachments=[("notes.txt", b"https://inside-attachment.test", "text/plain")])
    mail = parse_email(raw)
    assert mail.unique_urls() == []
    assert mail.attachments[0].filename == "notes.txt"
