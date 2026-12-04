import io
import zipfile

from helpers import GOOD_AUTH, make_email, settings

from phishing_scanner import checks
from phishing_scanner.parsing import Attachment, parse_email


def codes(findings):
    return {f.code for f in findings}


# -- sender ----------------------------------------------------------------

def test_auth_results_from_our_server_are_used():
    headers = ["mx.google.com; dkim=fail; spf=fail (bad) smtp.mailfrom=x; dmarc=fail"]
    assert checks.parse_auth_results(headers, "mx.google.com") == \
        {"dkim": "fail", "spf": "fail", "dmarc": "fail"}


def test_forged_auth_results_header_is_ignored():
    # An attacker adds a fake "everything passed" header. Only the top one from
    # mx.google.com counts.
    headers = [
        "mx.google.com; spf=fail smtp.mailfrom=x; dmarc=fail header.from=bank.test",
        "evil.test; spf=pass; dkim=pass; dmarc=pass",
    ]
    assert checks.parse_auth_results(headers, "mx.google.com")["dmarc"] == "fail"
    assert checks.parse_auth_results(["evil.test; dmarc=pass"], "mx.google.com") is None


def test_one_good_dkim_signature_is_enough():
    headers = ["mx.google.com; dkim=pass header.i=@a.test; dkim=fail header.i=@b.test"]
    assert checks.parse_auth_results(headers, "mx.google.com")["dkim"] == "pass"


def test_dmarc_fail_and_reply_to_webmail():
    raw = make_email(
        from_="Billing <billing@company.test>",
        reply_to="billing.company@gmail.com",
        auth="mx.google.com; spf=softfail smtp.mailfrom=x; dmarc=fail header.from=company.test",
    )
    found = codes(checks.check_sender(parse_email(raw), settings()))
    assert {"dmarc_fail", "spf_softfail", "reply_to_mismatch"} <= found


def test_display_name_pretending_to_be_an_address():
    raw = make_email(from_='"security@paypal.com" <x@random.test>')
    assert "display_name_spoof" in codes(checks.check_sender(parse_email(raw), settings()))


def test_name_with_initials_is_not_a_domain():
    raw = make_email(from_='"J.Smith" <j@smith-family.test>', auth=GOOD_AUTH)
    assert checks.check_sender(parse_email(raw), settings()) == []


def test_vip_impersonation_from_outside():
    s = settings(protected_names=("Priya Shah",), trusted_domains=("company.test",))
    outside = make_email(from_="Priya Shah <priya.shah.ceo@gmail.com>")
    inside = make_email(from_="Priya Shah <priya@company.test>")
    assert "vip_impersonation" in codes(checks.check_sender(parse_email(outside), s))
    assert "vip_impersonation" not in codes(checks.check_sender(parse_email(inside), s))


def test_brand_in_display_name_and_lookalike_sender():
    raw = make_email(from_="Netflix <billing@netfl1x.test>")
    found = codes(checks.check_sender(parse_email(raw), settings()))
    assert {"brand_in_display_name", "lookalike_sender_domain"} <= found


def test_legit_email_has_no_sender_findings():
    raw = make_email(from_="Alice <alice@example.com>", auth=GOOD_AUTH)
    assert checks.check_sender(parse_email(raw), settings()) == []


# -- links -----------------------------------------------------------------

def test_link_text_that_lies_about_the_destination():
    raw = make_email(html='<a href="https://login-check.test/x">https://www.mybank.com</a>')
    assert "link_text_mismatch" in codes(checks.check_links(parse_email(raw), settings()))


def test_newsletter_click_trackers_are_not_flagged():
    raw = make_email(html='<a href="https://click.list-manage.com/track?u=1">example.com</a>')
    assert checks.check_links(parse_email(raw), settings()) == []


def test_plain_words_as_link_text_are_fine():
    raw = make_email(html='<a href="https://example.com/x">Read more</a>')
    assert checks.check_links(parse_email(raw), settings()) == []


def test_ip_userinfo_shortener_and_punycode_links():
    raw = make_email(text=" ".join([
        "http://203.0.113.9/login",
        "https://www.paypal.com@evil.test/login",
        "https://bit.ly/3abc",
        "https://" + "\u0430pple.com".encode("idna").decode() + "/",  # Cyrillic a
    ]))
    found = codes(checks.check_links(parse_email(raw), settings()))
    assert {"ip_address_link", "url_userinfo_trick", "url_shortener", "punycode_link",
            "lookalike_link_domain"} <= found


# -- attachments -----------------------------------------------------------

def _zip(encrypted: bool) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("a.txt", b"hello")
    data = bytearray(buf.getvalue())
    if encrypted:
        data[data.find(b"PK\x03\x04") + 6] |= 1
        data[data.find(b"PK\x01\x02") + 8] |= 1
    return bytes(data)


def test_attachment_checks():
    def check(name, data=b"plain"):
        return codes(checks.check_attachment(Attachment(name, "application/octet-stream", data)))

    assert check("invoice.pdf.exe") == {"dangerous_attachment", "double_extension"}
    assert check("setup.ISO") == {"dangerous_attachment"}
    assert check("budget.xlsm") == {"macro_attachment"}
    assert check("Remittance.html") == {"html_attachment"}
    assert check("scan.pdf", b"MZ\x90\x00") == {"disguised_executable"}
    assert check("files.zip", _zip(encrypted=True)) == {"encrypted_archive"}
    assert check("files.zip", _zip(encrypted=False)) == set()
    assert "rtlo_filename" in check("invoice\u202efdp.exe")
    assert check("report.pdf", b"%PDF-1.7") == set()


def test_trusted_domains_skip_brand_name_check():
    raw = make_email(from_="Amazon Web Services <no-reply@amazonaws.com>", auth=GOOD_AUTH)
    assert "brand_in_display_name" in codes(checks.check_sender(parse_email(raw), settings()))
    trusted = settings(trusted_domains=("amazonaws.com",))
    assert checks.check_sender(parse_email(raw), trusted) == []
