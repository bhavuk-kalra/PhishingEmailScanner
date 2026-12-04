import json
from pathlib import Path

from helpers import GOOD_AUTH, make_email, settings

from phishing_scanner.cli import main
from phishing_scanner.scanner import State, analyze, run_cycle
from phishing_scanner.virustotal import RateLimited, Reputation

SAMPLES = Path(__file__).resolve().parent.parent / "samples"

PHISH = make_email(
    from_="PayPal <service@paypa1.test>",
    auth="mx.google.com; spf=fail smtp.mailfrom=x; dmarc=fail header.from=paypa1.test",
    html='<a href="http://203.0.113.9/login">https://www.paypal.com</a>',
)
SUSPICIOUS = make_email(from_="Shipping <track@parcel.test>", auth=GOOD_AUTH,
                        attachments=[("label.html", b"<html></html>", "text/html"),
                                     ("form.docm", b"PK", "application/octet-stream")])
CLEAN = make_email(from_="Alice <alice@example.com>", auth=GOOD_AUTH,
                   text="See https://example.com/notes")


class FakeMailbox:
    def __init__(self, messages, uidvalidity=1):
        self.messages = messages
        self.uidvalidity = uidvalidity
        self.actions = []

    def new_uids(self, last_uid):
        return [u for u in sorted(self.messages) if not last_uid or u > last_uid]

    def fetch(self, uid):
        return self.messages[uid]

    def quarantine(self, uid):
        self.actions.append(("spam", uid))

    def label(self, uid, label):
        self.actions.append(("label", uid, label))


class FakeVT:
    def __init__(self, bad=(), fail_with=None):
        self.bad = set(bad)
        self.fail_with = fail_with
        self.asked = []

    def url_report(self, url, allow_submit=True):
        self.asked.append(url)
        if self.fail_with:
            raise self.fail_with
        if url in self.bad:
            return Reputation(True, malicious=9, harmless=50, link="vt-link")
        return Reputation(True, harmless=60)

    def file_report(self, sha256):
        self.asked.append(sha256)
        return Reputation(True, harmless=60)


def test_cycle_acts_on_each_level_and_saves_state(tmp_path):
    s = settings(state_file=str(tmp_path / "state.json"), verdict_log=str(tmp_path / "log.jsonl"))
    box = FakeMailbox({1: PHISH, 2: SUSPICIOUS, 3: CLEAN})
    state = State()
    assert run_cycle(box, state, s, vt=None) == 3
    assert box.actions == [("spam", 1), ("label", 2, "Phishing-Suspect")]
    assert State.load(s.state_file) == State(uidvalidity=1, last_uid=3)

    records = [json.loads(line) for line in Path(s.verdict_log).read_text().splitlines()]
    assert [r["verdict"] for r in records] == ["phishing", "suspicious", "clean"]
    assert records[0]["findings"] and records[2]["findings"] == []

    assert run_cycle(box, state, s, vt=None) == 0  # nothing new, nothing redone


def test_dry_run_changes_nothing(tmp_path):
    s = settings(dry_run=True, state_file=str(tmp_path / "state.json"))
    box = FakeMailbox({1: PHISH})
    run_cycle(box, State(), s, vt=None)
    assert box.actions == []
    assert not Path(s.state_file).exists()


def test_uidvalidity_change_rescans(tmp_path):
    s = settings(state_file=str(tmp_path / "state.json"))
    state = State(uidvalidity=1, last_uid=50)
    box = FakeMailbox({3: CLEAN}, uidvalidity=2)
    assert run_cycle(box, state, s, vt=None) == 1


def test_broken_email_is_skipped_not_fatal(tmp_path, monkeypatch):
    import phishing_scanner.scanner as scanner_module

    def explode(*args, **kwargs):
        raise RuntimeError("bad email")

    monkeypatch.setattr(scanner_module, "parse_email", explode)
    s = settings(state_file=str(tmp_path / "state.json"))
    state = State()
    assert run_cycle(FakeMailbox({1: CLEAN}), state, s, vt=None) == 0
    assert state.last_uid == 1


def test_virustotal_hit_quarantines_an_otherwise_clean_email():
    raw = make_email(from_="Alice <alice@example.com>", auth=GOOD_AUTH,
                     text="https://example.com/fine https://files.test/payload")
    vt = FakeVT(bad={"https://files.test/payload"})
    _, verdict = analyze(raw, settings(), vt)
    assert verdict.level == "phishing"
    assert "vt_malicious_url" in {f.code for f in verdict.findings}


def test_flagged_links_are_looked_up_first_and_budget_is_respected():
    raw = make_email(text="https://a.test/1 https://b.test/2 https://c.test/3",
                     html='<a href="http://203.0.113.9/x">x</a>')
    vt = FakeVT()
    _, verdict = analyze(raw, settings(max_lookups_per_email=2), vt)
    assert vt.asked == ["http://203.0.113.9/x", "https://a.test/1"]
    assert any("Lookup limit" in note for note in verdict.notes)


def test_virustotal_quota_falls_back_to_other_checks():
    vt = FakeVT(fail_with=RateLimited("quota"))
    _, verdict = analyze(PHISH, settings(), vt)
    assert verdict.level == "phishing"
    assert any("quota" in note for note in verdict.notes)


def test_samples_get_the_expected_verdicts(capsys, monkeypatch):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    files = sorted(str(p) for p in SAMPLES.glob("*.eml"))
    assert len(files) == 3
    assert main(["scan", "--json", "--offline", *files]) == 1
    verdicts = [json.loads(line)["verdict"] for line in capsys.readouterr().out.splitlines()]
    assert verdicts == ["phishing", "phishing", "clean"]
