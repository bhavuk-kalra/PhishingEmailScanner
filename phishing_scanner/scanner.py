"""Puts it together: analyse an email, decide, act, and keep a record."""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import tempfile
from dataclasses import asdict, dataclass, field

from . import checks, domains
from .checks import Finding
from .config import Settings
from .parsing import ParsedEmail, parse_email
from .virustotal import RateLimited, VirusTotalClient, VirusTotalError

log = logging.getLogger(__name__)

CLEAN, SUSPICIOUS, PHISHING = "clean", "suspicious", "phishing"


@dataclass
class Verdict:
    score: int
    level: str
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # e.g. "VirusTotal paused"


def score(findings: list[Finding], settings: Settings) -> Verdict:
    """Add up the strongest finding of each kind, capped at 100."""
    strongest: dict[str, int] = {}
    for finding in findings:
        strongest[finding.code] = max(strongest.get(finding.code, 0), finding.points)
    total = min(100, sum(strongest.values()))
    if total >= settings.quarantine_score:
        level = PHISHING
    elif total >= settings.suspicious_score:
        level = SUSPICIOUS
    else:
        level = CLEAN
    return Verdict(total, level, findings)


def check_reputation(mail: ParsedEmail, earlier: list[Finding], vt: VirusTotalClient,
                     settings: Settings, notes: list[str], allow_submit: bool) -> list[Finding]:
    """Ask VirusTotal about attachments first, then links, most suspicious first."""
    findings: list[Finding] = []
    budget = settings.max_lookups_per_email
    threshold = settings.vt_malicious_threshold

    flagged = {f.indicator for f in earlier}
    urls = [u for u in mail.unique_urls()
            if not domains.domain_matches(domains.host_of(u), settings.trusted_domains)]
    urls.sort(key=lambda u: u not in flagged)  # flagged ones first, order kept otherwise

    try:
        for attachment in mail.attachments:
            if budget <= 0 or not attachment.data:
                break
            budget -= 1
            rep = vt.file_report(attachment.sha256)
            if rep.malicious >= threshold:
                findings.append(Finding("vt_malicious_file", 70,
                                        f'VirusTotal: {rep.malicious}/{rep.engines} engines flag '
                                        f'"{attachment.filename}" as malicious', rep.link))
            elif rep.malicious or rep.suspicious:
                findings.append(Finding("vt_suspicious_file", 25,
                                        f'VirusTotal: "{attachment.filename}" has '
                                        f"{rep.malicious} malicious and {rep.suspicious} "
                                        "suspicious detections", rep.link))

        for url in urls:
            if budget <= 0:
                notes.append(f"Lookup limit reached, {len(urls)} links not all checked")
                break
            budget -= 1
            rep = vt.url_report(url, allow_submit=allow_submit)
            if rep.malicious >= threshold:
                findings.append(Finding("vt_malicious_url", 70,
                                        f"VirusTotal: {rep.malicious}/{rep.engines} engines flag "
                                        f"{url} as malicious", url))
            elif rep.malicious or rep.suspicious:
                findings.append(Finding("vt_suspicious_url", 25,
                                        f"VirusTotal: {url} has {rep.malicious} malicious and "
                                        f"{rep.suspicious} suspicious detections", url))
    except RateLimited as exc:
        notes.append(f"{exc}; verdict based on the other checks")
    except VirusTotalError as exc:
        notes.append(f"VirusTotal lookup failed: {exc}")
    return findings


def analyze(raw: bytes, settings: Settings, vt: VirusTotalClient | None = None,
            allow_submit: bool = True) -> tuple[ParsedEmail, Verdict]:
    mail = parse_email(raw)
    findings = (checks.check_sender(mail, settings)
                + checks.check_links(mail, settings)
                + checks.check_attachments(mail, settings))
    notes: list[str] = []
    if vt is not None:
        findings += check_reputation(mail, findings, vt, settings, notes, allow_submit)
    # The same link often appears in both the text and HTML version of an email.
    findings = list(dict.fromkeys(findings))
    verdict = score(findings, settings)
    verdict.notes = notes
    return mail, verdict


# ---------------------------------------------------------------------------
# State and verdict log
# ---------------------------------------------------------------------------

@dataclass
class State:
    """Where we got to, so restarts don't rescan or skip anything."""
    uidvalidity: int | None = None
    last_uid: int | None = None

    @classmethod
    def load(cls, path: str) -> "State":
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
            return cls(data.get("uidvalidity"), data.get("last_uid"))
        except FileNotFoundError:
            return cls()
        except (ValueError, OSError) as exc:
            log.warning("Could not read %s (%s), starting fresh", path, exc)
            return cls()

    def save(self, path: str) -> None:
        directory = os.path.dirname(os.path.abspath(path))
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".state-")
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(asdict(self), handle)
        os.replace(tmp, path)  # atomic, so a crash never leaves half a file


def write_verdict_log(path: str, uid: int | None, mail: ParsedEmail, verdict: Verdict,
                      action: str, dry_run: bool) -> None:
    if not path:
        return
    record = {
        "time": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "uid": uid,
        "message_id": mail.message_id,
        "from": mail.from_address,
        "subject": mail.subject,
        "score": verdict.score,
        "verdict": verdict.level,
        "action": action,
        "dry_run": dry_run,
        "findings": [{"code": f.code, "points": f.points, "detail": f.detail}
                     for f in verdict.findings],
        "notes": verdict.notes,
    }
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


# ---------------------------------------------------------------------------
# One pass over the inbox
# ---------------------------------------------------------------------------

def act_on(mailbox, uid: int, verdict: Verdict, settings: Settings) -> str:
    if verdict.level == PHISHING:
        if not settings.dry_run:
            mailbox.quarantine(uid)
        return "moved to spam"
    if verdict.level == SUSPICIOUS:
        if not settings.dry_run:
            mailbox.label(uid, settings.suspicious_label)
        return f"labelled {settings.suspicious_label}"
    return "none"


def run_cycle(mailbox, state: State, settings: Settings,
              vt: VirusTotalClient | None) -> int:
    """Scan every new email once. Returns how many were scanned."""
    if state.uidvalidity != mailbox.uidvalidity:
        # The server renumbered the mailbox; old UIDs mean nothing now.
        if state.uidvalidity is not None:
            log.info("Mailbox UIDVALIDITY changed, starting from recent mail again")
        state.uidvalidity, state.last_uid = mailbox.uidvalidity, None

    scanned = 0
    for uid in mailbox.new_uids(state.last_uid):
        raw = mailbox.fetch(uid)
        if raw is not None:
            try:
                mail, verdict = analyze(raw, settings, vt, allow_submit=not settings.dry_run)
            except Exception:
                # A broken email shouldn't stop the scanner. Log it and move on.
                log.exception("Could not analyse UID %s, skipping it", uid)
            else:
                action = act_on(mailbox, uid, verdict, settings)
                prefix = "[dry run] would have " if settings.dry_run and action != "none" else ""
                log.info("UID %s %s score=%s from=%s subject=%r action=%s%s",
                         uid, verdict.level.upper(), verdict.score, mail.from_address,
                         mail.subject[:80], prefix, action)
                write_verdict_log(settings.verdict_log, uid, mail, verdict, action,
                                  settings.dry_run)
                scanned += 1
        state.last_uid = uid
        if not settings.dry_run:
            # A dry run keeps its place in memory only, so a later real run
            # still acts on the emails the dry run looked at.
            state.save(settings.state_file)
    return scanned
