"""Command line: `run` watches the inbox, `scan` checks .eml files, `login` saves a
Google login."""

from __future__ import annotations

import argparse
import dataclasses
import imaplib
import json
import logging
import os
import sys
import time

from . import __version__, auth
from .config import Settings
from .mailbox import Mailbox, MailboxError
from .scanner import State, analyze, run_cycle
from .virustotal import VirusTotalClient

log = logging.getLogger("phishing_scanner")

LEVEL_LABELS = {"clean": "CLEAN", "suspicious": "SUSPICIOUS", "phishing": "PHISHING"}


def _load_dotenv() -> None:
    try:
        from dotenv import find_dotenv, load_dotenv
    except ImportError:
        return
    # Look for .env in the folder you run the command from, not the code's folder.
    load_dotenv(find_dotenv(usecwd=True))


def _log_level(name: str) -> int:
    level = logging.getLevelName(name.strip().upper())
    return level if isinstance(level, int) else logging.INFO


def _vt_client(settings: Settings, offline: bool = False) -> VirusTotalClient | None:
    if offline or not settings.virustotal_api_key:
        return None
    return VirusTotalClient(settings.virustotal_api_key,
                            requests_per_minute=settings.vt_requests_per_minute,
                            submit_unknown_urls=settings.vt_submit_unknown_urls)


def cmd_scan(args: argparse.Namespace, settings: Settings) -> int:
    vt = _vt_client(settings, offline=args.offline)
    worst = 0
    for path in args.files:
        try:
            with open(path, "rb") as handle:
                raw = handle.read()
        except OSError as exc:
            print(f"{path}: cannot read ({exc})", file=sys.stderr)
            worst = max(worst, 2)
            continue
        # Never upload anything when looking at local files.
        mail, verdict = analyze(raw, settings, vt, allow_submit=False)
        if args.json:
            print(json.dumps({
                "file": path, "from": mail.from_address, "subject": mail.subject,
                "score": verdict.score, "verdict": verdict.level,
                "findings": [dataclasses.asdict(f) for f in verdict.findings],
                "notes": verdict.notes,
            }))
        else:
            print(f"\n{path}")
            print(f"  From:    {mail.from_name + ' ' if mail.from_name else ''}<{mail.from_address}>")
            print(f"  Subject: {mail.subject}")
            print(f"  Verdict: {LEVEL_LABELS[verdict.level]} (risk score {verdict.score}/100)")
            for finding in sorted(verdict.findings, key=lambda f: -f.points):
                print(f"    +{finding.points:<3} {finding.detail}")
            for note in verdict.notes:
                print(f"    note: {note}")
            if not verdict.findings:
                print("    nothing suspicious found")
        if verdict.level != "clean":
            worst = max(worst, 1)
    if vt is None and not args.json:
        print("\n(VirusTotal lookups off: no VIRUSTOTAL_API_KEY set, or --offline used)")
    return worst


def cmd_login(args: argparse.Namespace, settings: Settings) -> int:
    if settings.auth_method != "oauth":
        print("`login` is only for AUTH_METHOD=oauth.", file=sys.stderr)
        return 2
    auth.login(settings)
    print("Saved. You can now run: python -m phishing_scanner run")
    return 0


def cmd_run(args: argparse.Namespace, settings: Settings) -> int:
    if args.dry_run:
        settings = dataclasses.replace(settings, dry_run=True)
    problems = settings.problems(need_mailbox=True)
    if problems:
        for problem in problems:
            print(f"Config problem: {problem}", file=sys.stderr)
        print("See .env.example for every setting.", file=sys.stderr)
        return 2

    vt = _vt_client(settings)
    if vt is None:
        log.warning("No VIRUSTOTAL_API_KEY set: link and file reputation checks are off")
    if settings.dry_run:
        log.info("Dry run: nothing in your mailbox will be changed")

    state = State.load(settings.state_file)
    backoff = settings.poll_interval
    while True:
        try:
            with Mailbox(settings) as mailbox:
                count = run_cycle(mailbox, state, settings, vt)
            log.info("Checked %s new email(s)", count)
            backoff = settings.poll_interval
        except auth.AuthError as exc:
            log.error("Login failed: %s", exc)
            return 1
        except (imaplib.IMAP4.error, MailboxError, OSError) as exc:
            log.warning("Mailbox problem: %s. Retrying in %ss", exc, backoff)
            if args.once:
                return 1
            time.sleep(backoff)
            backoff = min(backoff * 2, 900)
            continue
        if args.once:
            return 0
        time.sleep(settings.poll_interval)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m phishing_scanner",
        description="Find phishing in a Gmail inbox and explain why each email was flagged.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="show debug logging")
    sub = parser.add_subparsers(dest="command")

    run = sub.add_parser("run", help="watch the inbox (default)")
    run.add_argument("--once", action="store_true", help="check once and exit")
    run.add_argument("--dry-run", action="store_true",
                     help="report what would happen but change nothing")

    scan = sub.add_parser("scan", help="check saved .eml files, no Gmail needed")
    scan.add_argument("files", nargs="+", help=".eml files to check")
    scan.add_argument("--json", action="store_true", help="one JSON result per line")
    scan.add_argument("--offline", action="store_true", help="skip VirusTotal lookups")

    sub.add_parser("login", help="sign in to Google once and save the token (OAuth)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:  # plain `python -m phishing_scanner` means run
        args.command, args.once, args.dry_run = "run", False, False

    _load_dotenv()
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else _log_level(os.environ.get("LOG_LEVEL", "INFO")),
        format="%(asctime)s %(levelname)-7s %(message)s",
    )
    try:
        settings = Settings.from_env()
    except ValueError as exc:
        print(f"Config problem: {exc}", file=sys.stderr)
        return 2
    problems = settings.problems(need_mailbox=False)
    if problems:
        for problem in problems:
            print(f"Config problem: {problem}", file=sys.stderr)
        return 2

    try:
        if args.command == "scan":
            return cmd_scan(args, settings)
        if args.command == "login":
            return cmd_login(args, settings)
        return cmd_run(args, settings)
    except auth.AuthError as exc:
        print(f"Login problem: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
