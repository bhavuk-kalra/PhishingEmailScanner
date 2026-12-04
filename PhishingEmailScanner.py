"""Kept so the old command still works. The scanner now lives in phishing_scanner/.

    python PhishingEmailScanner.py          same as: python -m phishing_scanner run
    python -m phishing_scanner --help       all commands
"""

from phishing_scanner.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
