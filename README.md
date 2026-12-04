# Phishing Email Scanner

Watches a Gmail inbox and catches phishing the way commercial email security tools do. It checks who really sent the email, whether its links are lying, and whether its attachments are dangerous, then looks up links and files on VirusTotal. Every email gets a risk score from 0 to 100 and a plain-English reason for each point.

- **Phishing** (score 70+) is moved to Spam.
- **Suspicious** (40 to 69) stays in your inbox with a `Phishing-Suspect` label.
- **Clean** emails are left alone. The scanner never marks anything as read.

![tests](https://github.com/bhavuk-kalra/PhishingEmailScanner/actions/workflows/tests.yml/badge.svg)

## Try it in one minute, no Gmail needed

The `samples/` folder has two fake phishing emails and one normal newsletter (all domains are reserved test domains, nothing in them is live).

```sh
pip install -r requirements.txt
python -m phishing_scanner scan samples/*.eml
```

```
samples/01-fake-paypal-limited-account.eml
  From:    PayPal Service <security@paypa1.test>
  Subject: Your account has been limited - action required
  Verdict: PHISHING (risk score 100/100)
    +45  DMARC failed: paypa1.test did not authorise whoever sent this
    +40  Sender domain paypa1.test imitates paypal.com
    +35  Link goes to paypal.com.account-review.test, which imitates paypal.com
    +30  Replies go to paypal.resolution.team@gmail.com, not to the sender's domain paypa1.test (a free webmail account)
    +30  Link text says "www.paypal.com" but it actually goes to 198.51.100.7
    +25  Sender name says "PayPal Service" but the address is at paypa1.test, not paypal.com
    +20  Link points to a bare IP address (198.51.100.7)
    +10  SPF soft-failed: the sending server is probably not allowed to send for this domain

samples/02-fake-invoice-attachments.eml
  From:    Accounts Payable <accounts@vendor-billing.test>
  Subject: Overdue invoice INV-4471
  Verdict: PHISHING (risk score 100/100)
    +45  "INV-4471.pdf" is really a Windows program, whatever its name says
    +30  "INV-4471.zip" is password protected, which stops scanners from looking inside
    +30  "Remittance_Advice.html" is a web page attachment, a common way to deliver fake login pages

samples/03-normal-newsletter.eml
  From:    Example Weekly <news@example.com>
  Subject: This week: five things we shipped
  Verdict: CLEAN (risk score 0/100)
    nothing suspicious found
```

You can scan any email you have: in Gmail, open it, click the three dots, choose **Download message**, and run `scan` on the `.eml` file. Add `--json` for machine-readable output. The exit code is 0 if everything is clean, 1 if something was flagged and 2 for errors, so it fits into scripts.

## What it checks

### 1. Sender checks

| Check | Points | Why it matters |
|---|---|---|
| DMARC failed | 45 | The domain owner says this sender is not allowed to use their name |
| Sender domain is a lookalike (`paypa1.com`, `rnicrosoft.com`, Cyrillic `pаypal.com`, `paypal-secure.com`) | 40 | The most common trick in brand phishing |
| Uses a protected person's name (your CEO, your manager) from an outside address | 35 | CEO fraud and business email compromise |
| Sender name contains a different domain (`"security@paypal.com" <x@evil.test>`) | 30 | Most mail apps only show the name |
| Reply-To goes somewhere else (30 if it's a free webmail account) | 20 to 30 | Your reply goes to the attacker, not the company |
| Sender name mentions a brand the address doesn't belong to | 25 | "PayPal Service" sending from a random domain |
| SPF failed / soft-failed | 20 / 10 | The sending server isn't authorised for that domain |
| DKIM signature broken | 15 | The email was changed or forged |
| No SPF, DKIM or DMARC at all | 10 | No way to know who really sent it |

Authentication results are read only from the `Authentication-Results` header that Gmail itself added (`mx.google.com`). Attackers can paste a fake "dmarc=pass" header into their own email, so any header from another server is ignored.

### 2. Deceptive links

| Check | Points |
|---|---|
| Link goes to a lookalike of a protected brand | 35 |
| Link text shows one address but goes to another (`https://www.paypal.com` → `198.51.100.7`) | 30 |
| `@` trick that hides the real destination (`https://paypal.com@evil.test`) | 25 |
| Link to a bare IP address | 20 |
| Encoded international domain (punycode) | 15 |
| URL shortener hiding the destination | 10 |

Newsletter click trackers (Mailchimp, SendGrid, HubSpot and others) are known and not flagged for the text mismatch, since rewriting links is how they count clicks.

### 3. Attachments

| Check | Points |
|---|---|
| Executable or script (`.exe`, `.js`, `.vbs`, `.hta`, `.lnk`, `.iso`, `.img` and more) | 50 |
| File that says `.pdf` but is really a Windows program (checked by content, not name) | 45 |
| Right-to-left override character hiding the real extension (`invoice[U+202E]fdp.exe` displays as `invoiceexe.pdf`) | 40 |
| Macro-enabled Office file (`.docm`, `.xlsm`, ...) | 30 |
| HTML or SVG attachment (fake login pages) | 30 |
| Password-protected zip (stops scanners looking inside) | 30 |
| Double extension (`invoice.pdf.exe`) | +20 |

### 4. VirusTotal reputation (optional)

With a free VirusTotal API key, attachments (by SHA-256 hash) and links are looked up on VirusTotal. A link or file flagged by 2 or more engines adds 70 points, which on its own is enough to quarantine. Fewer detections add 25.

**Privacy:** by default the scanner only *looks up* what VirusTotal already knows. It never uploads your files, and it doesn't submit new links unless you set `VT_SUBMIT_UNKNOWN_URLS=true`. Links in real email often carry private tokens (password resets, shared documents) and URLs submitted to VirusTotal can be seen by its other users.

The free API allows 4 requests a minute and 500 a day. The scanner keeps to that, checks attachments and already-suspicious links first, caps lookups per email (`MAX_LOOKUPS_PER_EMAIL`, default 4) and caches answers. If the quota runs out, it pauses lookups and keeps judging emails with the other checks.

### How the score works

Only the strongest finding of each kind counts (ten bad links score the same as one), and the total is capped at 100. One weak signal is never enough to quarantine an email, but several together are, and a confirmed VirusTotal hit always is. The thresholds are in `.env` (`QUARANTINE_SCORE`, `SUSPICIOUS_SCORE`), and every decision is written to `verdicts.jsonl` with its reasons, so you can check why something was moved.

## Connect it to Gmail

```sh
git clone https://github.com/bhavuk-kalra/PhishingEmailScanner.git
cd PhishingEmailScanner
pip install -r requirements.txt
cp .env.example .env
```

Set `GMAIL_ADDRESS` in `.env`, then pick one way to log in.

**Option A: OAuth (personal Gmail, recommended)**

1. In [Google Cloud Console](https://console.cloud.google.com/), create a project and enable the Gmail API.
2. Set up the OAuth consent screen (External) and add your own address as a test user.
3. Create an OAuth client ID of type **Desktop app**, download it and save it as `credentials.json` next to `.env`.
4. Run `python -m phishing_scanner login`. A browser opens, you approve, and the login is saved to `token.json`.

While the app's publishing status is "Testing", Google expires the saved login after about 7 days and you'll need to run `login` again. Switching the consent screen to "In production" avoids that for a personal project.

**Option B: App password (personal Gmail, quickest)**

Turn on 2-Step Verification, create an app password at [myaccount.google.com/apppasswords](https://myaccount.google.com/apppasswords), then set `AUTH_METHOD=app_password` and `GMAIL_APP_PASSWORD` in `.env`. Google recommends OAuth over app passwords where possible.

**Option C: Service account (Google Workspace)**

For a company domain, a Workspace admin can set up a service account with domain-wide delegation for the scope `https://mail.google.com/`. Set `AUTH_METHOD=service_account` and `GOOGLE_SERVICE_ACCOUNT_FILE`. This lets one service account scan any mailbox in the domain, so treat its key like a master password.

### Run it

```sh
# See what it would do without touching your mailbox
python -m phishing_scanner run --once --dry-run

# Check once and exit (good for cron)
python -m phishing_scanner run --once

# Keep watching, checking every 60 seconds
python -m phishing_scanner run
```

The first run looks at mail from the last day (`INITIAL_LOOKBACK_DAYS`). After that it remembers where it got to in `scanner_state.json`, so restarts never rescan or skip anything. Add a free VirusTotal key as `VIRUSTOTAL_API_KEY` to turn on reputation lookups. Every setting is explained in `.env.example`.

### Run it in Docker

```sh
docker build -t phishing-scanner .
docker run -d --name phishing-scanner --restart unless-stopped \
  --env-file .env -v "$PWD/data:/data" phishing-scanner
```

Put `token.json` (from running `login` on your own computer first) or your service account key in `./data`. The state file and verdict log are kept there too. The container runs as a normal user, not root.

## What it changes in your mailbox

- Phishing is **moved** to Spam, so you can still find it if it was a mistake.
- Suspicious email gets the `Phishing-Suspect` label and stays where it is.
- Nothing is marked as read, deleted for good or sent anywhere.

## Limitations

- It's a set of rules and a reputation lookup, not machine learning. New phishing that passes SPF/DKIM/DMARC, uses a fresh domain that isn't a lookalike, and has no attachment can get through, which is why a confirmed VirusTotal hit matters.
- Lookalike detection compares against a built-in list of commonly faked brands plus whatever you add in `PROTECTED_DOMAINS`. It doesn't know every brand.
- Domain comparisons use a short list of two-part endings (`co.uk`, `com.au`, ...) instead of the full Public Suffix List.
- It doesn't open attachments or follow links, so it can't see inside archives or what a page does when you visit it.
- Scores are judgement calls, tuned to be careful. Use `--dry-run` and `verdicts.jsonl` to see how they behave on your own mail before letting it move anything.

## Project layout

```
phishing_scanner/
  cli.py          commands: run, scan, login
  scanner.py      scoring, decisions, state and verdict log
  checks.py       sender, link and attachment checks
  domains.py      lookalike and domain helpers
  parsing.py      reads emails: headers, links, attachments
  virustotal.py   VirusTotal v3 client with rate limiting and caching
  mailbox.py      IMAP: fetch without marking read, move, label
  auth.py         OAuth, service account and app password login
samples/          demo emails
tests/            run with: pip install -r requirements-dev.txt && python -m pytest
```

## Security notes

- `.env`, `credentials.json`, `token.json` and service account keys are in `.gitignore`. Never commit them.
- IMAP connections verify the server's TLS certificate.
- `token.json` is saved so only your user account can read it.
