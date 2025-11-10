# Gmail Phishing URL Scanner with VirusTotal

A Python script that monitors your Gmail inbox for unread emails, extracts URLs from the message body, scans them using **VirusTotal**, and automatically moves emails containing malicious URLs to the **Spam** folder.

> **Security Note**: Uses **Google Service Account with Domain-Wide Delegation** and **OAuth 2.0 XOAUTH2** for secure access (no password needed).

---

## Features

- Connects to Gmail via IMAP with OAuth 2.0 (using service account)
- Scans **unread emails only**
- Extracts URLs from plain text and HTML email bodies
- Submits URLs to **VirusTotal** for malware/phishing detection
- Moves emails with **malicious URLs** to Spam
- Marks processed emails as read
- Runs continuously with configurable polling interval

---

## Configuration

Update the following variables at the top of the script:

```python
# Gmail OAuth 2.0 Settings
SCOPES = ['https://mail.google.com/']
SERVICE_ACCOUNT_FILE = 'path/to/your-service-account-key.json'  # Update this
IMAP_USERNAME = 'user@yourdomain.com'  # Gmail address to monitor
