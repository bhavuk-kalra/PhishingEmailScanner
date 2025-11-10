Gmail Phishing URL Scanner with VirusTotal
A Python script that monitors your Gmail inbox for unread emails, extracts URLs from the message body, scans them using VirusTotal, and automatically moves emails containing malicious URLs to the Spam folder.
Security Note: Uses Google Service Account with Domain-Wide Delegation and OAuth 2.0 XOAUTH2 for secure access (no password needed).
Features

Connects to Gmail via IMAP with OAuth 2.0 (using service account)
Scans unread emails only
Extracts URLs from plain text and HTML email bodies
Submits URLs to VirusTotal for malware/phishing detection
Moves emails with malicious URLs to Spam
Marks processed emails as read
Runs continuously with configurable polling interval

Configuration
Update the following variables at the top of the script:
Gmail OAuth 2.0 Settings
SCOPES = ['https://mail.google.com/']
SERVICE_ACCOUNT_FILE = 'path/to/your-service-account-key.json'  # Update this
IMAP_USERNAME = 'user@yourdomain.com'  # Gmail address to monitor
IMAP Settings for Gmail
IMAP_SERVER = 'imap.gmail.com'
VirusTotal API Settings
VIRUSTOTAL_API_KEY = 'your_virustotal_api_key_here'  # Get from https://www.virustotal.com/
VIRUSTOTAL_SCAN_URL = 'https://www.virustotal.com/vtapi/v2/url/scan'
Never commit SERVICE_ACCOUNT_FILE or VIRUSTOTAL_API_KEY to GitHub!
Use environment variables or a .env file in production.
Prerequisites
1. Enable Gmail API & Create Service Account

Go to Google Cloud Console
Create a project or select existing
Enable Gmail API
Create a Service Account to Download JSON key
Enable Domain-Wide Delegation and note the Client ID

2. Delegate Authority in Google Workspace (Admin Required)

Go to Admin Console to Security to API Controls to Domain-wide delegation
Add new API client:
Client ID: From service account
Scopes: https://mail.google.com/


3. Get VirusTotal API Key

Sign up at virustotal.com
Get your free API key (60 requests/minute limit)

Installation
git clone https://github.com/yourusername/gmail-phishing-scanner.git
cd gmail-phishing-scanner
pip install -r requirements.txt
requirements.txt
google-auth
google-auth-oauthlib
requests
Usage

Place your service account JSON file and update SERVICE_ACCOUNT_FILE path
Set IMAP_USERNAME to the target Gmail address
Insert your VirusTotal API key
Run the script:

python gmail_phishing_scanner.py
The script runs forever, checking every 60 seconds. Adjust time.sleep(60) as needed.
How It Works

Authenticates to Gmail IMAP using XOAUTH2 via service account
Searches for UNSEEN (unread) emails
Parses body (text + HTML) to extracts URLs using regex
Submits each URL to VirusTotal
If positives > 0 to copies email to Spam + deletes from Inbox
Marks email as read
Repeats

Security Best Practices

Restrict service account key access
Use .gitignore for:
*.json
.env
pycache
Rotate VirusTotal API key periodically
Run script in isolated environment (Docker recommended)

Docker Support (Optional)
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY gmail_phishing_scanner.py .
CMD ["python", "gmail_phishing_scanner.py"]
Build & run:
docker build -t gmail-scanner .
docker run -v $(pwd)/service-account.json:/app/service-account.json gmail-scanner
Limitations

VirusTotal free tier: 500 URLs/day, 4 requests/minute
Only scans unread emails
No attachment scanning (only URLs in body)
Requires Google Workspace for domain-wide delegation

Contributing

Fork the repo
Create feature branch: git checkout -b feature/new-scan
Commit: git commit -m "Add new feature"
Push & open Pull Request

