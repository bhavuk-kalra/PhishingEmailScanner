FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY phishing_scanner/ phishing_scanner/

# Run as a normal user, not root. /data holds the token, state and verdict log.
RUN useradd --create-home scanner && mkdir /data && chown scanner /data
USER scanner
WORKDIR /data
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1

ENTRYPOINT ["python", "-m", "phishing_scanner"]
CMD ["run"]
