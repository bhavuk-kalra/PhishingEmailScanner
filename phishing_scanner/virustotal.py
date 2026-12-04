"""A small VirusTotal API v3 client: URL and file-hash lookups, rate limited and cached.

Lookups only ask what VirusTotal already knows. Nothing is uploaded unless
VT_SUBMIT_UNKNOWN_URLS is on, because links in your email (password resets,
invoices, shared documents) can contain private tokens, and URLs submitted
to VirusTotal can be seen by its other users.
"""

from __future__ import annotations

import base64
import logging
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Callable

import requests

log = logging.getLogger(__name__)

API_BASE = "https://www.virustotal.com/api/v3"
GUI_BASE = "https://www.virustotal.com/gui"


class VirusTotalError(Exception):
    """VirusTotal said no (bad key, server error) or could not be reached."""


class RateLimited(VirusTotalError):
    """Out of quota for now. Lookups pause instead of failing the scan."""


@dataclass(frozen=True)
class Reputation:
    known: bool
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    link: str = ""

    @property
    def engines(self) -> int:
        return self.malicious + self.suspicious + self.harmless + self.undetected


UNKNOWN = Reputation(known=False)


def url_id(url: str) -> str:
    """VirusTotal's URL identifier: URL-safe base64 of the URL, no '=' padding."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


class VirusTotalClient:
    def __init__(
        self,
        api_key: str,
        requests_per_minute: int = 4,
        submit_unknown_urls: bool = False,
        session: requests.Session | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        timeout: float = 20.0,
        cache_size: int = 2048,
        cache_ttl: float = 6 * 3600,
        quota_pause: float = 60.0,
    ) -> None:
        if not api_key:
            raise ValueError("A VirusTotal API key is required")
        self.submit_unknown_urls = submit_unknown_urls
        self._session = session or requests.Session()
        self._session.headers.update({"x-apikey": api_key, "accept": "application/json"})
        self._rpm = max(1, requests_per_minute)
        self._clock = clock
        self._sleep = sleep
        self._timeout = timeout
        self._sent: deque[float] = deque()
        self._cache: OrderedDict[str, tuple[float, Reputation]] = OrderedDict()
        self._cache_size = cache_size
        self._cache_ttl = cache_ttl
        self._quota_pause = quota_pause
        self._paused_until = 0.0

    # -- public ------------------------------------------------------------

    @property
    def paused(self) -> bool:
        return self._clock() < self._paused_until

    def url_report(self, url: str, allow_submit: bool = True) -> Reputation:
        key = "url:" + url
        cached = self._cached(key)
        if cached is not None:
            return cached
        data = self._get(f"/urls/{url_id(url)}")
        if data is None:
            if self.submit_unknown_urls and allow_submit:
                self._submit_url(url)
            reputation = UNKNOWN
        else:
            reputation = self._reputation(data, "url")
        self._store(key, reputation)
        return reputation

    def file_report(self, sha256: str) -> Reputation:
        key = "file:" + sha256
        cached = self._cached(key)
        if cached is not None:
            return cached
        data = self._get(f"/files/{sha256}")
        reputation = UNKNOWN if data is None else self._reputation(data, "file")
        self._store(key, reputation)
        return reputation

    # -- internals ---------------------------------------------------------

    def _wait_for_slot(self) -> None:
        """Keep to N requests in any 60 second window (the free API allows 4)."""
        while True:
            now = self._clock()
            while self._sent and now - self._sent[0] >= 60:
                self._sent.popleft()
            if len(self._sent) < self._rpm:
                self._sent.append(now)
                return
            wait = 60 - (now - self._sent[0]) + 0.05
            log.debug("VirusTotal rate limit: waiting %.1fs", wait)
            self._sleep(wait)

    def _request(self, method: str, path: str, **kwargs) -> requests.Response:
        if self.paused:
            raise RateLimited("VirusTotal quota used up, lookups paused for now")
        self._wait_for_slot()
        try:
            response = self._session.request(method, API_BASE + path,
                                             timeout=self._timeout, **kwargs)
        except requests.RequestException as exc:
            raise VirusTotalError(f"Could not reach VirusTotal: {exc}") from exc

        if response.status_code == 429:
            self._paused_until = self._clock() + self._quota_pause
            raise RateLimited(f"VirusTotal quota exceeded ({_error_code(response)})")
        if response.status_code in (401, 403):
            raise VirusTotalError(f"VirusTotal rejected the API key ({_error_code(response)})")
        return response

    def _get(self, path: str) -> dict | None:
        response = self._request("GET", path)
        if response.status_code == 404:
            return None
        if response.status_code != 200:
            raise VirusTotalError(f"VirusTotal returned HTTP {response.status_code} "
                                  f"({_error_code(response)})")
        try:
            return response.json()["data"]
        except (ValueError, KeyError) as exc:
            raise VirusTotalError("VirusTotal sent a response we could not read") from exc

    def _submit_url(self, url: str) -> None:
        try:
            response = self._request("POST", "/urls", data={"url": url})
            if response.status_code != 200:
                log.info("VirusTotal did not accept %s for scanning (HTTP %s)",
                         url, response.status_code)
        except VirusTotalError as exc:
            log.info("Could not submit %s to VirusTotal: %s", url, exc)

    @staticmethod
    def _reputation(data: dict, kind: str) -> Reputation:
        stats = (data.get("attributes") or {}).get("last_analysis_stats") or {}
        object_id = data.get("id", "")
        return Reputation(
            known=True,
            malicious=int(stats.get("malicious", 0)),
            suspicious=int(stats.get("suspicious", 0)),
            harmless=int(stats.get("harmless", 0)),
            undetected=int(stats.get("undetected", 0)),
            link=f"{GUI_BASE}/{kind}/{object_id}" if object_id else "",
        )

    def _cached(self, key: str) -> Reputation | None:
        entry = self._cache.get(key)
        if entry is None:
            return None
        stored_at, reputation = entry
        # "Never seen" answers go stale fast: VirusTotal may know it soon.
        ttl = self._cache_ttl if reputation.known else min(self._cache_ttl, 1800)
        if self._clock() - stored_at > ttl:
            del self._cache[key]
            return None
        self._cache.move_to_end(key)
        return reputation

    def _store(self, key: str, reputation: Reputation) -> None:
        self._cache[key] = (self._clock(), reputation)
        self._cache.move_to_end(key)
        while len(self._cache) > self._cache_size:
            self._cache.popitem(last=False)


def _error_code(response: requests.Response) -> str:
    try:
        error = response.json().get("error", {})
        return error.get("code") or f"HTTP {response.status_code}"
    except (ValueError, AttributeError):
        return f"HTTP {response.status_code}"
