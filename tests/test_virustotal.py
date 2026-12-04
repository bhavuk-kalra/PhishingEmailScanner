import base64

import pytest
import requests

from phishing_scanner.virustotal import (RateLimited, VirusTotalClient, VirusTotalError,
                                         url_id)


class FakeResponse:
    def __init__(self, status, body=None):
        self.status_code = status
        self._body = body

    def json(self):
        if self._body is None:
            raise ValueError("no body")
        return self._body


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.headers = {}

    def request(self, method, url, timeout=None, **kwargs):
        self.calls.append((method, url, kwargs))
        result = self.responses.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


class FakeClock:
    def __init__(self):
        self.now = 1000.0
        self.slept = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


def report(malicious=0, suspicious=0, harmless=60, undetected=10, object_id="abc"):
    return {"data": {"id": object_id, "attributes": {"last_analysis_stats": {
        "malicious": malicious, "suspicious": suspicious,
        "harmless": harmless, "undetected": undetected, "timeout": 0}}}}


def client(responses, **kwargs):
    clock = FakeClock()
    session = FakeSession(responses)
    vt = VirusTotalClient("key", session=session, clock=clock, sleep=clock.sleep, **kwargs)
    return vt, session, clock


def test_url_id_is_unpadded_urlsafe_base64():
    assert url_id("https://example.com") == "aHR0cHM6Ly9leGFtcGxlLmNvbQ"
    assert "=" not in url_id("https://a.test/?x=1")
    padded = url_id("https://a.test/") + "=="
    assert base64.urlsafe_b64decode(padded[: len(padded) // 4 * 4]).startswith(b"https://a.test")


def test_known_url_is_parsed_and_cached():
    vt, session, _ = client([FakeResponse(200, report(malicious=5, object_id="sha"))])
    rep = vt.url_report("https://evil.test/")
    assert rep.known and rep.malicious == 5 and rep.engines == 75
    assert rep.link == "https://www.virustotal.com/gui/url/sha"
    assert vt.url_report("https://evil.test/") == rep  # second time from cache
    assert len(session.calls) == 1
    method, url, _ = session.calls[0]
    assert method == "GET" and url.endswith("/api/v3/urls/" + url_id("https://evil.test/"))
    assert session.headers["x-apikey"] == "key"


def test_unknown_url_is_not_uploaded_by_default():
    vt, session, _ = client([FakeResponse(404, {"error": {"code": "NotFoundError"}})])
    assert vt.url_report("https://reset.test/?token=secret").known is False
    assert [c[0] for c in session.calls] == ["GET"]


def test_unknown_url_is_submitted_only_when_enabled():
    vt, session, _ = client([FakeResponse(404), FakeResponse(200, {"data": {}})],
                            submit_unknown_urls=True)
    vt.url_report("https://new.test/")
    assert [c[0] for c in session.calls] == ["GET", "POST"]
    assert session.calls[1][2]["data"] == {"url": "https://new.test/"}


def test_quota_exceeded_pauses_lookups():
    vt, session, clock = client([FakeResponse(429, {"error": {"code": "QuotaExceededError"}}),
                                 FakeResponse(200, report())])
    with pytest.raises(RateLimited):
        vt.file_report("a" * 64)
    with pytest.raises(RateLimited):  # paused, no request sent
        vt.file_report("b" * 64)
    assert len(session.calls) == 1
    clock.now += 61
    assert vt.file_report("b" * 64).known


def test_rate_limit_waits_instead_of_bursting():
    vt, _, clock = client([FakeResponse(200, report()) for _ in range(5)], requests_per_minute=4)
    for i in range(5):
        vt.file_report(str(i) * 64)
    assert len(clock.slept) == 1 and 59 < clock.slept[0] <= 60.1


def test_bad_key_and_network_errors_raise_clean_errors():
    vt, _, _ = client([FakeResponse(401, {"error": {"code": "WrongCredentialsError"}})])
    with pytest.raises(VirusTotalError, match="WrongCredentialsError"):
        vt.url_report("https://a.test/")
    vt, _, _ = client([requests.ConnectionError("down")])
    with pytest.raises(VirusTotalError, match="Could not reach"):
        vt.url_report("https://a.test/")
