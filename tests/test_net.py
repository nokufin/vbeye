from __future__ import annotations

import pytest
import requests

from vbeye import net
from vbeye.bot_protection import BOT_PROTECTION_DOMAINS


class FakeResponse:
    def __init__(self, body: bytes = b"", status: int = 200, content_type: str = "application/javascript",
                 encoding: str | None = None):
        self.status_code = status
        self.headers = {"Content-Type": content_type} if content_type else {}
        self.encoding = encoding
        self._body = body

    def iter_content(self, chunk_size):
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i:i + chunk_size]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def fake_get(monkeypatch):
    calls = []

    def install(responses):
        def get(url, **kwargs):
            calls.append((url, kwargs))
            resp = responses[url]
            if isinstance(resp, Exception):
                raise resp
            return resp
        monkeypatch.setattr(net.requests, "get", get)
        return calls
    return install


def test_fetch_script_returns_text_without_following_redirects(fake_get):
    calls = fake_get({"https://a.example/app.js": FakeResponse(b"var a=1;")})
    s = net.fetch_script("https://a.example/app.js", timeout=5, user_agent="UA")
    assert s == net.Script("https://a.example/app.js", "var a=1;", truncated=False)
    kwargs = calls[0][1]
    assert kwargs["allow_redirects"] is False
    assert kwargs["stream"] is True
    assert kwargs["headers"]["User-Agent"] == "UA"


@pytest.mark.parametrize("resp", [
    FakeResponse(b"", status=301),
    FakeResponse(b"not found", status=404),
    FakeResponse(b"<!doctype html><html></html>", content_type="text/html; charset=utf-8"),
    FakeResponse(b"\n  <!doctype html><html></html>", content_type="application/javascript"),
    requests.ConnectionError("refused"),
])
def test_fetch_script_rejects_unusable_responses(fake_get, resp):
    fake_get({"https://a.example/app.js": resp})
    assert net.fetch_script("https://a.example/app.js", timeout=5) is None


def test_fetch_script_truncates_large_bodies(fake_get):
    fake_get({"https://a.example/big.js": FakeResponse(b"x" * 200_000)})
    s = net.fetch_script("https://a.example/big.js", timeout=5, max_bytes=100_000)
    assert s.truncated
    assert len(s.text) == 100_000


def test_fetch_script_decodes_utf8_without_charset(fake_get):
    fake_get({"https://a.example/app.js": FakeResponse("var s='árvíztűrő';".encode(), encoding="ISO-8859-1")})
    assert "árvíztűrő" in net.fetch_script("https://a.example/app.js", timeout=5).text


def test_fetch_scripts_keeps_order_and_drops_failures(fake_get):
    fake_get({
        "https://a.example/1.js": FakeResponse(b"one"),
        "https://a.example/2.js": FakeResponse(b"", status=404),
        "https://a.example/3.js": FakeResponse(b"three"),
    })
    scripts = net.fetch_scripts(["https://a.example/1.js", "https://a.example/2.js", "https://a.example/3.js"], 5)
    assert [s.text for s in scripts] == ["one", "three"]
    assert net.fetch_scripts([], 5) == []


def test_bot_protection_domains_are_plain_hostnames():
    for domain in BOT_PROTECTION_DOMAINS:
        assert net.urlparse(f"https://{domain}/").hostname == domain
