from __future__ import annotations

import json

import pytest
from conftest import make_response
from test_source import make_jwt

from vbeye import engine
from vbeye.net import Page
from vbeye.redact import mask
from vbeye.report import build_html

AWS = "AKIAABCDEFGHIJKLMNOP"
GOOGLE = "AIza" + "Mm3Xq7Lp2Vz9Tb4Nk8Rw6Hy1Cd5Fg0Js2Ue"
GENERIC = "q8Zr3Kd9XvLm2Pw7TbN4"
JWT = make_jwt({"sub": "svc", "client_secret": "hunter2hunter2"})
PEM = "-----BEGIN PRIVATE KEY-----\nMIIEabc+/=\n-----END PRIVATE KEY-----"
PASSWORD = "Summer-2026"
SECRETS = [AWS, GOOGLE, GENERIC, JWT, "hunter2hunter2", "MIIEabc", PASSWORD]

BODY = f"""
<!-- password: {PASSWORD} -->
<!-- TODO: {"x" * 170} {GOOGLE} -->
<script src="https://maps.example.net/api.js?key={GOOGLE}"></script>
<script>var a = "{AWS}", m = "{GOOGLE}", t = "{JWT}", c = {{client_secret: "{GENERIC}"}};</script>
<pre>{PEM}</pre>
"""


@pytest.fixture
def outputs(monkeypatch):
    page = Page("https://example.com", response=make_response(body=BODY))
    monkeypatch.setattr(engine, "fetch", lambda *a: page)

    def run(redact):
        report = engine.scan("example.com", skip=["ssl"], scripts=False, redact=redact)
        return report, json.dumps(report.to_dict()) + build_html(report)
    return run


@pytest.mark.parametrize("value,expected", [
    ("x" * 5, "..."),
    (GENERIC, "q8...N4"),
    (GOOGLE, "AIza...s2Ue"),
])
def test_mask(value, expected):
    assert mask(value) == expected


def test_secrets_are_shown_by_default(outputs):
    _, text = outputs(redact=False)
    assert [s for s in SECRETS if s not in text] == []


def test_redact_masks_secrets_in_every_finding(outputs):
    report, text = outputs(redact=True)
    assert [s for s in SECRETS if s in text] == []
    assert GOOGLE[:20] not in text
    assert "AKIA" not in text and "AK...OP" in text
    assert all(not r.secrets for r in report.results)


def test_redact_keeps_score(outputs):
    assert outputs(redact=True)[0].score == outputs(redact=False)[0].score
