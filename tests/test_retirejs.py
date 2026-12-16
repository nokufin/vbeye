from __future__ import annotations

import hashlib
from importlib import resources

import pytest

from vbeye import retirejs
from vbeye.checkers import source
from vbeye.retirejs import Repository, is_at_or_above

V = "§§version§§"
HASHED = "/* demo build */\nvar demo = 1;\n"


def demo_repo() -> Repository:
    return Repository({
        "retire-example": {"vulnerabilities": [], "extractors": {"filename": [f"retire-example-({V})\\.js"]}},
        "dont check": {"vulnerabilities": [], "extractors": {"uri": ["^https?://ads\\.example\\.net/"]}},
        "demo": {
            "vulnerabilities": [
                {"below": "1.5.0", "severity": "high", "identifiers": {"CVE": ["CVE-2000-0001"]}},
                {"atOrAbove": "2.0.0", "below": "2.3.0", "severity": "low",
                 "identifiers": {"githubID": "GHSA-aaaa-bbbb-cccc"}, "excludes": ["2.1.0"]},
                {"below": "2.999.999", "severity": "low", "identifiers": {"summary": "demo 2.x is end-of-life"}},
            ],
            "extractors": {
                "uri": [f"/demo/({V})/demo(\\.min)?\\.js"],
                "filename": [f"demo-({V})(\\.min)?\\.js"],
                "filecontent": [f"/\\*! Demo v({V})"],
                "filecontentreplace": [f"/var DEMO_V=\"({V})\";/$1/"],
                "hashes": {hashlib.sha1(HASHED.encode()).hexdigest(): "1.2.0"},
            },
        },
        "broken": {"vulnerabilities": [], "extractors": {"filecontent": [f"(?<=a+)({V})"]}},
    })


@pytest.mark.parametrize("a,b,expected", [
    ("1.2.3", "1.2.3", True),
    ("1.10.0", "1.9.9", True),
    ("1.9.9", "1.10.0", False),
    ("1.2", "1.2.0", True),
    ("1.2.3-beta1", "1.2.3", False),
    ("1.2.3", "1.2.3-rc1", True),
    ("3.0.0-beta1", "3.0.0-alpha1", True),
])
def test_is_at_or_above(a, b, expected):
    assert is_at_or_above(a, b) is expected


def test_example_and_dont_check_entries_are_not_components():
    repo = demo_repo()
    assert list(repo.components) == ["demo", "broken"]
    assert repo.skipped_patterns == 1


def test_scan_uri_and_filename():
    repo = demo_repo()
    assert repo.scan_uri("https://cdn.example.com/demo/1.2.0/demo.min.js") == [("demo", "1.2.0")]
    assert repo.scan_uri("https://www.example.com/js/demo-2.0.0.min.js?v=7") == [
        ("demo", "2.0.0")
    ]


def test_filename_must_match_the_whole_segment():
    assert demo_repo().scan_uri("https://www.example.com/js/mydemo-1.0.0.jsx") == []


def test_hash_like_versions_in_urls_are_ignored():
    assert demo_repo().scan_uri("https://www.example.com/js/demo-890f984e77ad.js") == []


def test_dont_check_uris_are_skipped():
    assert demo_repo().scan_uri("https://ads.example.net/demo/1.0.0/demo.js") == []


def test_scan_content_order_of_extractors():
    repo = demo_repo()
    assert repo.scan_content("/*! Demo v1.4.0 */ var DEMO_V=\"2.0.0\";") == [
        ("demo", "1.4.0")
    ]
    assert repo.scan_content('x;var DEMO_V="2.2.0";y') == [("demo", "2.2.0")]
    assert repo.scan_content(HASHED.replace("\n", "\r\n")) == [("demo", "1.2.0")]
    assert repo.scan_content("nothing here") == []


def test_min_suffix_is_stripped_from_versions():
    assert demo_repo().scan_content("/*! Demo v1.4.0-min */") == [("demo", "1.4.0")]


@pytest.mark.parametrize("version,ids", [
    ("1.4.9", [("CVE-2000-0001",), ("demo 2.x is end-of-life",)]),
    ("1.5.0", [("demo 2.x is end-of-life",)]),
    ("2.1.0", [("demo 2.x is end-of-life",)]),
    ("2.2.0", [("GHSA-aaaa-bbbb-cccc",), ("demo 2.x is end-of-life",)]),
    ("3.0.0", []),
])
def test_vulnerability_ranges(version, ids):
    vulns = demo_repo().vulnerabilities("demo", version)
    assert [v.identifiers or (v.summary,) for v in vulns] == ids


@pytest.mark.parametrize("version,fixed", [("1.0.0", "3.0.0"), ("2.2.0", "3.0.0")])
def test_fixed_version_skips_releases_still_covered(version, fixed):
    assert demo_repo().fixed_version("demo", version) == fixed


@pytest.mark.parametrize("below,expected", [
    ("3.5.0", "3.5.0"),
    ("1.01", "1.01"),
    ("3.999.999", "4.0.0"),
    ("1.999", "2.0.0"),
    ("4.17.999", "4.18.0"),
    ("999.999.999", None),
    ("3.0.0-beta1", None),
    (None, None),
])
def test_release_bound(below, expected):
    assert retirejs._release_bound(below) == expected


def test_no_fixed_release_when_every_version_is_covered():
    repo = Repository({"eol": {
        "vulnerabilities": [{"below": "999.999.999", "severity": "medium", "identifiers": {"CVE": ["CVE-1"]}}],
        "extractors": {},
    }})
    assert repo.fixed_version("eol", "1.0.0") is None


def test_bundled_database():
    repo = retirejs.load()
    assert len(repo.components) >= 50
    assert repo.skipped_patterns <= 5
    assert repo.date
    assert set(source.LIBRARY_PATTERNS) <= set(repo.components)
    severities = {v.severity for c in repo.components.values() for v in c.vulnerabilities}
    assert severities <= set(source.RETIRE_SEVERITY)
    license_text = (resources.files("vbeye") / "data" / "retirejs" / "LICENSE.md").read_text(encoding="utf-8")
    assert "Apache License" in license_text
