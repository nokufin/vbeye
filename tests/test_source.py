from __future__ import annotations

import base64
import json

import pytest
from conftest import make_ctx, make_response

from vbeye import retirejs
from vbeye.checkers import source
from vbeye.net import Script
from vbeye.scoring import Confidence, Severity


def scan(body: str, url: str = "https://www.example.com/", **kwargs):
    resp = make_response(url, body=body, **kwargs)
    return source.run(make_ctx(url, response=resp))


def ids(result) -> set[str]:
    return {f.check_id for f in result.findings}


def finding(result, check_id: str):
    matches = [f for f in result.findings if f.check_id == check_id]
    assert matches, f"{check_id} not in {ids(result)}"
    return matches[0]


def make_jwt(payload: dict) -> str:
    def enc(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(payload)}.c2lnbmF0dXJlc2lnbmF0dXJl"


def test_page_error_passthrough():
    ctx = make_ctx(error="HTTP request failed: timeout")
    ctx.page.blocked_by = "datadome.co"
    r = source.run(ctx)
    assert r.error == "HTTP request failed: timeout"
    assert r.meta["blocked_by"] == "datadome.co"
    assert r.findings == []


def test_missing_response_is_error():
    r = source.run(make_ctx())
    assert r.error


def test_clean_page_reports_ok():
    r = scan("<html><head><title>x</title></head><body><p>hi</p></body></html>")
    assert ids(r) == {"source.ok"}


def test_mixed_content_script_and_srcset():
    body = (
        '<script src="http://cdn.example.net/a.js"></script>'
        '<img srcset="https://a.example.com/1.png 1x, http://b.example.com/2.png 2x">'
    )
    f = finding(scan(body), "source.mixed_content")
    assert f.severity == Severity.HIGH
    assert "http://cdn.example.net/a.js" in f.evidence
    assert "http://b.example.com/2.png" in f.evidence


def test_mixed_content_ignored_on_http_page():
    r = scan('<script src="http://cdn.example.net/a.js"></script>', url="http://www.example.com/")
    assert "source.mixed_content" not in ids(r)


@pytest.mark.parametrize("rel", ["canonical", "alternate", "dns-prefetch", "preconnect", "shortlink"])
def test_non_resource_links_are_not_mixed_content(rel):
    r = scan(f'<link rel="{rel}" href="http://www.example.com/page">')
    assert "source.mixed_content" not in ids(r)


@pytest.mark.parametrize("rel", ["stylesheet", "icon", "shortcut icon", "preload", "manifest"])
def test_resource_links_are_mixed_content(rel):
    r = scan(f'<link rel="{rel}" href="http://www.example.com/asset">')
    assert "source.mixed_content" in ids(r)


def test_protocol_relative_is_low_strong_indicator():
    f = finding(scan('<script src="//cdn.example.net/a.js" integrity="sha384-x"></script>'),
                "source.mixed_content.protocol_relative")
    assert f.severity == Severity.LOW
    assert f.confidence == Confidence.STRONG_INDICATOR


def test_protocol_relative_preconnect_ignored():
    r = scan('<link rel="preconnect" href="//fonts.gstatic.com">')
    assert "source.mixed_content.protocol_relative" not in ids(r)


def test_sri_third_party_script_flagged():
    f = finding(scan('<script src="https://cdn.thirdparty.net/lib.js"></script>'), "source.sri.missing")
    assert f.severity == Severity.MEDIUM


def test_sri_same_org_subdomain_not_flagged():
    r = scan('<script src="https://static.example.com/app.js"></script>')
    assert "source.sri.missing" not in ids(r)


def test_sri_present_not_flagged():
    r = scan('<script src="https://cdn.thirdparty.net/lib.js" integrity="sha384-abc" crossorigin="anonymous"></script>')
    assert "source.sri.missing" not in ids(r)


def test_sri_third_party_stylesheet_flagged_but_google_fonts_exempt():
    r = scan('<link rel="stylesheet" href="https://cdn.thirdparty.net/x.css">')
    assert "source.sri.missing" in ids(r)
    r = scan('<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">')
    assert "source.sri.missing" not in ids(r)


def test_sri_ignores_non_resource_links():
    r = scan('<link rel="preconnect" href="https://cdn.thirdparty.net">'
             '<link rel="canonical" href="https://other.org/page">')
    assert "source.sri.missing" not in ids(r)


def test_form_http_action():
    f = finding(scan('<form action="http://www.example.com/login" method="post"></form>'),
                "source.form.http_action")
    assert f.severity == Severity.HIGH


def test_password_on_http_is_single_critical():
    body = ('<form method="post"><input type="password" name="p"></form>'
            '<form method="post"><input type="password" name="q"></form>')
    r = scan(body, url="http://www.example.com/")
    pw = [f for f in r.findings if f.check_id == "source.form.password_on_http"]
    assert len(pw) == 1
    assert pw[0].severity == Severity.CRITICAL
    http_action = [f for f in r.findings if f.check_id == "source.form.http_action"]
    assert len(http_action) == 1


def test_password_on_https_not_flagged():
    r = scan('<form method="post" action="/login"><input type="password"></form>')
    assert "source.form.password_on_http" not in ids(r)
    assert "source.form.http_action" not in ids(r)


def test_autocomplete_off():
    r = scan('<form action="/l"><input type="password" autocomplete="off"></form>')
    assert finding(r, "source.form.autocomplete_off").severity == Severity.INFO


def test_inline_handlers_and_scripts():
    r = scan('<button onclick="go()">x</button><script>var a = 1;</script><script src="/a.js"></script>')
    assert finding(r, "source.inline_handlers").severity == Severity.LOW
    inline = finding(r, "source.inline_scripts")
    assert inline.title.endswith("(1)")


def test_comment_leak_detected():
    f = finding(scan("<!-- TODO: remove debug login admin/admin -->"), "source.comments.leak")
    assert f.confidence == Confidence.REQUIRES_MANUAL_VALIDATION


@pytest.mark.parametrize("comment", [
    "<!-- Google Tag Manager TODO: something -->",
    "<!-- password manager friendly -->",
    "<!-- Page generated in 0.12 seconds -->",
    "<!--[if lt IE 9]><script src='x'></script><![endif]-->",
])
def test_comment_noise_ignored(comment):
    assert "source.comments.leak" not in ids(scan(comment))


def test_aws_key_is_exposed_secret():
    f = finding(scan("<script>var k='AKIAABCDEFGHIJKLMNOP';</script>"), "source.secret.exposed")
    assert f.severity == Severity.CRITICAL
    assert f.confidence == Confidence.VERIFIED


def test_private_key_block_is_exposed_secret():
    r = scan("<pre>-----BEGIN RSA PRIVATE KEY-----\nMIIE...</pre>")
    assert "source.secret.exposed" in ids(r)


def test_full_private_key_is_in_evidence():
    pem = "-----BEGIN RSA PRIVATE KEY-----\n" + "MIIEabc+/=\n" * 50 + "-----END RSA PRIVATE KEY-----"
    assert pem in finding(scan(f"<pre>{pem}</pre>"), "source.secret.exposed").evidence


@pytest.mark.parametrize("value", [
    "your_api_key_goes_here_please",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
])
def test_generic_secret_negatives(value):
    r = scan(f"<script>var cfg = {{api_key: '{value}'}};</script>")
    assert "source.secret.generic_hint" not in ids(r)


def test_generic_secret_high_entropy_hint():
    r = scan("<script>var cfg = {api_key: 'q8Zr3Kd9XvLm2Pw7TbN4Hs6Yc1Fg5Ju0'};</script>")
    f = finding(r, "source.secret.generic_hint")
    assert f.confidence == Confidence.REQUIRES_MANUAL_VALIDATION


def test_jwt_with_secret_claims_is_critical():
    jwt = make_jwt({"sub": "svc", "client_secret": "abc123"})
    r = scan(f"<script>var t='{jwt}';</script>")
    assert jwt in finding(r, "source.secret.exposed").evidence
    assert "source.secret.jwt_hint" not in ids(r)


def test_client_side_jwt_is_skipped():
    jwt = make_jwt({"guest_uuid": "1234-5678", "iat": 1700000000})
    r = scan(f"<script>var t='{jwt}';</script>")
    assert not ids(r) & {"source.secret.exposed", "source.secret.jwt_hint"}


def test_ambiguous_jwt_is_hint():
    jwt = make_jwt({"sub": "user-42", "role": "member"})
    f = finding(scan(f"<script>var t='{jwt}';</script>"), "source.secret.jwt_hint")
    assert f.confidence == Confidence.REQUIRES_MANUAL_VALIDATION


def test_google_api_key_hint():
    key = "AIza" + "S" * 35
    f = finding(scan(f"<script>var k='{key}';</script>"), "source.secret.google_api_key_hint")
    assert f.severity == Severity.LOW
    assert f.confidence == Confidence.REQUIRES_MANUAL_VALIDATION
    assert f.evidence == key


FIREBASE_KEY = "AIza" + "Fb7Rk2Wn9Xc4Vt6Hz1Jm-8Qs3Lp5Dg0YaUe"


@pytest.mark.parametrize("config", [
    f'var firebaseConfig = {{apiKey: "{FIREBASE_KEY}", authDomain: "demo-app.firebaseapp.com", '
    f'projectId: "demo-app", messagingSenderId: "1234567890"}};',
    f'firebase.initializeApp({{apiKey            : "{FIREBASE_KEY}", projectId: "demo"}});',
    f'window.__CFG__ = {{"apiKey":"{FIREBASE_KEY}","authDomain":"demo.firebaseapp.com"}};',
    f'var s = "{{\\"apiKey\\":\\"{FIREBASE_KEY}\\",\\"projectId\\":\\"demo\\"}}";',
    f'firebase.initializeApp({{apiKey: "{FIREBASE_KEY}"}});',
])
def test_firebase_web_config_key_is_not_reported(config):
    r = scan(f"<script>{config}</script>")
    assert not {f.check_id for f in r.findings if f.check_id.startswith("source.secret.")}
    assert all(FIREBASE_KEY not in (f.evidence or "") for f in r.findings)


OTHER_GOOGLE_KEY = "AIza" + "Mm3Xq7Lp2Vz9Tb4Nk8Rw6Hy1Cd5Fg0Js2Ue"


def test_google_key_near_firebase_marker_is_still_reported():
    r = scan(f'<a href="https://demo.firebaseapp.com">login</a><script>var mapsKey="{OTHER_GOOGLE_KEY}";</script>')
    f = finding(r, "source.secret.google_api_key_hint")
    assert f.evidence == OTHER_GOOGLE_KEY


def test_only_the_firebase_config_key_is_ignored():
    page = (
        f'<script>var firebaseConfig = {{apiKey: "{FIREBASE_KEY}", authDomain: "demo.firebaseapp.com"}};'
        f'var maps = {{apiKey: "{OTHER_GOOGLE_KEY}", libraries: "places"}};</script>'
    )
    f = finding(scan(page), "source.secret.google_api_key_hint")
    assert f.evidence == OTHER_GOOGLE_KEY


def test_firebase_key_reused_far_from_its_config_is_not_reported():
    page = (
        f'<script>firebase.initializeApp({{apiKey: "{FIREBASE_KEY}", projectId: "demo"}});</script>'
        + "<p>filler</p>" * 100
        + f'<script>fetch("https://identitytoolkit.googleapis.com/v1/accounts:signUp?key={FIREBASE_KEY}");</script>'
    )
    r = scan(page)
    assert "source.secret.google_api_key_hint" not in ids(r)
    assert all(FIREBASE_KEY not in (f.evidence or "") for f in r.findings)


DASH_KEY = "AIza" + "Q8zR3kD9xVlM2pW7tBn4Hs6Yc1Fg5Ju0Ab-"


def test_google_key_ending_in_dash_is_detected():
    f = finding(scan(f"<script>var k='{DASH_KEY}';</script>"), "source.secret.google_api_key_hint")
    assert f.evidence == DASH_KEY


def test_google_key_ending_in_dash_is_not_generic_secret():
    r = scan(f'<script>var cfg = {{apiKey: "{DASH_KEY}"}};</script>')
    assert "source.secret.google_api_key_hint" in ids(r)
    assert "source.secret.generic_hint" not in ids(r)


def test_firebase_key_ending_in_dash_is_not_reported():
    r = scan(f'<script>var firebaseConfig = {{apiKey: "{DASH_KEY}", projectId: "demo"}};</script>')
    assert not {c for c in ids(r) if c.startswith("source.secret.")}


def test_google_key_not_double_reported_as_generic_secret():
    key = "AIza" + "Q8zR3kD9xVlM2pW7tBn4Hs6Yc1Fg5Ju0Abc"
    r = scan(f'<script>var cfg = {{apiKey: "{key}"}};</script>')
    assert "source.secret.google_api_key_hint" in ids(r)
    assert "source.secret.generic_hint" not in ids(r)


def test_generic_secret_is_medium():
    value = "q8Zr3Kd9XvLm2Pw7TbN4Hs6Yc1Fg5Ju0"
    f = finding(scan(f"<script>var cfg = {{api_key: '{value}'}};</script>"), "source.secret.generic_hint")
    assert f.severity == Severity.MEDIUM
    assert f.evidence == f"api_key: {value}"


@pytest.mark.parametrize("src,vulnerable", [
    ("https://code.jquery.com/jquery-3.4.1.min.js", True),
    ("https://code.jquery.com/jquery-3.5.0.min.js", False),
    ("https://cdnjs.cloudflare.com/ajax/libs/jquery/1.12.4/jquery.min.js", True),
    ("https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js", False),
    ("https://cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/3.4.0/js/bootstrap.min.js", True),
    ("https://cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/3.4.1/js/bootstrap.min.js", True),
    ("https://cdn.jsdelivr.net/npm/bootstrap@4.3.0/dist/js/bootstrap.min.js", True),
    ("https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/js/bootstrap.min.js", False),
    ("https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js", False),
    ("https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js", True),
    ("https://cdnjs.cloudflare.com/ajax/libs/jquery-ui/1.13.3/jquery-ui.min.js", False),
    ("https://www.example.com/js/jquery-migrate-1.4.1.min.js", False),
    ("https://cdnjs.cloudflare.com/ajax/libs/bootstrap-datepicker/1.9.0/js/bootstrap-datepicker.min.js", False),
    ("https://www.example.com/wp-includes/js/jquery/jquery.min.js?ver=3.4.1", True),
    ("https://www.example.com/wp-includes/js/jquery/jquery.min.js?ver=3.7.1", False),
    ("https://www.example.com/wp-includes/js/jquery/jquery-migrate.min.js?ver=1.4.1", False),
])
def test_library_detection(src, vulnerable):
    r = scan(f'<script src="{src}" integrity="sha384-x"></script>')
    assert ("source.lib.outdated" in ids(r)) is vulnerable


def test_library_detection_wp_stylesheet():
    r = scan('<link rel="stylesheet" href="/wp-content/themes/t/css/bootstrap.min.css?ver=3.3.7">')
    f = finding(r, "source.lib.outdated")
    assert "bootstrap 3.3.7" in f.evidence


def lib_finding(src: str):
    return finding(scan(f'<script src="{src}" integrity="sha384-x"></script>'), "source.lib.outdated")


@pytest.mark.parametrize("version,expected", [
    ("3.4.0", "CVE-2019-8331"),
    ("4.1.1", "CVE-2018-14040"),
    ("4.3.0", "CVE-2019-8331"),
])
def test_bootstrap_advisories(version, expected):
    f = lib_finding(f"https://cdn.jsdelivr.net/npm/bootstrap@{version}/dist/js/bootstrap.min.js")
    assert expected in f.evidence
    assert "upgrade to 4.3.1 or later" in f.evidence


def test_jquery_advisories_and_upgrade_target():
    f = lib_finding("https://code.jquery.com/jquery-2.2.4.min.js")
    assert f.severity == Severity.MEDIUM
    assert {"CVE-2015-9251", "CVE-2019-11358", "CVE-2020-11022"} <= set(f.evidence.replace(",", " ").split())
    assert "upgrade to 3.5.0 or later" in f.evidence


def test_jquery_ui_is_not_reported_as_jquery():
    f = lib_finding("https://cdnjs.cloudflare.com/ajax/libs/jquery-ui/1.12.1/jquery-ui.min.js")
    assert f.evidence.startswith("jquery-ui 1.12.1 [medium]: CVE-2021-41182")
    assert "upgrade to 1.13.2 or later" in f.evidence


def test_end_of_life_library_has_no_upgrade_target():
    f = lib_finding("https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js")
    assert f.severity == Severity.HIGH
    assert "no fixed release is known; replace the library" in f.evidence
    assert " more;" in f.evidence


def test_library_finding_names_the_database_date():
    r = scan('<script src="https://code.jquery.com/jquery-3.4.1.min.js"></script>')
    date = r.meta["retirejs_db"]
    assert date and f"retire.js database ({date})" in finding(r, "source.lib.outdated").description


def test_retire_severity_is_capped_at_high(monkeypatch):
    repo = retirejs.Repository({"demo": {
        "vulnerabilities": [
            {"below": "1.5.0", "severity": "high", "identifiers": {"CVE": ["CVE-2000-0002"]}},
            {"below": "2.0.0", "severity": "critical", "identifiers": {"CVE": ["CVE-2000-0001"]}},
        ],
        "extractors": {"filename": ["demo-(\u00a7\u00a7version\u00a7\u00a7)\\.js"]},
    }})
    monkeypatch.setattr(source.retirejs, "load", lambda: repo)
    f = lib_finding("/js/demo-1.0.0.js")
    assert f.severity == Severity.HIGH
    assert f.evidence.startswith("demo 1.0.0 [critical]: CVE-2000-0002, CVE-2000-0001; upgrade to 2.0.0 or later")


def test_stale_analytics():
    f = finding(scan("<script>ga('create', 'UA-1234567-1', 'auto');</script>"), "source.tech.stale_analytics")
    assert f.severity == Severity.LOW


def test_csrf_hint_without_token():
    f = finding(scan('<form method="post" action="/contact"><input name="email"></form>'), "source.csrf.hint")
    assert f.severity == Severity.LOW


def test_csrf_token_input_suppresses_hint():
    r = scan('<form method="post" action="/c"><input type="hidden" name="csrfmiddlewaretoken" value="x"></form>')
    assert "source.csrf.hint" not in ids(r)


def test_csrf_meta_suppresses_hint():
    r = scan('<meta name="csrf-token" content="abc"><form method="post" action="/c"></form>')
    assert "source.csrf.hint" not in ids(r)


def test_csrf_samesite_strict_session_is_info():
    r = scan('<form method="post" action="/c"></form>',
             set_cookies=["PHPSESSID=abc; Secure; HttpOnly; SameSite=Strict"])
    assert finding(r, "source.csrf.hint").severity == Severity.INFO


def test_get_forms_do_not_trigger_csrf_hint():
    r = scan('<form method="get" action="/search"><input name="q"></form>')
    assert "source.csrf.hint" not in ids(r)


PAGE = "https://www.example.com/"


def scan_with_scripts(body: str, scripts: dict[str, str] | None = None, url: str = PAGE):
    requested: list[str] = []

    def fetcher(urls):
        requested.extend(urls)
        return [Script(u, scripts[u]) for u in urls if u in (scripts or {})]

    ctx = make_ctx(url, response=make_response(url, body=body))
    ctx.script_fetcher = fetcher
    return source.run(ctx), requested


def test_only_first_party_scripts_are_fetched():
    body = (
        '<script src="/static/app.js"></script>'
        '<script src="/static/app.js#dup"></script>'
        '<script src="https://cdn.example.com/vendor.js"></script>'
        '<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js"></script>'
        '<script type="module" src="/assets/index.js"></script>'
        '<script type="text/template" src="/tpl/row.html"></script>'
        '<script src="data:text/javascript,alert(1)"></script>'
        '<link rel="modulepreload" href="/assets/chunk-a.js">'
        '<link rel="preload" as="script" href="/assets/chunk-b.js">'
        '<link rel="preload" as="style" href="/assets/site.css">'
    )
    _, requested = scan_with_scripts(body)
    assert requested == [
        "https://www.example.com/static/app.js",
        "https://cdn.example.com/vendor.js",
        "https://www.example.com/assets/index.js",
        "https://www.example.com/assets/chunk-a.js",
        "https://www.example.com/assets/chunk-b.js",
    ]


def test_script_count_is_capped():
    body = "".join(f'<script src="/js/{i}.js"></script>' for i in range(source.MAX_SCRIPTS + 5))
    r, requested = scan_with_scripts(body)
    assert len(requested) == source.MAX_SCRIPTS
    assert r.meta["scripts_found"] == source.MAX_SCRIPTS + 5


def test_no_fetcher_means_no_script_requests():
    r = scan('<script src="/static/app.js"></script>')
    assert "scripts_found" not in r.meta


def test_secret_in_bundle_is_reported_with_location():
    js = "var e={region:'eu-west-1',accessKeyId:'AKIAABCDEFGHIJKLMNOP'};"
    r, _ = scan_with_scripts('<script src="/static/app.js"></script>', {f"{PAGE}static/app.js": js})
    f = finding(r, "source.secret.exposed")
    assert f"[in {PAGE}static/app.js]" in f.evidence
    assert r.meta["scripts_scanned"] == 1


def test_secret_repeated_across_bundles_is_reported_once():
    value = "q8Zr3Kd9XvLm2Pw7TbN4Hs6Yc1Fg5Ju0"
    js = f'const c={{client_secret:"{value}"}};'
    body = '<script src="/a.js"></script><script src="/b.js"></script>'
    r, _ = scan_with_scripts(body, {f"{PAGE}a.js": js, f"{PAGE}b.js": js})
    f = finding(r, "source.secret.generic_hint")
    assert f.evidence.count("client_secret") == 1
    assert f"[in {PAGE}a.js]" in f.evidence


def test_firebase_config_in_bundle_covers_key_used_in_page():
    js = f'const app=initializeApp({{apiKey:"{FIREBASE_KEY}",authDomain:"demo.firebaseapp.com",projectId:"demo"}});'
    body = (
        f'<script src="/main.js"></script>'
        f'<script>fetch("https://identitytoolkit.googleapis.com/v1/accounts:lookup?key={FIREBASE_KEY}")</script>'
    )
    r, _ = scan_with_scripts(body, {f"{PAGE}main.js": js})
    assert not {c for c in ids(r) if c.startswith("source.secret.")}


def test_google_key_in_bundle_has_location():
    js = f'var maps={{apiKey:"{OTHER_GOOGLE_KEY}"}};'
    r, _ = scan_with_scripts('<script src="/maps.js"></script>', {f"{PAGE}maps.js": js})
    f = finding(r, "source.secret.google_api_key_hint")
    assert f.evidence == f"{OTHER_GOOGLE_KEY}  [in {PAGE}maps.js]"


@pytest.mark.parametrize("banner,expected", [
    ("/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */", "jquery 3.4.1"),
    ("/*!\n * jQuery JavaScript Library v1.12.4\n */", "jquery 1.12.4"),
    ("/*!\n  * Bootstrap v4.3.0 (https://getbootstrap.com/)\n  */", "bootstrap 4.3.0"),
    ("/**\n * @license AngularJS v1.8.2\n */", "angularjs 1.8.2"),
    ("/*! jQuery v3.7.1 | (c) OpenJS Foundation and other contributors */", None),
    ("/*! jQuery UI - v1.12.1 - 2016-09-14\n* http://jqueryui.com */", "jquery-ui 1.12.1"),
    ("/**\n * @license\n * Lodash <https://lodash.com/>\n */\n;(function(){var VERSION = '4.17.15';", "lodash 4.17.15"),
    ("/*! bootstrap-datepicker v1.9.0 */", None),
])
def test_library_version_banner_in_bundle(banner, expected):
    js = banner + "\n!function(e){'use strict';}(window);"
    r, _ = scan_with_scripts('<script src="/vendor.js"></script>', {f"{PAGE}vendor.js": js})
    if expected is None:
        assert "source.lib.outdated" not in ids(r)
    else:
        f = finding(r, "source.lib.outdated")
        assert expected in f.evidence
        assert f"{PAGE}vendor.js" in f.evidence


def test_library_seen_in_url_and_banner_is_reported_once():
    url = f"{PAGE}js/jquery-3.4.1.min.js"
    r, _ = scan_with_scripts('<script src="/js/jquery-3.4.1.min.js"></script>', {url: "/*! jQuery v3.4.1 */"})
    f = finding(r, "source.lib.outdated")
    assert f.evidence.count("jquery 3.4.1") == 1


def test_clean_page_with_scripts_mentions_them():
    r, _ = scan_with_scripts('<script src="/app.js"></script>', {f"{PAGE}app.js": "console.log(1);"})
    f = finding(r, "source.ok")
    assert "1 first-party script(s)" in f.description
