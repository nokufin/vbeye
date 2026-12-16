# Port of the matching in retire.js (node/lib/retire.js, Apache-2.0) for its jsrepository.json.
# "func" extractors are skipped: they need a JavaScript runtime.
from __future__ import annotations

import functools
import hashlib
import json
import re
from dataclasses import dataclass
from importlib import resources
from urllib.parse import urlparse

VERSION_PLACEHOLDER = "§§version§§"
VERSION_RE = r"[0-9][0-9.a-z_\-]+"
MIN_SUFFIX_RE = re.compile(r"[.-]min$")
# Bundlers put content hashes where a version would be (svelte-890f984e77ad.js).
CONTENT_HASH_RE = re.compile(r"[0-9a-f]{7,}")
REPLACEMENT_RE = re.compile(r"/(.*[^\\])/([^/]+)/")


@dataclass(frozen=True)
class Vulnerability:
    below: str | None
    at_or_above: str | None
    severity: str
    identifiers: tuple[str, ...]
    summary: str
    excludes: tuple[str, ...]

    def affects(self, version: str) -> bool:
        if self.below and is_at_or_above(version, self.below):
            return False
        if self.at_or_above and not is_at_or_above(version, self.at_or_above):
            return False
        return version not in self.excludes


@dataclass
class Component:
    vulnerabilities: list[Vulnerability]
    uri: list[re.Pattern]
    filename: list[re.Pattern]
    filecontent: list[re.Pattern]
    filecontentreplace: list[tuple[re.Pattern, str]]
    hashes: dict[str, str]


class Repository:
    def __init__(self, data: dict, date: str = ""):
        self.date = date
        self.skipped_patterns = 0
        self.ignored_uris: list[re.Pattern] = []
        self.components: dict[str, Component] = {}
        for name, entry in data.items():
            ex = entry["extractors"]
            if name == "dont check":
                self.ignored_uris = self._compile(ex["uri"])
            elif name != "retire-example":
                self.components[name] = Component(
                    vulnerabilities=[_vulnerability(v) for v in entry["vulnerabilities"]],
                    uri=self._compile(ex.get("uri", [])),
                    filename=self._compile(f"^{p}$" for p in ex.get("filename", [])),
                    filecontent=self._compile(ex.get("filecontent", [])),
                    filecontentreplace=self._compile_replacements(ex.get("filecontentreplace", [])),
                    hashes=ex.get("hashes", {}),
                )

    def _compile(self, patterns) -> list[re.Pattern]:
        compiled = []
        for p in patterns:
            try:
                compiled.append(re.compile(p.replace(VERSION_PLACEHOLDER, VERSION_RE)))
            except re.error:  # JavaScript allows variable-width lookbehind, Python does not
                self.skipped_patterns += 1
        return compiled

    def _compile_replacements(self, patterns: list[str]) -> list[tuple[re.Pattern, str]]:
        out = []
        for p in patterns:
            pattern, template = REPLACEMENT_RE.fullmatch(p).groups()
            out += [(c, re.sub(r"\$(\d)", r"\\\1", template)) for c in self._compile([pattern])]
        return out

    def scan_uri(self, uri: str) -> list[tuple[str, str]]:
        if any(p.search(uri) for p in self.ignored_uris):
            return []
        filename = urlparse(uri).path.rsplit("/", 1)[-1]
        found = []
        for name, c in self.components.items():
            versions = _versions(c.uri, uri) + _versions(c.filename, filename)
            found += [(name, v) for v in versions if not CONTENT_HASH_RE.fullmatch(v)]
        return list(dict.fromkeys(found))

    def scan_content(self, content: str) -> list[tuple[str, str]]:
        text = content.replace("\r\n", "\n").replace("\r", "\n")
        found = [(name, v) for name, c in self.components.items() for v in _versions(c.filecontent, text)]
        if not found:
            found = [
                (name, MIN_SUFFIX_RE.sub("", m.expand(template)))
                for name, c in self.components.items()
                for pattern, template in c.filecontentreplace
                for m in pattern.finditer(text)
            ]
        if not found:
            digest = hashlib.sha1(text.encode("utf-8")).hexdigest()
            found = [(name, c.hashes[digest]) for name, c in self.components.items() if digest in c.hashes]
        return list(dict.fromkeys(found))

    def vulnerabilities(self, component: str, version: str) -> list[Vulnerability]:
        return [v for v in self.components[component].vulnerabilities if v.affects(version)]

    def fixed_version(self, component: str, version: str) -> str | None:
        vulns = self.components[component].vulnerabilities
        bounds = {b for v in vulns if (b := _release_bound(v.below))}
        clean = [b for b in bounds
                 if not is_at_or_above(version, b) and not any(v.affects(b) for v in vulns)]
        return min(clean, key=lambda b: [int(p) for p in b.split(".")], default=None)


def _vulnerability(raw: dict) -> Vulnerability:
    ids = raw["identifiers"]
    github_id = ids.get("githubID")
    return Vulnerability(
        below=raw.get("below"),
        at_or_above=raw.get("atOrAbove"),
        severity=raw["severity"],
        identifiers=tuple(ids.get("CVE") or ([github_id] if github_id else [])),
        summary=ids.get("summary", ""),
        excludes=tuple(raw.get("excludes", [])),
    )


def _versions(patterns: list[re.Pattern], text: str) -> list[str]:
    return [MIN_SUFFIX_RE.sub("", m.group(1)) for p in patterns for m in p.finditer(text)]


# The database writes "all of 3.x" as below 3.999.999 and "no fix" as below 999.999.999.
def _release_bound(below: str | None) -> str | None:
    if not below or not re.fullmatch(r"\d+(\.\d+)*", below):
        return None
    release, unbounded, _ = below.partition("999")
    if not unbounded:
        return below
    parts = [int(p) for p in release.split(".") if p]
    if not parts:
        return None
    parts[-1] += 1
    return ".".join(map(str, parts + [0] * (3 - len(parts))))


def is_at_or_above(version: str, other: str) -> bool:
    a, b = ([int(p) if p.isdecimal() else p for p in re.split(r"[.+-]", v)] for v in (version, other))
    length = max(len(a), len(b))
    for x, y in zip(a + [0] * (length - len(a)), b + [0] * (length - len(b)), strict=True):
        if type(x) is not type(y):
            return isinstance(x, int)  # 1.2.3 ranks above 1.2.3-beta
        if x != y:
            return x > y
    return True


@functools.lru_cache(maxsize=1)
def load() -> Repository:
    base = resources.files("vbeye") / "data" / "retirejs"
    data = json.loads((base / "jsrepository.json").read_text(encoding="utf-8"))
    meta = json.loads((base / "SOURCE.json").read_text(encoding="utf-8"))
    return Repository(data, meta["date"])
