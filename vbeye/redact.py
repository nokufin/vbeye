from __future__ import annotations

import re
from collections.abc import Sequence

from vbeye.scoring import CheckerResult

TOKEN_RE = re.compile(r"[\w+/=.\-]{12,}")
COMMENT_VALUE_RE = re.compile(
    r"(?i)((?:password|passwd|pwd|credential|api[_-]?key|api[_-]?token|secret|bearer|access[_-]?token)\s*[:=]\s*)\S+"
)


def mask(value: str) -> str:
    n = min(4, len(value) // 8)
    return f"{value[:n]}...{value[-n:]}" if n else "..."


def redact(results: Sequence[CheckerResult]) -> None:
    secrets = sorted({s for r in results for s in r.secrets}, key=len, reverse=True)
    # Evidence of other findings may hold a key cut short, so its first 12 characters are enough to match.
    patterns = [re.escape(s) for s in secrets]
    patterns += [re.escape(s[:12]) + r"[\w+/=.\-]*" for s in secrets if TOKEN_RE.fullmatch(s)]
    secret_re = re.compile("|".join(patterns)) if patterns else None

    def clean(value):
        if isinstance(value, str):
            return secret_re.sub(lambda m: mask(m.group(0)), value) if secret_re else value
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [clean(v) for v in value]
        return value

    for r in results:
        for f in r.findings:
            if f.check_id == "source.comments.leak":
                f.evidence = COMMENT_VALUE_RE.sub(r"\1...", f.evidence)
            f.title, f.description, f.evidence = clean(f.title), clean(f.description), clean(f.evidence)
        r.meta = clean(r.meta)
        r.error = clean(r.error)
        r.secrets = []
