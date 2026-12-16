from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from urllib.parse import urlparse

from vbeye.net import Page, Script

ScriptFetcher = Callable[[Sequence[str]], list[Script]]


@dataclass
class ScanContext:
    url: str
    timeout: int
    page: Page
    script_fetcher: ScriptFetcher | None = None

    @property
    def host(self) -> str:
        return (urlparse(self.url).hostname or "").lower()
