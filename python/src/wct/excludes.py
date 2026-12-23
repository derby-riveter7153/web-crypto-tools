"""Exclude patterns (spec/archive.md section 5.4).

Paths are relative to the source folder, with "/" between components, as str (non-UTF-8
bytes as surrogate escapes, the way os gives them).
"""

from __future__ import annotations

import re

DEFAULT_EXCLUDES_VERSION = 1
DEFAULT_EXCLUDES = (
    ".DS_Store", "._*", ".Spotlight-V100/", ".fseventsd/", ".Trashes/", ".Trash/",
    ".TemporaryItems/", ".DocumentRevisions-V100/", ".PKInstallSandboxManager/",
    ".PKInstallSandboxManager-SystemSoftware/", ".apdisk", ".com.apple.timemachine.donotpresent",
    ".AppleDouble/", ".AppleDB/", ".AppleDesktop/", "Icon\r", "Thumbs.db", "ehthumbs.db",
    "desktop.ini",
)


class PatternError(ValueError):
    pass


def _translate(glob: str) -> str:
    """A glob to a regex: * and ? don't cross '/', [...] is a set."""
    out, i, n = [], 0, len(glob)
    while i < n:
        c = glob[i]
        i += 1
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = i
            if j < n and glob[j] in "!^":
                j += 1
            if j < n and glob[j] == "]":
                j += 1
            while j < n and glob[j] != "]":
                j += 1
            if j >= n:
                raise PatternError(f"unclosed [ in {glob!r}")
            body = glob[i:j]
            i = j + 1
            neg = body[:1] in ("!", "^")
            if neg:
                body = body[1:]
            body = body.replace("\\", "\\\\").replace("/", "")
            out.append(f"[^/{body}]" if neg else f"[{body}]")
        else:
            out.append(re.escape(c))
    return "".join(out)


class Pattern:
    def __init__(self, text: str):
        if not text or text in ("/", "//"):
            raise PatternError("empty pattern")
        self.text = text
        self.dir_only = text.endswith("/")
        body = text[:-1] if self.dir_only else text
        self.anchored = "/" in body
        body = body.lstrip("/")
        if not body or any(p in ("", ".", "..") for p in body.split("/")):
            raise PatternError(f"bad pattern {text!r}")
        self.regex = re.compile(_translate(body) + r"\Z", re.DOTALL)

    def matches(self, path: str, is_dir: bool) -> bool:
        if self.dir_only and not is_dir:
            return False
        target = path if self.anchored else path.rsplit("/", 1)[-1]
        return self.regex.match(target) is not None


class Excludes:
    def __init__(self, patterns: list[str] | tuple[str, ...] = (), defaults: bool = True):
        self.user = [Pattern(p) for p in patterns]
        self.defaults = [Pattern(p) for p in DEFAULT_EXCLUDES] if defaults else []

    def match(self, path: str, is_dir: bool) -> str | None:
        """The pattern excluding this entry, or None. Excluded directories aren't entered."""
        for p in self.defaults + self.user:
            if p.matches(path, is_dir):
                return p.text
        return None


def validate(patterns: list[str]) -> None:
    for p in patterns:
        Pattern(p)
