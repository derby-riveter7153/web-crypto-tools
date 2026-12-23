"""Reading secrets: hidden on a terminal, one line from standard input otherwise."""

from __future__ import annotations

import getpass
import sys


def read_secret(prompt: str) -> str:
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    line = sys.stdin.readline()
    if not line:
        raise EOFError("no secret on standard input")
    return line.rstrip("\r\n")


def read_secret_twice(prompt: str, again: str = "Again: ") -> str:
    first = read_secret(prompt)
    if read_secret(again) != first:
        raise ValueError("the two entries differ")
    return first
