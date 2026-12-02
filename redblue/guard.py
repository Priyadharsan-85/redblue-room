"""Scope guard: the Red agent may only ever touch loopback targets.

This is a hard stop, not a warning. The hackathon brief asks for attacks in a
*controlled environment*; this module is what makes that true in code.
"""
from urllib.parse import urlparse

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}


class TargetNotAllowed(Exception):
    pass


def assert_local_target(url: str) -> str:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or host not in LOOPBACK_HOSTS:
        raise TargetNotAllowed(
            f"Refusing to test {url!r}: only loopback targets (127.0.0.1/localhost) are allowed."
        )
    return url.rstrip("/")
