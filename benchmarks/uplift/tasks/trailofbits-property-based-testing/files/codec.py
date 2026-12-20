"""Compact query-string codec used by our share links."""
from urllib.parse import quote, unquote


def encode(params: dict[str, str]) -> str:
    return "&".join(f"{quote(k, safe='')}={quote(v, safe='')}" for k, v in sorted(params.items()))


def decode(text: str) -> dict[str, str]:
    if not text:
        return {}
    out = {}
    for pair in text.split("&"):
        key, _, value = pair.partition("=")
        out[unquote(key)] = unquote(value)
    return out
