"""Normalize observed delivery URLs without contacting them."""
import ipaddress
import re
from urllib.parse import urlsplit

from .common import URL, defang, trim_url

FETCH_COMMAND = re.compile(
    r"""(?:^|[;&|\n])\s*(?:(?:sudo|busybox|nohup|then|do)\s+|timeout\s+\S+\s+|"""
    r"""(?:[\w./-]*/)?(?:sh|bash|dash|ash)\s+-c\s+(?=["'])|[(`"']\s*)*"""
    r"(?:[\w./-]*/)?(?:curl|wget|tftp|scp)(?=\s)",
    re.I,
)
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def command_delivery_urls(text, *, public_only=False):
    for command in FETCH_COMMAND.finditer(text):
        arguments = re.split(r"&&|\|\||[;|\n]", text[command.end():], maxsplit=1)[0]
        yield from delivery_urls(arguments, public_only=public_only)


def delivery_urls(text, *, public_only=True):
    for match in URL.finditer(text):
        raw = trim_url(match.group())
        try:
            parsed = urlsplit(raw)
            host = (parsed.hostname or "").lower().rstrip(".")
            port = parsed.port
        except ValueError:
            continue
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if len(host) > 253 or "." not in host or not all(
                HOST_LABEL.fullmatch(label) for label in host.split(".")
            ):
                continue
            authority = host
            left, _, right = host.rpartition(".")
            safe_host = f"{left}[.]{right}"
        else:
            if "%" in host or (public_only and
                              (not address.is_global or address.is_multicast or address.is_reserved)):
                continue
            if address.version == 6:
                authority = f"[{address.compressed}]"
                safe_host = address.compressed.replace(":", "[:]")
            else:
                authority = str(address)
                left, _, right = authority.rpartition(".")
                safe_host = f"{left}[.]{right}"
        if port is not None and port != {"http": 80, "https": 443, "ftp": 21}[parsed.scheme]:
            authority += f":{port}"
        path = parsed.path or "/"
        if len(path) > 2048 or "\\" in path:
            continue
        safe_url = defang(f"{parsed.scheme}://{authority}{path}")
        if authority.startswith("["):
            safe_url = safe_url.replace(f"[{address.compressed}]", f"[{safe_host}]", 1)
        yield safe_host, safe_url
