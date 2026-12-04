"""Normalize observed delivery URLs without contacting them."""
import ipaddress
import re
import shlex

import yaml
from urllib.parse import urlsplit

from .common import ROOT, URL, defang, ip, trim_url

COMMAND_PREFIX = (
    r"""^\s*(?:(?:sudo|busybox|nohup|then|do)\s+|timeout\s+\S+\s+|[("\']\s*)*"""
)
FETCH_COMMAND = re.compile(
    COMMAND_PREFIX + r"(?:[\w./-]*/)?(?P<utility>curl|wget|tftp|ftpget|scp)(?=\s)", re.I,
)
HTTP_FETCH_COMMAND = re.compile(
    COMMAND_PREFIX + r"(?:[\w./-]*/)?(?P<utility>curl|wget|fetch|tftp)(?=\s)", re.I,
)
SHELL_WRAPPER = re.compile(
    COMMAND_PREFIX + r"""(?:[\w./-]*/)?(?:sh|bash|dash|ash)\s+-c\s+(?=["'])""", re.I,
)
SHELL_TOKENS = re.compile(r"""'[^']*'|"(?:\\.|[^"\\])*"|\\.|(?P<separator>&&|\|\||[;&|\n])""")
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def load_host_list(path):
    return {
        host for line in path.read_text(encoding="utf-8").splitlines()
        if (host := line.partition("#")[0].strip().lower().rstrip("."))
    }


def host_matches(host, allowlist):
    return any(host == allowed or host.endswith("." + allowed) for allowed in allowlist)


BENIGN_HOSTS = load_host_list(ROOT / "config/benign_url_hosts.txt")
SHARED_HOSTS = load_host_list(ROOT / "config/shared_hosting_hosts.txt")
EXCLUDED_IPS = frozenset(
    ip(value) for value in yaml.safe_load(
        (ROOT / "config/hygiene.yaml").read_text(encoding="utf-8")
    )["excluded_ips"]
)


def is_shared_hosting(host, shared_hosts=None):
    host = host.replace("[.]", ".").lower().rstrip(".")
    return host_matches(host, SHARED_HOSTS if shared_hosts is None else shared_hosts)



SCHEMELESS = re.compile(r"[a-z0-9.-]+(?::[0-9]+)?/.+", re.I)
OPTION_VALUES = {
    "curl": {"o", "H", "A", "u", "d", "x", "e", "b", "c", "F", "T", "X",
             "--url", "--header", "--user-agent", "--output", "--user", "--data", "--proxy",
             "--referer", "--cookie", "--cookie-jar", "--form", "--upload-file", "--request"},
    "wget": {"o", "O", "U", "P", "i", "t", "T", "--header", "--user-agent", "--output",
             "--output-document", "--output-file", "--user", "--password", "--post-data",
             "--post-file", "--directory-prefix", "--input-file"},
    "ftpget": {"u", "p", "P", "--username", "--password", "--port"},
    "tftp": {"r", "l", "b", "t"},
}


def parse_arguments(arguments, utility):
    try:
        lexer = shlex.shlex(arguments, posix=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        lexer.escape = ""
        tokens = list(lexer)
    except ValueError:
        tokens = [token.strip("\"'") for token in arguments.split()]
    positional, options = [], {}
    parse_options = True
    tokens = iter(tokens)
    for token in tokens:
        if parse_options and token == "--":
            parse_options = False
        elif parse_options and token.startswith("--"):
            name, equals, value = token.partition("=")
            options[name] = (value if equals else next(tokens, "")) if (
                name in OPTION_VALUES.get(utility, ())
            ) else ""
        elif parse_options and token.startswith("-") and token != "-":
            for index, flag in enumerate(token[1:], 2):
                if flag in OPTION_VALUES.get(utility, ()):
                    options[flag] = token[index:] or next(tokens, "")
                    break
                options[flag] = ""
        else:
            positional.append(token)
    return positional, options


def inferred_urls(utility, positional, options):
    if utility in {"curl", "wget"}:
        for token in positional:
            if SCHEMELESS.fullmatch(token):
                yield f"http://{token}"
    elif utility == "ftpget" and len(positional) in {2, 3}:
        host, remote = positional[0], positional[-1]
        port = options.get("P", options.get("--port", ""))
        if "@" not in host and (not port or port.isascii() and port.isdecimal()):
            yield f"ftp://{host}{':' + port if port else ''}/{remote.lstrip('/')}"
    elif utility == "tftp" and "p" not in options:
        remote = options.get("r", "")
        if len(positional) in {3, 4} and "c" in options and positional[-2].lower() == "get":
            positional, remote = positional[:-2], positional[-1]
        if remote and len(positional) in {1, 2}:
            host = positional[0]
            port = positional[1] if len(positional) == 2 else ""
            if "@" not in host and (not port or port.isascii() and port.isdecimal()):
                yield f"tftp://{host}{':' + port if port else ''}/{remote.lstrip('/')}"


def command_segments(text):
    start = 0
    for token in SHELL_TOKENS.finditer(text):
        if token["separator"]:
            yield text[start:token.start()]
            start = token.end()
    yield text[start:]


def command_delivery_urls(text, *, public_only=False, benign_hosts=None, excluded_ips=None,
                          explicit_http_only=False):
    filters = dict(public_only=public_only, benign_hosts=benign_hosts,
                   excluded_ips=excluded_ips, require_path_for_domains=True)
    fetch_command = HTTP_FETCH_COMMAND if explicit_http_only else FETCH_COMMAND
    pending = [(text, 0)]
    while pending:
        source, depth = pending.pop()
        for segment in command_segments(source):
            command = fetch_command.match(segment)
            if not command:
                wrapper = SHELL_WRAPPER.match(segment)
                if wrapper and depth < 4:
                    arguments, _ = parse_arguments(segment[wrapper.end():], "")
                    if arguments:
                        pending.append((arguments[0], depth + 1))
                continue
            utility = command["utility"].lower()
            positional, options = parse_arguments(segment[command.end():], utility)
            targets = positional + ([options["--url"]] if "--url" in options else [])
            explicit = [token for token in targets if URL.match(token)]
            if explicit_http_only:
                targets = [token for token in explicit if token.lower().startswith(("http://", "https://"))]
            else:
                targets = explicit or inferred_urls(utility, positional, options)
            for token in targets:
                yield from delivery_urls(token, **filters)


def delivery_urls(text, *, public_only=True, benign_hosts=None, excluded_ips=None,
                  require_path_for_domains=False):
    if benign_hosts is None:
        benign_hosts = BENIGN_HOSTS
    if excluded_ips is None:
        excluded_ips = EXCLUDED_IPS
    for match in URL.finditer(text):
        raw = trim_url(match.group())
        try:
            parsed = urlsplit(raw)
            host = (parsed.hostname or "").lower().rstrip(".")
            port = parsed.port
        except ValueError:
            continue
        if host_matches(host, benign_hosts):
            continue
        path = parsed.path or "/"
        try:
            address = ipaddress.ip_address(host)
            if "%" in host:
                continue
        except ValueError:
            if not path.strip("/") and (require_path_for_domains or is_shared_hosting(host)):
                continue
            if len(host) > 253 or "." not in host or not all(
                HOST_LABEL.fullmatch(label) for label in host.split(".")
            ):
                continue
            authority = host
            left, _, right = host.rpartition(".")
            safe_host = f"{left}[.]{right}"
        else:
            effective = getattr(address, "ipv4_mapped", None) or address
            if effective in excluded_ips or host in excluded_ips or (public_only and (
                not effective.is_global or effective.is_multicast or effective.is_reserved
                or getattr(effective, "is_site_local", False)
            )):
                continue
            if address.version == 6:
                authority = f"[{address.compressed}]"
                safe_host = address.compressed.replace(":", "[:]")
            else:
                authority = str(address)
                left, _, right = authority.rpartition(".")
                safe_host = f"{left}[.]{right}"
        if port is not None and port != {"http": 80, "https": 443, "ftp": 21, "tftp": 69}[parsed.scheme]:
            authority += f":{port}"
        if len(path) > 2048 or "\\" in path:
            continue
        safe_url = defang(f"{parsed.scheme}://{authority}{path}")
        if authority.startswith("["):
            safe_url = safe_url.replace(f"[{address.compressed}]", f"[{safe_host}]", 1)
        yield safe_host, safe_url
