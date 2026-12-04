"""Classify Singapore Redis command logs without resolving or fetching URLs."""
from dataclasses import dataclass
import re

from .common import ip
from .payload_delivery import (
    BENIGN_HOSTS, command_delivery_urls, command_segments, delivery_urls, parse_arguments,
)

REDIS_NOISE = frozenset({"PING", "INFO", "CLIENT", "KEYS", "SCAN", "AUTH"})
LUA_COMMANDS = frozenset({"EVAL", "EVALSHA", "SCRIPT"})
CRON_PATH = re.compile(r"(?:^|/)(?:cron(?:\.[\w-]+)?|crontabs)(?:/|$)", re.I)
SSH_PATH = re.compile(r"(?:^|/)\.ssh(?:/|$)")
CRON_PREFIX = re.compile(
    r"^\s*(?:@(?:reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)\s+"
    r"|(?:[0-9*/?,\-]+[ \t]+){5})", re.I,
)
SHELL = re.compile(
    r"""(?:^|[;&|\n])\s*(?:(?:sudo|busybox|nohup)\s+|[\w./-]+/)*"""
    r"""(?:curl|wget|fetch|tftp|python[23]?|perl|bash|sh)(?=\s|$)""", re.I,
)
SSH_KEY = re.compile(r"(?:^|\s)(?:ssh-rsa|ssh-ed25519)\s+[A-Za-z0-9+/]+={0,2}(?=\s|$)")
LUA_SHELL = re.compile(r"""\b(?:os\.execute|io\.popen)\s*\(\s*(["'])(.*?)\1""", re.S)
PYTHON = re.compile(r"^\s*(?:[\w./-]+/)?python(?:[23](?:\.\d+)?)?\s+-c\s+")
URLLIB = re.compile(
    r"""(?:\burllib\.request\.|\b)(?:urlretrieve|urlopen)\s*\(\s*(["'])(https?://[^"'\s]+)\1""",
    re.I,
)
REDIS_SKIP_HOSTS = BENIGN_HOSTS | {"example.com", "example.net", "example.org", "example.invalid",
                                  "invalid", "test", "localhost", "local", "internal"}


def redis_arguments(event):
    args = event.get("args")
    return args if isinstance(args, list) and all(isinstance(value, str) for value in args) else []


def script_argument(cmd, args):
    if cmd in {"EVAL", "EVALSHA"}:
        return args[0] if args else ""
    return args[1] if cmd == "SCRIPT" and len(args) >= 2 and args[0].upper() == "LOAD" else ""


def shell_lines(value):
    return [CRON_PREFIX.sub("", line, count=1) for line in value.splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def redis_delivery_urls(cmd, args, excluded_ips):
    if cmd == "SET" and len(args) >= 2:
        commands = shell_lines(args[1])
    elif cmd in {"EVAL", "EVALSHA"}:
        commands = [match[2] for match in LUA_SHELL.finditer(script_argument(cmd, args))]
    elif cmd == "SYSTEM.EXEC":
        commands = [" ".join(args)]
    else:
        return set()
    filters = dict(public_only=True, benign_hosts=REDIS_SKIP_HOSTS, excluded_ips=excluded_ips)
    urls = set()
    for command in commands:
        urls.update(command_delivery_urls(command, explicit_http_only=True, **filters))
        for segment in command_segments(command):
            match = PYTHON.match(segment)
            if not match:
                continue
            positional, _ = parse_arguments(segment[match.end():], "")
            if not positional or "urllib" not in positional[0]:
                continue
            for call in URLLIB.finditer(positional[0]):
                urls.update(delivery_urls(call[2], require_path_for_domains=True, **filters))
    return urls


def public_master(args, excluded_ips):
    if len(args) != 2 or not re.fullmatch(r"[0-9]{1,5}", args[1]) or not 0 < int(args[1]) <= 65535:
        return False
    try:
        address = ip(args[0])
    except ValueError:
        return False
    return (address.is_global and not address.is_multicast and not address.is_reserved
            and not getattr(address, "is_site_local", False) and address not in excluded_ips)


@dataclass
class RedisSession:
    directory: str = ""
    master: bool = False
    module: bool = False

    def tags(self, cmd, args, excluded_ips):
        if cmd == "CONFIG" and len(args) == 3 and args[0].upper() == "SET":
            setting = args[1].lower()
            if setting == "dir":
                self.directory = args[2]
            elif setting == "dbfilename":
                self.module = args[2].lower().endswith(".so")
                if self.module and self.master:
                    return {"redis-module"}
        elif cmd in {"SLAVEOF", "REPLICAOF"}:
            self.master = public_master(args, excluded_ips)
            if self.master and self.module:
                return {"redis-module"}
        elif cmd == "MODULE" and len(args) >= 2 and args[0].upper() == "LOAD":
            self.module = True
            if self.master:
                return {"redis-module"}
        elif cmd == "SET" and len(args) >= 2:
            if CRON_PATH.search(self.directory) and any(SHELL.search(line) for line in shell_lines(args[1])):
                return {"redis-cron"}
            if SSH_PATH.search(self.directory) and SSH_KEY.search(args[1]):
                return {"redis-sshkey"}
        elif cmd in LUA_COMMANDS:
            script = script_argument(cmd, args)
            if "package.loadlib" in script or ("string.rep" in script and "collectgarbage" in script):
                return {"redis-lua-rce"}
        return set()
