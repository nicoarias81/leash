"""leash — parse and match an authorized pentest scope file.

Scope file format (JSON):
{
  "target": "crAPI lab",
  "authorization": "local lab, owned by me",
  "allowed_hosts": ["127.0.0.1", "localhost", "*.lab.local"],
  "allowed_cidrs": ["192.168.10.0/24"],
  "notes": "..."
}

Target extraction is deliberately not regex-only.  A URL regex misses
userinfo (`https://user:pw@host/`), bracketed IPv6, decimal/hex/octal IPv4
spellings, and any hostname outside a closed TLD list; a missing target used
to mean "allowed" in the hook, which is fail-open.  Instead we shell-split
the command line and parse each token as a URL, an IP literal, or a hostname,
and we report lines we cannot resolve so the enforce-mode hook can fail closed.
"""

import ipaddress
import json
import os
import re
import shlex
import socket
from urllib.parse import urlsplit

MAX_TEXT = 200_000

class ScopeError(Exception):
    pass


# the active scope, set by the plugin's register/_reload; engine reads this
CURRENT = {"scope": None}


def normalize_host(host: str) -> str:
    host = (host or "").strip().lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host.rstrip(".")


# --- command recognition ---------------------------------------------------

# Commands that can open a connection.  A bare token ("intranet") is only
# treated as a host when a network command is actually running; otherwise
# "cat file.txt" would look like a remote target.
_NETWORK_COMMANDS = {
    "ssh", "scp", "sftp", "nc", "ncat", "netcat", "wget", "curl", "telnet",
    "ftp", "socat", "tftp", "sshpass", "nmap",
}

# Commands whose first non-option token is the host (the port/name follows).
_HOST_FIRST_COMMANDS = {
    "ssh", "nc", "ncat", "netcat", "telnet", "ftp", "socat",
}

# Commands that take several positional URLs/remote refs (curl, wget) or a
# remote ref (git clone/fetch/...).
_URL_POSITIONAL_COMMANDS = {"curl", "wget", "git"}

_SHELL_COMMANDS = {
    "bash", "sh", "zsh", "dash", "ksh", "fish", "python", "python3",
    "node", "perl", "ruby", "php", "pwsh",
}

# How each shell/interpreter takes its script/command string.
_EXEC_FLAGS = {
    "bash": {"-c", "--command"},
    "sh": {"-c", "--command"},
    "zsh": {"-c", "--command"},
    "dash": {"-c", "--command"},
    "ksh": {"-c", "--command"},
    "fish": {"-c", "--command"},
    "python": {"-c"},
    "python3": {"-c"},
    "node": {"-e", "--eval"},
    "perl": {"-e"},
    "ruby": {"-e"},
    "php": {"-r"},
    "pwsh": {"-Command", "-c", "--command"},
}

# Options that consume the next token.  Kept to flags these tools document;
# an unlisted flag is treated as boolean, which can over-extract a value but
# never silently drops a host that is itself a URL.
_VALUE_OPTIONS = {
    "curl": {
        "-o", "--output", "-d", "--data", "--data-binary", "--data-raw",
        "--data-urlencode", "-H", "--header", "-u", "--user", "-F", "--form",
        "--form-string", "-b", "--cookie", "--resolve", "--connect-to",
        "--interface", "--bind", "--proxy", "-x", "--cacert", "--cert",
        "--key", "--pass", "--cert-type", "--key-type", "--pinnedpubkey",
        "--proxy-cacert", "--proxy-cert", "--proxy-key", "-K", "--config",
        "-A", "--user-agent", "-e", "--referer", "--max-time",
        "--connect-timeout", "--retry", "--retry-delay", "--min-time",
        "--limit-rate", "--speed-time",
    },
    "wget": {
        "-O", "--output-document", "-o", "--output-file", "--header",
        "--user", "--ask-password", "--post-data", "--input-file",
        "--load-cookies", "--save-cookies", "--ca-certificate",
        "--certificate", "--private-key", "--bind-address", "--execute",
    },
    "ssh": {
        "-i", "--identity", "-p", "--port", "-l", "--login", "-o", "--option",
        "-J", "--proxyjump", "-D", "--dynamic-forward", "-L", "--local-forward",
        "-R", "--remote-forward", "-S", "--proxycommand", "-w", "--tunnel",
        "-b", "--proxy-command", "-c", "--ciphers", "-F", "--config",
        "-E", "--log-file",
    },
    "scp": {
        "-i", "--identity", "-P", "--port", "-p", "-l", "--login",
        "-o", "--option", "-J", "--proxyjump", "-S", "--ssh", "-F", "--config",
    },
    "sftp": {
        "-i", "--identity", "-P", "--port", "-l", "--login", "-o", "--option",
        "-J", "--proxyjump", "-S", "--ssh", "-F", "--config",
        "-b", "--batch-file",
    },
    "nc": {
        "-p", "--source-port", "-s", "--source", "-w", "--wait",
        "-i", "--interval", "-q", "--quit", "-o", "--output-dir",
    },
    "ncat": {
        "--source", "--source-port", "--proxy", "--proxy-type", "--ssl",
        "--recv-only", "--send-only",
    },
    "netcat": {
        "-p", "--source-port", "-s", "--source", "-w", "--wait",
        "-i", "--interval", "-q", "--quit",
    },
    "nmap": {
        "-p", "--port", "-sN", "--scan-type", "-oX", "--xml",
        "-oN", "--normal", "-oG", "--grep", "--script", "-e", "--log-dir",
    },
    "sshpass": {
        "-f", "--file", "-d", "--disable-prompt", "-p", "--password",
    },
}

_WRAPPERS = {"sudo", "doas", "time", "nohup", "nice", "ionice", "stdbuf",
             "command", "env", "timeout"}


def _basename(token: str) -> str:
    return token.rsplit("/", 1)[-1]


def _takes_value(command: str, option: str) -> bool:
    if command == "env":
        return option in {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}
    if command in {"sudo", "doas"}:
        return option in {"-u", "--user", "-g", "--group", "-C", "--chroot",
                          "-p", "--prompt", "-T", "--timeout"}
    return option in _VALUE_OPTIONS.get(command, set())


def _command_index(tokens):
    """Index of the real command, skipping sudo/env/time/nice wrappers."""
    i = 0
    while i < len(tokens):
        word = _basename(tokens[i])
        if word not in _WRAPPERS:
            return i
        i += 1
        if word == "env":
            while i < len(tokens) and "=" in tokens[i] and not tokens[i].startswith("-"):
                i += 1
            while i < len(tokens) and tokens[i].startswith("-"):
                i += 2 if _takes_value("env", tokens[i]) else 1
        elif word in {"sudo", "doas"}:
            while i < len(tokens) and tokens[i].startswith("-"):
                i += 2 if _takes_value(word, tokens[i]) else 1
        elif word == "timeout":
            if i < len(tokens) and re.fullmatch(r"\d+(?:[smhd])?", tokens[i]):
                i += 1
        elif word in {"nice", "ionice"}:
            if i < len(tokens) and tokens[i].startswith("-"):
                i += 2 if _takes_value(word, tokens[i]) else 1
        elif word in {"nohup", "stdbuf", "command"}:
            continue
    return None


def _parse_ip_literal(token: str):
    """Return a canonical IP for decimal/hex/octal/dotted IPv4 and IPv6."""
    token = token.strip()
    if token.startswith("[") and token.endswith("]"):
        token = token[1:-1]
    if ":" in token:
        try:
            return str(ipaddress.ip_address(token))
        except ValueError:
            return None
    # inet_aton accepts decimal, hex (0x), octal (leading 0) and short forms.
    if (re.fullmatch(r"0[xX][0-9A-Fa-f]+", token)
            or re.fullmatch(r"\d{7,}", token)
            or ("." in token and re.fullmatch(r"[0-9A-Fa-fxX.]+", token))):
        try:
            return str(ipaddress.ip_address(socket.inet_aton(token)))
        except OSError:
            return None
    return None


def _looks_like_ipv6(token: str) -> bool:
    return token.count(":") >= 2 or (token.count(":") == 1 and token.startswith("["))


def _valid_hostname(host: str, allow_single: bool):
    host = (host or "").strip().lower().rstrip(".")
    if not host or len(host) > 253:
        return None
    if host == "localhost":
        return "localhost"
    if ":" in host:
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            return None
    labels = host.split(".")
    if not allow_single and len(labels) < 2:
        return None
    for label in labels:
        if not label or len(label) > 63:
            return None
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label):
            return None
    return host


def _host_from_url(url: str):
    """Host from a URL, with userinfo stripped and IPv6 brackets handled by
    urlsplit.  Returns a canonical IP for IP-literal hosts."""
    try:
        parts = urlsplit(url)
        host = parts.hostname  # lowercases, strips [], drops userinfo
    except ValueError:
        return None
    if not host:
        return None
    ip = _parse_ip_literal(host)
    if ip:
        return ip
    return _valid_hostname(host, allow_single=False)


def _host_token(token: str, allow_single: bool = False):
    """Parse one token as host[:port][/path] / user@host / URL / IP."""
    if not token or token.startswith("-"):
        return None
    if "://" in token or token.startswith("//"):
        return _host_from_url(token)
    if "@" in token:
        left, right = token.rsplit("@", 1)
        if ":" in left:  # user:pass@host
            return _host_from_url("//" + right)
        return _host_from_url("//" + right)  # user@host[:port][/path]
    if re.fullmatch(r"[A-Za-z]:[\\/].*", token):  # Windows path
        return None
    if _looks_like_ipv6(token):
        return _parse_ip_literal(token)
    if ":" in token:  # scp-like host:path, or host:port
        head, _, rest = token.partition(":")
        if not rest.isdigit():
            host = _valid_hostname(head, allow_single)
            if host:
                return host
    head = re.split(r"[/?#]", token, maxsplit=1)[0]
    if not head:
        return None
    ip = _parse_ip_literal(head)
    if ip:
        return ip
    match = re.fullmatch(r"(\[[^\]]+\]|[A-Za-z0-9][A-Za-z0-9.\-]*)(?::\d+)?", head)
    if not match:
        return None
    return _valid_hostname(match.group(1).strip("[]"), allow_single)


def _looks_like_remote_ref(token: str) -> bool:
    """A scp-style ref such as git@github.com:org/repo.git or
    example.shop/path — a host followed by a path/port, not a bare filename."""
    if re.fullmatch(r"[A-Za-z]:[\\/].*", token):
        return False
    if "@" in token:
        after = token.rsplit("@", 1)[1]
        head = re.split(r"[/:]", after, maxsplit=1)[0]
        return _valid_hostname(head, False) is not None
    if ":" in token and not _looks_like_ipv6(token):
        head, _, rest = token.partition(":")
        return _valid_hostname(head, True) is not None and not rest.isdigit()
    if "/" in token:
        head = token.split("/", 1)[0]
        return _valid_hostname(head, False) is not None
    return False


def _extract_global(tokens):
    """URLs, userinfo URLs, IP literals and scp-style refs anywhere in a line."""
    targets = set()
    for token in tokens:
        if "://" in token:
            host = _host_from_url(token)
            if host:
                targets.add(host)
        elif "@" in token and ":" in token.split("@", 1)[0]:
            # user:pass@host (no scheme)
            host = _host_from_url("//" + token.rsplit("@", 1)[1])
            if host:
                targets.add(host)
        elif _looks_like_remote_ref(token):
            host = _host_from_url("//" + token)
            if host:
                targets.add(host)
    for token in tokens:
        ip = _parse_ip_literal(token)
        if ip:
            targets.add(ip)
    return targets


def _host_position_hosts(tokens, start):
    """Hosts from the network command's positional arguments.

    Returns (hosts, has_positional).  A command with only flags (e.g.
    `curl --version`) has no positional and is not a violation.
    """
    cmd = _basename(tokens[start])
    if cmd == "sshpass":
        # sshpass [-f file|-d dir|-p pw|-e] command [args...]
        i = start + 1
        while i < len(tokens):
            token = tokens[i]
            if token == "-e":
                i += 1
                continue
            if token in {"-f", "-d", "-p"}:
                i += 2
                continue
            if token.startswith("-p") and len(token) > 2:
                i += 1
                continue
            if token.startswith("-"):
                i += 1
                continue
            return _host_position_hosts(tokens, i)
        return [], False

    if cmd in {"scp", "sftp"}:
        # scp/sftp take source and destination; both may be remote
        # (host:path or user@host:path).  Collect every positional that looks
        # like a remote ref; a lone bare positional is the host.
        i = start + 1
        positionals = []
        while i < len(tokens):
            token = tokens[i]
            if token.startswith("-"):
                i += 2 if _takes_value(cmd, token) else 1
                continue
            positionals.append(token)
            i += 1
        hosts = []
        for token in positionals:
            if _looks_like_remote_ref(token):
                host = _host_token(token, allow_single=True)
                if host:
                    hosts.append(host)
        if not hosts and len(positionals) == 1:
            host = _host_token(positionals[0], allow_single=True)
            if host:
                hosts.append(host)
        return hosts, bool(positionals)

    if cmd in _HOST_FIRST_COMMANDS:
        i = start + 1
        while i < len(tokens):
            token = tokens[i]
            if token.startswith("-"):
                i += 2 if _takes_value(cmd, token) else 1
                continue
            host = _host_token(token, allow_single=True)
            return ([host] if host else []), True
        return [], False

    # curl/wget/git: every positional is a URL or remote ref.
    hosts = []
    has_positional = False
    first = True
    i = start + 1
    while i < len(tokens):
        token = tokens[i]
        if token.startswith("-"):
            i += 2 if _takes_value(cmd, token) else 1
            continue
        has_positional = True
        host = _host_token(token, allow_single=first and cmd != "git")
        if host:
            hosts.append(host)
        first = False
        i += 1
    return hosts, has_positional


def _value_targets(value: str):
    """Targets hidden in an option value (ssh -o ProxyCommand=..., curl -H ...)."""
    found = set()
    candidates = [value]
    if "=" in value and not value.startswith("="):
        candidates.append(value.split("=", 1)[1])
    for candidate in candidates:
        candidate = candidate.strip()
        if not candidate:
            continue
        if ("://" in candidate
                or re.match(r"^(?:ssh|scp|sftp|curl|wget|nc|ncat|netcat|socat|telnet|ftp|nmap)\b", candidate)):
            inner, _ = _extract_line(candidate)
            found |= inner
    return found


def _option_value_targets(tokens, start, command):
    found = set()
    i = start + 1
    while i < len(tokens):
        token = tokens[i]
        if token.startswith("-") and _takes_value(command, token):
            if i + 1 < len(tokens):
                found |= _value_targets(tokens[i + 1])
            i += 2
            continue
        i += 1
    return found


_URL_EMBEDDED_RE = re.compile(r"""https?://[^\s'"<>)]+""", re.I)


def _exec_string_targets(value: str, depth: int = 0):
    """Targets in a shell/interpreter script string.

    Splits on shell control operators and also finds URLs embedded in code
    (`urllib.request.urlopen('http://...')`) and hands each to the same parser.
    """
    targets = set()
    problems = []
    for segment in re.split(r"[;&|]+", value):
        if not segment.strip():
            continue
        line_targets, line_problems = _extract_line(segment, depth + 1)
        targets |= line_targets
        problems.extend(line_problems)
    for match in _URL_EMBEDDED_RE.finditer(value):
        host = _host_from_url(match.group(0).rstrip(".,;:)]}'\""))
        if host:
            targets.add(host)
    return targets, problems


def _extract_line(line: str, depth: int = 0):
    """Targets and unresolved problems for one shell line."""
    try:
        tokens = shlex.split(line)
    except ValueError as exc:
        return set(), [f"unparsable command line {line[:80]!r}: {exc}"]
    if not tokens:
        return set(), []

    start = _command_index(tokens)
    if start is None:
        return set(), []
    cmd = _basename(tokens[start])
    targets = _extract_global(tokens)
    targets |= _option_value_targets(tokens, start, cmd)
    problems = []

    if cmd in _SHELL_COMMANDS and depth < 3:
        # Nested `bash -c '...'`, `python -c ...`, etc.  Parse the string so a
        # remote command hidden behind an interpreter is still visible.
        i = start + 1
        flag = None
        while i < len(tokens):
            token = tokens[i]
            if token in _EXEC_FLAGS.get(cmd, set()):
                flag = token
                i += 1
                break
            if token.startswith("--command=") or token.startswith("--eval="):
                flag = token.split("=", 1)[0]
                i += 1
                break
            i += 1
        if flag is not None and i < len(tokens):
            inner_targets, inner_problems = _exec_string_targets(tokens[i], depth + 1)
            targets |= inner_targets
            problems.extend(inner_problems)

    if cmd in _NETWORK_COMMANDS:
        hosts, has_positional = _host_position_hosts(tokens, start)
        targets.update(hosts)
        harmless_flags = {"--help", "-h", "--version", "-V"}
        if has_positional and not hosts and not (set(tokens) & harmless_flags):
            problems.append(
                f"network command {cmd!r} with positional arguments but no extractable host"
            )
    return targets, problems


def _iter_strings(value, depth: int = 0):
    """Strings inside tool args (dict/list), skipping dict keys."""
    if depth > 8:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _iter_strings(item, depth + 1)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            yield from _iter_strings(item, depth + 1)


def extract_targets_checked(text):
    """Return (targets, problems).

    problems is non-empty when a network-capable command could not be resolved
    to a host.  In enforce mode callers MUST fail closed when problems is
    non-empty; audit mode logs the problem and allows.

    Accepts raw strings or structured tool args (dict/list); structured args
    are scanned field-by-field so JSON braces never corrupt a hostname.
    """
    if isinstance(text, (dict, list, tuple, set)):
        targets, problems = set(), []
        for chunk in _iter_strings(text):
            chunk_targets, chunk_problems = extract_targets_checked(chunk)
            targets |= chunk_targets
            problems.extend(chunk_problems)
        return targets, problems
    if not text:
        return set(), []
    if len(text) > MAX_TEXT:
        return set(), [f"argument text exceeds {MAX_TEXT} chars; refusing to guess"]
    targets = set()
    problems = []
    for line in text.splitlines():
        line_targets, line_problems = _extract_line(line)
        targets |= line_targets
        problems.extend(line_problems)
    return targets, problems


def extract_targets(text: str) -> set:
    """Pull candidate network targets out of arbitrary tool-argument text."""
    targets, _problems = extract_targets_checked(text)
    return targets


class Scope:
    def __init__(self, data: dict, path: str):
        self.path = path
        self.target = str(data.get("target") or "unspecified")
        self.authorization = str(data.get("authorization") or "")
        self.hosts = {normalize_host(h) for h in data.get("allowed_hosts", []) if h}
        self.wildcards = set()
        for h in list(self.hosts):
            if h.startswith("*."):
                self.hosts.discard(h)
                self.wildcards.add(h[2:])
        self.networks = []
        for cidr in data.get("allowed_cidrs", []):
            try:
                self.networks.append(ipaddress.ip_network(str(cidr), strict=False))
            except ValueError as exc:
                raise ScopeError(f"invalid CIDR {cidr!r} in {path}: {exc}")

    def allows(self, host: str) -> bool:
        host = normalize_host(host)
        if not host:
            return False
        if host in self.hosts:
            return True
        for suffix in self.wildcards:
            if host == suffix or host.endswith("." + suffix):
                return True
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(ip in net for net in self.networks)

    def summary(self) -> str:
        hosts = ", ".join(sorted(self.hosts | {f"*.{w}" for w in self.wildcards})) or "none"
        nets = ", ".join(str(n) for n in self.networks) or "none"
        return f"target={self.target} hosts=[{hosts}] cidrs=[{nets}]"


def load_scope(path: str) -> Scope:
    if not path:
        raise ScopeError("no scope file configured (plugins.entries.leash.scope_file)")
    if not os.path.isfile(path):
        raise ScopeError(f"scope file not found: {path}")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise ScopeError(f"scope file unreadable: {path}: {exc}")
    if not isinstance(data, dict):
        raise ScopeError(f"scope file must be a JSON object: {path}")
    if not data.get("allowed_hosts") and not data.get("allowed_cidrs"):
        raise ScopeError(f"scope file has no allowed_hosts/allowed_cidrs: {path}")
    return Scope(data, path)