# Copyright 2026 Vinicius Grippa / myflames contributors
# SPDX-License-Identifier: Apache-2.0
"""Host and port parsing and endpoint matching shared by connections and features."""
import ipaddress
import re

_LOCAL_NAMES = frozenset(("127.0.0.1", "localhost", "::1"))
_IPV4_PART_RE = r"(?:0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*)"
_NUMERIC_HOST_RE = re.compile(r"%s(?:\.%s){0,3}" % (_IPV4_PART_RE, _IPV4_PART_RE))


def _int(value):
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _text(value):
    if value is None:
        return None
    s = str(value).strip()
    return s if s else None


def _norm_host(host):
    if not isinstance(host, str):
        return ""
    text = host.strip().lower()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    return text.rstrip(".")


def _parse_numeric_ipv4(text):
    """Canonicalize BSD/POSIX ``inet_aton`` IPv4 forms (decimal, ``0x`` hex,
    ``0``-prefixed octal; 1 to 4 parts) consistently across platforms."""
    if not _NUMERIC_HOST_RE.fullmatch(text):
        return None
    parts = text.split(".")
    try:
        nums = [
            int(part, 16 if part.startswith("0x") else (8 if part.startswith("0") else 10))
            for part in parts
        ]
    except ValueError:
        return None
    max_last = (1 << (8 * (5 - len(nums)))) - 1
    if any(n > 0xFF for n in nums[:-1]) or nums[-1] > max_last:
        return None
    value = nums[-1]
    for idx, n in enumerate(nums[:-1]):
        value |= n << (24 - 8 * idx)
    return str(ipaddress.IPv4Address(value))


def _host_key(host):
    """A host as compared: a name in lower case without a trailing dot, or an
    IP address in canonical form (IPv4-mapped IPv6 collapsed to IPv4, numeric
    shorthand/padded/hex/octal IPv4 canonicalized with ``inet_aton`` rules)."""
    text = _norm_host(host)
    if not text:
        return ""
    ipv4 = _parse_numeric_ipv4(text)
    if ipv4 is not None:
        text = ipv4
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return text
    return str(getattr(address, "ipv4_mapped", None) or address)


def is_loopback(host):
    """True for a host that names the computer it is used on: localhost and
    names under it, 127.0.0.0/8, ::1 in any spelling, their IPv4-mapped forms,
    and the unspecified 0.0.0.0 and ::. An ``ssh:`` observer value is never
    loopback."""
    key = _host_key(host)
    if not key or key.startswith("ssh:"):
        return False
    if key == "localhost" or key.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(key)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


def _loopback_scope_matches(observer_host, profile_ssh_host=None):
    """True only when *observer_host* is direct (not SSH) and loopback, and
    the saved connection has no ``ssh_host``."""
    if not isinstance(observer_host, str):
        return False
    obs = observer_host.strip()
    if not obs or obs.lower().startswith("ssh:"):
        return False
    return not _text(profile_ssh_host) and is_loopback(obs)


def split_host_port(value, default_port=None):
    """Parse ``host:port`` or ``[ipv6]:port`` into ``(host, port)``."""
    raw = _text(value)
    if not raw:
        return None, default_port
    if raw.startswith("["):
        end = raw.find("]")
        if end > 0:
            host = raw[1:end]
            rest = raw[end + 1:]
            if rest.startswith(":"):
                return host, _int(rest[1:]) or default_port
            return host, default_port
    if raw.count(":") == 1:
        host, port_s = raw.rsplit(":", 1)
        port = _int(port_s)
        if port is not None:
            return host.strip() or None, port
    return raw, default_port


def format_endpoint(host, port):
    h = _text(host) or "?"
    if ":" in h and not h.startswith("["):
        h = "[%s]" % h
    return "%s:%s" % (h, port) if port else h


def _endpoint_matches_profile(host, port, profile_data, observer_host=None):
    """True when ``host:port`` directly names *profile_data*'s connection endpoint.

    Loopback targets match only when both the observer and the saved connection
    are direct on this computer; never through SSH.
    """
    thost = _host_key(host)
    tport = _int(port)
    if not thost or not tport:
        return False
    phost = _host_key(profile_data.get("profile_host") or "127.0.0.1")
    pport = _int(profile_data.get("profile_port"))
    if pport != tport:
        return False
    if is_loopback(thost):
        if not _loopback_scope_matches(observer_host, profile_data.get("ssh_host")):
            return False
        if thost == phost:
            return True
        return thost in _LOCAL_NAMES and phost in _LOCAL_NAMES
    return thost == phost


def reached_host(connection):
    """The host a replica connection reached its server at, for the loopback
    checks below: the connection's host, or for a connection through SSH a
    name that is never this computer ("ssh:bastion"). Through SSH the
    database host (often 127.0.0.1) is as the SSH host sees it."""
    get = connection.get if isinstance(connection, dict) else (lambda name: getattr(connection, name, None))
    ssh = get("ssh_host")
    if isinstance(ssh, str) and ssh.strip():
        return "ssh:" + ssh.strip()
    return get("host")
