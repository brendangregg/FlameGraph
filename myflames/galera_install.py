"""Validate the Galera installation facts a saved recovery record may hold."""

import copy
import ipaddress
import re


def _config_problem(install):
    """A normal start requires explicit effective facts, including environment."""
    if isinstance(install, dict) and install.get("unit") == "mysql@bootstrap.service":
        return ("mysql@bootstrap.service is a bootstrap unit, not a distinct normal unit. "
                "Read the actual normal unit and its effective startup configuration before starting nodes.")
    config = install.get("config") if isinstance(install, dict) else None
    if not isinstance(config, dict) or type(config.get("wsrep_new_cluster")) is not bool:
        return ("Read the effective startup configuration, service arguments and environment: "
                "wsrep_cluster_address and whether --wsrep-new-cluster is persistent are unknown.")
    if config["wsrep_new_cluster"] or config.get("bootstrap_address") is True:
        return "Remove the persistent bootstrap option or address and re-read the effective startup configuration before starting nodes."
    address = config.get("wsrep_cluster_address")
    if not isinstance(address, str) or not address.startswith("gcomm://"):
        return "Read the effective wsrep_cluster_address with its peer addresses before starting nodes."
    # G/gcomm/src/pc.cpp:75-100 treats an empty or wildcard host as a
    # bootstrap and disables pc.recovery, including gcomm://0.0.0.0.
    authority, separator, options = address[8:].partition("?")
    if not authority or separator or any(char.isspace() for char in authority):
        return "Read a non-bootstrap wsrep_cluster_address without unverified URI options before starting nodes."
    for peer in authority.split(","):
        match = re.fullmatch(r"(?:\[([0-9a-fA-F:.]+)\]|([A-Za-z0-9_.-]+))(?::([0-9]{1,5}))?", peer)
        if match is None or (match.group(3) and not 1 <= int(match.group(3)) <= 65535):
            return "Read valid peer addresses in wsrep_cluster_address before starting nodes."
        host = match.group(1) or match.group(2)
        # Python 3.9.5+ rejects leading zeros in IPv4 text, older versions
        # accept them (and some resolvers read them as octal): judge dotted
        # decimal here so the result does not depend on the Python version.
        if match.group(2) and re.fullmatch(r"[0-9.]+", host) and not re.fullmatch(
                r"(?:(?:0|[1-9][0-9]{0,2})\.){3}(?:0|[1-9][0-9]{0,2})", host):
            return "Read unambiguous peer addresses in wsrep_cluster_address before starting nodes."
        try:
            if ipaddress.ip_address(host).is_unspecified:
                return "Remove the wildcard bootstrap address from wsrep_cluster_address and re-read the effective startup configuration."
        except ValueError:
            if match.group(1) or re.fullmatch(r"[0-9.]+", host):
                return "Read unambiguous peer addresses in wsrep_cluster_address before starting nodes."
    return None


def _path(value, field):
    if value is None:
        return None
    if (not isinstance(value, str) or not value.startswith("/") or ".." in value
            or re.fullmatch(r"[A-Za-z0-9_./-]+", value) is None):
        raise ValueError("%s must be an absolute path using only letters, digits, _, ., / and -, without '..'." % field)
    return value.rstrip("/") or "/"


def _unit(value):
    if value is None:
        return None
    # A service name or a concrete instance, never a template or a pattern.
    # Permit systemd's escaped bytes, then quote the complete unit for a shell.
    # Require a leading letter or digit so omitting "--" after the systemctl
    # verb can never turn a unit name into an option.
    atom = r"(?:[A-Za-z0-9:_.-]|\\x[0-9a-fA-F]{2})+"
    head = r"[A-Za-z0-9](?:[A-Za-z0-9:_.-]|\\x[0-9a-fA-F]{2})*"
    if (not isinstance(value, str) or len(value) > 255
            or re.fullmatch(head + r"(?:@" + atom + r")?\.service", value) is None):
        raise ValueError("unit must be one exact systemd service name, including its instance when applicable.")
    return value


def _installation(value):
    if not isinstance(value, dict) or value.get("kind") not in ("systemd", "mysqld", "unknown"):
        raise ValueError("Expected an install record with kind systemd, mysqld or unknown.")
    result = copy.deepcopy(value)
    for field in ("datadir", "state_dir"):
        result[field] = _path(value.get(field), field)
    result["unit"] = _unit(value.get("unit"))
    user = value.get("os_user")
    if user is not None and (not isinstance(user, str) or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,31}", user) is None):
        raise ValueError("os_user must be a portable operating-system account name of at most 32 characters.")
    result["os_user"] = user
    config = result.get("config")
    if config is not None and not isinstance(config, dict):
        raise ValueError("config must contain verified startup facts or be None.")
    if isinstance(config, dict):
        if "defaults_file" in config:
            config["defaults_file"] = _path(config["defaults_file"], "defaults_file")
        if "bootstrap_unit" in config:
            config["bootstrap_unit"] = _unit(config["bootstrap_unit"])
    return result
