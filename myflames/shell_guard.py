"""Same-session guard for MySQL Shell actions and the read-only AdminAPI call the write policy recognizes."""
import json
import math
import re

from .perf_common import _number

#: What myflames passes to MySQL Shell: an instance as host:port (IPv6
#: bracketed), a cluster name in the characters MySQL Shell allows (letters,
#: digits, _ - ., not starting with a digit: Sh/modules/adminapi/common/
#: common.cc validate_name). Anything else is not offered.
_ADDRESS = re.compile(r"(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.-]+):[0-9]{1,5}")
#: All three topology methods first appear in Shell 8.0.14 (absent in
#: 8.0.13): mysql-shell tag 8.0.14, modules/adminapi/mod_dba_cluster.cc:132-142.
#: The session server and every group member need MySQL 8.0.13:
#: modules/adminapi/cluster/topology_configuration_command.cc:49-54, 231-245;
#: mysql-server tag mysql-8.0.13, plugin/group_replication/src/udf/
#: udf_multi_primary.cc:87-94 registers the UDF (absent in mysql-8.0.12).
# Option-file loading first appears in Shell 8.0.32 (shell_options.cc:
# 205-214,887-891 at that tag). Earlier methods cannot use our credentials.
SHELL_MIN_VERSION = (8, 0, 32)
# Capability gates are independent of the credential-file floor above.
# Untagged mysql-shell source citations below refer to commit 9104d2f0b.
# mysql-shell @8.0.27 modules/adminapi/mod_dba_cluster_set.cc:90-115;
# @9.0.0 modules/adminapi/mod_dba_cluster_set.cc:91 and cluster_set/api_options.cc:195-202.
SHELL_CLUSTERSET_MIN_VERSION = (8, 0, 27)

IDENTITY_MISMATCH_MARKER = "MYFLAMES_IDENTITY_MISMATCH"
_GUARD_ACK_EXPR = (
    '_myflames_guard_ok = __import__("os").environ.get("MYFLAMES_SHELL_GUARD_OK", ""); '
    'print(_myflames_guard_ok if _myflames_guard_ok.startswith("MYFLAMES_GUARD_OK:") '
    'else "MYFLAMES_GUARD_OK:" + _myflames_guard_ok, flush=True)'
)
_PY_MIN_INT = -(1 << 63)
_PY_MAX_INT = (1 << 64) - 1
_INSTANCE_MARKER = "r'myflames:instance "
_CLUSTERSET_MARKER = "r'myflames:clusterset "
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
_ROUTING_KEYS = ("target_cluster", "invalidated_cluster_policy", "stats_updates_frequency",
                 "use_replica_primary_as_rw", "read_only_targets",
                 "unreachable_quorum_allowed_traffic", "tags", "guideline")
_ROUTER_GUIDELINE_ATTRS = ("ROEndpoint", "RWEndpoint", "RWSplitEndpoint",
                           "ROXEndpoint", "RWXEndpoint", "LocalCluster")

# Static Python routing check executed from line 1 before ClusterSet switchover,
# failover, removal and routing-option changes. Re-reads v2_cs_clustersets,
# v2_routers, v2_clusters and (when a guideline is active) routing_guidelines
# plus guideline-evaluated instance and Router attributes inside one
# REPEATABLE READ consistent read-only snapshot on Shell's global session,
# comparing canonical type-strict JSON and SHA-256 guideline hashes.
_ROUTING_GUARD_CODE = (
    "import hashlib as _mf_hashlib, json as _mf_json\n"
    "_mf_keys = ('target_cluster', 'invalidated_cluster_policy', 'stats_updates_frequency',\n"
    "            'use_replica_primary_as_rw', 'read_only_targets',\n"
    "            'unreachable_quorum_allowed_traffic', 'tags', 'guideline')\n"
    "_mf_rtr_attrs = ('ROEndpoint', 'RWEndpoint', 'RWSplitEndpoint',\n"
    "                 'ROXEndpoint', 'RWXEndpoint', 'LocalCluster')\n"
    "def _mf_no_const(_v):\n"
    "    raise ValueError('non-JSON constant')\n"
    "def _mf_canon(_v):\n"
    "    return _mf_json.dumps(_v, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)\n"
    "def _mf_json_opt(_raw):\n"
    "    if _raw is None:\n"
    "        return None\n"
    "    if isinstance(_raw, (bytes, bytearray)):\n"
    "        _raw = _raw.decode('utf-8')\n"
    "    if type(_raw) is not str:\n"
    "        raise ValueError('json value not string')\n"
    "    return _mf_canon(_mf_json.loads(_raw, parse_constant=_mf_no_const))\n"
    "def _mf_opts(_raw):\n"
    "    if _raw is None:\n"
    "        return {}\n"
    "    if isinstance(_raw, (bytes, bytearray)):\n"
    "        _raw = _raw.decode('utf-8')\n"
    "    if type(_raw) is not str:\n"
    "        raise ValueError('options not string')\n"
    "    _obj = _mf_json.loads(_raw, parse_constant=_mf_no_const)\n"
    "    if type(_obj) is not dict:\n"
    "        raise ValueError('options not object')\n"
    "    _mf_canon(_obj)\n"
    "    return {_k: _obj[_k] for _k in _mf_keys if _k in _obj}\n"
    "def _mf_txt(_v):\n"
    "    return _v if _v not in (None, '') else None\n"
    "_mf_tx = False\n"
    "try:\n"
    "    session.run_sql('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')\n"
    "    session.run_sql('START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY')\n"
    "    _mf_tx = True\n"
    "    _mf_cs_rows = [\n"
    "        _r for _r in session.run_sql(\n"
    "            'SELECT clusterset_id, domain_name, CAST(view_id AS CHAR), router_options '\n"
    "            'FROM mysql_innodb_cluster_metadata.v2_cs_clustersets'\n"
    "        ).fetch_all()\n"
    "        if _r is not None and len(_r) >= 4 and type(_r[1]) is str and _r[1] == myflames_identity['name']\n"
    "    ]\n"
    "    if (len(_mf_cs_rows) != 1 or type(_mf_cs_rows[0][0]) is not str or\n"
    "            _mf_cs_rows[0][0] != myflames_routing['clusterset_id'] or\n"
    "            type(_mf_cs_rows[0][2]) is not str or\n"
    "            _mf_cs_rows[0][2] != myflames_identity['view_id']):\n"
    "        raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "    _mf_defaults = _mf_opts(_mf_cs_rows[0][3])\n"
    "    if _mf_canon(_mf_defaults) != _mf_canon(myflames_routing['defaults']):\n"
    "        raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "    _mf_cids = set(myflames_routing['cluster_ids'])\n"
    "    _mf_r_rows = session.run_sql(\n"
    "        'SELECT r.router_id, r.clusterset_id, r.cluster_id, r.router_name, r.address, r.options '\n"
    "        'FROM mysql_innodb_cluster_metadata.v2_routers AS r'\n"
    "    ).fetch_all()\n"
    "    _mf_routers = []\n"
    "    for _r in _mf_r_rows:\n"
    "        if _r is None or len(_r) < 6:\n"
    "            raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "        _sid, _cid = _mf_txt(_r[1]), _mf_txt(_r[2])\n"
    "        if (_sid is not None and type(_sid) is not str) or (_cid is not None and type(_cid) is not str):\n"
    "            raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "        if _sid != myflames_routing['clusterset_id'] and not (_sid is None and _cid in _mf_cids):\n"
    "            continue\n"
    "        _rid = _r[0]\n"
    "        if _rid is not None and type(_rid) is not int:\n"
    "            raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "        _addr = _mf_txt(_r[4])\n"
    "        _rname = _mf_txt(_r[3]) or ''\n"
    "        if (_addr is not None and type(_addr) is not str) or type(_rname) is not str:\n"
    "            raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "        _mf_routers.append({\n"
    "            'id': _rid,\n"
    "            'name': ('%s::%s' % (_addr, _rname)) if _addr is not None else None,\n"
    "            'clusterset_id': _sid,\n"
    "            'cluster_id': _cid,\n"
    "            'options': _mf_opts(_r[5]),\n"
    "        })\n"
    "    _mf_routers.sort(key=_mf_canon)\n"
    "    _mf_expected_routers = sorted(myflames_routing['routers'], key=_mf_canon)\n"
    "    if _mf_canon(_mf_routers) != _mf_canon(_mf_expected_routers):\n"
    "        raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "    _mf_needed_cids = set(_mf_cids) | {_rt['cluster_id'] for _rt in _mf_routers if _rt['cluster_id'] is not None}\n"
    "    _mf_cl_rows = session.run_sql(\n"
    "        'SELECT cluster_id, router_options FROM mysql_innodb_cluster_metadata.v2_clusters'\n"
    "    ).fetch_all()\n"
    "    _mf_clusters = {}\n"
    "    for _r in _mf_cl_rows:\n"
    "        if _r is None or len(_r) < 2:\n"
    "            raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "        _cid = _mf_txt(_r[0])\n"
    "        if _cid is None:\n"
    "            continue\n"
    "        if type(_cid) is not str:\n"
    "            raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "        if _cid not in _mf_needed_cids:\n"
    "            continue\n"
    "        if _cid in _mf_clusters:\n"
    "            raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "        _mf_clusters[_cid] = _mf_opts(_r[1])\n"
    "    if set(_mf_clusters) != _mf_needed_cids or _mf_canon(_mf_clusters) != _mf_canon(myflames_routing['clusters']):\n"
    "        raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "    _mf_gids = set()\n"
    "    for _opt in [_mf_defaults] + list(_mf_clusters.values()) + [_rt['options'] for _rt in _mf_routers]:\n"
    "        _gid = _opt.get('guideline')\n"
    "        if _gid is not None:\n"
    "            if type(_gid) is not str or not _gid:\n"
    "                raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "            _mf_gids.add(_gid)\n"
    "    if _mf_gids != set(myflames_routing['guidelines'].keys()):\n"
    "        raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "    if _mf_gids:\n"
    "        if myflames_routing.get('guideline_attributes') is None:\n"
    "            raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "        _mf_g_rows = session.run_sql(\n"
    "            'SELECT guideline_id, guideline FROM mysql_innodb_cluster_metadata.routing_guidelines'\n"
    "        ).fetch_all()\n"
    "        _mf_seen = {}\n"
    "        for _r in _mf_g_rows:\n"
    "            if _r is None or len(_r) < 2:\n"
    "                continue\n"
    "            _gid = _mf_txt(_r[0])\n"
    "            if type(_gid) is not str or _gid not in _mf_gids:\n"
    "                continue\n"
    "            if _gid in _mf_seen:\n"
    "                raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "            _raw = _r[1]\n"
    "            if isinstance(_raw, (bytes, bytearray)):\n"
    "                _raw = _raw.decode('utf-8')\n"
    "            if type(_raw) is not str:\n"
    "                raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "            _doc = _mf_json.loads(_raw, parse_constant=_mf_no_const)\n"
    "            if type(_doc) is not dict:\n"
    "                raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "            _mf_seen[_gid] = _mf_hashlib.sha256(_mf_canon(_doc).encode('ascii')).hexdigest()\n"
    "        if _mf_seen != myflames_routing['guidelines']:\n"
    "            raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "        _mf_gi_rows = session.run_sql(\n"
    "            \"SELECT instance_id, cluster_id, mysql_server_uuid, label, endpoint, \"\n"
    "            \"attributes->'$.tags', attributes->'$.instance_type' \"\n"
    "            \"FROM mysql_innodb_cluster_metadata.v2_instances\"\n"
    "        ).fetch_all()\n"
    "        _mf_g_insts = []\n"
    "        for _r in _mf_gi_rows:\n"
    "            if _r is None or len(_r) < 7:\n"
    "                raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "            _cid = _mf_txt(_r[1])\n"
    "            if _cid not in _mf_needed_cids:\n"
    "                continue\n"
    "            _iid = _r[0]\n"
    "            if _iid is not None and type(_iid) is not int:\n"
    "                raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "            _suuid = _mf_txt(_r[2])\n"
    "            _lbl, _ep = _r[3], _r[4]\n"
    "            if ((_suuid is not None and type(_suuid) is not str) or\n"
    "                    (_lbl is not None and type(_lbl) is not str) or\n"
    "                    (_ep is not None and type(_ep) is not str)):\n"
    "                raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "            _mf_g_insts.append({\n"
    "                'id': _iid,\n"
    "                'cluster_id': _cid,\n"
    "                'server_uuid': _suuid,\n"
    "                'label': _lbl,\n"
    "                'endpoint': _ep,\n"
    "                'tags': _mf_json_opt(_r[5]),\n"
    "                'instance_type': _mf_json_opt(_r[6]),\n"
    "            })\n"
    "        _mf_gr_rows = session.run_sql(\n"
    "            \"SELECT r.router_id, r.clusterset_id, r.cluster_id, \"\n"
    "            \"r.attributes->'$.ROEndpoint', r.attributes->'$.RWEndpoint', \"\n"
    "            \"r.attributes->'$.RWSplitEndpoint', r.attributes->'$.ROXEndpoint', \"\n"
    "            \"r.attributes->'$.RWXEndpoint', r.attributes->'$.LocalCluster' \"\n"
    "            \"FROM mysql_innodb_cluster_metadata.v2_routers AS r\"\n"
    "        ).fetch_all()\n"
    "        _mf_g_routers = []\n"
    "        for _r in _mf_gr_rows:\n"
    "            if _r is None or len(_r) < 9:\n"
    "                raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "            _sid, _cid = _mf_txt(_r[1]), _mf_txt(_r[2])\n"
    "            if (_sid is not None and type(_sid) is not str) or (_cid is not None and type(_cid) is not str):\n"
    "                raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "            if _sid != myflames_routing['clusterset_id'] and not (_sid is None and _cid in _mf_cids):\n"
    "                continue\n"
    "            _rid = _r[0]\n"
    "            if _rid is not None and type(_rid) is not int:\n"
    "                raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "            _mf_g_routers.append({\n"
    "                'id': _rid,\n"
    "                'clusterset_id': _sid,\n"
    "                'cluster_id': _cid,\n"
    "                'attributes': {_k: _mf_json_opt(_r[_i]) for _i, _k in enumerate(_mf_rtr_attrs, start=3)},\n"
    "            })\n"
    "        _mf_g_insts.sort(key=_mf_canon)\n"
    "        _mf_g_routers.sort(key=_mf_canon)\n"
    "        _mf_expected_attrs = {\n"
    "            'instances': sorted(myflames_routing['guideline_attributes']['instances'], key=_mf_canon),\n"
    "            'routers': sorted(myflames_routing['guideline_attributes']['routers'], key=_mf_canon),\n"
    "        }\n"
    "        if _mf_canon({'instances': _mf_g_insts, 'routers': _mf_g_routers}) != _mf_canon(_mf_expected_attrs):\n"
    "            raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "except Exception:\n"
    "    raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH') from None\n"
    "finally:\n"
    "    if _mf_tx:\n"
    "        try:\n"
    "            session.run_sql('COMMIT')\n"
    "        except Exception:\n"
    "            raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH') from None\n"
)

# Static Python probe executed from line 1 before create_replica_cluster.
# Target host, port and UUID arrive only as data in myflames_target_spec;
# the password comes only from the 0600 file named by MYFLAMES_SHELL_PASSWORD_FILE.
_TARGET_PROBE_CODE = (
    "import json as _mf_json, os as _mf_os\n"
    "myflames_target = None\n"
    "_mf_pw = None\n"
    "try:\n"
    "    myflames_target_options = dict(shell.parse_uri(session.uri).items())\n"
    "    myflames_target_options.pop('socket', None)\n"
    "    myflames_target_options.pop('schema', None)\n"
    "    myflames_target_options['scheme'] = 'mysql'\n"
    "    myflames_target_options['host'] = myflames_target_spec['host']\n"
    "    myflames_target_options['port'] = myflames_target_spec['port']\n"
    "    with open(_mf_os.getenv('MYFLAMES_SHELL_PASSWORD_FILE'), encoding='utf-8') as _mf_f:\n"
    "        _mf_pw = _mf_json.load(_mf_f)\n"
    "    myflames_target = shell.open_session(myflames_target_options, _mf_pw)\n"
    "    _mf_pw = None\n"
    "    myflames_target_uuid = myflames_target.run_sql('SELECT @@global.server_uuid').fetch_one()\n"
    "    if (myflames_target_uuid is None or len(myflames_target_uuid) == 0 or\n"
    "            myflames_target_uuid[0] != myflames_target_spec['server_uuid']):\n"
    "        raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH')\n"
    "except Exception:\n"
    "    raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH') from None\n"
    "finally:\n"
    "    _mf_pw = None\n"
    "    if myflames_target is not None:\n"
    "        try:\n"
    "            myflames_target.close()\n"
    "        except Exception:\n"
    "            raise RuntimeError('MYFLAMES_IDENTITY_MISMATCH') from None\n"
)


def _split_address(address):
    """('host', port or None) from 'host:port', '[v6]:port' or 'host'."""
    address = (address or "").strip()
    if not address:
        return None, None
    match = re.match(r"^\[([^\]]+)\](?::(\d+))?$", address)
    if match:
        return match.group(1), (_number(match.group(2)) or None) if match.group(2) else None
    if address.count(":") == 1:
        host, port = address.rsplit(":", 1)
        # Port 0 means the node did not know its client port when it
        # registered the address (see PORT_ZERO_NOTE).
        return host or None, (_number(port) or None) if port.isdigit() else None
    return address, None


def _py_escape_string(value, reject_surrogates=True):
    """Inner body of a single-line pure-ASCII Python double-quoted string."""
    out = []
    for ch in value:
        code = ord(ch)
        if reject_surrogates and 0xd800 <= code <= 0xdfff:
            raise ValueError(
                "Text values in MySQL Shell scripts cannot contain unpaired Unicode surrogate code points."
            )
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "<":
            out.append("\\u003c")
        elif code < 0x20 or (0x7f <= code <= 0xffff):
            out.append("\\u%04x" % code)
        elif code > 0xffff:
            out.append("\\U%08x" % code)
        else:
            out.append(ch)
    return "".join(out)


def py_literal(value, sort_keys=False):
    """Strict JSON-compatible value as a single-line pure-ASCII Python literal.

    Never concatenates untrusted text into code. Escapes '<' as \\u003c and
    uses \\uXXXX / \\UXXXXXXXX escapes so newlines, U+2028, NUL, quotes,
    triple quotes, backslashes and non-BMP characters round-trip byte-exact
    in Python 3. Refuses unpaired Unicode surrogates (U+D800-U+DFFF, which
    Shell's Python converter turns into None) and integers outside Shell's
    signed/unsigned 64-bit numeric range (-2**63 .. 2**64-1, which Shell turns
    into strings).
    """
    if value is None:
        return "None"
    if isinstance(value, bool):
        return "True" if value else "False"
    if isinstance(value, int):
        if value < _PY_MIN_INT or value > _PY_MAX_INT:
            raise ValueError(
                "Integer values in MySQL Shell scripts must be between %d and %d."
                % (_PY_MIN_INT, _PY_MAX_INT)
            )
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite numbers are not valid JSON values.")
        return repr(value)
    if isinstance(value, str):
        return '"' + _py_escape_string(value, reject_surrogates=True) + '"'
    if isinstance(value, list):
        return "[" + ", ".join(py_literal(item, sort_keys=sort_keys) for item in value) + "]"
    if isinstance(value, dict):
        items = value.items()
        if any(not isinstance(k, str) for k in value):
            raise TypeError("Dictionary keys must be strings.")
        if sort_keys:
            items = sorted(items)
        parts = ["%s: %s" % (py_literal(k), py_literal(v, sort_keys=sort_keys)) for k, v in items]
        return "{" + ", ".join(parts) + "}"
    raise TypeError("Unsupported value type for MySQL Shell script: %s" % type(value).__name__)


def _marker_json(value):
    """Canonical ASCII JSON safe inside a Python single-quoted string literal."""
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False)
            .replace("<", "\\u003c")
            .replace("'", "\\u0027"))


def _py(value):
    """Strict JSON-compatible value as a single-line pure-ASCII Python literal."""
    return py_literal(value)


def _clusterset_shell_version(version, minimum):
    if tuple(version or ()) < minimum:
        raise ValueError("This MySQL Shell call needs version %s or later." % ".".join(str(n) for n in minimum))


def _clusterset_call(method, arguments, options=None):
    values = [_py(value) for value in arguments]
    if options:
        values.append(_py(options))
    return "myflames_cluster_set.%s(%s)" % (method, ", ".join(values))


def _shell_check_clusterset(version):
    # mysql-shell/modules/adminapi/cluster_set/api_options.cc:207, status.cc:340,423:
    # extended level 1 includes topology, channel and GTID consistency detail.
    _clusterset_shell_version(version, SHELL_CLUSTERSET_MIN_VERSION)
    call = _clusterset_call("status", [], {"extended": 1})
    return ('print(__import__("json").dumps(%s, indent=2, allow_nan=False, '
            'default=lambda v: dict(v.items()) if hasattr(v, "items") else list(v)))' % call)


def _instance_target(value):
    """Validate a reviewed instance endpoint without accepting connection options."""
    from .dbops import _TARGET_UUID
    if not isinstance(value, dict) or set(value) != {"address", "server_uuid"}:
        raise ValueError("The reviewed instance target is missing or invalid. Nothing was sent.")
    address, uuid = value["address"], value["server_uuid"]
    if (not isinstance(address, str) or len(address) > 1024 or not _ADDRESS.fullmatch(address) or
            not isinstance(uuid, str) or not _TARGET_UUID.fullmatch(uuid)):
        raise ValueError("The reviewed instance address or server UUID is invalid. Nothing was sent.")
    host, port = _split_address(address)
    if not host or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("The reviewed instance address has an invalid port. Nothing was sent.")
    return {"address": address, "server_uuid": uuid}


def _canonical_json_optional(value, what):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("The reviewed %s is invalid. Nothing was sent." % what)
    def _reject_constant(_):
        raise ValueError("non-JSON constant")
    try:
        parsed = json.loads(value, parse_constant=_reject_constant)
        return json.dumps(parsed, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        raise ValueError("The reviewed %s is not valid JSON. Nothing was sent." % what) from None


def _validate_clusterset_routing(routing):
    """Validate and canonicalize ClusterSet routing options, cluster options,
    guideline hashes and guideline-evaluated attributes."""
    expected_keys = {"clusterset_id", "cluster_ids", "defaults", "clusters",
                     "routers", "guidelines", "guideline_attributes"}
    if not isinstance(routing, dict) or set(routing) != expected_keys:
        raise ValueError("The reviewed ClusterSet routing identity is missing or invalid. Nothing was sent.")
    cs_id = routing["clusterset_id"]
    cluster_ids = routing["cluster_ids"]
    defaults = routing["defaults"]
    clusters = routing["clusters"]
    routers = routing["routers"]
    guidelines = routing["guidelines"]
    guideline_attributes = routing["guideline_attributes"]
    if (not isinstance(cs_id, str) or not cs_id or
            not isinstance(cluster_ids, list) or not cluster_ids or
            any(not isinstance(cid, str) or not cid for cid in cluster_ids)):
        raise ValueError("The reviewed ClusterSet routing identifiers are missing or invalid. Nothing was sent.")
    base_cids = set(cluster_ids)
    if not isinstance(defaults, dict) or set(defaults) - set(_ROUTING_KEYS):
        raise ValueError("The reviewed ClusterSet routing defaults are invalid. Nothing was sent.")
    try:
        json.dumps(defaults, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        raise ValueError("The reviewed ClusterSet routing defaults are not valid JSON. Nothing was sent.") from None
    if not isinstance(routers, list):
        raise ValueError("The reviewed ClusterSet routers are invalid. Nothing was sent.")
    normalized_routers = []
    needed_cids = set(base_cids)
    for router in routers:
        if not isinstance(router, dict) or set(router) != {"id", "name", "clusterset_id", "cluster_id", "options"}:
            raise ValueError("The reviewed ClusterSet router entry is invalid. Nothing was sent.")
        rid, rname = router["id"], router["name"]
        rcsid, rcid, ropts = router["clusterset_id"], router["cluster_id"], router["options"]
        if ((rid is not None and type(rid) is not int) or
                (rname is not None and not isinstance(rname, str)) or
                (rcsid is not None and (not isinstance(rcsid, str) or not rcsid)) or
                (rcid is not None and (not isinstance(rcid, str) or not rcid))):
            raise ValueError("The reviewed ClusterSet router identifier is invalid. Nothing was sent.")
        if rcsid != cs_id and not (rcsid is None and rcid in base_cids):
            raise ValueError("The reviewed ClusterSet router scope is invalid. Nothing was sent.")
        if rcid is not None:
            needed_cids.add(rcid)
        if not isinstance(ropts, dict) or set(ropts) - set(_ROUTING_KEYS):
            raise ValueError("The reviewed ClusterSet router options are invalid. Nothing was sent.")
        try:
            json.dumps(ropts, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        except (TypeError, ValueError, RecursionError):
            raise ValueError("The reviewed ClusterSet router options are not valid JSON. Nothing was sent.") from None
        normalized_routers.append({
            "id": rid,
            "name": rname,
            "clusterset_id": rcsid,
            "cluster_id": rcid,
            "options": ropts,
        })
    if not isinstance(clusters, dict) or set(clusters) != needed_cids:
        raise ValueError("The reviewed ClusterSet per-cluster routing options are missing or invalid. Nothing was sent.")
    normalized_clusters = {}
    for cid in sorted(needed_cids):
        copts = clusters[cid]
        if not isinstance(copts, dict) or set(copts) - set(_ROUTING_KEYS):
            raise ValueError("The reviewed ClusterSet per-cluster routing options are invalid. Nothing was sent.")
        try:
            json.dumps(copts, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        except (TypeError, ValueError, RecursionError):
            raise ValueError("The reviewed ClusterSet per-cluster routing options are not valid JSON. Nothing was sent.") from None
        normalized_clusters[cid] = copts
    active_gids = set()
    for opts in [defaults] + list(normalized_clusters.values()) + [rt["options"] for rt in normalized_routers]:
        gid = opts.get("guideline")
        if gid is None:
            continue
        if not isinstance(gid, str) or not gid:
            raise ValueError("The reviewed ClusterSet Routing Guideline ID is invalid. Nothing was sent.")
        active_gids.add(gid)
    if (not isinstance(guidelines, dict) or set(guidelines) != active_gids or
            any(not isinstance(digest, str) or not _SHA256_HEX.fullmatch(digest)
                for digest in guidelines.values())):
        raise ValueError("The reviewed ClusterSet Routing Guideline hashes are missing or invalid. Nothing was sent.")
    normalized_attrs = None
    if not active_gids:
        if guideline_attributes is not None:
            raise ValueError("The reviewed ClusterSet guideline attributes are unexpected. Nothing was sent.")
    else:
        if (not isinstance(guideline_attributes, dict) or
                set(guideline_attributes) != {"instances", "routers"} or
                not isinstance(guideline_attributes["instances"], list) or
                not isinstance(guideline_attributes["routers"], list)):
            raise ValueError("The reviewed ClusterSet guideline attributes are missing or invalid. Nothing was sent.")
        norm_insts = []
        for inst in guideline_attributes["instances"]:
            if not isinstance(inst, dict) or set(inst) != {
                    "id", "cluster_id", "server_uuid", "label", "endpoint", "tags", "instance_type"}:
                raise ValueError("The reviewed ClusterSet guideline instance entry is invalid. Nothing was sent.")
            iid, icid, suuid, lbl, ep = inst["id"], inst["cluster_id"], inst["server_uuid"], inst["label"], inst["endpoint"]
            if ((iid is not None and type(iid) is not int) or
                    not isinstance(icid, str) or icid not in needed_cids or
                    (suuid is not None and (not isinstance(suuid, str) or not suuid)) or
                    (lbl is not None and not isinstance(lbl, str)) or
                    (ep is not None and not isinstance(ep, str))):
                raise ValueError("The reviewed ClusterSet guideline instance fields are invalid. Nothing was sent.")
            norm_insts.append({
                "id": iid,
                "cluster_id": icid,
                "server_uuid": suuid,
                "label": lbl,
                "endpoint": ep,
                "tags": _canonical_json_optional(inst["tags"], "instance tags"),
                "instance_type": _canonical_json_optional(inst["instance_type"], "instance_type"),
            })
        norm_rtrs = []
        for rtr in guideline_attributes["routers"]:
            if not isinstance(rtr, dict) or set(rtr) != {"id", "clusterset_id", "cluster_id", "attributes"}:
                raise ValueError("The reviewed ClusterSet guideline router entry is invalid. Nothing was sent.")
            rid, rcsid, rcid, rattrs = rtr["id"], rtr["clusterset_id"], rtr["cluster_id"], rtr["attributes"]
            if ((rid is not None and type(rid) is not int) or
                    (rcsid is not None and (not isinstance(rcsid, str) or not rcsid)) or
                    (rcid is not None and (not isinstance(rcid, str) or not rcid)) or
                    (rcsid != cs_id and not (rcsid is None and rcid in base_cids)) or
                    not isinstance(rattrs, dict) or set(rattrs) != set(_ROUTER_GUIDELINE_ATTRS)):
                raise ValueError("The reviewed ClusterSet guideline router fields are invalid. Nothing was sent.")
            norm_rtrs.append({
                "id": rid,
                "clusterset_id": rcsid,
                "cluster_id": rcid,
                "attributes": {k: _canonical_json_optional(rattrs[k], "router attribute %s" % k)
                               for k in _ROUTER_GUIDELINE_ATTRS},
            })
        norm_insts.sort(key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":"),
                                                    ensure_ascii=True, allow_nan=False))
        norm_rtrs.sort(key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":"),
                                                   ensure_ascii=True, allow_nan=False))
        normalized_attrs = {"instances": norm_insts, "routers": norm_rtrs}
    normalized_routers.sort(key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":"),
                                                        ensure_ascii=True, allow_nan=False))
    return {
        "clusterset_id": cs_id,
        "cluster_ids": sorted(base_cids),
        "defaults": defaults,
        "clusters": normalized_clusters,
        "routers": normalized_routers,
        "guidelines": {gid: guidelines[gid] for gid in sorted(guidelines)},
        "guideline_attributes": normalized_attrs,
    }


def target_session_guard(identity):
    """One Python line, checking identity before any action call.

    ClassicSession.run_sql and ClassicResult.fetch_one are exposed in Shell's
    modules/mod_mysql_session.cc:89 and mod_mysql_resultset.cc:67 (snake_case
    in Python mode via Scoped_naming_style(LowerCaseUnderscores),
    mysqlshdk/scripting/python_context.cc:721). Never inspect AdminAPI until
    the global session's UUID has matched. AdminAPI opens separate sessions
    (modules/adminapi/mod_dba.cc:849-862).
    """
    from .dbops import _TARGET_UUID
    identity = identity if isinstance(identity, dict) else {}
    uuid = identity.get("server_uuid")
    if not isinstance(uuid, str) or not _TARGET_UUID.fullmatch(uuid):
        raise ValueError("The reviewed server UUID is missing or invalid. Nothing was sent. Refresh and review again.")
    mismatch = '(_ for _ in ()).throw(RuntimeError(%s))' % py_literal(IDENTITY_MISMATCH_MARKER)
    guard = [
        '_myflames_row = session.run_sql("SELECT @@global.server_uuid").fetch_one()',
        '(_myflames_row is not None and len(_myflames_row) > 0 and _myflames_row[0] == %s) or %s'
        % (py_literal(uuid), mismatch),
    ]
    adminapi = identity.get("adminapi")
    target = None
    if identity.get("target_instance") is not None:
        target = _instance_target(identity["target_instance"])
        if not isinstance(adminapi, dict) or adminapi.get("kind") != "clusterset":
            guard[0] = _INSTANCE_MARKER + _marker_json(target) + "'; " + guard[0]
    if adminapi is None:
        guard.append(_GUARD_ACK_EXPR)
        return ["; ".join(guard)]
    if not isinstance(adminapi, dict):
        raise ValueError("The reviewed AdminAPI identity is invalid. Nothing was sent.")
    # Keep every read and check on line 1: only this prefix can prove that no
    # reviewed action ran. Use the very object checked here for the action,
    # never another get_cluster/get_cluster_set connection after the check.
    if adminapi.get("kind") == "cluster":
        group = adminapi.get("group_name")
        if not isinstance(group, str) or not _TARGET_UUID.fullmatch(group):
            raise ValueError("The reviewed Group Replication group name is missing or invalid. Nothing was sent.")
        guard += [
            'myflames_cluster = dba.get_cluster()',
            'myflames_status = myflames_cluster.status({"extended": 1})',
            '(hasattr(myflames_status, "get") and hasattr(myflames_status.get("defaultReplicaSet"), "get") and '
            'myflames_status["defaultReplicaSet"].get("groupName") == %s) or %s'
            % (py_literal(group), mismatch),
        ]
    elif adminapi.get("kind") == "clusterset":
        name, groups = adminapi.get("name"), adminapi.get("groups")
        roles, invalidated = adminapi.get("roles"), adminapi.get("invalidated")
        primary, addresses = adminapi.get("primary_cluster"), adminapi.get("metadata_addresses")
        view = adminapi.get("view_id")
        if (not isinstance(name, str) or not name or not isinstance(groups, dict) or not groups or
                any(not isinstance(key, str) or not key or not isinstance(value, str) or
                    not _TARGET_UUID.fullmatch(value) for key, value in groups.items())):
            raise ValueError("The reviewed ClusterSet identity is missing or invalid. Nothing was sent.")
        if (not isinstance(roles, dict) or set(roles) != set(groups) or
                any(role not in ("PRIMARY", "REPLICA") for role in roles.values()) or
                not isinstance(invalidated, dict) or set(invalidated) != set(groups) or
                any(not isinstance(flag, bool) for flag in invalidated.values()) or
                not isinstance(primary, str) or primary not in groups or
                roles[primary] != "PRIMARY" or invalidated[primary]):
            raise ValueError("The reviewed ClusterSet roles or invalidation flags are missing or invalid. Nothing was sent.")
        if (not isinstance(addresses, list) or not addresses or
                any(not isinstance(address, str) or not address for address in addresses)):
            raise ValueError("The reviewed ClusterSet member addresses are missing or invalid. Nothing was sent.")
        if not isinstance(view, str) or not re.fullmatch(r"[0-9]+", view):
            raise ValueError("The reviewed ClusterSet view is missing or invalid. Nothing was sent.")
        reviewed = {"kind": "clusterset", "name": name, "groups": groups, "roles": roles,
                    "invalidated": invalidated, "primary_cluster": primary,
                    "metadata_addresses": sorted(set(addresses)), "view_id": view}
        routing = None
        if "routing" in adminapi:
            routing = _validate_clusterset_routing(adminapi["routing"])
            reviewed["routing"] = routing
        # Shell 8.0.32: cluster_set/status.cc:132-164 and cluster/status.cc:
        # 1555-1556,1798. extended=2 retains each cluster's metadata groupName,
        # even when unavailable. Invalidation is globalStatus == INVALIDATED
        # (cluster_set_impl.cc:600-606), not an invalidated boolean in status.
        # hasattr(..., "get")/("keys") works on Shell 8.0.32 Dict as well as
        # 8.0.33+ Dict (which subclasses dict).
        guard += [
            'myflames_cluster_set = dba.get_cluster_set()',
            'myflames_status = myflames_cluster_set.status({"extended": 2})',
            'myflames_identity = %s' % py_literal(reviewed, sort_keys=True),
            '(hasattr(myflames_status, "get") and hasattr(myflames_status, "keys") and '
            'myflames_status.get("domainName") == myflames_identity["name"] and '
            'myflames_status.get("primaryCluster") == myflames_identity["primary_cluster"] and '
            'hasattr(myflames_status.get("clusters"), "get") and '
            'hasattr(myflames_status.get("clusters"), "keys") and '
            'sorted(myflames_status["clusters"].keys()) == sorted(myflames_identity["groups"].keys()) and '
            'all(hasattr(myflames_status["clusters"][_mf_n], "get") and '
            'myflames_status["clusters"][_mf_n].get("groupName") == myflames_identity["groups"][_mf_n] and '
            'myflames_status["clusters"][_mf_n].get("clusterRole") == myflames_identity["roles"][_mf_n] and '
            'type(myflames_status["clusters"][_mf_n].get("globalStatus")) is str and '
            'bool(myflames_status["clusters"][_mf_n].get("globalStatus")) and '
            '(myflames_status["clusters"][_mf_n].get("globalStatus") == "INVALIDATED") == '
            'myflames_identity["invalidated"][_mf_n] for _mf_n in myflames_identity["groups"]) and '
            '("metadataServer" not in myflames_status or '
            'myflames_status["metadataServer"] in myflames_identity["metadata_addresses"])) or %s' % mismatch,
            # No SQL parameters: Shell's string escaping depends on sql_mode.
            # Compare server text only in Python, and keep BIGINT UNSIGNED view
            # IDs as exact decimal strings.
            'myflames_views = [_mf_r for _mf_r in session.run_sql("SELECT domain_name, CAST(view_id AS CHAR) '
            'FROM mysql_innodb_cluster_metadata.v2_cs_clustersets").fetch_all() '
            'if _mf_r is not None and len(_mf_r) >= 2 and type(_mf_r[0]) is str and '
            '_mf_r[0] == myflames_identity["name"]]',
            '(len(myflames_views) == 1 and type(myflames_views[0][1]) is str and '
            'myflames_views[0][1] == myflames_identity["view_id"]) or %s' % mismatch,
        ]
        # The global view is not proof of the object's internal metadata
        # session/view. Direct member addresses are required to avoid routing
        # those separate sessions to different servers behind a load balancer.
        # Bind all reviewed facts with the exact guard and private validator.
        if routing is not None:
            guard += [
                'myflames_routing = %s' % py_literal(routing, sort_keys=True),
                'exec(compile(%s, "<myflames-guard>", "exec"))' % py_literal(_ROUTING_GUARD_CODE),
            ]
        bound = {"server_uuid": uuid, "adminapi": reviewed}
        if target is not None:
            host, port = _split_address(target["address"])
            bound["target_instance"] = target
            # Shell parse_uri(session.uri) preserves this session's TLS options
            # and account, but uri omits its password (base_session.h:118-119).
            # Supply that only through a private file, never the bound script.
            # open_session does not replace the global session (mod_shell.cc:973).
            spec = {"host": host, "port": port, "server_uuid": target["server_uuid"]}
            guard += [
                'myflames_target_spec = %s' % py_literal(spec, sort_keys=True),
                'exec(compile(%s, "<myflames-guard>", "exec"))' % py_literal(_TARGET_PROBE_CODE),
            ]
        guard[0] = _CLUSTERSET_MARKER + _marker_json(bound) + "'; " + guard[0]
    else:
        raise ValueError("The reviewed AdminAPI object kind is invalid. Nothing was sent.")
    guard.append(_GUARD_ACK_EXPR)
    return ["; ".join(guard)]
