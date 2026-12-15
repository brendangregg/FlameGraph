"""Pure Galera recovery advice. No files, connections or commands are opened.

Callers must supply a complete, current inventory, including unreachable nodes.
No pure function can discover an omitted node or prove that pasted evidence is
fresh. Re-read the inventory before acting; these results are display advice,
not authorization to bypass the workspace's reviewed-write checks.

``rank`` accepts the documented node fields plus optional ``gvwstate`` (the
result of ``parse_gvwstate``), ``pc_recovery`` (False disables automatic recovery),
``grastate`` (the original parsed file, required before ranking a recovered or
pasted stopped-node position), ``gtid`` (the optional MariaDB GTID),
``gcomm_uuid`` (a communication identity, reconciled with gvwstate.my_uuid),
``local_state`` (the current wsrep state number or comment), and ``install``
(the installation record described in ``commands``), plus optional
``recv_queue`` (the current wsrep_local_recv_queue). Its node rows carry an
additive ``recovery_nodes`` snapshot. Pass a row to ``commands`` to
obtain the selected node's bootstrap commands. Raw nodes get only evidence
collection commands: a safe flag or a caller-supplied verdict is not enough.
``commands`` re-ranks that snapshot instead of trusting a stored decision.
Bootstrap advice requires the ``no_separate_bootstrap`` acknowledgement;
it excludes separate bootstraps and quorum overrides since the last shared
Primary view. Ranking also requires explicit False values for ``pc.ignore_sb``
and ``pc.ignore_quorum`` in every node's ``install.config``. Equal state UUIDs
alone do not establish a common transaction history.
Recovery logs additionally require identified, complete invocation metadata
with a verified zero exit status; see ``parse_recovered_position``.

``commands`` rows also carry ``argv``, a stable ``id`` and run-mode flags;
``argv_problem`` checks an argv for a reviewed run over SSH. ``provider_facts``
reads four facts from wsrep_provider_options. ``paste_envelope`` and
``parse_envelope`` wrap a pasted recovery run with its exit status.
``bootstrap_guard`` compares this node with the read peers before a runtime
bootstrap.

Source references below are relative to the supplied source clones:
G = galera (Codership 4.x), M = mariadb-server, P = percona-xtradb-cluster
(8.4). PXC 8.0 uses the same recovery and bootstrap packaging paths.
"""

import copy
import re
import shlex
import unicodedata

from .galera_install import _config_problem, _installation, _path, _unit


MAX_TEXT_BYTES = 1024 * 1024
_NIL_UUID = "00000000-0000-0000-0000-000000000000"
_MAX_SEQNO = (1 << 63) - 1
_UUID_TEXT = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_UUID = re.compile(_UUID_TEXT)
_INTEGER = re.compile(r"(?:-1|[0-9]{1,19})")
_GTID = re.compile(r"([0-9]{1,10})-([0-9]{1,10})-([0-9]{1,20})")
_POSITION = re.compile(r"(" + _UUID_TEXT + r"):(-1|[0-9]{1,19})(?:,([^\s]{1,42}))?")
_RECOVERY_MARKER = re.compile(
    r"(?:WSREP:|\[WSREP\])[ \t]+Recovered position:?[ \t]+"
    r"|--wsrep[_-]start[_-]position=")
_EVIDENCE_FIELDS = (
    "name", "running", "cluster_status", "state_uuid", "seqno",
    "safe_to_bootstrap", "source", "access", "gvwstate", "pc_recovery", "grastate", "gtid",
    "gcomm_uuid", "local_state", "install", "recv_queue",
)
_ACKNOWLEDGEMENT = (
    "Confirm that no node or partition was bootstrapped separately and both quorum overrides, "
    "pc.ignore_sb and pc.ignore_quorum, remained OFF on every node since all nodes last shared a Primary view."
)
# Run-mode argv rules (see argv_problem). Every element is shell-neutral, so
# the remote login shell needs no quoting for any of them.
# zsh expands a leading =word before executing the remote command.
RUNNABLE = re.compile(r"(?![=])[A-Za-z0-9_./=:,@+-]{1,4096}")
ALLOWED_PROGRAMS = ("mysqld", "mariadbd", "systemctl", "galera_new_cluster")
SUDO_PREFIX = ("sudo", "-n", "--")
_ATTEMPT_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_ENVELOPE_MARKER = re.compile(r"myflames-attempt[ \t]+([^ \t]*)[ \t]+exit=([^ \t]*)")
_PROVIDER_TEXT_LIMIT = 65536
_PROVIDER_KEYS = ("base_dir", "pc.recovery", "pc.ignore_sb", "pc.ignore_quorum")


def _text_problem(text):
    if not isinstance(text, str):
        return "Expected text."
    # Check character count before encoding so a huge input cannot allocate an
    # equally huge encoded copy. The byte check also bounds non-ASCII log text.
    if len(text) > MAX_TEXT_BYTES:
        return "Input exceeds 1 MiB."
    try:
        if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
            return "Input exceeds 1 MiB."
    except UnicodeEncodeError:
        return "Input contains invalid Unicode."
    if "\x00" in text:
        return "Input contains a NUL character."
    return None


def _uuid(value, allow_nil=False):
    if not isinstance(value, str) or _UUID.fullmatch(value) is None:
        return None
    value = value.lower()
    return value if allow_nil or value != _NIL_UUID else None


def _integer(value, minimum=0, maximum=_MAX_SEQNO):
    # bool is an int subclass, but True must never become transaction 1.
    if isinstance(value, str):
        if _INTEGER.fullmatch(value) is None:
            return None
        value = int(value)
    if type(value) is not int or not minimum <= value <= maximum:
        return None
    return value


def _gtid(value):
    # M/sql/wsrep_var.cc:267-284 uses uint32 domain/server and uint64 seqno.
    if not isinstance(value, str):
        return None
    match = _GTID.fullmatch(value)
    if match is None:
        return None
    domain, server, seqno = (int(part) for part in match.groups())
    if domain > (1 << 32) - 1 or server > (1 << 32) - 1 or seqno > (1 << 64) - 1:
        return None
    return value


def parse_grastate(text):
    """Read a complete version 2.1 saved state; never apply provider defaults.

    ``-1`` and the nil UUID are preserved as unknown evidence, not parse errors.
    Any structural error clears *all* fields. In particular, a missing safe flag
    is not the provider's permissive default of true.
    G/galera/src/saved_state.cpp:26-28,79-118,301-311.
    """
    result = {"version": None, "uuid": None, "seqno": None,
              "safe_to_bootstrap": None, "problems": []}
    problem = _text_problem(text)
    if problem:
        result["problems"].append(problem)
        return result
    fields = {}
    # C++ getline uses LF, and ifs.good() is false on an unterminated last
    # line. splitlines()/Unicode strip would accept fields the provider skips.
    physical_lines = text.split("\n")
    tail = physical_lines.pop()
    if tail.strip(" \t\r\v\f") and not tail.lstrip(" \t\r\v\f").startswith("#"):
        result["problems"].append("An unterminated grastate.dat field is ignored by the provider.")
    for line in physical_lines:
        line = line.strip(" \t\r\v\f")
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"(version|uuid|seqno|safe_to_bootstrap):[ \t\r\v\f]+([^ \t\r\v\f]+)", line)
        if match is None:
            result["problems"].append("Unrecognized grastate.dat field.")
        else:
            key, value = match.groups()
            if key in fields:
                result["problems"].append("Duplicate grastate.dat field: %s." % key)
            else:
                fields[key] = value
    for key in ("version", "uuid", "seqno", "safe_to_bootstrap"):
        if key not in fields:
            result["problems"].append("Missing grastate.dat field: %s." % key)
    if fields.get("version") != "2.1":
        result["problems"].append("Expected grastate.dat version 2.1.")
    uuid = _uuid(fields.get("uuid"), allow_nil=True)
    seqno = _integer(fields.get("seqno"), minimum=-1)
    if uuid is None:
        result["problems"].append("Invalid saved history UUID.")
    if seqno is None:
        result["problems"].append("Invalid saved sequence number.")
    if fields.get("safe_to_bootstrap") not in ("0", "1"):
        result["problems"].append("Expected safe_to_bootstrap: 0 or 1.")
    if not result["problems"]:
        result.update(version="2.1", uuid=uuid, seqno=seqno,
                      safe_to_bootstrap=fields["safe_to_bootstrap"] == "1")
    return result


def _fixed_uuid(uuid):
    # Node identity ignores incarnation bytes 8 and 9, which restart increments.
    # G/gcomm/src/gcomm/uuid.hpp:86-104; G/gcomm/src/pc.cpp:283-288.
    return uuid[:19] + uuid[24:]


def parse_gvwstate(text):
    """Parse one complete saved Primary view, with no partial usable result.

    The API omits the view type because only V_PRIM (3) is accepted. A view UUID
    is a communication identity, never the database's state/history UUID.
    G/gcomm/src/view.cpp:181-245; G/gcomm/src/gcomm/view.hpp:21-28,91-102,130-140.
    """
    result = {"my_uuid": None, "view_id": None, "bootstrap": None,
              "members": [], "problems": []}
    problem = _text_problem(text)
    if problem:
        result["problems"].append(problem)
        return result
    fields, members = {}, []
    phase = "header"
    # ViewState uses LF getline too, but (unlike SavedState) processes its
    # unterminated final line. Tokens are separated by C++ ASCII whitespace.
    for raw in text.split("\n"):
        line = raw.strip(" \t\r\v\f")
        if not line:
            continue
        if line == "#vwbeg":
            if phase != "header" or "my_uuid" not in fields:
                result["problems"].append("Invalid saved-view start marker.")
            phase = "view"
            continue
        if line == "#vwend":
            if phase != "view":
                result["problems"].append("Invalid saved-view end marker.")
            phase = "end"
            continue
        if line.startswith("#"):
            continue
        match = re.fullmatch(r"(my_uuid|view_id|bootstrap|member):[ \t\r\v\f]+(.+)", line)
        if match is None:
            result["problems"].append("Unexpected saved-view field or token boundary.")
            continue
        key, value = match.groups()
        allowed = (key == "my_uuid" and phase == "header") or (
            key in ("view_id", "bootstrap", "member") and phase == "view")
        if not allowed:
            result["problems"].append("Unexpected saved-view field or ordering.")
        elif key == "member":
            parts = re.split(r"[ \t\r\v\f]+", value)
            uuid = _uuid(parts[0]) if len(parts) == 2 else None
            segment = _integer(parts[1], maximum=255) if len(parts) == 2 else None
            if uuid is None or segment is None:
                result["problems"].append("Invalid saved-view member.")
            else:
                members.append({"uuid": uuid, "segment": segment})
        elif key in fields:
            result["problems"].append("Duplicate saved-view field: %s." % key)
        else:
            fields[key] = value
    if phase != "end":
        result["problems"].append("Missing saved-view end marker.")
    my_uuid = _uuid(fields.get("my_uuid"))
    parts = re.split(r"[ \t\r\v\f]+", fields.get("view_id", ""))
    view_uuid = _uuid(parts[1]) if len(parts) == 3 else None
    view_seq = _integer(parts[2], maximum=(1 << 32) - 1) if len(parts) == 3 else None
    if len(parts) != 3 or parts[0] != "3" or view_uuid is None or view_seq is None:
        result["problems"].append("Expected a valid saved Primary view (type 3).")
    if fields.get("bootstrap") not in ("0", "1"):
        result["problems"].append("Expected saved-view bootstrap: 0 or 1.")
    member_ids = [_fixed_uuid(member["uuid"]) for member in members]
    if not member_ids or len(set(member_ids)) != len(member_ids):
        result["problems"].append("Saved-view membership is empty or duplicated.")
    if my_uuid is None or _fixed_uuid(my_uuid) not in member_ids:
        result["problems"].append("The local node is missing from the saved view.")
    # The representative belongs to this exact view, including incarnation.
    # Only my_uuid can be newer after restoration (G/gcomm/src/pc.cpp:287).
    # G/gcomm/src/evs_proto.cpp:1348-1356; pc_proto.cpp:399-414.
    if view_uuid not in {member["uuid"] for member in members}:
        result["problems"].append("The saved Primary view's representative UUID is missing from its members.")
    if not result["problems"]:
        result.update(my_uuid=my_uuid, view_id={"uuid": view_uuid, "seq": view_seq},
                      bootstrap=fields["bootstrap"] == "1", members=members)
    return result


def _pxc_shutdown_tail(lines):
    """Accept the source-defined cleanup sequence, not arbitrary later logs.

    P/sql/mysqld.cc:2250-2275,2672-2769,2965,3118;
    P/sql/sql_plugin.cc:1233,2163-2210;
    P/storage/innobase/srv/srv0start.cc:3151,3289;
    P/storage/innobase/fts/fts0opt.cc:3005. PXC 8.0 lacks the 8.4 lifecycle
    pairs and the final Server-end line. Unknown cleanup output stays unknown.
    """
    if not lines:
        return True  # The independent capture still requires a zero exit.
    phase, seen = -1, set()
    server_events = {
        "MySQL Server: Closing Connections - start.": 0,
        "MySQL Server: Closing Connections - end.": 1,
        "Binlog end": 3,
        "MySQL Server: Plugins Shutdown - start.": 4,
        "MySQL Server: Plugins Shutdown - end.": 9,
        "MySQL Server: Components Shutdown - start.": 10,
        "MySQL Server: Components Shutdown - end (with return value = 0).": 11,
        "MySQL Server - end.": 13,
    }
    for line in lines:
        match = re.fullmatch(
            r"[0-9TZ: .+\-]*\[(?:Note|System)\] (?:\[MY-[0-9]{6}\] )?\[(Server|InnoDB)\] (.+)", line)
        if match is None:
            return False
        subsystem, message = match.groups()
        event = None
        if subsystem == "Server":
            event = server_events.get(message)
            if re.fullmatch(r"Shutting down plugin '[A-Za-z0-9_+\-]{1,128}'", message):
                event = 8 if 7 in seen else 5
            elif re.fullmatch(r"[^\n]+: Shutdown complete \(mysqld [^\n]+\) [^\n]*\.", message):
                event = 12
        elif message == "FTS optimize thread exiting.":
            event = 2
        elif message == "Starting shutdown...":
            event = 6
        elif re.fullmatch(r"Shutdown completed; log sequence number [0-9]{1,20}", message):
            event = 7
        if event is None or event < phase or (event in seen and event not in (5, 8)):
            return False
        seen.add(event)
        phase = event
    pairs = ((0, 1), (4, 9), (6, 7), (10, 11))
    return 12 in seen and all((start in seen) == (end in seen) for start, end in pairs)


def parse_recovered_position(text, attempt=None):
    """Read one identified, completed recovery invocation, never a log's tail.

    ``attempt`` is capture metadata: ``id`` (nonempty string), ``program``
    (mariadbd, mysqld or galera_recovery), ``complete: True``, ``exit_code: 0``.
    The caller must capture the entire stdout/stderr of that one invocation,
    with no other process interleaved, and obtain its actual exit status.
    A pasted success line, a shared error log, or an unbounded capture is not
    evidence of completion and returns three None values. Multiple attempts
    must be captured separately, even when every attempt appears successful.

    MariaDB recovery calls unireg_abort(0), which suppresses completion notes
    (M/sql/mysqld.cc:1903-1914,6215-6221). Its helper checks the exit code before
    printing its two success records (M/scripts/galera_recovery.sh:71-98,116).
    PXC's shutdown message also appears on failure, and mysql-systemd does NOT
    check mysqld's exit code (P/sql/mysqld.cc:2955-2967;
    P/build-ps/rpm/mysql-systemd:305-321). Neither is an exit-status substitute.

    Warnings about optional startup facilities do not invalidate recovery.
    In particular, InnoDB deliberately skips buffer-pool dump/restore during
    wsrep recovery (M/storage/innobase/srv/srv0start.cc:1987;
    P/storage/innobase/srv/srv0start.cc:2688). PXC can advance its checkpoint
    during binlog recovery (P/sql/binlog/recovery.cc:58-132); differing logged
    checkpoints require reconciliation rather than selecting one here.
    """
    problem = _text_problem(text)
    if problem:
        raise ValueError(problem)
    unknown = {"uuid": None, "seqno": None, "gtid": None}
    if (not isinstance(attempt, dict) or not isinstance(attempt.get("id"), str)
            or re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", attempt["id"]) is None
            or attempt.get("complete") is not True
            or type(attempt.get("exit_code")) is not int or attempt["exit_code"] != 0
            or attempt.get("program") not in ("mariadbd", "mysqld", "galera_recovery")):
        return unknown
    lines = [line.strip() for line in text.split("\n") if line.strip()]
    program = attempt["program"]
    positions, starts, tail, binlog_positions = [], 0, [], []
    after_position = False
    for line in lines:
        if len(line) > 16384:
            return unknown
        lower = line.lower()
        warning = re.match(r"[0-9TZ: .+\-]*\[Warning\][ \t]", line) is not None
        # WSREP also warns when optional settings cannot be discovered, e.g.
        # P/sql/wsrep_mysqld.cc:864,1488. Only an explicit recovery failure
        # overrides warning severity; generic failure words are not evidence.
        recovery_failed = re.search(
            r"(?:wsrep:|\[wsrep\])[ \t]+(?:position recovery skipped\b|"
            r"disabled, skipping position recovery\b|failed to recover position\b|"
            r"failed to start (?:mysqld|mariadbd) for wsrep recovery\b)", lower)
        # M/sql/ddl_log.cc:501-508,809-813 warns and recreates an invalid
        # DDL log without completing its recovery. A later wsrep position
        # cannot make that capture usable. The buffer-pool skip is benign.
        ddl_recovery_failed = re.search(r"\bskipping ddl recovery\b|\bddl_log:[ \t]+failed\b", lower)
        if ("[error]" in lower or "[fatal]" in lower
                or recovery_failed or ddl_recovery_failed
                or (not warning and (any(word in lower for word in ("aborting", "ready for connections"))
                                     or re.search(r"(?:wsrep:|\[wsrep\])[ \t]+failed\b", lower)))):
            return unknown
        # These process-start messages identify the native server invocation.
        # M/sql/mysqld.cc:5099; P/share/messages_to_error_log.txt:405-406.
        is_start = re.search(r"(?:Starting MariaDB .+ as process |\(mysqld [^)]+\) starting as process )[0-9]+$", line)
        if is_start:
            starts += 1
            if starts > 1 or after_position or program == "galera_recovery":
                return unknown
            if (program == "mariadbd") != ("Starting MariaDB " in line):
                return unknown
        # A packaged PXC recovery wrapper cannot attest mysqld's exit status.
        if "Running position recovery" in line or "Log of wsrep recovery" in line:
            return unknown
        # These are independent checkpoint records, not recovered-position
        # markers. Never silently ignore a disagreement in the same capture.
        if program == "mysqld" and re.search(r"\[WSREP\] (?:Before|After) binlog recovery", line):
            checkpoint = re.search(r"\[WSREP\] (Before|After) binlog recovery \(wsrep position: (.+)\)$", line)
            if checkpoint is None or starts != 1 or after_position:
                return unknown
            match = _POSITION.fullmatch(checkpoint.group(2))
            if (match is None or match.group(3) is not None or _uuid(match.group(1)) is None
                    or _integer(match.group(2)) is None
                    or checkpoint.group(1) != ("Before" if not binlog_positions else "After")
                    or len(binlog_positions) > 1):
                return unknown
            binlog_positions.append({"uuid": _uuid(match.group(1)), "seqno": _integer(match.group(2)), "gtid": None})
            continue
        markers = list(_RECOVERY_MARKER.finditer(line))
        if not markers:
            if warning:
                continue
            if after_position:
                if program != "mysqld":
                    return unknown
                tail.append(line)
            continue
        if len(markers) != 1:
            return unknown
        marker = markers[0]
        if program != "galera_recovery":
            expected = "WSREP: Recovered position:" if program == "mariadbd" else "[WSREP] Recovered position:"
            if starts != 1 or not line[marker.start():].startswith(expected):
                return unknown
        match = _POSITION.fullmatch(line[marker.end():].strip())
        if match is None:
            return unknown
        uuid = _uuid(match.group(1))
        seqno = _integer(match.group(2))
        gtid = _gtid(match.group(3)) if match.group(3) is not None else None
        if program == "mysqld" and match.group(3) is not None:
            return unknown  # P/sql/wsrep_var.cc accepts UUID:seqno only.
        if uuid is not None and seqno is not None and (
                match.group(3) is None or gtid is not None):
            positions.append({"uuid": uuid, "seqno": seqno, "gtid": gtid})
            after_position = True
        else:
            return unknown
    if program == "galera_recovery":
        if (len(lines) == 2 and lines[0].startswith("WSREP: Recovered position ")
                and lines[1].startswith("--wsrep_start_position=")
                and len(positions) == 2 and positions[0] == positions[1]):
            return positions[0]
        return unknown
    if program == "mysqld":
        if not _pxc_shutdown_tail(tail):
            return unknown
        if binlog_positions and (len(binlog_positions) != 2 or not positions
                                 or any(position != positions[0] for position in binlog_positions)):
            return unknown
    return positions[0] if len(positions) == 1 and starts == 1 else unknown


def _position_needs(node):
    """Describe the evidence path without treating absent access as a position."""
    access = node.get("access")
    if not isinstance(access, dict):
        access = {}
    if node.get("running") is True:
        action = "Use" if access.get("sql") is True else "Add"
        return ["%s this node's database connection to read wsrep_last_committed, "
                "wsrep_local_state_uuid and wsrep_cluster_status." % action]
    if node.get("running") is False:
        action = "Use" if access.get("ssh") is True else "Add"
        needs = ["%s SSH access to read this stopped node's grastate.dat." % action]
        if node.get("seqno") in (-1, "-1") or node.get("source") == "recovered" or not _uuid(node.get("state_uuid")):
            needs.append("Run position recovery while this server is stopped, then read or paste "
                         "its recovered UUID and sequence number. A grastate.dat sequence of -1 "
                         "is unknown; it is never transaction 0.")
        else:
            needs.append("If grastate.dat has seqno: -1, run position recovery while the server "
                         "is stopped, then read or paste its output.")
        return needs
    return ["Confirm whether this node is running. If running, read its database status; "
            "if stopped, read grastate.dat using SSH and recover any unknown position."]


def _saved_view(value):
    """Validate structured view evidence through the same strict text parser."""
    if not isinstance(value, dict) or value.get("problems"):
        return None
    try:
        view = value["view_id"]
        if not isinstance(view, dict) or type(value["bootstrap"]) is not bool:
            return None
        if (type(view["seq"]) is not int or type(view.get("type", 3)) is not int
                or view.get("type", 3) != 3):
            return None
        local_uuid, view_uuid = _uuid(value["my_uuid"]), _uuid(view["uuid"])
        if local_uuid is None or view_uuid is None:
            return None
        lines = ["my_uuid: %s" % local_uuid, "#vwbeg",
                 "view_id: 3 %s %s" % (view_uuid, view["seq"]),
                 "bootstrap: %d" % value["bootstrap"]]
        for member in value["members"]:
            member_uuid = _uuid(member["uuid"])
            if type(member["segment"]) is not int or member_uuid is None:
                return None
            lines.append("member: %s %s" % (member_uuid, member["segment"]))
        lines.append("#vwend")
        parsed = parse_gvwstate("\n".join(lines))
        return parsed if not parsed["problems"] else None
    except (KeyError, TypeError):
        return None


def _restart_all(nodes):
    # G/gcomm/src/pc_proto.cpp:277-323: same view UUID, highest saved view
    # sequence, and exact fixed-part membership, not merely a surviving quorum.
    if any(node.get("running") is not False or node.get("pc_recovery") is False for node in nodes):
        return False
    views = [_saved_view(node.get("gvwstate")) for node in nodes]
    if not all(views):
        return False
    if len({view["view_id"]["uuid"] for view in views}) != 1:
        return False
    local_ids = [_fixed_uuid(view["my_uuid"]) for view in views]
    if len(set(local_ids)) != len(local_ids):
        return False
    latest = max(view["view_id"]["seq"] for view in views)
    if latest == 0:
        return False
    expected = set(local_ids)
    for view in views:
        members = {_fixed_uuid(member["uuid"]) for member in view["members"]}
        if view["view_id"]["seq"] == latest and members != expected:
            return False
    return True


def _start_prerequisite(node):
    """A ranked position must be the position the provider will actually use."""
    if node.get("running") is not False:
        return None
    saved = node.get("grastate")
    if saved is None and node.get("source") == "grastate":
        # These fields are the parsed file, not recovered-position substitutes.
        if (_uuid(node.get("state_uuid")) is not None and _integer(node.get("seqno")) is not None
                and type(node.get("safe_to_bootstrap")) is bool):
            return None
        return "Read the complete grastate.dat with its history, sequence number and safe_to_bootstrap flag."
    if not isinstance(saved, dict) or saved.get("problems") != [] or saved.get("version") != "2.1":
        return ("Read and retain the original grastate.dat alongside the recovered or pasted position "
                "before comparing this stopped node with any other node.")
    # Recovery can identify an InnoDB checkpoint even when the provider marked
    # state unsafe or corrupt. It substitutes that checkpoint only when the
    # saved UUID matches and saved seqno is -1. Otherwise nil saved history can
    # bootstrap a new history: G/galera/src/replicator_smm.cpp:203-212,331-333;
    # G/gcs/src/gcs_group.cpp:664-669; G/galera/src/saved_state.cpp:224-233,267-272.
    saved_uuid = _uuid(saved.get("uuid"))
    saved_seqno = _integer(saved.get("seqno"), minimum=-1)
    if saved_uuid is None or saved_uuid != _uuid(node.get("state_uuid")):
        return ("The original grastate.dat history is unknown or differs from the recovered position. "
                "Do not override its safe flag or start this node from that position; investigate its "
                "saved state before recovery.")
    if (saved_seqno is None or (saved_seqno != -1 and saved_seqno != _integer(node.get("seqno")))
            or (node.get("source") == "grastate" and saved_seqno != _integer(node.get("seqno")))):
        return ("The saved sequence number conflicts with the ranked position. The provider would use "
                "the saved position; resolve this conflict before starting the node.")
    if type(saved.get("safe_to_bootstrap")) is not bool or saved["safe_to_bootstrap"] is not node.get("safe_to_bootstrap"):
        return "Read grastate.dat again and reconcile its safe_to_bootstrap flag before starting the node."
    return None


def _view_problems(nodes):
    """Saved views can disprove completeness or a common, unforked history."""
    problems, identities, views = [], {}, []
    for node in nodes:
        view = _saved_view(node.get("gvwstate"))
        identity = _uuid(node.get("gcomm_uuid"))
        if node.get("gvwstate") is not None and view is None:
            problems.append("%s: Read a complete, valid gvwstate.dat; its supplied saved view is invalid." % node["name"])
        if node.get("gcomm_uuid") is not None and identity is None:
            problems.append("%s: Read its valid communication UUID; the supplied gcomm_uuid is invalid." % node["name"])
        if view is not None:
            if identity and _fixed_uuid(identity) != _fixed_uuid(view["my_uuid"]):
                problems.append("%s: gcomm_uuid conflicts with gvwstate.dat my_uuid; identify the node before recovery." % node["name"])
            identity = view["my_uuid"]
            views.append((node, view, {_fixed_uuid(member["uuid"]) for member in view["members"]}))
        if identity:
            identities.setdefault(_fixed_uuid(identity), []).append(node["name"])
    for names in identities.values():
        if len(names) > 1:
            problems.append("Duplicate communication identity on %s. Read each node's own gcomm_uuid or gvwstate.dat." % ", ".join(names))
    if not views:
        return problems
    for node in nodes:
        if not _uuid(node.get("gcomm_uuid")) and not _saved_view(node.get("gvwstate")):
            problems.append("%s: Read gcomm_uuid or gvwstate.dat my_uuid to map every saved-view member to one supplied node." % node["name"])
    for node, view, members in views:
        # Departed members in an earlier view can still hold unknown data or
        # be Primary elsewhere. A newer, smaller view cannot erase them from
        # the recovery inventory.
        missing = [member["uuid"] for member in view["members"]
                   if len(identities.get(_fixed_uuid(member["uuid"]), [])) != 1]
        if missing:
            problems.append("%s's saved Primary view records %d members; these member UUIDs cannot be mapped "
                            "to exactly one supplied node: %s. Collect their identities and current positions before recovery."
                            % (node["name"], len(members), ", ".join(missing)))
    # EVS picks a representative UUID and increases the view sequence on a
    # membership change, even if the representative changed too:
    # G/gcomm/src/evs_proto.cpp:2127-2156; pc_proto.cpp:634-640. The view UUID
    # is not a lineage ID. Equal sequences must nevertheless describe the
    # same view. Full incarnations/segments matter for that equality; only
    # inventory mapping and comparisons across views use fixed UUID parts.
    # A bootstrap flag can come from automatic pc.recovery or pc.bootstrap
    # (pc_proto.cpp:315-323,1279-1283,1704-1713). Differing marked views need
    # reconciliation, not a claim of a proved fork. Non-nested memberships
    # can also arise normally; these limited saved snapshots cannot establish
    # their relationship. State UUID equality alone never resolves this.
    # Nested memberships do not exclude partitions kept Primary by quorum
    # overrides either. rank() checks those effective settings on every node,
    # and the acknowledgement also excludes their use since the shared view.
    for index, (left, lv, lm) in enumerate(views):
        for right, rv, rm in views[index + 1:]:
            if _uuid(left.get("state_uuid")) != _uuid(right.get("state_uuid")):
                continue
            left_members = {(member["uuid"], member["segment"]) for member in lv["members"]}
            right_members = {(member["uuid"], member["segment"]) for member in rv["members"]}
            same_view = (lv["view_id"] == rv["view_id"] and left_members == right_members
                         and lv["bootstrap"] == rv["bootstrap"])
            if same_view:
                continue
            if lv["bootstrap"] or rv["bootstrap"]:
                problems.append("%s and %s have different saved Primary views including a bootstrap flag. "
                                "Automatic recovery can also set that flag; reconcile how these views formed "
                                "before comparing their transaction positions." % (left["name"], right["name"]))
            elif lv["view_id"]["seq"] == rv["view_id"]["seq"] or not (lm <= rm or rm <= lm):
                problems.append("%s and %s have saved Primary views that do not establish one common history. "
                                "Reconcile their view sequences and membership before comparing transaction "
                                "positions; these snapshots alone do not prove a fork." % (left["name"], right["name"]))
    return problems


def _quorum_override_needs(install):
    """Require verified effective values, never infer them from defaults."""
    # G/gcomm/src/pc_proto.cpp:594-618 lets either option preserve Primary
    # without quorum. defaults.cpp:53-54 sets both to false; pc_proto.hpp:74-77
    # can derive ignore_sb from ignore_quorum, and pc_proto.cpp:1692-1702
    # changes them at runtime. Missing evidence is not proof they are off.
    config = install.get("config") if isinstance(install, dict) else None
    needs = []
    for setting in ("pc.ignore_sb", "pc.ignore_quorum"):
        value = config.get(setting) if isinstance(config, dict) else None
        if value is True:
            needs.append("%s is enabled. Reconcile possible divergent writes and verify this quorum "
                         "override is OFF before comparing transaction positions." % setting)
        elif value is not False:
            needs.append("Read the effective %s setting from this node's provider and installation "
                         "configuration and verify it is OFF before comparing transaction positions." % setting)
    return needs


def _recv_queue_problem(name, value):
    # Last committed omits write sets still being applied after quorum loss.
    # G/galera/src/replicator_smm.hpp:400-411; replicator_smm_stats.cpp:197-223.
    queued = _integer(value)
    if queued is not None and queued > 0:
        return ("%s is still applying %d queued write sets; wait until it reaches 0, then review again."
                % (name, queued))
    return None


def rank(nodes):
    """Rank every supplied node, refusing incomplete or incompatible evidence.

    Names must be unique nonempty strings. Sequence numbers are signed 64-bit
    integers (decimal strings also accepted), never floats or booleans. Known
    positions cannot compensate for an unknown running/Primary status or stale
    disk evidence from a running server. ``why`` is a sentence; ``needs`` and
    top-level ``reasons`` are lists of sentences. Optional ``recv_queue`` is
    the current wsrep_local_recv_queue; a positive value prevents ranking
    until those received write sets finish applying.
    """
    if not isinstance(nodes, (list, tuple)) or any(not isinstance(node, dict) for node in nodes):
        raise ValueError("Expected a complete list of node evidence records.")
    names = [node.get("name") for node in nodes]
    if any(not isinstance(name, str) or not name.strip() for name in names):
        raise ValueError("Every node needs a nonempty name.")
    evidence = [{key: copy.deepcopy(node[key]) for key in _EVIDENCE_FIELDS if key in node}
                for node in nodes]
    result = {"decision": "refuse", "recommended": None, "reasons": [], "nodes": []}
    if not nodes:
        result["reasons"].append("No nodes were supplied. Include every cluster node before recovery.")
        return result
    duplicate_names = len(set(names)) != len(names)
    if duplicate_names:
        result["reasons"].append("Node names are duplicated. Identify each cluster node uniquely before recovery.")
    histories, known = {}, []
    blocked = duplicate_names
    view_problems = _view_problems(evidence)
    result["reasons"].extend(view_problems)
    blocked = blocked or bool(view_problems)
    for node in evidence:
        name = node["name"]
        uuid, seqno = _uuid(node.get("state_uuid")), _integer(node.get("seqno"))
        row = {"name": name, "verdict": "unknown", "why": "", "needs": [],
               "recovery_nodes": evidence}
        result["nodes"].append(row)
        if uuid is not None:
            histories.setdefault(uuid, []).append(name)
        if node.get("cluster_status") == "Primary":
            row.update(verdict="primary", why="This node reports a Primary component.")
            result["reasons"].append("%s reports Primary. Do not bootstrap while a Primary component exists; "
                                     "that would split the cluster." % name)
            blocked = True
        issues = []
        queue_problem = _recv_queue_problem(name, node.get("recv_queue"))
        if uuid is None or seqno is None:
            issues.append("Its history or sequence number is unknown.")
        if node.get("running") is not True and node.get("running") is not False:
            issues.append("Whether the server is running is unknown.")
        elif node.get("running") is True:
            if node.get("cluster_status") not in ("Primary", "non-Primary", "Disconnected"):
                issues.append("Its current Primary status is unknown.")
            if node.get("source") not in ("sql", "pasted"):
                issues.append("A running server needs its current SQL position, not a saved disk position.")
            local_state = node.get("local_state")
            # S_CONNECTED/Initialized can occur while a Primary view requests
            # SST: G/galera/src/replicator_smm.cpp:2676;
            # G/galera/src/replicator_smm_stats.cpp:37-45.
            # Only the complete states 2/3/4 are eligible, and the independent
            # component check above still forbids every reported Primary.
            # M/wsrep-lib/wsrep-API/v26/wsrep_api.h:307-313.
            if not ((type(local_state) is int and local_state in (2, 3, 4))
                    or (isinstance(local_state, str) and local_state.strip().lower() in
                        ("2", "3", "4", "donor/desynced", "joined", "synced"))):
                issues.append("Its local state is missing or is not Synced, Donor/Desynced or Joined. "
                              "Initialized can include an SST request. Read wsrep_local_state and "
                              "wsrep_local_state_comment again and investigate this node before bootstrap.")
        elif node.get("source") == "sql":
            issues.append("A stopped server needs its saved or recovered position; an earlier SQL sample may be stale.")
        if node.get("source") not in ("sql", "grastate", "recovered", "pasted"):
            issues.append("The source of its position has not been established.")
        prerequisite = _start_prerequisite(node)
        if prerequisite:
            issues.append(prerequisite)
        if node.get("gtid") is not None and _gtid(node["gtid"]) is None:
            issues.append("Read a valid recovered MariaDB GTID alongside this position.")
        quorum_needs = _quorum_override_needs(node.get("install"))
        position_needs = _position_needs(node) if issues else []
        issues.extend(quorum_needs)
        if issues:
            blocked = True
            row["needs"] = position_needs + quorum_needs
            if prerequisite:
                row["needs"].append(prerequisite)
            if row["verdict"] != "primary":
                row["why"] = " ".join(issues)
            result["reasons"].append("%s: %s %s" % (name, " ".join(issues), " ".join(row["needs"])))
        elif row["verdict"] != "primary" and not queue_problem:
            known.append((node, row, seqno))
        if queue_problem:
            blocked = True
            result["reasons"].append(queue_problem)
            row["needs"].append(queue_problem)
            if row["verdict"] != "primary":
                row["why"] = " ".join(part for part in (row["why"], queue_problem) if part)
    if len(histories) > 1:
        blocked = True
        groups = ["%s: %s" % (uuid, ", ".join(sorted(group)))
                  for uuid, group in sorted(histories.items())]
        result["reasons"].append("The nodes have different histories (%s). Sequence numbers from different "
                                 "UUIDs cannot be ranked together." % "; ".join(groups))
        for node, row, seqno in known:
            row.update(verdict="other_history", why="This node belongs to history %s; another history is present."
                       % _uuid(node.get("state_uuid")))
    elif known:
        highest = max(seqno for node, row, seqno in known)
        for node, row, seqno in known:
            if seqno == highest:
                row.update(verdict="most_advanced", why="Highest observed sequence number: %d." % seqno)
            else:
                row.update(verdict="behind", why="%d sequence numbers behind the highest observed position (%d)."
                           % (highest - seqno, highest))
    if blocked:
        return result
    restart_all = _restart_all(evidence)
    if restart_all:
        for node in evidence:
            problem = _config_problem(node.get("install"))
            if problem:
                result["reasons"].append("%s: %s" % (node["name"], problem))
                next(row for row in result["nodes"] if row["name"] == node["name"])["needs"].append(problem)
                blocked = True
        if blocked:
            return result
    # The sole-member safe flag cannot outweigh a later transaction:
    # G/galera/src/replicator_smm.cpp:2964; G/gcs/src/gcs_group.cpp:464-473.
    candidates = [node for node, row, seqno in known if seqno == highest]
    candidates.sort(key=lambda node: (node.get("safe_to_bootstrap") is not True, node["name"]))
    selected = candidates[0]
    name = selected["name"]
    result.update(decision="bootstrap", recommended=name)
    result["reasons"].append("%s has the highest sequence number (%d) in the shared history %s. "
                             "Every supplied node has a reconciled position and none reports Primary; "
                             "matching state UUIDs alone do not exclude histories split by separate "
                             "bootstraps or quorum overrides."
                             % (name, highest, _uuid(selected["state_uuid"])))
    if len(candidates) > 1:
        result["reasons"].append("%s are equally advanced. Prefer safe_to_bootstrap: 1 on a tie, "
                                 "then choose the first node by name (%s)."
                                 % (", ".join(sorted(node["name"] for node in candidates)), name))
    if restart_all:
        result["decision"] = "restart_all"
        result["reasons"].append("All nodes are stopped and the complete last saved Primary view is present. "
                                 "Start every node normally with pc.recovery enabled and communication restored. "
                                 "Keep %s as the bootstrap fallback only if normal recovery fails; collect fresh "
                                 "evidence and rank again before using it." % name)
    else:
        result.update(requires_ack="no_separate_bootstrap", acknowledgement=_ACKNOWLEDGEMENT)
    if result["decision"] == "bootstrap" and selected.get("running") is False and selected.get("safe_to_bootstrap") is False:
        result["reasons"].append("Before a bootstrap start on %s, edit its grastate.dat to safe_to_bootstrap: 1. "
                                 "This override is justified only for the selected node because all supplied "
                                 "positions were compared and none is ahead. Do not enable it on other nodes." % name)
    elif selected.get("running") is True and selected.get("cluster_status") == "Disconnected":
        result["reasons"].append("%s is running but disconnected. The runtime bootstrap command requires a "
                                 "non-Primary provider. Restore that connection or stop the server and collect "
                                 "its saved or recovered position before planning a bootstrap start." % name)
    result["reasons"].append("Include every cluster node, including unreachable nodes, and refresh all evidence "
                             "before acting. This advice cannot verify omitted nodes or changes after collection.")
    return result


def _direct_needs(install):
    needs = []
    for field, explanation in (("datadir", "the effective database datadir"),
                               ("state_dir", "the provider's wsrep_data_home_dir / base_dir"),
                               ("os_user", "the database operating-system account")):
        if install.get(field) is None:
            needs.append("Read %s before generating a direct server command." % explanation)
    config = install.get("config")
    if not isinstance(config, dict) or "defaults_file" not in config:
        needs.append("Read the direct invocation's effective defaults file and options; record defaults_file as its "
                     "absolute path, or null only after verifying that standard defaults select this same instance.")
    if install["kind"] == "unknown":
        needs.append("Read how this instance is installed and started before generating a server command.")
    return needs


def _pxc_helpers_problem(install):
    """Bind the normal unit's helpers independently of its main ExecStart.

    P/build-ps/rpm/mysql-systemd:6-21 reads standard defaults before EXTRA_ARGS;
    :199-214 selects its own datadir and saved state, and :305 runs recovery
    with --user=mysql without EXTRA_ARGS. mysql@.service:86-96 runs those
    helpers before passing EXTRA_ARGS to the main server. A unit name or an
    ExecStart inspection alone therefore cannot establish the helper targets.
    """
    config = install.get("config")
    helpers = config.get("systemd_helpers") if isinstance(config, dict) else None
    problem = ("Read the effective PXC pre-start and recovery helper configuration for this normal unit. "
               "Record systemd_helpers with its unit and each helper's datadir, provider state_dir and os_user; "
               "all must match this selected instance. EXTRA_ARGS on the main server does not prove the helpers' targets.")
    if not isinstance(helpers, dict) or helpers.get("unit") != install["unit"]:
        return problem
    for phase in ("pre_start", "recovery"):
        binding = helpers.get(phase)
        if not isinstance(binding, dict) or any(
                install.get(field) is None or binding.get(field) != install[field]
                for field in ("datadir", "state_dir", "os_user")):
            return problem
    return None


def _direct_command(node, install, engine, recover=False, bootstrap=False):
    """Return the direct server invocation as argv; display joins it with shlex.quote."""
    # MariaDB's primary binary is mariadbd; mysqld requires a compat package.
    argv = ["mariadbd" if engine == "mariadb" else "mysqld"]
    defaults = install["config"].get("defaults_file")
    if defaults:
        argv.append("--defaults-file=%s" % defaults)  # Must be the first option.
    if recover:
        argv.append("--wsrep-recover")
    elif bootstrap:
        argv.append("--wsrep-new-cluster")
    argv.extend(["--user=%s" % install["os_user"], "--datadir=%s" % install["datadir"],
                 "--wsrep-data-home-dir=%s" % install["state_dir"]])
    if recover:
        # M/scripts/galera_recovery.sh:71-72 uses disable-log-error. In PXC,
        # mysys/my_getopt.cc:418-437,897-902 sets disabled_my_option for the
        # disable- prefix; sql/mysqld.cc:8212,8257 then keeps stderr. An empty
        # --log-error= is instead an empty string and selects hostname.err;
        # /dev/stderr acquires an .err suffix (mysys/mf_format.cc:103-117).
        # P/sql/mysqld.cc:10554-10575 can redirect logs or fork if daemonize
        # is inherited. Keep recovery in this capture's process and notes
        # visible; the caller must record this invocation's actual exit status.
        if engine == "mysql":
            argv.extend(["--daemonize=OFF", "--log-error-verbosity=3"])
        return argv + ["--disable-log-error"]
    position = "--wsrep-start-position=%s:%d" % (_uuid(node["state_uuid"]), _integer(node["seqno"]))
    if engine == "mariadb" and _gtid(node.get("gtid")) is not None:
        position += "," + node["gtid"]
    return argv + [position]


def _display(argv):
    return " ".join(shlex.quote(part) for part in argv)


def argv_problem(argv):
    """Return None when argv may run over SSH, otherwise a plain sentence.

    Every element must match RUNNABLE, so no element needs quoting in any
    POSIX shell or csh. An optional ``sudo -n --`` prefix (exactly those three
    elements) may precede the program, which must be one of ALLOWED_PROGRAMS.
    This checks the argv form only; the row rules live in ``commands``.
    """
    if not isinstance(argv, (list, tuple)) or not argv or any(not isinstance(part, str) for part in argv):
        return "There is no command to run."
    if any(part.startswith("=") for part in argv):
        return "An argument starts with =, which a remote shell can expand, so it is not run over SSH."
    if any(RUNNABLE.fullmatch(part) is None for part in argv):
        return "An argument contains characters that would need shell quoting, so it is not run over SSH."
    program = list(argv)
    if program[:1] == ["sudo"]:
        if tuple(program[:3]) != SUDO_PREFIX:
            return "Only the prefix sudo -n -- is allowed, so sudo never asks for a password."
        program = program[3:]
    if not program:
        return "There is no command to run after sudo -n --."
    if program[0] not in ALLOWED_PROGRAMS:
        return "%s is not one of the programs myflames runs over SSH." % program[0]
    return None


def commands(node, engine, product, install, ssh_user=None, sudo=False, provider_bootstrap=False):
    """Return display-only command/needs rows. Never execute a command.

    ``install`` is verified effective installation evidence, also retained as
    each inventory node's ``install``: {kind: systemd|mysqld|unknown, unit,
    os_user, datadir, state_dir, config}. Unknown facts are None. ``state_dir``
    is the provider's actual wsrep_data_home_dir / base_dir, not an assumed
    datadir. ``config`` includes ``wsrep_cluster_address`` and the boolean
    ``wsrep_new_cluster`` (persistent bootstrap in *any* effective argument,
    option file or environment). All nodes need non-bootstrap config before
    any startup commands are offered. Every node also needs the boolean facts
    ``config["pc.ignore_sb"]`` and ``config["pc.ignore_quorum"]`` explicitly
    False before ranking. Read their effective provider values, including
    runtime overrides and startup configuration; omitted values are unknown.
    The bootstrap acknowledgement separately excludes their use since the last
    shared Primary view. Turning an override off now does not reconcile writes
    accepted while it was on.

    Direct commands additionally require ``config.defaults_file``: an absolute
    file path, or explicit None for verified standard defaults. These facts
    must describe the exact direct invocation, including instance options;
    if its effective options cannot be reproduced, leave that field absent.
    Include persisted options and logging components in that inspection:
    recovery needs native text on stderr. A custom logging pipeline can
    suppress or redirect those records, and in PXC mysqld-auto.cnf can override
    a command-line log_error_services value. Do not attest the direct defaults
    selection until that capture path is verified.
    No generic galera_recovery invocation is inferred from a datadir.

    Every PXC systemd start additionally needs ``config.systemd_helpers``:
    {unit: the normal unit, pre_start: {datadir, state_dir, os_user},
    recovery: {datadir, state_dir, os_user}}. Each helper's effective facts
    must be read independently and match this installation. This applies
    even to mysql.service: its name does not prove a default instance.
    For multiple installed pre-start hooks, the record attests every hook
    that accesses the database/provider files. Missing or mixed targets
    cannot be represented as a matching record and withhold service starts.

    Packaged bootstrap additionally requires ``config.bootstrap_matches=True``:
    the installed unit and all its pre-start/recovery helpers have been read
    and target the same datadir, provider directory, account and options as
    this normal installation.
    MariaDB supports only the verified mariadb.service/galera_new_cluster pair.
    PXC additionally needs the verified ``config.bootstrap_unit`` equal to
    mysql@bootstrap.service and ``config.bootstrap_enabled=False`` from a
    verified disabled unit, and returns the required conditional stop/start
    transition to ``install.unit``. Unknown or enabled bootstrap units get
    inspection and disable guidance first. Custom bootstrap mechanisms are
    withheld.

    Every row has ``command`` (string or None), ``needs`` (sentence or None),
    ``privileged`` and ``writes`` booleans. Privileged commands require the
    relevant OS/database permission. Optional ``sudo=True`` is the node's
    explicit opt-in to prefix host writes with ``sudo -n --``. ``ssh_user``
    is the remote login account, or None when unknown. Without sudo, recovery
    is runnable only when that account equals the installation's ``os_user``.
    Manual edits are needs rows, never interactive commands in an SSH list.
    A false safe flag withholds bootstrap until the file is edited and read
    again. Bootstrap rows carry the acknowledgement from rank(), which the UI
    must collect in addition to the usual reviewed-write authorization.

    Every row also has a stable ``id`` (a fixed name for command rows,
    ``need-1``, ``need-2`` and so on for needs rows, in order), ``sql``
    (True only for the SQL statement row), ``argv`` (the host command as a
    list of strings, or None for needs and SQL rows), ``runnable`` and
    ``runnable_reason`` (a PATH note when runnable, otherwise a refusal). A host
    row's ``command`` is the shlex.quote join of its ``argv``; the SQL row
    keeps its statement text. A row that must wait for another names it in
    ``after``. ``runnable`` means only that the row may be offered for a
    reviewed run over SSH: argv passes ``argv_problem``, and the row is not a
    needs row, not SQL (that goes through the database connection), not a
    foreground daemon start and not a read-only check (none run over SSH in
    this release). A row with ``requires`` still needs that condition
    confirmed before it runs. ``runnable`` alone determines eligibility;
    every runnable row's ``runnable_reason`` explains remote PATH lookup.
    """
    install = _installation(install)
    if type(sudo) is not bool:
        raise ValueError("The sudo opt-in must be a boolean.")
    if (engine, product) not in (("mariadb", "galera"), ("mariadb", "mariadb"), ("mysql", "pxc")):
        raise ValueError("Expected MariaDB Galera or MySQL with product pxc.")
    if not isinstance(node, dict) or not isinstance(node.get("name"), str) or not node["name"].strip():
        raise ValueError("The target needs a node name.")
    name = node["name"]
    current, plan, evidence = node, None, None
    if "recovery_nodes" in node:
        evidence = copy.deepcopy(node["recovery_nodes"])
        # Validate the inventory before indexing it, including untrusted rows.
        rank(evidence)
        matches = [item for item in evidence if item["name"] == name]
        if len(matches) != 1:
            raise ValueError("The target must identify exactly one node in the recovery inventory.")
        current = matches[0]
        for key in _EVIDENCE_FIELDS:
            if key in node and key != "name" and node[key] != current.get(key):
                raise ValueError("The target evidence differs from the recovery inventory.")
    if current.get("install") is not None and _installation(current["install"]) != install:
        raise ValueError("The installation differs from the recovery inventory; collect and rank fresh evidence.")
    if evidence is not None:
        current["install"] = install
        plan = rank(evidence)
    output = []

    def add(purpose, row_id, argv=None, sql=None, writes=False, privileged=False, needs=None,
            foreground=False, read_only=False, **extra):
        # argv rows display their shlex.quote join; the SQL row keeps its text.
        argv = list(argv) if argv is not None else None
        if argv is not None and writes and sudo:
            argv = list(SUDO_PREFIX) + argv
        item = {"id": row_id, "purpose": purpose,
                "command": _display(argv) if argv is not None else sql, "argv": argv,
                "sql": sql is not None, "runs_on": name,
                "writes": writes, "privileged": privileged, "needs": needs}
        item.update(extra)
        if item["command"] is None:
            reason = "This row is a step to check or do yourself, not a command."
        elif sql is not None:
            reason = "This is an SQL statement: it runs through this node's database connection, never over SSH."
        else:
            reason = argv_problem(argv)
            if reason is None and foreground:
                reason = "This starts a foreground server that runs until it exits, so it is never run over SSH."
            elif reason is None and read_only:
                reason = "Read-only host checks are not run over SSH in this release: run it yourself and record the result."
            elif reason is None and row_id == "recover" and not sudo and ssh_user != install["os_user"]:
                # --user changes UID only for root, otherwise recovery writes
                # as the SSH login: M/mysys/my_setuser.c:18-33;
                # P/sql/mysqld.cc:3526-3540 (ER_USER_REQUIRES_ROOT).
                reason = ("mysqld uses --user=%s only when started as root; without sudo it would run as %s "
                          "and write the data directory as that user."
                          % (install["os_user"], _guard_name(ssh_user) or "the remote login"))
        item.update(runnable=reason is None, runnable_reason=reason)
        if reason is None:
            item["runnable_reason"] = ("Runs with the remote login's PATH. Packaged mysqld and mariadbd are in /usr/sbin; "
                                       "sudo's secure_path includes it.")
        output.append(item)

    def need(sentence, **extra):
        add(sentence, "need-%d" % (1 + sum(1 for item in output if item["command"] is None)),
            needs=sentence, **extra)

    if install["state_dir"] is None:
        need("Read the provider's effective wsrep_data_home_dir / base_dir before reading or editing grastate.dat or gvwstate.dat.")
    else:
        path = install["state_dir"].rstrip("/")
        add("Read grastate.dat from the provider directory; a running server needs a current SQL position.",
            "read_grastate", ["cat", "--", "%s/grastate.dat" % path], privileged=True, read_only=True)
        add("Read the last saved Primary view from the provider directory.",
            "read_gvwstate", ["cat", "--", "%s/gvwstate.dat" % path], privileged=True, read_only=True)
    direct_needs = _direct_needs(install)
    if current.get("running") is False and current.get("cluster_status") != "Primary":
        if direct_needs:
            for sentence in direct_needs:
                need(sentence)
        else:
            add("Recover only this stopped instance. Capture the entire invocation's stdout/stderr and actual exit status "
                "as one identified attempt; do not reuse a shared error log.",
                "recover", _direct_command(current, install, engine, recover=True), writes=True, privileged=True)
    if plan is None:
        need("Collect and rank fresh evidence for every cluster node before generating start or bootstrap commands.")
        return output
    if plan["decision"] == "refuse":
        for reason in plan["reasons"]:
            need(reason)
        return output
    acknowledgement = {"requires_ack": "no_separate_bootstrap", "acknowledgement": _ACKNOWLEDGEMENT}
    if current.get("running") is True:
        if plan["decision"] == "bootstrap" and plan["recommended"] == name and current.get("cluster_status") == "non-Primary":
            # MariaDB's provider plugin exposes a separate bootstrap variable.
            # PXC and absent capability evidence keep the classic statement.
            statement = ("SET GLOBAL wsrep_provider_pc_bootstrap = ON;"
                         if engine == "mariadb" and product != "pxc" and provider_bootstrap is True else
                         "SET GLOBAL wsrep_provider_options = 'pc.bootstrap=YES';")
            add("Bootstrap the selected running non-Primary node through its database connection after refreshing every node's evidence.",
                "bootstrap_sql", sql=statement,
                writes=True, privileged=True, **acknowledgement)
        return output
    # A supposedly normal start anywhere must not create another Primary.
    config_needs = ["%s: %s" % (item["name"], _config_problem(item.get("install")))
                    for item in evidence if _config_problem(item.get("install"))]
    if config_needs:
        for sentence in config_needs:
            need(sentence)
        return output
    if install["state_dir"] is None or install["datadir"] is None:
        need("Read this instance's effective datadir and provider state directory before generating start commands.")
        return output
    if install["kind"] == "unknown" or (install["kind"] == "systemd" and install["unit"] is None):
        need("Read this instance's installation kind and exact normal service unit, including its instance name, before generating start commands.")
        return output
    if install["kind"] == "mysqld" and direct_needs:
        return output
    if engine == "mysql" and install["kind"] == "systemd":
        problem = _pxc_helpers_problem(install)
        if problem:
            need(problem)
            return output
    if plan["decision"] == "restart_all":
        foreground = install["kind"] == "mysqld"
        # Systemd services using Type=notify block `systemctl start` until
        # pc.recovery reconnects all saved-view peers. Queue the start with
        # --no-block so the first node does not stall before the remaining
        # nodes can be started in the same recovery session.
        argv = (_direct_command(current, install, engine) if foreground
                else ["systemctl", "start", "--no-block", install["unit"]])
        if foreground:
            note = "This foreground daemon blocks until it exits; use a separate terminal for other nodes."
        else:
            note = ("Uses --no-block so starting one node does not wait for the other stopped nodes; "
                    "check each unit and SQL status after starting every member.")
            if sudo:
                note += (" With sudo -n, sudoers must list systemctl start --no-block %s explicitly."
                         % shlex.quote(install["unit"]))
        add("Start this node normally with pc.recovery enabled, and do the same on every saved-view member. " + note,
            "start", argv, writes=True, privileged=True, foreground=foreground)
        return output
    if plan["recommended"] != name:
        return output
    if current["safe_to_bootstrap"] is False:
        need("On this selected stopped node only, use an interactive editor to change safe_to_bootstrap: 0 to "
             "safe_to_bootstrap: 1 in %s/grastate.dat. Preserve its UUID and sequence number, then read the file "
             "and rank all nodes again before requesting a bootstrap command." % install["state_dir"].rstrip("/"),
             **acknowledgement)
        return output
    if install["kind"] == "mysqld":
        add("Bootstrap this selected node once. This foreground daemon blocks until it exits; use a separate terminal "
            "for other nodes. Do not keep --wsrep-new-cluster in configuration or future starts.",
            "bootstrap", _direct_command(current, install, engine, bootstrap=True), writes=True, privileged=True,
            foreground=True, **acknowledgement)
        return output
    config = install["config"]
    if config.get("bootstrap_matches") is not True:
        need("Read the installed bootstrap helper or unit and its effective arguments, environment, datadir, provider "
             "directory and account; verify they select this same instance before setting bootstrap_matches.")
        return output
    if engine == "mariadb":
        # Ma/scripts/galera_new_cluster.sh:24-25 restarts mariadb.service.
        if install["unit"] != "mariadb.service":
            need("The installed galera_new_cluster helper targets mariadb.service. Read a supported bootstrap mechanism "
                 "for this exact instance; the default helper cannot bootstrap another unit.")
        else:
            add("galera_new_cluster restarts mariadb.service: if this server is running, "
                "it is stopped and started as a new Primary component.",
                "bootstrap", ["galera_new_cluster"], writes=True, privileged=True, **acknowledgement)
        return output
    bootstrap_unit = config.get("bootstrap_unit")
    if bootstrap_unit != "mysql@bootstrap.service" or install["unit"] == bootstrap_unit:
        need("Read the installed mysql@bootstrap.service and the distinct normal unit for this same instance before "
             "planning its bootstrap and transition back to normal operation.")
        return output
    add("Read the bootstrap unit's enabled state. It must report disabled so a reboot cannot bootstrap again.",
        "check_bootstrap_unit", ["systemctl", "is-enabled", "--", bootstrap_unit], privileged=True, read_only=True)
    if config.get("bootstrap_enabled") is not False:
        need("The bootstrap unit's disabled state has not been verified. If enabled, use "
             "systemctl disable -- mysql@bootstrap.service, then read its state again and record bootstrap_enabled=False "
             "only when it reports disabled. Disabling reboot activation does not stop a running unit.")
        return output
    # P/build-ps/rpm/mysql-systemd:248-255 and mysql@.service:83,96,114.
    # Starting the normal unit does NOT stop the bootstrap unit. The transition
    # must wait for other synced members and sufficient Primary quorum.
    add("Bootstrap this selected node using the verified bootstrap unit. Its automatic restart keeps bootstrap enabled "
        "until the conditional transition below is completed.",
        "bootstrap", ["systemctl", "start", bootstrap_unit], writes=True, privileged=True, **acknowledgement)
    condition = ("First verify other nodes are Synced in the same Primary component and that the component can retain "
                 "quorum and all committed data while this node is stopped; refresh every node's startup configuration. "
                 "Re-read mysql@bootstrap.service with systemctl is-enabled and require disabled. If enabled, run "
                 "systemctl disable -- mysql@bootstrap.service and check again before the transition.")
    # Two rows, never a shell list: the start waits for the stop row.
    add("After this condition is verified, stop the bootstrap unit; keep the bootstrap unit disabled at reboot.",
        "stop_bootstrap_unit", ["systemctl", "stop", bootstrap_unit],
        writes=True, privileged=True, requires="cluster_can_stop_bootstrap_node", needs=condition)
    add("After the bootstrap unit has stopped, start the verified normal unit.",
        "start_normal_unit", ["systemctl", "start", install["unit"]],
        writes=True, privileged=True, requires="cluster_can_stop_bootstrap_node", after="stop_bootstrap_unit")
    return output


_C_SPACE = " \t\n\v\f\r"
_PROVIDER_TRUE = ("on", "yes", "yep", "true", "sure", "yeah")
_PROVIDER_FALSE = ("no", "off", "none", "nope", "false")


def _provider_bool(value):
    # G/galerautils/src/gu_utils.c:76-115 (gu_str2bool): one character is
    # 0/N/n or 1/Y/y (case-sensitive); longer words compare with strcasecmp,
    # which folds ASCII only. Anything else fails the conversion
    # (G/galerautils/src/gu_config.hpp:357-367, gu_config.cpp:149-160).
    if len(value) == 1:
        return {"0": False, "N": False, "n": False, "1": True, "Y": True, "y": True}.get(value)
    if not value.isascii():
        return None
    lower = value.lower()
    if lower in _PROVIDER_TRUE:
        return True
    if lower in _PROVIDER_FALSE:
        return False
    return None


def provider_facts(text):
    """Read four facts from a wsrep_provider_options value; never guess.

    Returns ``{"base_dir", "pc.recovery", "pc.ignore_sb", "pc.ignore_quorum"}``
    with None for anything unknown: base_dir is a checked absolute path, the
    other three are booleans. The raw text is never returned.

    The value read back through SQL is the provider's printed configuration:
    the servers refresh the variable from provider().options() at startup and
    after every SET (M/sql/wsrep_var.cc:77-89,542-558;
    P/sql/wsrep_var.cc:316-322,470-487). In Galera that is
    galera_parameters_get (G/galera/src/wsrep_provider.cpp:135-156) calling
    wsrep_get_params (G/galera/src/wsrep_params.cpp:74-79), which streams
    gu::Config::print (G/galerautils/src/gu_config.cpp:209-232). That writes
    ``key = value; `` for every set parameter, ordered by key (a std::map,
    G/galerautils/src/gu_config.hpp:298), and never escapes ``;`` or ``=`` in
    values. All four keys are always set: base_dir by
    G/galera/src/replicator_smm_params.cpp:13,108-115, the pc keys with
    defaults (G/gcomm/src/conf.cpp:107-109,120,126,175-176,185;
    G/gcomm/src/defaults.cpp:53-54,60; a default counts as set,
    G/galerautils/src/gu_config.hpp:85-89,260-264). Keys are exact,
    case-sensitive map keys. Values are trimmed with C isspace, as
    gu::trim does for the input form (G/galerautils/src/gu_string_utils.cpp:84-106,
    used by gu::Config::parse, gu_config.cpp:20-68).

    Because printed values are not escaped, a value could imitate a pair.
    Printed keys are unique and strictly increasing, so a key out of order or
    seen twice, or a segment without ``=``, makes every fact unknown. A key
    in a segment without a terminating ``;`` (a cut-off text), a value with a
    backslash or an extra ``=``, and text over 64 KiB are unknown.
    """
    facts = dict.fromkeys(_PROVIDER_KEYS)
    if not isinstance(text, str) or len(text) > _PROVIDER_TEXT_LIMIT or "\x00" in text:
        return facts
    segments = text.split(";")
    terminated = len(segments) - 1  # Text after the last ';' is unterminated.
    values, previous = {}, None
    for index, segment in enumerate(segments):
        key, separator, value = segment.partition("=")
        key = key.strip(_C_SPACE)
        if index < terminated:
            if not separator:
                if segment.strip(_C_SPACE):
                    return dict.fromkeys(_PROVIDER_KEYS)  # A value contained ';'.
                continue
            # std::map order is strictly increasing by bytes; anything else
            # means a value contained "; key = value" text.
            ordered = key.encode("utf-8", "surrogatepass")
            if previous is not None and ordered <= previous:
                return dict.fromkeys(_PROVIDER_KEYS)
            previous = ordered
        if key not in _PROVIDER_KEYS:
            continue
        usable = index < terminated and "=" not in value and "\\" not in segment
        values.setdefault(key, []).append(value.strip(_C_SPACE) if usable else None)
    for key, found in values.items():
        if len(found) != 1 or not found[0]:
            continue
        if key == "base_dir":
            try:
                facts[key] = _path(found[0], "base_dir")
            except ValueError:
                facts[key] = None
        else:
            facts[key] = _provider_bool(found[0])
    return facts


def paste_envelope(attempt_id, argv):
    """Return the command to show for a pasted run, ending with its marker.

    The marker line records the shell's exit status of the command just run
    (``$?`` in a POSIX shell). The user pastes the whole output, and
    ``parse_envelope`` checks and strips that last line.
    """
    if not isinstance(attempt_id, str) or _ATTEMPT_ID.fullmatch(attempt_id) is None:
        raise ValueError("The attempt id must be 1 to 128 letters, digits, _ or -.")
    if (not isinstance(argv, (list, tuple)) or not argv
            or any(not isinstance(part, str) or not part or any(c in part for c in "\x00\r\n")
                   for part in argv)):
        raise ValueError("The command must be a list of nonempty, single-line arguments.")
    return '%s; echo "myflames-attempt %s exit=$?"' % (_display(argv), attempt_id)


def parse_envelope(text, attempt_id):
    """Check a pasted run's marker and return ``(body, exit_code)``.

    The last non-empty line must be exactly ``myflames-attempt <id> exit=<N>``
    with N from 0 to 255 (a trailing carriage return or spaces are tolerated).
    The body is every line before it. Refuses with ValueError when the marker
    is missing, not last, appears more than once (anywhere in a line), carries
    another id, or the text is over MAX_TEXT_BYTES. A nonzero exit code is
    returned, not refused: the caller passes ``{id, program, complete: True,
    exit_code}`` to ``parse_recovered_position``, which accepts only 0.
    """
    if not isinstance(attempt_id, str) or _ATTEMPT_ID.fullmatch(attempt_id) is None:
        raise ValueError("The attempt id must be 1 to 128 letters, digits, _ or -.")
    problem = _text_problem(text)
    if problem:
        raise ValueError(problem)
    # CRLF pastes keep plain lines in the body too.
    lines = [line[:-1] if line.endswith("\r") else line for line in text.split("\n")]
    found = [line for line in lines
             if re.search(r"myflames-attempt[ \t]+[^ \t]+[ \t]+exit=[0-9]", line)]
    if len(found) > 1:
        raise ValueError("The attempt marker appears more than once. Paste the output of one run only.")
    last = len(lines) - 1
    while last >= 0 and not lines[last].strip(_C_SPACE):
        last -= 1
    match = _ENVELOPE_MARKER.fullmatch(lines[last].rstrip(" \t\r")) if last >= 0 else None
    if match is None:
        if found:
            raise ValueError("The attempt marker must be the last line. Paste the output up to and including it.")
        raise ValueError("The pasted text does not end with the line myflames-attempt %s exit=N. "
                         "Paste the complete output, including that last line." % attempt_id)
    if match.group(1) != attempt_id:
        raise ValueError("This output belongs to another attempt. Run the command shown for this attempt.")
    code = match.group(2)
    if re.fullmatch(r"[0-9]{1,3}", code) is None or int(code) > 255:
        raise ValueError("The attempt marker does not carry a valid exit status.")
    return "\n".join(lines[:last]), int(code)


def _guard_name(value, limit=128):
    if not isinstance(value, str):
        return None
    cleaned = "".join(character for character in value
                      if unicodedata.category(character) not in ("Cc", "Cf", "Cs"))
    return cleaned[:limit].strip() or None


def _sentence(text):
    return text if text.endswith((".", "!", "?")) else text + "."


def bootstrap_guard(local, peers, component_members):
    """Compare this node with every read peer before a runtime bootstrap.

    ``local`` is ``{state_uuid, last_committed (decimal text), gcomm_uuid}``
    from the bound Cluster report, with optional ``recv_queue`` (the current
    wsrep_local_recv_queue). ``peers`` are galera-peers-1.0 rows; only
    outcomes ``read`` and ``skipped_active`` (this node, through the request's
    own connection) are compared, every other outcome is unread. Any reported
    Primary, including an unread row, refuses: refusal cannot select a target.
    ``component_members`` are ``{name, uuid, profile_id or None}`` from the
    bound report's members. Returns ``{refuse, warn, positions, compared, known}``: sentences
    that refuse, sentences that warn, and one position per compared row
    (``profile_id``, ``gcomm_uuid``, ``last_committed`` as decimal text or None,
    ``cluster_status``, ``state_uuid``, ``complete``). ``complete`` binds the
    whole sample's completeness, but only an unknown history or committed
    position prevents comparing its position. A seqno of -1 has no committed
    position and stays in the snapshot as decimal text. Sequence numbers
    compare as exact integers. Positive receive queues refuse independently.
    Counts include this node, with UUIDs deduplicated ignoring incarnation.
    ``compared`` counts known positions, even if another metric is missing;
    ``known`` also includes unread component members and saved routes whose
    node is unknown. Unread routes for a component member count that member
    once; a proved route to another node counts both nodes.
    Peer rows only feed this comparison; they never pick a write target.
    """
    if not isinstance(local, dict):
        raise ValueError("Expected this node's bound position.")
    if not isinstance(peers, (list, tuple)) or any(not isinstance(peer, dict) for peer in peers):
        raise ValueError("Expected a list of peer rows.")
    if (not isinstance(component_members, (list, tuple))
            or any(not isinstance(member, dict) for member in component_members)):
        raise ValueError("Expected a list of component members.")
    refuse, warn, positions = [], [], []
    local_history = _uuid(local.get("state_uuid"))
    local_seqno = _integer(local.get("last_committed"), minimum=0)
    local_node = _uuid(local.get("gcomm_uuid"))
    local_key = ("uuid", _fixed_uuid(local_node)) if local_node else ("local",)
    known_nodes, compared_nodes = {local_key}, set()
    component_nodes, component_profiles = set(), set()
    for index, member in enumerate(component_members):
        node = _uuid(member.get("uuid"))
        profile = member.get("profile_id")
        if node:
            component_nodes.add(_fixed_uuid(node))
            known_nodes.add(("uuid", _fixed_uuid(node)))
        else:
            known_nodes.add(("profile", profile) if isinstance(profile, str) and profile else ("member", index))
        if isinstance(profile, str) and profile:
            component_profiles.add(profile)
    if local_history is None or local_seqno is None:
        refuse.append("This node's position is unknown. Refresh, then check wsrep_local_state_uuid "
                      "and wsrep_last_committed.")
    else:
        compared_nodes.add(local_key)
    queue_problem = _recv_queue_problem("This node", local.get("recv_queue"))
    if queue_problem:
        refuse.append(queue_problem)
    seen_nodes, seen_profiles = set(), {}
    for index, peer in enumerate(peers):
        name = (_guard_name(peer.get("member_name")) or _guard_name(peer.get("profile_name"))
                or _guard_name(peer.get("profile_id")) or "A saved connection")
        profile = peer.get("profile_id") if isinstance(peer.get("profile_id"), str) else None
        outcome = peer.get("outcome")
        observed = outcome in ("read", "skipped_active")
        node = _uuid(peer.get("node_uuid")) if observed else None
        status = _guard_name(peer.get("cluster_status"))
        same_node = bool(local_node and node and _fixed_uuid(node) == _fixed_uuid(local_node))
        # An unproved observation can stop a bootstrap, never authorize one.
        # G/gcomm/src/pc_proto.cpp:1704-1716 does not check other components.
        if status == "Primary":
            if outcome == "skipped_active" or same_node:
                refuse.append("This node is in a Primary component again; Bootstrap is not needed.")
            else:
                refuse.append("%s reports Primary. Bootstrapping this node would split the cluster." % name)
        if profile:
            seen_profiles.setdefault(profile, []).append((node, name, observed))
        if node:
            row_key = ("uuid", _fixed_uuid(node))
        else:
            row_key = ("profile", profile) if profile else ("row", index)
        if node or profile not in component_profiles:
            known_nodes.add(row_key)
        if not observed:
            reason = _guard_name(peer.get("message"), 512) or "It was not read."
            warn.append("%s was not compared. %s" % (name, _sentence(reason)))
            continue
        metrics = peer.get("metrics") if isinstance(peer.get("metrics"), dict) else {}
        history = _uuid(metrics.get("local_state_uuid"))
        seqno = _integer(peer.get("last_committed"), minimum=-1)
        has_position = history is not None and seqno is not None and seqno >= 0
        if node:
            seen_nodes.add(_fixed_uuid(node))
        positions.append({"profile_id": profile, "gcomm_uuid": node,
                          "last_committed": str(seqno) if seqno is not None else None,
                          "cluster_status": status, "state_uuid": history,
                          "complete": has_position and not bool(peer.get("incomplete"))})
        if has_position:
            compared_nodes.add(row_key)
            known_nodes.add(row_key)
        queue_problem = _recv_queue_problem("This node" if same_node else name, metrics.get("local_recv_queue"))
        if queue_problem and queue_problem not in refuse:
            refuse.append(queue_problem)
        if outcome == "skipped_active":
            if local_node and node and _fixed_uuid(node) != _fixed_uuid(local_node):
                refuse.append("The active connection now reaches another node than this report. "
                              "Refresh before bootstrapping.")
            continue
        if same_node:
            continue
        if seqno == -1:
            warn.append("%s reports no committed position (wsrep_last_committed -1) and was not compared." % name)
            continue
        if not has_position:
            warn.append("%s was not compared: its position was not read completely." % name)
            continue
        if local_history is not None and history != local_history:
            refuse.append("%s has another history (state UUID %s, this node %s). Explain that before "
                          "bootstrapping any node." % (name, history, local_history))
        elif local_seqno is not None and seqno > local_seqno:
            if node and _fixed_uuid(node) in component_nodes:
                # Keep the conservative refusal even though this component
                # would retain its highest received position when bootstrapped.
                # G/gcs/src/gcs_group.cpp:628-645; gcs_state_msg.cpp:668-840.
                refuse.append("%s in this component is ahead: seqno %d, this node %d. "
                              "Galera would keep its state. Bootstrap %s to make that explicit."
                              % (name, seqno, local_seqno, name))
            else:
                refuse.append("%s is ahead: seqno %d, this node %d. Bootstrap %s instead."
                              % (name, seqno, local_seqno, name))
    for member in component_members:
        name = _guard_name(member.get("name")) or "A cluster member"
        node = _uuid(member.get("uuid"))
        profile = member.get("profile_id")
        if node and ((local_node and _fixed_uuid(node) == _fixed_uuid(local_node))
                     or _fixed_uuid(node) in seen_nodes):
            continue
        if not isinstance(profile, str) or not profile:
            warn.append("%s was not compared: no saved connection in this topology." % name)
        elif profile not in seen_profiles:
            warn.append("%s was not compared: its saved connection was not read." % name)
        else:
            for reached, reached_name, observed in seen_profiles[profile]:
                if not observed:
                    continue
                if node is None:
                    warn.append("%s was not compared: its communication UUID is unknown." % name)
                    break
                if reached is None:
                    warn.append("%s was not compared: its saved connection did not prove this member's communication UUID."
                                % name)
                    break
                if _fixed_uuid(node) != _fixed_uuid(reached):
                    warn.append("%s was not compared: its saved connection reached %s (communication UUID %s) "
                                "instead of %s (communication UUID %s)."
                                % (name, reached_name, reached, name, node))
    return {"refuse": refuse, "warn": warn, "positions": positions,
            "compared": len(compared_nodes), "known": len(known_nodes)}
