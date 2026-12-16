"""Explicit local investigation/profile storage. Passwords never belong here.

A profile may *remember* its password: the secret goes to the OS credential
store or the encrypted vault (see secret_store.py). The SQLite record keeps
only ``remember_password``, ``secret_backend`` and ``secret_ref``, the secret
store key, which is ``<profile ID>.<endpoint fingerprint>.<random>``: a hash
of the host, port, user and TLS settings the password was saved for, and a
new random part on every save. The record and its reference are written in
one transaction, so two concurrent saves can never pair one save's endpoint
with the other's password, and a password is released only when the
fingerprint in its key matches the profile's endpoint (see
:meth:`WorkspaceStore.connection_with_saved_password`). Passwords saved before
``secret_ref`` existed stay under the bare profile ID until the next save.
"""
import datetime
from contextlib import closing
import errno
import hashlib
import hmac
import itertools
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import uuid
import zlib


_PROFILE_CLEANUPS = []


def register_profile_cleanup(callback):
    """Features register local cleanup without importing them into storage."""
    if callback not in _PROFILE_CLEANUPS:
        _PROFILE_CLEANUPS.append(callback)


def _cleanup_profile(store, profile_id):
    # Cleanup runs after commit. An unavailable feature cache must not undo
    # a profile edit/delete or prevent another feature's cleanup from running.
    for callback in tuple(_PROFILE_CLEANUPS):
        try:
            callback(store, profile_id)
        except Exception:
            continue


PROFILE_FIELDS = ('name', 'host', 'port', 'user', 'database', 'ssl_mode', 'ssl_ca', 'ssh_host', 'ssh_user',
                  'ssh_port')
# Write safety (dbops.py): Production confirms every write, Development only
# risky ones, read-only refuses every write. New and existing profiles are
# Production. Part of the connection identity reports are bound to.
PROFILE_SAFETY_FIELDS = ('type', 'read_only')
CONNECTION_TYPES = ('production', 'development')
#: PRAGMA user_version of the workspace database. 1: profiles carry type and
#: read_only (existing rows migrated to production, read-write). The audit
#: table's ssh column (the SSH target) is added on demand, without a version.
STORE_VERSION = 1
# A saved password is released only to the endpoint and TLS settings it was
# saved with, so a request can't redirect it or downgrade its transport. The
# SSH target is part of the endpoint: the same database host and port behind
# another SSH host (or none) is another server.
ENDPOINT_FIELDS = ('host', 'port', 'user', 'ssl_mode', 'ssl_ca', 'ssh_host', 'ssh_user', 'ssh_port')
#: The fields of the saved password's fingerprint before SSH existed; the SSH
#: target is appended only when set, so existing fingerprints stay valid.
_BASE_ENDPOINT_FIELDS = ('host', 'port', 'user', 'ssl_mode', 'ssl_ca')
_SSH_ENDPOINT_FIELDS = ('ssh_host', 'ssh_user', 'ssh_port')

_TOPOLOGY_EPOCH = uuid.uuid4().hex
_TOPOLOGY_START_ORDER = itertools.count(1)
_TOPOLOGY_CLOCK_SETTING = 'topology.observation_clock'


class _TopologyObservation(object):
    """Private start-order evidence, never a field in a server report.

    Store-issued observations have a durable sequence and store binding.
    Probes do not own a store: they retain their process-monotonic start and
    the preceding stored observation instead, including across cache hits.
    """
    def __init__(self, store=None, sequence=None, previous=None):
        self.store = store
        self.sequence = sequence
        self.epoch = _TOPOLOGY_EPOCH
        # A strict monotonic sequence also orders starts within one clock
        # tick on platforms whose monotonic timer has coarse resolution.
        self.started = next(_TOPOLOGY_START_ORDER)
        self.previous = previous


def _topology_probe_observation(profile):
    return _TopologyObservation(previous=dict(profile.get('topology_identity') or {}))


# Session restore: one autosaved workspace snapshot (see validate_session_state).
SESSION_MAX_BYTES = 64 * 1024 * 1024
SESSION_MAX_DEPTH = 200
SECRET_KEYS = ('password',)


def _secret_session_key(key, value):
    """Keys the session snapshot never keeps: the same rule the request-log
    redactor uses (ui._secret_values), a name holding "password" or equal to
    "secret" or "passphrase" with a text value; flags such as
    remember_password stay."""
    lowered = key.lower()
    if lowered in SECRET_KEYS:
        return True
    return (("password" in lowered or lowered in ("secret", "passphrase")) and isinstance(value, str)
            and value != "")
#: Records of the Query editor's run history (editor_session.py).
HISTORY_KIND = 'editor_history'
#: Records of the Query editor's saved queries (editor_session.py).
SAVED_QUERY_KIND = 'saved_query'
#: Records of saved investigations (validate_bundle).
INVESTIGATION_KIND = 'investigation'
_RECORD_ID = re.compile(r'[0-9a-f]{32}')

#: The Query editor's persisted settings (the Settings page's Query editor
#: section, /api/settings/editor): the defaults; a stored row is 'editor.<key>' =
#: 'on'/'off' in the settings table.
EDITOR_SETTING_DEFAULTS = {'multi_cursor': True, 'completion_auto': True, 'close_brackets': True,
                           'soft_wrap': False, 'problem_warnings': True, 'hover_info': True}


# Keep this one literal list equal to the TypeScript THEME_IDS registry.
UI_THEME_IDS = ['system', 'light', 'dark', 'fire', 'digital-rain', 'neon-grid',
                'dracula', 'nord', 'solarized-light', 'solarized-dark', 'tokyo-night',
                'gruvbox-dark', 'catppuccin-mocha', 'catppuccin-latte', 'github-light',
                'github-dark', 'one-dark']
UI_SIDEBAR_MIN = 208
UI_SIDEBAR_MAX = 320
UI_INSPECTOR_MIN = 280
UI_INSPECTOR_MAX = 560
# Keep these two literal lists equal to the TypeScript FONT_CHOICES registry
# (apps/workspace/src/fonts.ts). A font id is never free text: no CSS can
# reach the page through a preference.
UI_FONT_IDS = ['system', 'inter', 'sf-pro', 'helvetica-neue', 'segoe-ui', 'arial', 'roboto',
               'open-sans', 'source-sans-3', 'ibm-plex-sans', 'noto-sans', 'verdana']
UI_CODE_FONT_IDS = ['system', 'jetbrains-mono', 'sf-mono', 'menlo', 'monaco', 'consolas',
                    'cascadia-mono', 'cascadia-code', 'fira-code', 'source-code-pro',
                    'ibm-plex-mono', 'roboto-mono', 'ubuntu-mono', 'hack', 'courier-new']
UI_TEXT_SIZE_MIN = 12
UI_TEXT_SIZE_MAX = 16
UI_CODE_TEXT_SIZE_MIN = 11
UI_CODE_TEXT_SIZE_MAX = 20
UI_PREFERENCE_DEFAULTS = {'theme': 'system', 'inspector_width': 340, 'explain_format': 'table',
                          'files_show_hidden': False, 'files_transfers_open': True, 'sidebar_width': 208,
                          'server_nav_collapsed': True, 'health_auto_production': -1,
                          'health_auto_development': -1, 'diagram_zoom_speed': 100,
                          'galera_host_commands': 'show',
                          'ui_font': 'system', 'ui_text_size': 13,
                          'code_font': 'system', 'code_text_size': 13}


def _valid_ui_preference(key, value):
    if key == 'theme':
        return isinstance(value, str) and value in UI_THEME_IDS
    if key == 'sidebar_width':
        return type(value) is int and UI_SIDEBAR_MIN <= value <= UI_SIDEBAR_MAX
    if key == 'inspector_width':
        return type(value) is int and UI_INSPECTOR_MIN <= value <= UI_INSPECTOR_MAX
    if key == 'explain_format':
        return isinstance(value, str) and value in ('table', 'tree', 'json')
    if key == 'galera_host_commands':
        return isinstance(value, str) and value in ('show', 'ssh_after_review')
    if key in ('server_nav_collapsed', 'files_show_hidden', 'files_transfers_open'):
        return isinstance(value, bool)
    if key in ('health_auto_production', 'health_auto_development'):
        return type(value) is int and value in (-1, 0, 10, 30, 60)
    if key == 'diagram_zoom_speed':
        return type(value) is int and value in (25, 50, 100, 150, 200)
    if key == 'ui_font':
        return isinstance(value, str) and value in UI_FONT_IDS
    if key == 'code_font':
        return isinstance(value, str) and value in UI_CODE_FONT_IDS
    if key == 'ui_text_size':
        return type(value) is int and UI_TEXT_SIZE_MIN <= value <= UI_TEXT_SIZE_MAX
    if key == 'code_text_size':
        return type(value) is int and UI_CODE_TEXT_SIZE_MIN <= value <= UI_CODE_TEXT_SIZE_MAX
    return False


GALERA_NODE_KIND = 'galera_node'
_GALERA_INSTALL_IDENTITY_FIELDS = ('engine', 'product', 'version')
_GALERA_INSTALL_FIELDS = ('kind', 'unit', 'os_user', 'datadir', 'state_dir', 'config') + _GALERA_INSTALL_IDENTITY_FIELDS
_GALERA_CONFIG_BOOLEANS = ('wsrep_new_cluster', 'pc.ignore_sb', 'pc.ignore_quorum', 'pc.recovery',
                           'bootstrap_address', 'bootstrap_matches', 'bootstrap_enabled')
_GALERA_CONFIG_FIELDS = _GALERA_CONFIG_BOOLEANS + ('wsrep_cluster_address', 'defaults_file', 'bootstrap_unit',
                                                'systemd_helpers')
_GALERA_NODE_FIELDS = ('profile_id', 'ssh_connection_id', 'sftp_state_dir', 'sudo', 'install',
                       'install_provenance', 'bound', 'revision')
_GALERA_UUID = re.compile(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}')


def _galera_text(value, field, limit):
    if (not isinstance(value, str) or not value or len(value) > limit
            or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value)):
        raise ValueError('%s must be nonempty text of at most %d characters without controls.' % (field, limit))
    try:
        value.encode('utf-8')
    except UnicodeError:
        raise ValueError('%s must contain valid Unicode characters.' % field) from None
    return value


def _galera_key(profile_id):
    _galera_text(profile_id, 'Profile ID', 200)
    # records.id is globally unique across kinds. A derived key keeps the
    # profile intact, including older profiles with non-UUID or long IDs.
    return GALERA_NODE_KIND + '.' + hashlib.sha256(profile_id.encode('utf-8')).hexdigest()


REMOTE_ACCESS_KIND = 'remote_access'
_REMOTE_ACCESS_FIELDS = frozenset(('profile_id', 'ssh_connection_id', 'unit', 'bound', 'revision'))
_REMOTE_STORED_FIELDS = _REMOTE_ACCESS_FIELDS | frozenset(('last_proved',))
_REMOTE_LAST_PROVED_FIELDS = frozenset((
    'endpoint_fingerprint', 'ssh_connection_id', 'unit',
    'host_key_fingerprint', 'hostname', 'proved_at',
))
_REMOTE_PROOF_REQUIRED_FIELDS = frozenset(('ssh_connection_id', 'unit', 'host_key_fingerprint', 'hostname'))
_HOST_KEY_FINGERPRINT = re.compile(r'SHA256:[A-Za-z0-9+/]+={0,2}(?:, SHA256:[A-Za-z0-9+/]+={0,2})*')
_STALE_REASONS = frozenset(('ssh_target_changed',))
REMOTE_UNIT = re.compile(r'[A-Za-z0-9][A-Za-z0-9@._-]{0,199}\.service')


def _stale_reason(bound, current):
    """Return the recorded stale reason when only that reason makes bound stale."""
    reason = bound.get('stale_reason') if isinstance(bound, dict) else None
    if not isinstance(reason, str) or reason not in _STALE_REASONS or current is None:
        return None
    base = {key: value for key, value in bound.items() if key != 'stale_reason'}
    return reason if base == current else None


class RemoteAccessConflict(ValueError):
    """A local SSH link changed after the caller read it."""

    def __init__(self):
        super().__init__('Remote management changed; read it again before saving.')


def _remote_key(profile_id):
    _galera_text(profile_id, 'Profile ID', 200)
    return REMOTE_ACCESS_KIND + '.' + hashlib.sha256(profile_id.encode('utf-8')).hexdigest()


def remote_unit(value):
    if value is not None and (not isinstance(value, str) or REMOTE_UNIT.fullmatch(value) is None):
        raise ValueError('Use a service unit starting with a letter or digit, with at most 200 name characters '
                         'and only letters, digits, @ . _ or -, followed by .service.')
    return value


def _remote_proof_time(value):
    at = _galera_text(value, 'Proof time', 64)
    try:
        parsed = datetime.datetime.fromisoformat(at[:-1] + '+00:00' if at.endswith('Z') else at)
        if parsed.tzinfo is None:
            raise ValueError()
    except ValueError:
        raise ValueError('Proof time must be an ISO-8601 timestamp with a timezone.') from None
    return at


def _remote_last_proved(value):
    from .ssh_connections import identifier
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != _REMOTE_LAST_PROVED_FIELDS:
        raise ValueError('Remote management proof must contain exact proof fields.')
    endpoint = value.get('endpoint_fingerprint')
    if not isinstance(endpoint, str) or re.fullmatch(r'[0-9a-f]{24}', endpoint) is None:
        raise ValueError('Remote management proof has an invalid endpoint fingerprint.')
    ssh_id = identifier(value.get('ssh_connection_id'))
    unit = value.get('unit')
    if not isinstance(unit, str):
        raise ValueError('Remote management proof requires a canonical service unit.')
    remote_unit(unit)
    host_key = value.get('host_key_fingerprint')
    if (not isinstance(host_key, str) or not 1 <= len(host_key) <= 2048
            or _HOST_KEY_FINGERPRINT.fullmatch(host_key) is None):
        raise ValueError('Remote management proof requires a pinned SHA256 host-key fingerprint.')
    hostname = _galera_text(value.get('hostname'), 'Hostname', 255)
    if hostname != hostname.strip() or any(ch.isspace() for ch in hostname):
        raise ValueError('Hostname must not contain whitespace.')
    proved_at = _remote_proof_time(value.get('proved_at'))
    return {
        'endpoint_fingerprint': endpoint,
        'ssh_connection_id': ssh_id,
        'unit': unit,
        'host_key_fingerprint': host_key,
        'hostname': hostname,
        'proved_at': proved_at,
    }


def _remote_value(profile_id, value, stored=False):
    from .ssh_connections import identifier
    allowed = _REMOTE_STORED_FIELDS if stored else _REMOTE_ACCESS_FIELDS
    if not isinstance(value, dict) or set(value) - allowed:
        raise ValueError('Remote management must contain only remote access fields.')
    # A stored row carries every access field (last_proved stays optional).
    if stored and not _REMOTE_ACCESS_FIELDS <= set(value):
        raise ValueError('The saved remote access record is incomplete.')
    if 'profile_id' in value and value['profile_id'] != profile_id:
        raise ValueError('Remote management belongs to a different saved profile.')
    ssh_id = value.get('ssh_connection_id')
    if ssh_id is not None:
        identifier(ssh_id)
    clean = {'profile_id': profile_id, 'ssh_connection_id': ssh_id, 'unit': remote_unit(value.get('unit'))}
    if 'bound' in value or stored:
        bound = value.get('bound')
        if (not isinstance(bound, dict)
                or 'endpoint_fingerprint' not in bound
                or set(bound) - {'endpoint_fingerprint', 'stale_reason'}
                or not isinstance(bound['endpoint_fingerprint'], str)
                or re.fullmatch(r'[0-9a-f]{24}', bound['endpoint_fingerprint']) is None
                or ('stale_reason' in bound
                    and (not isinstance(bound['stale_reason'], str)
                         or bound['stale_reason'] not in _STALE_REASONS))):
            raise ValueError('Remote management must be bound to a saved endpoint.')
        clean['bound'] = dict(bound)
    if 'revision' in value or stored:
        revision = value.get('revision')
        if type(revision) is not int or revision < 1:
            raise ValueError('The saved remote access revision is invalid.')
        clean['revision'] = revision
    if stored:
        last_proved = _remote_last_proved(value.get('last_proved'))
        if last_proved is not None:
            if (clean['ssh_connection_id'] is None
                    or last_proved['ssh_connection_id'] != clean['ssh_connection_id']
                    or last_proved['endpoint_fingerprint'] != clean['bound']['endpoint_fingerprint']):
                raise ValueError('The saved remote access proof does not match the link.')
        clean['last_proved'] = last_proved
    return clean


def _galera_path(value, field):
    from .galera_install import _path
    if value is not None and (not isinstance(value, str) or len(value) > 4096):
        raise ValueError('%s must be an absolute path of at most 4096 characters.' % field)
    return _path(value, field)


def _galera_installation(value):
    """Only named installation facts, never arbitrary JSON or credentials."""
    from .galera_install import _config_problem, _installation, _unit
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) - set(_GALERA_INSTALL_FIELDS):
        raise ValueError('An installation must contain only Galera installation fields.')
    if 'engine' in value or 'product' in value:
        if (value.get('engine'), value.get('product')) not in (
                ('mariadb', 'galera'), ('mysql', 'pxc'), ('mysql', 'galera')):
            raise ValueError('Use engine mariadb with product galera, or engine mysql with product pxc or galera.')
    if 'version' in value:
        _galera_text(value['version'], 'Server version', 128)
    result = _installation(value)
    for field in ('datadir', 'state_dir'):
        result[field] = _galera_path(result[field], field)
    config = result.get('config')
    if config is None:
        return result
    if set(config) - set(_GALERA_CONFIG_FIELDS):
        raise ValueError('The installation config contains an unknown field.')
    for field in _GALERA_CONFIG_BOOLEANS:
        if field in config and config[field] is not None and type(config[field]) is not bool:
            raise ValueError('%s must be a boolean or null.' % field)
    if config.get('wsrep_cluster_address') is not None:
        _galera_text(config['wsrep_cluster_address'], 'wsrep_cluster_address', 4096)
        # Validate the address with the planner's peer-list rules. Other
        # startup facts remain independent: a true bootstrap flag is valid
        # evidence of an unsafe configuration, which the planner must refuse.
        problem = _config_problem({'config': {'wsrep_new_cluster': False,
                                              'wsrep_cluster_address': config['wsrep_cluster_address']}})
        if problem:
            raise ValueError(problem)
    if 'defaults_file' in config:
        config['defaults_file'] = _galera_path(config['defaults_file'], 'defaults_file')
    helpers = config.get('systemd_helpers')
    if helpers is not None:
        if not isinstance(helpers, dict) or set(helpers) - {'unit', 'pre_start', 'recovery'}:
            raise ValueError('systemd_helpers must contain only unit, pre_start and recovery.')
        if 'unit' in helpers:
            helpers['unit'] = _unit(helpers['unit'])
        for phase in ('pre_start', 'recovery'):
            facts = helpers.get(phase)
            if facts is None:
                continue
            if not isinstance(facts, dict) or set(facts) - {'datadir', 'state_dir', 'os_user'}:
                raise ValueError('Each systemd helper must contain only datadir, state_dir and os_user.')
            # Reuse the installation's account/path rules for each helper.
            checked = _installation(dict(facts, kind='unknown'))
            for field in ('datadir', 'state_dir'):
                if field in facts:
                    facts[field] = _galera_path(checked[field], field)
            if 'os_user' in facts:
                facts['os_user'] = checked['os_user']
    return result


def _galera_provenance(value):
    """Flat field-to-source map, observation times and optional gcomm_uuid.

    Sources describe install fields (or config.<setting> for individual
    facts). This is provenance only, never proof of a current host identity.
    """
    fields = set(_GALERA_INSTALL_FIELDS) | {'config.' + key for key in _GALERA_CONFIG_FIELDS}
    if not isinstance(value, dict) or set(value) - (fields | {'at', 'sql_at', 'gcomm_uuid'}):
        raise ValueError('Installation provenance must contain only field sources, at, sql_at and gcomm_uuid.')
    if not value:
        return {}
    for field in fields & set(value):
        if not isinstance(value[field], str) or value[field] not in ('sql', 'user'):
            raise ValueError('Installation provenance sources must be sql or user.')
    for field in ('at', 'sql_at') if 'sql_at' in value else ('at',):
        at = _galera_text(value.get(field), 'Provenance time', 64)
        try:
            parsed = datetime.datetime.fromisoformat(at[:-1] + '+00:00' if at.endswith('Z') else at)
            if parsed.tzinfo is None:
                raise ValueError()
        except ValueError:
            raise ValueError('Provenance time must be an ISO-8601 timestamp with a timezone.') from None
    gcomm = value.get('gcomm_uuid')
    if gcomm is not None and (not isinstance(gcomm, str) or _GALERA_UUID.fullmatch(gcomm) is None):
        raise ValueError('Provenance gcomm_uuid must be a UUID or null.')
    return dict(value)


def _galera_bound(value):
    from .connection_groups import validate_group
    if (not isinstance(value, dict)
            or not {'endpoint_fingerprint', 'group', 'group_generation'} <= set(value)
            or set(value) - {'endpoint_fingerprint', 'group', 'group_generation', 'stale_reason'}):
        raise ValueError('Node access must be bound to a saved endpoint and topology.')
    fingerprint, generation = value['endpoint_fingerprint'], value['group_generation']
    if (not isinstance(fingerprint, str) or re.fullmatch(r'[0-9a-f]{24}', fingerprint) is None
            or not isinstance(generation, str) or re.fullmatch(r'[0-9a-f]{32}', generation) is None):
        raise ValueError('Node access has an invalid endpoint fingerprint or topology generation.')
    if 'stale_reason' in value and (not isinstance(value['stale_reason'], str)
                                    or value['stale_reason'] not in _STALE_REASONS):
        raise ValueError('Node access has an invalid stale reason.')
    group = validate_group(value['group'])
    if not group or group != value['group']:
        raise ValueError('Node access requires a named topology.')
    return dict(value)


def _galera_value(profile_id, value):
    from .ssh_connections import identifier
    if not isinstance(value, dict) or set(value) - set(_GALERA_NODE_FIELDS):
        raise ValueError('Node access must contain only Galera node fields.')
    if 'profile_id' in value and value['profile_id'] != profile_id:
        raise ValueError('The Galera node belongs to a different saved profile.')
    ssh_id = value.get('ssh_connection_id')
    if ssh_id is not None:
        identifier(ssh_id)
    sudo = value.get('sudo', False)
    if type(sudo) is not bool:
        raise ValueError('Use sudo must be a boolean.')
    if 'revision' in value and (type(value['revision']) is not int or value['revision'] < 0):
        raise ValueError('Node access revision must be a non-negative integer.')
    if 'bound' in value:
        _galera_bound(value['bound'])
    return {'profile_id': profile_id, 'ssh_connection_id': ssh_id,
            'sftp_state_dir': _galera_path(value.get('sftp_state_dir'), 'sftp_state_dir'),
            'sudo': sudo, 'install': _galera_installation(value.get('install')),
            'install_provenance': _galera_provenance(value.get('install_provenance', {}))}


def _galera_stored(profile_id, value):
    """Validate persisted facts too; malformed state cannot become effective."""
    clean = _galera_value(profile_id, value)
    if set(value) != set(_GALERA_NODE_FIELDS) or value['revision'] < 1:
        raise ValueError('The saved Galera node record is incomplete.')
    clean.update(bound=_galera_bound(value['bound']), revision=value['revision'])
    return clean


class SessionConflict(ValueError):
    """The client saved over an older revision than the stored one."""

    def __init__(self, revision):
        super().__init__('Your workspace changed in another browser tab.')
        self.revision = revision


class SessionTooLarge(ValueError):
    """The state exceeds SESSION_MAX_BYTES; the previous session is kept."""


def validate_session_state(state):
    """Return a password-free copy of *state* or raise ValueError.

    The state is an opaque UI snapshot, but it must be a JSON object with
    bounded nesting and finite numbers. Every ``password`` key is removed at
    any depth. SQL/text fields also redact credential clauses before saving,
    so editor restore does not persist CREATE USER or similar passwords.
    """
    if not isinstance(state, dict):
        raise ValueError('The workspace session must be a JSON object.')
    clean = {}
    # Iterative copy: (source, destination container, depth).
    stack = [(state, clean, 1)]
    while stack:
        source, target, depth = stack.pop()
        if depth > SESSION_MAX_DEPTH:
            raise ValueError('The workspace session is too deeply nested (maximum %d levels).'
                             % SESSION_MAX_DEPTH)
        if isinstance(source, dict):
            items = []
            for key, value in source.items():
                if not isinstance(key, str):
                    raise ValueError('Workspace session keys must be text.')
                if _secret_session_key(key, value):
                    continue
                items.append((key, value))
        else:
            items = list(enumerate(source))
        for key, value in items:
            if isinstance(value, dict):
                child = {}
            elif isinstance(value, list):
                child = []
            else:
                if isinstance(value, float) and not math.isfinite(value):
                    raise ValueError('Workspace session numbers must be finite.')
                if value is not None and not isinstance(value, (str, int, float, bool)):
                    raise ValueError('The workspace session must contain only JSON values.')
                child = value
                if isinstance(value, str) and isinstance(key, str) and key.lower() in (
                        'sql', 'text', 'query', 'statement', 'sql_text'):
                    from .dbops import redact
                    child = redact(value)
            if isinstance(target, dict):
                target[key] = child
            else:
                target.append(child)
            if isinstance(child, (dict, list)):
                stack.append((value, child, depth + 1))
    return clean


BUNDLE_MAX_BYTES = 10 * 1024 * 1024
EVIDENCE_MAX_ITEMS = 30
EVIDENCE_KINDS = ('sessions', 'innodb', 'locks', 'watch')
EVIDENCE_ITEM_MAX_BYTES = 2 * 1024 * 1024
EVIDENCE_DATA_TRIMMED_NOTE = ('The report data was left out to keep the investigation within its size '
                              'limits (2 MiB per item, 10 MiB in all); the text is kept.')
EVIDENCE_TEXT_TRIMMED_NOTE = 'The text was cut to keep the investigation within 10 MiB.'


def _mark_data_trimmed(item):
    item['data'] = None
    item['data_trimmed'] = True
    item['note'] = EVIDENCE_DATA_TRIMMED_NOTE
    suffix = '\n[%s]\n' % EVIDENCE_DATA_TRIMMED_NOTE
    if suffix.strip() not in item['text']:
        item['text'] = (item['text'].rstrip('\n') + suffix) if item['text'] else suffix.lstrip('\n')


def _mark_text_trimmed(item, budget_bytes):
    suffix = '\n[%s]\n' % EVIDENCE_TEXT_TRIMMED_NOTE
    suffix_bytes = len(suffix.encode('utf-8'))
    allowed = max(0, budget_bytes - suffix_bytes)
    raw_bytes = item['text'].encode('utf-8')
    clipped = raw_bytes[:allowed].decode('utf-8', errors='ignore')
    item['text'] = (clipped.rstrip('\n') + suffix) if clipped else suffix.lstrip('\n')
    item['text_trimmed'] = True
    if item.get('data_trimmed'):
        item['note'] = '%s %s' % (EVIDENCE_DATA_TRIMMED_NOTE, EVIDENCE_TEXT_TRIMMED_NOTE)
    else:
        item['note'] = EVIDENCE_TEXT_TRIMMED_NOTE


def _validate_evidence(raw_evidence):
    if not isinstance(raw_evidence, list) or len(raw_evidence) > EVIDENCE_MAX_ITEMS:
        raise ValueError('An investigation can contain up to %d evidence items.' % EVIDENCE_MAX_ITEMS)
    from .dbops import redact, redact_value
    from .evidence_text import format_evidence_text
    seen_ids = set()
    items = []
    for raw in raw_evidence:
        if not isinstance(raw, dict):
            raise ValueError('Every evidence item must be an object.')
        item_id = raw.get('id')
        if not isinstance(item_id, str) or not item_id or len(item_id) > 200 or item_id in seen_ids:
            raise ValueError('Every evidence item needs a unique string ID of 1–200 characters.')
        seen_ids.add(item_id)
        kind = raw.get('kind')
        if not isinstance(kind, str) or kind not in EVIDENCE_KINDS:
            raise ValueError("Evidence kind must be 'sessions', 'innodb', 'locks', or 'watch'.")
        captured_at = raw.get('captured_at')
        if not isinstance(captured_at, str) or not captured_at.strip() or len(captured_at) > 100:
            raise ValueError('Every evidence item needs a captured_at timestamp of 1–100 characters.')
        title = raw.get('title')
        if title is not None and not isinstance(title, str):
            raise ValueError('Evidence title must be a string.')
        title = redact((title.strip() if isinstance(title, str) and title.strip() else kind.capitalize())[:200])
        data = raw.get('data')
        if data is not None:
            if not isinstance(data, dict):
                raise ValueError('Evidence data must be a JSON object or null.')
            # Statements in a processlist, a lock report or InnoDB status can
            # carry credentials (ALTER USER ... IDENTIFIED BY 'x'): every
            # string is redacted before it is stored, whatever its key.
            data = redact_value(validate_session_state(data))
        text = raw.get('text')
        if text is not None and not isinstance(text, str):
            raise ValueError('Evidence text must be a string.')
        if not text and isinstance(data, dict):
            # Formatted from the redacted data, so no secret reaches the text.
            text = format_evidence_text(kind, data)
        else:
            text = redact(text or '')
        text = text or ''
        entry = {
            'id': item_id,
            'kind': kind,
            'captured_at': captured_at.strip(),
            'title': title,
            'text': text,
            'data': data,
        }
        if raw.get('data_trimmed'):
            entry['data_trimmed'] = True
        if raw.get('text_trimmed'):
            entry['text_trimmed'] = True
        if isinstance(raw.get('note'), str) and raw['note']:
            entry['note'] = redact(raw['note'][:500])
        if entry['data'] is not None:
            encoded_data = json.dumps(entry['data'], allow_nan=False).encode('utf-8')
            if len(encoded_data) > EVIDENCE_ITEM_MAX_BYTES:
                _mark_data_trimmed(entry)
        items.append(entry)
    return items


def validate_bundle(value):
    if not isinstance(value, dict) or value.get('schema_version') != 'investigation-1.0':
        raise ValueError('Choose a myflames investigation-1.0 bundle.')
    plans = value.get('plans')
    if not isinstance(plans, list) or len(plans) > 30:
        raise ValueError('An investigation can contain up to 30 plans.')
    tags = value.get('tags', [])
    if not isinstance(tags, list) or any(not isinstance(tag, str) for tag in tags):
        raise ValueError('Investigation tags must be a list of strings.')
    clean = {'schema_version': 'investigation-1.0', 'name': str(value.get('name') or 'Untitled investigation')[:200],
             'notes': str(value.get('notes') or '')[:100000],
             'tags': [t[:80] for t in tags[:30]],
             'baseline_id': str(value.get('baseline_id') or ''), 'plans': []}
    from .plan_input import _plan
    ids = set()
    for item in plans:
        if (not isinstance(item, dict) or not isinstance(item.get('id'), str)
                or not item['id'] or len(item['id']) > 200 or item['id'] in ids):
            raise ValueError('Every plan needs a unique string ID of 1–200 characters.')
        ids.add(item['id'])
        _plan({'plan': item.get('raw')})
        clean['plans'].append({'id': item['id'], 'name': str(item.get('name') or 'Plan')[:200],
                               'raw': item['raw'], 'notes': str(item.get('notes') or '')[:10000],
                               'capture': item.get('capture')})
    if clean['baseline_id'] and clean['baseline_id'] not in ids:
        raise ValueError('The baseline must reference a plan in this investigation.')
    from .dbops import redact
    from .live import normalize_capture
    for item in clean['plans']:
        item['capture'] = normalize_capture(item['capture'])
        if item['capture'] and item['capture'].get('query'):
            # The statement as typed, as the session copy of the plan stores it.
            item['capture']['query'] = redact(item['capture']['query'])
    if 'evidence' in value and value.get('evidence') is not None:
        evidence = _validate_evidence(value.get('evidence'))
        if evidence:
            clean['evidence'] = evidence
    encoded = json.dumps(clean, allow_nan=False).encode('utf-8')
    if len(encoded) > BUNDLE_MAX_BYTES and clean.get('evidence'):
        # Trim evidence data first (largest data payload first) before trimming text.
        with_data = [
            (len(json.dumps(e['data'], allow_nan=False).encode('utf-8')), idx)
            for idx, e in enumerate(clean['evidence'])
            if e.get('data') is not None
        ]
        with_data.sort(reverse=True)
        for _size, idx in with_data:
            _mark_data_trimmed(clean['evidence'][idx])
            encoded = json.dumps(clean, allow_nan=False).encode('utf-8')
            if len(encoded) <= BUNDLE_MAX_BYTES:
                break
    if len(encoded) > BUNDLE_MAX_BYTES and clean.get('evidence'):
        # Still over 10 MiB after removing all evidence JSON data: trim evidence text.
        for item in reversed(clean['evidence']):
            excess = len(encoded) - BUNDLE_MAX_BYTES
            if excess <= 0:
                break
            current_bytes = len(item['text'].encode('utf-8'))
            target_bytes = max(256, current_bytes - excess - 512)
            if current_bytes > target_bytes:
                _mark_text_trimmed(item, target_bytes)
                encoded = json.dumps(clean, allow_nan=False).encode('utf-8')
    if len(encoded) > BUNDLE_MAX_BYTES:
        raise ValueError('Investigation exceeds 10 MiB. Split it into smaller bundles.')
    return clean


#: Page size bounds of ``investigations/list`` (Home asks for 6, Library 25).
INVESTIGATION_PAGE_SIZE = 25
INVESTIGATION_PAGE_MAX = 50
INVESTIGATION_SEARCH_MAX = 512


def _investigation_summary(value):
    """``investigation-summary-1.0``: what Home and Library show, never plans.

    Name, notes and tags are kept whole because Library displays and searches
    them; each plan keeps its ID, name and capture mode. The saved
    ``investigation-1.0`` bundle stays the only source for opening, comparing
    and exporting. Raises on a record that is not a bundle.
    """
    plans = []
    for plan in value['plans']:
        item = {'id': plan['id'], 'name': plan.get('name') or 'Plan'}
        if isinstance(plan.get('capture'), dict):
            item['capture'] = {'mode': plan['capture'].get('mode')}
        plans.append(item)
    tags = [str(tag) for tag in value.get('tags') or []]
    summary = {'schema_version': 'investigation-summary-1.0',
               'name': str(value.get('name') or 'Untitled investigation'),
               'notes': str(value.get('notes') or ''), 'tags': tags,
               'baseline_id': str(value.get('baseline_id') or ''), 'plans': plans}
    if value.get('evidence'):
        evidence = []
        for item in value['evidence']:
            ev = {
                'id': item['id'],
                'kind': item['kind'],
                'captured_at': str(item.get('captured_at') or ''),
                'title': str(item.get('title') or item['kind']),
            }
            if item.get('data_trimmed'):
                ev['data_trimmed'] = True
            if item.get('text_trimmed'):
                ev['text_trimmed'] = True
            if item.get('note'):
                ev['note'] = str(item['note'])
            evidence.append(ev)
        summary['evidence'] = evidence
    return summary


def _save_investigation_summary(conn, key, updated, value):
    summary = _investigation_summary(value)
    # Library's own filter: name, tags and notes, lowercased.
    search = ('%s %s %s' % (summary['name'], ' '.join(summary['tags']), summary['notes'])).lower()
    conn.execute('INSERT OR REPLACE INTO investigation_summaries VALUES (?, ?, ?, ?)',
                 (key, updated, json.dumps(summary, allow_nan=False), search))


# A summary is current when it carries its record's ``updated`` stamp
# (microsecond ISO time, new on every save). These read only the leading
# columns of each record, never the payload's overflow pages.
_STALE_SUMMARIES = ("SELECT r.id FROM records r LEFT JOIN investigation_summaries s ON s.id = r.id "
                    "WHERE r.kind = 'investigation' AND (s.updated IS NULL OR s.updated <> r.updated)")
_ORPHAN_SUMMARIES = ("SELECT s.id FROM investigation_summaries s LEFT JOIN records r "
                     "ON r.id = s.id AND r.kind = 'investigation' WHERE r.id IS NULL")


class WorkspaceStore:
    def __init__(self, path=None):
        self.path = Path(path) if path else Path.home() / '.myflames' / 'workspace.sqlite3'
        from . import secret_store
        secret_store.register_private_folder(self.path.parent)

    def _connect(self, timeout=10):
        from .secret_store import _ensure_private_directory, _open_private_file
        directory = self.path.parent
        _ensure_private_directory(directory)
        fd, _created = _open_private_file(self.path, os.O_RDWR, create=True)
        os.close(fd)
        self._protect_sidecars()
        conn = sqlite3.connect(str(self.path), timeout=timeout)
        try:
            conn.execute('CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, kind TEXT NOT NULL, updated TEXT NOT NULL, payload TEXT NOT NULL)')
            conn.execute('CREATE TABLE IF NOT EXISTS session (id INTEGER PRIMARY KEY CHECK (id = 1), '
                         'revision INTEGER NOT NULL, saved_at TEXT NOT NULL, state TEXT, '
                         'restore INTEGER NOT NULL, writer TEXT NOT NULL, writer_seq INTEGER NOT NULL)')
            # The audit trail of server writes (dbops.py). Never holds a password.
            conn.execute('CREATE TABLE IF NOT EXISTS audit (id TEXT PRIMARY KEY, attempted_at TEXT NOT NULL, '
                         'finished_at TEXT, status TEXT NOT NULL, outcome TEXT, surface TEXT NOT NULL, os_user TEXT, '
                         'operation TEXT NOT NULL, profile_id TEXT, profile_name TEXT, connection_type TEXT, '
                         'read_only INTEGER, host TEXT, port INTEGER, db_user TEXT, engine TEXT, server_version TEXT, '
                         'statements TEXT NOT NULL, target TEXT, verified TEXT, policy TEXT, error_code INTEGER, '
                         'message TEXT, rows_affected INTEGER, after TEXT, duration_ms REAL, ssh TEXT)')
            conn.execute('CREATE INDEX IF NOT EXISTS audit_attempted_at ON audit (attempted_at)')
            conn.execute('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
            # Private ordering metadata, separate from public identity fields.
            # Additive, as with the other derived tables: no version migration.
            conn.execute('CREATE TABLE IF NOT EXISTS topology_observations '
                         '(profile_id TEXT PRIMARY KEY, sequence INTEGER NOT NULL, '
                         'epoch TEXT NOT NULL, started INTEGER NOT NULL)')
            # A cache of investigation list metadata, derived from records and
            # refreshed by list_investigations: an older myflames sharing this
            # file writes records only, so no version bump or migration.
            conn.execute('CREATE TABLE IF NOT EXISTS investigation_summaries (id TEXT PRIMARY KEY, '
                         'updated TEXT NOT NULL, payload TEXT NOT NULL, search TEXT NOT NULL)')
            conn.execute('CREATE INDEX IF NOT EXISTS investigation_summaries_recent '
                         'ON investigation_summaries (updated, id)')
            # Saved schema versions (schema_versions.py): the summary is what
            # lists show; the snapshot is zlib-compressed JSON, decoded only
            # when one version is opened. Created on demand like the summaries
            # above, so older myflames sharing this file are unaffected.
            conn.execute('CREATE TABLE IF NOT EXISTS schema_versions (id TEXT PRIMARY KEY, saved_at TEXT NOT NULL, '
                         'source_key TEXT NOT NULL, database TEXT NOT NULL, number INTEGER NOT NULL, '
                         'name TEXT NOT NULL, note TEXT NOT NULL, summary TEXT NOT NULL, payload BLOB NOT NULL)')
            conn.execute('CREATE INDEX IF NOT EXISTS schema_versions_source '
                         'ON schema_versions (source_key, number)')
            conn.execute('CREATE INDEX IF NOT EXISTS schema_versions_recent ON schema_versions (saved_at)')
            conn.execute('CREATE TABLE IF NOT EXISTS parameter_snapshots (id TEXT PRIMARY KEY, saved_at TEXT NOT NULL, '
                         'source_key TEXT NOT NULL, number INTEGER NOT NULL, label TEXT NOT NULL, '
                         'summary TEXT NOT NULL, payload BLOB NOT NULL, UNIQUE(source_key, number))')
            conn.execute('CREATE INDEX IF NOT EXISTS parameter_snapshots_recent ON parameter_snapshots (saved_at)')
            conn.commit()
            if conn.execute('PRAGMA user_version').fetchone()[0] < STORE_VERSION:
                self._migrate(conn)
            if not getattr(self, '_audit_ssh_checked', False):
                self._add_audit_ssh(conn)
                self._audit_ssh_checked = True
            try:
                self._scrub_audit_secrets(conn)
            except Exception:
                self.__dict__.pop('_audit_secret_scrubbed', None)
            self._migrate_remote_access(conn)
            self._protect_sidecars()
        except BaseException:
            conn.close()
            raise
        return conn

    def _scrub_audit_secrets(self, conn):
        """Rewrite legacy secrets in every _AUDIT_SCRUB_SOURCES copy.

        Sources: the audit log, editor history, parameter snapshots, saved
        queries, saved investigations and the saved session state.

        Each inventory gets a full scan and physical cleanup. Subsequent opens
        scan only newly appended rowids, with another cleanup if rows changed.
        Batches and a time budget let large logs continue across opens. The
        marker uses the existing settings table so older versions can keep
        reading and writing the file without a STORE_VERSION change.
        """
        inventory = _secret_inventory_hash()
        # An older process can append raw rows even on this same store object.
        # The in-memory flag reports completion, but never bypasses this probe.
        self.__dict__.pop('_audit_secret_scrubbed', None)
        state = _load_scrub_state(conn, self)
        if _scrub_done(state, inventory):
            # A lower maximum also needs a pass: purge/retention can make
            # SQLite reuse rowids below the last completed watermark.
            if all(state[prefix + 'scrubbed_rowid'] == _scrub_max_rowid(conn, source)
                   for prefix, *source in _AUDIT_SCRUB_SOURCES):
                self._audit_secret_scrubbed = inventory
                return
        # This pass may write or roll back a new marker. Keep the old parsed
        # state out of the cache until the final committed value is re-read.
        self.__dict__.pop('_audit_secret_scrub_state', None)
        import time
        deadline = time.monotonic() + _AUDIT_SCRUB_BUDGET_SECONDS
        prev_secure = conn.execute('PRAGMA secure_delete').fetchone()
        prev_secure_val = prev_secure[0] if prev_secure else 0
        prev_timeout = conn.execute('PRAGMA busy_timeout').fetchone()
        prev_timeout_val = prev_timeout[0] if prev_timeout else None
        prev_isolation = conn.isolation_level
        cleanup_state = None
        done = False
        try:
            conn.isolation_level = None
            conn.execute('PRAGMA busy_timeout = 250')
            conn.execute('PRAGMA secure_delete = ON')
            while True:
                conn.execute('BEGIN IMMEDIATE')
                try:
                    state = _load_scrub_state(conn)
                    same_inventory = _scrub_current(state, inventory)
                    if same_inventory and state.get('phase') == 'vacuum':
                        # Cleanup must finish before any durable completion
                        # marker. A crash or a busy checkpoint leaves this phase.
                        cleanup_state = state
                        conn.execute('COMMIT')
                        break
                    completed = _scrub_done(state, inventory)
                    scrubbed_rowids, last_rowids = {}, {}
                    # Legacy markers did not certify physical cleanup, even if
                    # done was true. Always vacuum them once for this inventory,
                    # including pages left by retention or purge before the scan.
                    needs_vacuum = not completed and (
                        not same_inventory or state.get('phase') != 'scan'
                        or state.get('needs_vacuum') is not False)
                    for prefix, *source in _AUDIT_SCRUB_SOURCES:
                        watermark = state[prefix + 'scrubbed_rowid'] if same_inventory else 0
                        last = (watermark if completed else
                                state[prefix + 'last_rowid'] if same_inventory else 0)
                        maximum = _scrub_max_rowid(conn, source)
                        if watermark > maximum or last > maximum:
                            watermark = min(watermark, maximum)
                            # Surviving rowids may already have been reused.
                            # Revisit them before certifying the lower watermark.
                            last = 0
                            needs_vacuum = True
                        scrubbed_rowids[prefix], last_rowids[prefix] = watermark, last
                    scanned = 0
                    budget_exhausted = False
                    retry = state.get('retry') if same_inventory and not completed else None
                    for prefix, table, columns, predicate, args in _AUDIT_SCRUB_SOURCES:
                        # Fetch one payload at a time: a batch of compressed
                        # snapshots can be much larger than the time budget.
                        with closing(conn.execute(
                            'SELECT rowid, %s FROM %s WHERE rowid > ?%s ORDER BY rowid ASC LIMIT ?'
                            % (columns, table, predicate),
                            (last_rowids[prefix],) + args + (_AUDIT_SCRUB_BATCH - scanned,),
                        )) as rows:
                            for row in rows:
                                rowid = row[0]
                                try:
                                    if table == 'audit':
                                        changes = _scrub_audit_row(*row[1:7], operation=row[7],
                                                                   status=row[8], error_code=row[9])
                                    else:
                                        scrub = {'history_': _scrub_history_row,
                                                 'saved_': _scrub_saved_query_row,
                                                 'investigations_': _scrub_investigation_row,
                                                 'session_': _scrub_session_state,
                                                 }.get(prefix, _scrub_parameter_snapshot)
                                        payload = scrub(row[1])
                                        changes = {columns: payload} if payload is not None else {}
                                except Exception as exc:
                                    if (not isinstance(exc, _SCRUB_DATA_ERRORS)
                                            and retry != [prefix, rowid]):
                                        # Maybe transient: stop before this row
                                        # and try it once more on the next open.
                                        retry = [prefix, rowid]
                                        budget_exhausted = True
                                        break
                                    # One malformed row cannot block later rows
                                    # (a row that failed twice counts as one).
                                    # Invalid snapshots/history stay intact; audit
                                    # details have an explicit blanking fallback.
                                    changes = ({
                                        'statements': '[]', 'target': None, 'verified': None,
                                        'policy': None, 'after': None,
                                        'message': 'Audit record could not be read; its details were removed.',
                                    } if table == 'audit' else {})
                                if changes:
                                    cols = list(changes.keys())
                                    conn.execute(
                                        'UPDATE %s SET %s WHERE rowid = ?' % (
                                            table, ', '.join('%s = ?' % c for c in cols)),
                                        [changes[c] for c in cols] + [rowid],
                                    )
                                    if prefix == 'investigations_':
                                        # The list cache copies evidence titles and
                                        # notes: drop it so the next list rebuilds it
                                        # from the scrubbed record.
                                        conn.execute('DELETE FROM investigation_summaries WHERE id = '
                                                     '(SELECT id FROM records WHERE rowid = ?)', (rowid,))
                                    needs_vacuum = True
                                last_rowids[prefix] = rowid
                                if retry == [prefix, rowid]:
                                    retry = None
                                scanned += 1
                                if time.monotonic() >= deadline:
                                    budget_exhausted = True
                                    break
                        if budget_exhausted or scanned == _AUDIT_SCRUB_BATCH:
                            break
                    if not budget_exhausted and scanned < _AUDIT_SCRUB_BATCH:
                        if needs_vacuum:
                            cleanup_state = _scrub_progress_state(
                                inventory, 'vacuum', last_rowids, scrubbed_rowids)
                            _save_scrub_state(conn, cleanup_state)
                        elif not completed or scanned:
                            _save_scrub_state(conn, _scrub_progress_state(
                                inventory, 'done', last_rowids, scrubbed_rowids))
                        conn.execute('COMMIT')
                        done = not needs_vacuum
                        break
                    _save_scrub_state(conn, _scrub_progress_state(
                        inventory, 'scan', last_rowids, scrubbed_rowids, needs_vacuum, retry))
                    conn.execute('COMMIT')
                except BaseException:
                    if conn.in_transaction:
                        conn.execute('ROLLBACK')
                    raise
                if budget_exhausted or time.monotonic() >= deadline:
                    break
            if cleanup_state is not None:
                # Reclaim unallocated cell bytes left in interior B-tree pages from
                # earlier splits, as well as freelist pages from deleted rows.
                # Every error leaves the already committed vacuum phase intact.
                conn.execute('VACUUM')
                # Truncate pre-scrub WAL frames when the database runs in WAL mode.
                journal_mode = conn.execute('PRAGMA journal_mode').fetchone()
                if journal_mode and isinstance(journal_mode[0], str) and journal_mode[0].lower() == 'wal':
                    checkpoint = conn.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
                    if not checkpoint or checkpoint[0] != 0:
                        return
                conn.execute('BEGIN IMMEDIATE')
                # Another opener may have advanced the scan while cleanup was
                # outside a transaction. Never overwrite its newer marker.
                if _load_scrub_state(conn) == cleanup_state:
                    last_rowids = {prefix: cleanup_state[prefix + 'last_rowid']
                                   for prefix, *_ in _AUDIT_SCRUB_SOURCES}
                    _save_scrub_state(conn, _scrub_progress_state(
                        inventory, 'done', last_rowids, last_rowids))
                    conn.execute('COMMIT')
                    done = True
                else:
                    conn.execute('ROLLBACK')
        finally:
            try:
                if conn.in_transaction:
                    conn.execute('ROLLBACK')
            except sqlite3.Error:
                pass
            try:
                if type(prev_secure_val) is int and prev_secure_val in (0, 1, 2):
                    conn.execute('PRAGMA secure_delete = %d' % prev_secure_val)
            except sqlite3.Error:
                pass
            try:
                if type(prev_timeout_val) is int and prev_timeout_val >= 0:
                    conn.execute('PRAGMA busy_timeout = %d' % prev_timeout_val)
            except sqlite3.Error:
                pass
            conn.isolation_level = prev_isolation
        _load_scrub_state(conn, self)
        if done:
            self._audit_secret_scrubbed = inventory

    def _add_audit_ssh(self, conn):
        """Give an audit table made before SSH tunnels its ssh column (the SSH
        target), once, under the write lock. Additive: an older myflames
        names its columns, so it keeps reading and writing the table."""
        if 'ssh' in [row[1] for row in conn.execute('PRAGMA table_info(audit)').fetchall()]:
            return
        conn.isolation_level = None
        try:
            conn.execute('BEGIN IMMEDIATE')
            if 'ssh' not in [row[1] for row in conn.execute('PRAGMA table_info(audit)').fetchall()]:
                conn.execute('ALTER TABLE audit ADD COLUMN ssh TEXT')
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.isolation_level = ''

    def _protect_sidecars(self):
        for suffix in ('-wal', '-shm', '-journal'):
            _protect_sidecar(Path(str(self.path) + suffix), 0o600)

    def _migrate(self, conn):
        """Bring an older database up to STORE_VERSION, once, under the write lock."""
        conn.isolation_level = None
        try:
            conn.execute('BEGIN IMMEDIATE')
            if conn.execute('PRAGMA user_version').fetchone()[0] < 1:
                for key, payload in conn.execute("SELECT id, payload FROM records WHERE kind='profile'").fetchall():
                    try:
                        value = json.loads(payload)
                    except ValueError:
                        continue
                    if not isinstance(value, dict):
                        continue
                    value.update(_safety_fields(value, value))
                    conn.execute('UPDATE records SET payload=? WHERE id=?', (json.dumps(value, allow_nan=False), key))
                conn.execute('PRAGMA user_version = 1')
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.isolation_level = ''

    # -- Session restore --------------------------------------------------
    # One row (id = 1). ``revision`` increases on every save, clear, and
    # restore-setting change, so a page holding an older revision gets a
    # SessionConflict instead of silently overwriting newer work. ``writer``
    # and ``writer_seq`` let one page's own overlapping saves (an autosave
    # still in flight when the page hides) land without a false conflict,
    # and drop an older save from that page that arrives late.

    def _session_row(self, conn):
        conn.execute("INSERT OR IGNORE INTO session VALUES (1, 0, '', NULL, 1, '', 0)")
        return conn.execute('SELECT revision, saved_at, state, restore, writer, writer_seq '
                            'FROM session WHERE id = 1').fetchone()

    def _session_transaction(self):
        return self._transaction()

    def _transaction(self, timeout=None):
        conn = self._connect() if timeout is None else self._connect(timeout=timeout)
        conn.isolation_level = None
        # IMMEDIATE takes the write lock first, so the revision check and the
        # write are atomic across server threads and processes.
        try:
            conn.execute('BEGIN IMMEDIATE')
        except BaseException:
            # A busy timeout raises here, before any caller owns the connection.
            conn.close()
            raise
        return conn

    def load_session(self):
        """Stored session: revision, saved_at, state (dict or None), restore."""
        if not self.path.exists():
            return {'revision': 0, 'saved_at': '', 'state': None, 'restore': True}
        with closing(self._connect()) as conn, conn:
            revision, saved_at, state, restore, _, _ = self._session_row(conn)
            if state and not self._scrub_certified(conn, 'session_', 1):
                try:
                    state = _project_uncertified(_scrub_session_state, state)
                except _SCRUB_DATA_ERRORS:
                    state = None  # Damaged and not yet scrubbed: nothing to restore.
        return {'revision': revision, 'saved_at': saved_at,
                'state': json.loads(state) if state else None, 'restore': bool(restore)}

    def _scrub_certified(self, conn, prefix, rowid):
        """True when the at-rest pass of this version has rewritten the row
        *rowid* of the source *prefix* (done, at or below its watermark; or
        scanned by the pass under way)."""
        return rowid <= self._scrub_certified_to(conn, prefix)

    def _scrub_certified_to(self, conn, prefix):
        """The highest rowid of the source *prefix* the pass of this version
        has rewritten (0: none yet)."""
        return _scrub_certified_rowid(_load_scrub_state(conn, self), prefix)

    def save_session(self, state, revision, client_id='', seq=None):
        """Replace the stored state when *revision* is current. Returns the new
        revision and saved_at. Raises SessionConflict, SessionTooLarge, or
        ValueError; on any error the previous session stays intact."""
        if isinstance(revision, bool) or not isinstance(revision, int) or revision < 0:
            raise ValueError('The session revision must be a nonnegative integer.')
        if not isinstance(client_id, str) or len(client_id) > 100:
            raise ValueError('The session client ID must be text of at most 100 characters.')
        if seq is not None and (isinstance(seq, bool) or not isinstance(seq, int) or seq < 0):
            raise ValueError('The session sequence number must be a nonnegative integer.')
        clean = validate_session_state(state)
        encoded = json.dumps(clean, allow_nan=False, separators=(',', ':'))
        if len(encoded.encode('utf-8')) > SESSION_MAX_BYTES:
            raise SessionTooLarge('The workspace is larger than 64 MiB. Remove some plans so it can be saved.')
        conn = self._session_transaction()
        try:
            current, saved_at, _, restore, writer, writer_seq = self._session_row(conn)
            own = bool(client_id) and client_id == writer
            if own and seq is not None and seq <= writer_seq:
                # An older save from this page arrived after a newer one.
                conn.execute('ROLLBACK')
                return {'revision': current, 'saved_at': saved_at, 'stale': True}
            if revision != current and not own:
                conn.execute('ROLLBACK')
                raise SessionConflict(current)
            if not restore:
                conn.execute('ROLLBACK')
                raise ValueError('Restore workspace on startup is off, so the workspace is not saved.')
            saved_at = _now()
            conn.execute('UPDATE session SET revision = ?, saved_at = ?, state = ?, writer = ?, writer_seq = ? '
                         'WHERE id = 1', (current + 1, saved_at, encoded, client_id, seq or 0))
            conn.execute('COMMIT')
        except Exception:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return {'revision': current + 1, 'saved_at': saved_at}

    def clear_session(self, client_id='', seq=None):
        """Forget the stored state (settings stay). Returns the new revision.

        *seq* is the page's next save sequence number: any save from the same
        page with a lower number (an autosave already in flight) is then
        dropped as stale instead of bringing the cleared state back."""
        return self._update_session(None, client_id, seq)

    def set_session_restore(self, restore, client_id='', seq=None):
        """Turn restore on startup on or off. Off also clears the stored state."""
        if not isinstance(restore, bool):
            raise ValueError('restore must be true or false.')
        return self._update_session(restore, client_id, seq)

    def _update_session(self, restore, client_id, seq=None):
        if not isinstance(client_id, str) or len(client_id) > 100:
            raise ValueError('The session client ID must be text of at most 100 characters.')
        if seq is not None and (isinstance(seq, bool) or not isinstance(seq, int) or seq < 0):
            raise ValueError('The session sequence number must be a nonnegative integer.')
        conn = self._session_transaction()
        try:
            current, _, state, enabled, writer, writer_seq = self._session_row(conn)
            if client_id and client_id == writer and seq is not None and seq <= writer_seq:
                # A clear or settings change from this page that arrives after a
                # newer request from it (a delayed or retried request): applying
                # it would delete newer state and lower writer_seq, so a retried
                # old save would then be accepted. Nothing changes.
                conn.execute('ROLLBACK')
                return {'revision': current, 'restore': bool(enabled), 'stale': True}
            if seq is not None:
                writer_seq = seq
            elif writer != client_id:
                writer_seq = 0
            if restore is not None:
                enabled = restore
            if restore is None or not restore:
                state = None
            conn.execute('UPDATE session SET revision = ?, saved_at = ?, state = ?, restore = ?, writer = ?, '
                         'writer_seq = ? WHERE id = 1',
                         (current + 1, '' if state is None else _now(), state, int(bool(enabled)),
                          client_id, writer_seq))
            conn.execute('COMMIT')
        except Exception:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return {'revision': current + 1, 'restore': bool(enabled)}

    def list(self, kind):
        if not self.path.exists():
            return []
        with closing(self._connect()) as conn, conn:
            rows = conn.execute('SELECT id, updated, payload FROM records WHERE kind=? ORDER BY updated DESC', (kind,)).fetchall()
        return [_present(kind, dict(id=key, updated_at=updated, **json.loads(payload)))
                for key, updated, payload in rows]

    def list_investigations(self, limit=INVESTIGATION_PAGE_SIZE, cursor=None, search=''):
        """``investigation-list-1.0``: one page of summaries, newest first.

        Pages are keyed on (updated, id), so a delete never skips a row and
        ``next_cursor`` is null on the last page. *search* keeps the rows
        whose name, tags or notes contain it, ignoring case (Library's filter).
        Never decodes a saved bundle except to refresh a stale summary, one at
        a time; get() returns the complete bundle.
        """
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= INVESTIGATION_PAGE_MAX:
            raise ValueError('Ask for 1 to %d investigations at a time.' % INVESTIGATION_PAGE_MAX)
        if not isinstance(search, str) or len(search) > INVESTIGATION_SEARCH_MAX:
            raise ValueError('Search text must be at most %d characters.' % INVESTIGATION_SEARCH_MAX)
        if cursor is not None and (not isinstance(cursor, dict) or any(
                not isinstance(cursor.get(k), str) or not cursor[k] or len(cursor[k]) > 200
                for k in ('updated_at', 'id'))):
            raise ValueError('That page of investigations is no longer valid. Reload the list.')
        result = {'schema_version': 'investigation-list-1.0', 'items': [], 'next_cursor': None}
        if not self.path.exists():
            return result
        where, args = [], []
        if cursor is not None:
            where.append('(updated < ? OR (updated = ? AND id < ?))')
            args.extend((cursor['updated_at'], cursor['updated_at'], cursor['id']))
        needle = search.strip().lower()
        if needle:
            where.append('instr(search, ?) > 0')
            args.append(needle)
        sql = "SELECT id, updated, payload FROM investigation_summaries WHERE payload <> 'null'"
        for clause in where:
            sql += ' AND ' + clause
        sql += ' ORDER BY updated DESC, id DESC LIMIT ?'
        args.append(limit + 1)
        self._sync_investigation_summaries()
        with closing(self._connect()) as conn, conn:
            rows = conn.execute(sql, args).fetchall()
        if len(rows) > limit:
            rows = rows[:limit]
            result['next_cursor'] = {'updated_at': rows[-1][1], 'id': rows[-1][0]}
        result['items'] = [dict(id=key, updated_at=updated, **json.loads(payload)) for key, updated, payload in rows]
        return result

    def _sync_investigation_summaries(self):
        """Bring the summary cache in line with the saved records.

        This version writes both in one transaction; an older myflames using
        the same file writes records only. Missing or outdated summaries are
        rebuilt one bundle at a time, summaries of deleted records dropped. A
        record that is not a readable bundle is marked (payload ``null``) and
        left out of the list.
        """
        with closing(self._connect()) as conn:
            if (conn.execute(_STALE_SUMMARIES + ' LIMIT 1').fetchone() is None
                    and conn.execute(_ORPHAN_SUMMARIES + ' LIMIT 1').fetchone() is None):
                return
        conn = self._transaction()
        try:
            conn.execute('DELETE FROM investigation_summaries WHERE id IN (%s)' % _ORPHAN_SUMMARIES)
            for (key,) in conn.execute(_STALE_SUMMARIES).fetchall():
                updated, payload, rowid = conn.execute(
                    "SELECT updated, payload, rowid FROM records WHERE id = ? AND kind = 'investigation'",
                    (key,)).fetchone()
                try:
                    if not self._scrub_certified(conn, 'investigations_', rowid):
                        # Titles and notes of a row the pass has not rewritten.
                        payload = _project_uncertified(_scrub_investigation_row, payload)
                    _save_investigation_summary(conn, key, updated, json.loads(payload))
                except (ValueError, TypeError, KeyError, AttributeError):
                    # Not listed, and not decoded again until it changes.
                    conn.execute("INSERT OR REPLACE INTO investigation_summaries VALUES (?, ?, 'null', '')",
                                 (key, updated))
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()

    def get(self, kind, key):
        """One record by ID, or None. Never creates the database."""
        if not self.path.exists() or not isinstance(key, str):
            return None
        with closing(self._connect()) as conn, conn:
            row = conn.execute('SELECT id, updated, payload, rowid FROM records WHERE id=? AND kind=?',
                               (key, kind)).fetchone()
            payload = row[2] if row else None
            if row and kind == INVESTIGATION_KIND and not self._scrub_certified(conn, 'investigations_', row[3]):
                payload = _project_uncertified(_scrub_investigation_row, payload)
        return _present(kind, dict(id=row[0], updated_at=row[1], **json.loads(payload))) if row else None

    def find_profile(self, name_or_id):
        """Resolve a profile by ID, then by exact name. Raises ValueError if absent or ambiguous."""
        profile = self.get('profile', name_or_id)
        if profile is not None:
            return profile
        matches = [p for p in self.list('profile') if p.get('name') == name_or_id]
        if len(matches) > 1:
            raise ValueError('Several connection profiles are named %r; use the profile ID instead.' % name_or_id)
        if not matches:
            raise ValueError('No saved connection profile named %r. The Connections section of Home lists '
                             'the saved connections.' % name_or_id)
        return matches[0]

    def save(self, kind, payload, key=None, password=None, remember=None):
        """Save a record. For profiles, *remember* True stores *password* in the
        secret store, False forgets any stored one, None keeps the current state."""
        if kind == 'profile':
            return self._save_profile(payload, key, password, remember)
        if kind == 'investigation':
            value = validate_bundle(payload)
        else:
            raise ValueError('Unknown record type.')
        return self._write(kind, value, key)

    def _write(self, kind, value, key):
        key = str(key or uuid.uuid4().hex)
        if len(key) > 200:
            raise ValueError('Invalid record ID.')
        if kind == 'ssh_connection':
            return self._write_ssh_connection(value, key)
        updated = _now()
        with closing(self._connect()) as conn, conn:
            existing = conn.execute('SELECT kind FROM records WHERE id=?', (key,)).fetchone()
            if existing and existing[0] != kind:
                raise ValueError('Record type does not match.')
            cursor = conn.execute('INSERT OR REPLACE INTO records VALUES (?, ?, ?, ?)',
                                  (key, kind, updated, json.dumps(value, allow_nan=False)))
            if kind == INVESTIGATION_KIND:
                _save_investigation_summary(conn, key, updated, value)
                _certify_scrubbed_write(conn, 'investigations_', cursor.lastrowid, self)
        return _present(kind, dict(id=key, updated_at=updated, **value))

    @staticmethod
    def _ssh_target_changed(existing, value):
        """Return 'machine' when the host or port changed (the link may now reach
        another machine), 'user' when only the login user changed, else None."""
        if (existing.get('host'), existing.get('port')) != (value.get('host'), value.get('port')):
            return 'machine'
        if existing.get('user', '') != value.get('user', ''):
            return 'user'
        return None

    def _invalidate_links_for_ssh(self, conn, ssh_connection_id, change='machine'):
        """React to an SSH connection's login change. A host or port change
        ('machine') marks its Remote management and Galera node links stale
        with bound.stale_reason='ssh_target_changed' and resets sudo: the link
        may now reach another machine. A user change ('user') keeps the links,
        resets the Galera node sudo opt-in and bumps every revision, so reviews
        made for the old login are refused."""
        stale = change == 'machine'
        for key, value in self._remote_access_for_ssh(conn, ssh_connection_id):
            revision = self._cascade_revision(conn, key, value)
            if stale:
                value['bound'] = dict(value['bound'], stale_reason='ssh_target_changed')
            value['revision'] = revision
            self._write_remote_access(conn, value)
        for key, value in self._galera_nodes_for_ssh(conn, ssh_connection_id):
            revision = self._cascade_revision(conn, key, value)
            if stale:
                value['bound'] = dict(value['bound'], stale_reason='ssh_target_changed')
            value['sudo'] = False
            value['revision'] = revision
            self._write_galera_node(conn, key, value)

    def _cascade_revision(self, conn, key, value):
        """The next revision for a cascade write. An unreadable clock never
        skips the link (that would leave it effective): fall back to the
        record's own revision plus one."""
        try:
            return self._galera_revision(conn, key, value) + 1
        except (ValueError, TypeError):
            prior = value.get('revision') if isinstance(value, dict) else None
            return (prior if type(prior) is int and prior >= 1 else 0) + 1

    def _write_ssh_connection(self, value, key):
        """Write an SSH connection's own fields and keep its stored topology.

        The read and the write share one write transaction, so saving an SSH
        connection never undoes a topology change committed in between.
        """
        value = {field: item for field, item in value.items() if field != 'group'}
        conn = self._transaction()
        try:
            kind, existing = self._record(conn, key)
            if kind not in (None, 'ssh_connection'):
                raise ValueError('Record type does not match.')
            group = existing.get('group') if isinstance(existing, dict) else None
            if isinstance(group, str) and group:
                value['group'] = group
            updated = _now()
            conn.execute('INSERT OR REPLACE INTO records VALUES (?, ?, ?, ?)',
                         (key, 'ssh_connection', updated, json.dumps(value, allow_nan=False)))
            if isinstance(existing, dict):
                # Any transport change clears saved same-machine proofs; a host,
                # port or user change also invalidates the links (stale for host
                # or port, sudo off and revisions bumped for both).
                if self._ssh_transport_tuple(existing) != self._ssh_transport_tuple(value):
                    self._clear_remote_proofs_for_ssh(conn, key)
                change = self._ssh_target_changed(existing, value)
                if change:
                    self._invalidate_links_for_ssh(conn, key, change)
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return _present('ssh_connection', dict(id=key, updated_at=updated, **value))

    @staticmethod
    def _ssh_members(conn):
        """(id, payload) of every SSH connection in a topology, inside the caller's transaction."""
        rows = []
        for key, payload in conn.execute("SELECT id, payload FROM records WHERE kind='ssh_connection'").fetchall():
            try:
                value = json.loads(payload)
            except ValueError:
                continue
            if isinstance(value, dict) and isinstance(value.get('group'), str) and value['group']:
                rows.append((key, value))
        return rows

    @staticmethod
    def _write_ssh_group(conn, key, value, group):
        """Set or clear an SSH connection's topology. Its save time stays: open
        file transfers key their session on it, and membership is not a
        connection setting."""
        if group:
            value['group'] = group
        else:
            value.pop('group', None)
        conn.execute("UPDATE records SET payload=? WHERE id=? AND kind='ssh_connection'",
                     (json.dumps(value, allow_nan=False), key))

    def _release_lone_ssh_members(self, conn):
        """A topology needs a database connection: once the last one leaves,
        its SSH connections leave too, in the caller's transaction."""
        members = self._ssh_members(conn)
        if not members:
            return []
        names = set()
        for (payload,) in conn.execute("SELECT payload FROM records WHERE kind='profile'").fetchall():
            try:
                value = json.loads(payload)
            except (TypeError, ValueError):
                # A damaged store cannot prove a topology has no database member.
                return []
            if isinstance(value, dict) and isinstance(value.get('group'), str) and value['group']:
                names.add(value['group'])
        released = []
        for key, value in members:
            if value['group'] not in names:
                self._write_ssh_group(conn, key, value, '')
                released.append(key)
        return released

    def _save_profile(self, payload, key, password, remember):
        from . import secret_store
        from .live import connection_options
        options = connection_options(payload)
        name = payload.get('name')
        if isinstance(name, str):
            name = name.strip()
        name = name or options['host']
        if not isinstance(name, str) or len(name) > 200:
            raise ValueError('Connection names must be text of at most 200 characters.')
        if password is not None and not isinstance(password, str):
            raise ValueError('Invalid connection field: password')
        if remember not in (None, True, False):
            raise ValueError('remember_password must be true or false.')
        safety = _check_safety(payload.get('type'), payload.get('read_only'))
        from .connection_groups import validate_group
        group = validate_group(payload['group']) if 'group' in payload else None
        value = {field: options[field] for field in PROFILE_FIELDS if field in options}
        value['name'] = name
        key = str(key or uuid.uuid4().hex)
        if len(key) > 200:
            raise ValueError('Invalid record ID.')
        before = self._profile(key)
        if remember is None:
            remember = bool(before and before.get('remember_password'))
        if remember and not password and not (before and before.get('remember_password')):
            raise ValueError('Enter the password to remember it.')
        if not remember and before and before.get('remember_password'):
            # Delete first: if that fails, the record still says what is saved.
            secret_store.delete_secret(_stored_ref(key, before), before.get('secret_backend') or None)
        ref = backend = None
        if remember and password:
            # A new key on every save: a concurrent save writes its own entry
            # and the record committed last names the one that goes with it.
            ref = _new_secret_ref(key, value)
            backend = secret_store.save_secret(ref, password)
        replaced = None
        endpoint_changed = False
        try:
            conn = self._transaction()
            try:
                kind, existing = self._record(conn, key)
                if kind not in (None, 'profile'):
                    raise ValueError('Record type does not match.')
                remembered = bool(existing and existing.get('remember_password'))
                if ref:
                    value.update(remember_password=True, secret_backend=backend, secret_ref=ref)
                    replaced = existing if remembered else None
                elif not remember:
                    value.update(remember_password=False, secret_backend='')
                    # Saved by another request since the delete above.
                    replaced = existing if remembered else None
                elif not remembered:
                    raise ValueError('Enter the password to remember it.')
                elif not _same_endpoint(value, existing):
                    # A saved password is tied to the endpoint and TLS settings it was saved for.
                    raise ValueError('The saved password belongs to the previous host, port, user, and TLS '
                                     'settings (and SSH host). Enter the password again, or turn off Remember '
                                     'password.')
                else:
                    value.update(remember_password=True, secret_backend=existing.get('secret_backend') or '')
                    if existing.get('secret_ref'):
                        value['secret_ref'] = existing['secret_ref']
                        # The kept secret's key is fingerprinted with the
                        # endpoint as first saved: a host or CA path saved
                        # with pasted spaces keeps that spelling (every
                        # request trims it), or _ref_matches would refuse it.
                        for field in ('host', 'ssl_ca'):
                            if existing.get(field) and endpoint_value(existing, field) == endpoint_value(value, field):
                                value[field] = existing[field]
                # Type and read-only are kept unless this save sets them; a
                # save that points the profile at another endpoint without
                # choosing a type makes it production again.
                requested = dict(safety)
                if requested['type'] is None and existing and not _same_endpoint(value, existing):
                    requested['type'] = 'production'
                value.update(_safety_fields(requested, existing or {}))
                value['group'] = group if group is not None else (existing or {}).get('group', '')
                if value['group']:
                    # Joining a group takes the id the group already has; a
                    # group with no current member starts a new generation.
                    generation = None
                    if existing and value['group'] == (existing.get('group') or '') and \
                            existing.get('group_generation'):
                        generation = existing['group_generation']
                    if generation is None:
                        generation = self._group_generation(conn, value['group'])
                    value['group_generation'] = generation or uuid.uuid4().hex
                else:
                    value.pop('group_generation', None)
                if existing and _same_endpoint(value, existing) and 'topology_identity' in existing:
                    value['topology_identity'] = existing['topology_identity']
                updated = _now()
                conn.execute('INSERT OR REPLACE INTO records VALUES (?, ?, ?, ?)',
                             (key, 'profile', updated, json.dumps(value, allow_nan=False)))
                endpoint_changed = bool(existing and not _same_endpoint(value, existing))
                if endpoint_changed or (existing and _endpoint_fingerprint(value) != _endpoint_fingerprint(existing)):
                    self._clear_remote_proof_for_profile(conn, key)
                self._release_lone_ssh_members(conn)
                conn.execute('COMMIT')
            except BaseException:
                if conn.in_transaction:
                    conn.execute('ROLLBACK')
                raise
            finally:
                conn.close()
        except BaseException:
            if ref:
                _delete_quietly(ref, backend)
            raise
        if endpoint_changed:
            _cleanup_profile(self, key)
        if replaced and _stored_ref(key, replaced) != ref:
            _delete_quietly(_stored_ref(key, replaced), replaced.get('secret_backend'))
        return _present('profile', dict(id=key, updated_at=updated, **value))

    def _record(self, conn, key):
        """(kind, payload dict) of one record inside an open transaction, or (None, None)."""
        row = conn.execute('SELECT kind, payload FROM records WHERE id=?', (key,)).fetchone()
        return (row[0], json.loads(row[1])) if row else (None, None)

    def _group_generation(self, conn, name):
        """The generation the current members of group *name* share, or None.

        Read inside the caller's write transaction so a concurrent membership
        change cannot pair a new member with a dead group's id.
        """
        for key, payload in conn.execute("SELECT id, payload FROM records WHERE kind='profile'").fetchall():
            try:
                value = json.loads(payload)
            except ValueError:
                continue
            if isinstance(value, dict) and value.get('group') == name and value.get('group_generation'):
                return value['group_generation']
        return None

    def _profile(self, key, include_updated=False):
        """A stored profile with its ``secret_ref``, or None. Never creates the database.

        ``include_updated`` reads its save time in the same snapshot, for callers
        that fingerprint the current settings and password reference together.
        """
        if not self.path.exists() or not isinstance(key, str):
            return None
        with closing(self._connect()) as conn, conn:
            if include_updated:
                row = conn.execute('SELECT updated, payload FROM records WHERE id=? AND kind=?',
                                   (key, 'profile')).fetchone()
                return dict(json.loads(row[1]), updated_at=row[0]) if row else None
            kind, value = self._record(conn, key)
        return value if kind == 'profile' else None

    def _remove_profile_secret(self, key, delete_record):
        """Forget a profile's saved password, or delete the profile with it.
        Returns the stored record after the change (None when deleted)."""
        from . import secret_store
        before = self._profile(key)
        if before is None:
            if delete_record:
                return None
            raise ValueError('The connection profile no longer exists.')
        deleted = _stored_ref(key, before) if before.get('remember_password') else None
        if deleted:
            secret_store.delete_secret(deleted, before.get('secret_backend') or None)
        conn = self._transaction()
        try:
            kind, existing = self._record(conn, key)
            if kind != 'profile':
                conn.execute('ROLLBACK')
                if delete_record:
                    return None
                raise ValueError('The connection profile no longer exists.')
            value = None
            if delete_record:
                conn.execute("DELETE FROM records WHERE id=? AND kind='profile'", (key,))
                # Delete node access in the same transaction so recreating a
                # profile cannot restore its SSH link or sudo opt-in. Legacy
                # profile IDs outside the node ID rules never had node access.
                try:
                    node_key = _galera_key(key)
                except ValueError:
                    node_key = None
                if node_key is not None:
                    self._remove_galera_node(conn, node_key)
                    self._remove_remote_access(conn, _remote_key(key))
                self._release_lone_ssh_members(conn)
            else:
                value = {field: existing[field] for field in PROFILE_FIELDS if field in existing}
                value.update(_safety_fields(existing, existing))
                value['group'] = existing.get('group', '')
                if existing.get('group_generation'):
                    value['group_generation'] = existing['group_generation']
                if 'topology_identity' in existing:
                    value['topology_identity'] = existing['topology_identity']
                value.update(remember_password=False, secret_backend='')
                conn.execute('UPDATE records SET updated=?, payload=? WHERE id=?',
                             (_now(), json.dumps(value, allow_nan=False), key))
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        if existing.get('remember_password') and _stored_ref(key, existing) != deleted:
            # Saved by another request between the delete above and this transaction.
            _delete_quietly(_stored_ref(key, existing), existing.get('secret_backend'))
        return value

    def assign_profile_group(self, profile_ids, group):
        """Validate every ID before changing any row, in one write transaction."""
        from .connection_groups import validate_group
        group = validate_group(group)
        if not isinstance(profile_ids, list) or not 1 <= len(profile_ids) <= 100 or any(
                not isinstance(key, str) or not key or len(key) > 200 for key in profile_ids):
            raise ValueError('Choose 1 to 100 saved connection IDs.')
        ids = list(dict.fromkeys(profile_ids))
        conn = self._transaction()
        try:
            rows = []
            for key in ids:
                kind, value = self._record(conn, key)
                if kind != 'profile':
                    raise ValueError('Unknown saved connection ID: %s' % key)
                rows.append((key, value))
            # The group keeps its generation while it has members; a group
            # whose members all left (or were deleted) is gone, and assigning
            # the name again starts a new generation, so a review made for the
            # old group can never match the new one.
            generation = None
            if group:
                for key, value in rows:
                    if value.get('group') == group and value.get('group_generation'):
                        generation = value['group_generation']
                        break
            if group and generation is None:
                generation = self._group_generation(conn, group)
            if group and generation is None:
                generation = uuid.uuid4().hex
            for key, value in rows:
                value['group'] = group
                if generation:
                    value['group_generation'] = generation
                else:
                    value.pop('group_generation', None)
                conn.execute('UPDATE records SET updated=?, payload=? WHERE id=?',
                             (_now(), json.dumps(value, allow_nan=False), key))
            self._release_lone_ssh_members(conn)
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return {'updated': ids, 'group': group}

    def save_connection_group(self, name, profile_ids, previous_name=None, ssh_ids=None):
        """Create or edit a topology (rename, add and remove members) in one write transaction.

        *ssh_ids* None keeps SSH membership (a rename moves it to the new name);
        a list makes exactly those SSH connections the SSH members. Profiles and
        SSH connections change together or not at all.
        """
        from .connection_groups import GROUP_MAX_MEMBERS, GROUP_MAX_SSH_MEMBERS, list_groups, validate_group
        from .ssh_connections import identifier, public_list
        name = validate_group(name)
        if not name:
            raise ValueError('Enter a topology name.')
        if previous_name is not None:
            previous_name = validate_group(previous_name) or None
        if not isinstance(profile_ids, list) or not profile_ids or any(
                not isinstance(key, str) or not key or len(key) > 200 for key in profile_ids):
            raise ValueError('Choose 1 to %d saved connection IDs.' % GROUP_MAX_MEMBERS)
        ids = list(dict.fromkeys(profile_ids))
        if len(profile_ids) > GROUP_MAX_MEMBERS or len(ids) > GROUP_MAX_MEMBERS:
            raise ValueError('A topology can have at most %d saved connections (1 to %d).'
                             % (GROUP_MAX_MEMBERS, GROUP_MAX_MEMBERS))
        id_set = set(ids)
        if ssh_ids is not None:
            if not isinstance(ssh_ids, list):
                raise ValueError('Send ssh_ids as a list of saved SSH connection IDs.')
            if len(ssh_ids) > GROUP_MAX_SSH_MEMBERS:
                raise ValueError('A topology can have at most %d SSH connections.' % GROUP_MAX_SSH_MEMBERS)
            for key in ssh_ids:
                identifier(key)
            if len(set(ssh_ids)) != len(ssh_ids):
                raise ValueError('Each SSH connection can be listed once in a topology.')
        conn = self._transaction()
        try:
            ssh_targets = []
            for key in ssh_ids or ():
                kind, value = self._record(conn, key)
                if kind != 'ssh_connection' or not isinstance(value, dict):
                    raise ValueError('Unknown SSH connection ID: %s' % key)
                ssh_targets.append((key, value))
            target_rows = []
            for key in ids:
                kind, value = self._record(conn, key)
                if kind != 'profile' or not isinstance(value, dict):
                    raise ValueError('Unknown saved connection ID: %s' % key)
                target_rows.append((key, value))
            all_profiles = []
            for key, payload in conn.execute("SELECT id, payload FROM records WHERE kind='profile'").fetchall():
                try:
                    value = json.loads(payload)
                except ValueError:
                    continue
                if isinstance(value, dict):
                    all_profiles.append((key, value))
            existing_in_name = {key for key, value in all_profiles if value.get('group') == name}
            if previous_name is not None:
                if previous_name != name and existing_in_name:
                    raise ValueError('A topology named %r already exists.' % name)
                clear_groups = {previous_name, name}
            else:
                if existing_in_name and (
                        existing_in_name != id_set or
                        (ssh_ids is not None and
                         set(ssh_ids) != {key for key, value in self._ssh_members(conn) if value['group'] == name})):
                    raise ValueError('A topology named %r already exists.' % name)
                clear_groups = {name}
            # The group keeps the generation its staying members carry (a
            # rename keeps it too); a group created fresh, or one whose name
            # outlived it, gets a new random id so an old review cannot match.
            generation = None
            for key, value in target_rows:
                if value.get('group') in clear_groups and value.get('group_generation'):
                    generation = value['group_generation']
                    break
            if generation is None:
                generation = uuid.uuid4().hex
            now = _now()
            updated_ids = []
            for key, value in target_rows:
                if value.get('group') != name or value.get('group_generation') != generation:
                    value['group'] = name
                    value['group_generation'] = generation
                    conn.execute('UPDATE records SET updated=?, payload=? WHERE id=?',
                                 (now, json.dumps(value, allow_nan=False), key))
                updated_ids.append(key)
            for key, value in all_profiles:
                if key not in id_set and value.get('group') in clear_groups:
                    value['group'] = ''
                    value.pop('group_generation', None)
                    conn.execute('UPDATE records SET updated=?, payload=? WHERE id=?',
                                 (now, json.dumps(value, allow_nan=False), key))
                    updated_ids.append(key)
            if ssh_ids is not None:
                listed = set(ssh_ids)
                for key, value in ssh_targets:
                    if value.get('group') != name:
                        self._write_ssh_group(conn, key, value, name)
                for key, value in self._ssh_members(conn):
                    if key not in listed and value['group'] in clear_groups:
                        self._write_ssh_group(conn, key, value, '')
            elif previous_name is not None and previous_name != name:
                for key, value in self._ssh_members(conn):
                    if value['group'] == previous_name:
                        self._write_ssh_group(conn, key, value, name)
            self._release_lone_ssh_members(conn)
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        profiles = self.list('profile')
        return {'group': name, 'name': name, 'profile_ids': ids, 'updated': updated_ids,
                'groups': list_groups(profiles, {name: ids}), 'profiles': profiles,
                'ssh_connections': public_list(self)}

    def delete_connection_group(self, name):
        """Clear a topology on its members (database and SSH connections) in one
        write transaction, keeping every saved connection and password."""
        from .connection_groups import list_groups, validate_group
        from .ssh_connections import public_list
        name = validate_group(name)
        if not name:
            raise ValueError('Enter a topology name.')
        cleared_ids = []
        if self.path.exists():
            conn = self._transaction()
            try:
                now = _now()
                for key, payload in conn.execute("SELECT id, payload FROM records WHERE kind='profile'").fetchall():
                    try:
                        value = json.loads(payload)
                    except ValueError:
                        continue
                    if isinstance(value, dict) and value.get('group') == name:
                        value['group'] = ''
                        value.pop('group_generation', None)
                        conn.execute('UPDATE records SET updated=?, payload=? WHERE id=?',
                                     (now, json.dumps(value, allow_nan=False), key))
                        cleared_ids.append(key)
                for key, value in self._ssh_members(conn):
                    if value['group'] == name:
                        self._write_ssh_group(conn, key, value, '')
                conn.execute('COMMIT')
            except BaseException:
                if conn.in_transaction:
                    conn.execute('ROLLBACK')
                raise
            finally:
                conn.close()
        profiles = self.list('profile')
        return {'deleted': True, 'group': name, 'name': name, 'updated': cleared_ids,
                'groups': list_groups(profiles), 'profiles': profiles, 'ssh_connections': public_list(self)}

    def _topology_clock(self, conn):
        row = conn.execute('SELECT value FROM settings WHERE key=?', (_TOPOLOGY_CLOCK_SETTING,)).fetchone()
        return json.loads(row[0]) if row else {'store': uuid.uuid4().hex, 'sequence': 0}

    def _issue_topology_observation(self, conn):
        clock = self._topology_clock(conn)
        clock['sequence'] += 1
        conn.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)',
                     (_TOPOLOGY_CLOCK_SETTING, json.dumps(clock)))
        return _TopologyObservation(clock['store'], clock['sequence'])

    def begin_topology_observation(self):
        """Reserve a start sequence shared by every instance of this store.

        Call before collecting server evidence and retain this token until
        publication. A record without a token reserves one on entry to this
        store operation; that fallback cannot order overlapping server reads.
        """
        conn = self._transaction()
        try:
            observation = self._issue_topology_observation(conn)
            conn.execute('COMMIT')
            return observation
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()

    def record_topology_identity(self, profile_id, identity, expected=None, observation=None):
        """Record evidence from the opened connection without touching other fields.

        An endpoint edit or a newer observation invalidates the evidence. The
        profile timestamp stays unchanged: this is not a credential edit.
        """
        from .connection_groups import CLUSTER_IDENTITY_FIELDS, IDENTITY_FIELDS
        if not isinstance(identity, dict) or not identity:
            return
        # Refuse oversized values instead of truncating: shared prefixes must
        # never turn unrelated servers into an apparent topology match.
        inspected = set(identity) & (set(IDENTITY_FIELDS) | {'source_uuids', 'router_hosts', 'member_role'})
        cluster_view_fields = (set(CLUSTER_IDENTITY_FIELDS) - {'wsrep_node_uuid'}) | {'member_role', 'router_hosts'}
        cluster_evidence_fields = ('clusterset_id', 'wsrep_cluster_uuid', 'cluster_id', 'gr_group_name',
                                   'cluster_kind', 'member_role', 'router_hosts')
        clean = {key: identity[key] for key in IDENTITY_FIELDS
                 if isinstance(identity.get(key), str) and 0 < len(identity[key]) <= 128}
        sources = identity.get('source_uuids')
        if (isinstance(sources, (list, tuple)) and len(sources) <= 32 and
                all(isinstance(value, str) and 0 < len(value) <= 128 for value in sources)):
            clean['source_uuids'] = list(dict.fromkeys(sources))
        routers = identity.get('router_hosts')
        if (isinstance(routers, (list, tuple)) and len(routers) <= 32 and
                all(isinstance(value, str) and 0 < len(value) <= 255 for value in routers)):
            clean['router_hosts'] = list(dict.fromkeys(routers))
        if identity.get('member_role') in ('primary', 'secondary'):
            clean['member_role'] = identity['member_role']
        if not inspected:
            return
        if observation is None:
            observation = identity.get('_topology_observation')
        if observation is None:
            observation = self.begin_topology_observation()
        if not isinstance(observation, _TopologyObservation) or observation.epoch != _TOPOLOGY_EPOCH:
            return
        now = _now()
        conn = self._transaction()
        try:
            kind, value = self._record(conn, profile_id)
            if kind == 'profile' and (expected is None or _same_endpoint(expected, value)):
                previous = dict(value.get('topology_identity') or {})
                row = conn.execute('SELECT sequence, epoch, started FROM topology_observations WHERE profile_id=?',
                                   (profile_id,)).fetchone()
                recorded = dict(zip(('sequence', 'epoch', 'started'), row)) if row else {}
                clock = self._topology_clock(conn)
                if observation.store is not None:
                    valid = (observation.store == clock['store'] and
                             isinstance(observation.sequence, int) and
                             0 < observation.sequence <= clock['sequence'])
                    # A probe can publish between reserving this token and
                    # completing its read. Its later commit sequence must
                    # not make an earlier probe appear to have started later.
                    newer = valid and (observation.started > recorded.get('started', 0)
                                       if recorded.get('epoch') == observation.epoch else
                                       observation.sequence > recorded.get('sequence', 0))
                elif recorded.get('epoch') == observation.epoch:
                    newer = observation.started > recorded.get('started', 0)
                else:
                    # Another process can write this database. Its monotonic
                    # origin is unrelated: only accept the probe if its saved
                    # snapshot has not been superseded in the meantime.
                    newer = observation.previous == previous
                if not newer:
                    conn.execute('COMMIT')
                    return
                issued = observation if observation.store is not None else self._issue_topology_observation(conn)
                conn.execute('INSERT OR REPLACE INTO topology_observations VALUES (?, ?, ?, ?)',
                             (profile_id, max(issued.sequence, recorded.get('sequence', 0)),
                              observation.epoch, observation.started))
                if (clean.get('server_uuid') and previous.get('server_uuid') and
                        clean['server_uuid'] != previous['server_uuid']):
                    # The same endpoint can reach another server. None of the
                    # old server's evidence belongs to the newly observed UUID.
                    previous.clear()
                # Otherwise each view owns only the fields it inspected. An
                # absent or refused value clears its evidence, not other views.
                for field in inspected:
                    previous.pop(field, None)
                merged = dict(previous, **clean)
                if inspected & cluster_view_fields:
                    if any(merged.get(field) for field in cluster_evidence_fields):
                        merged['cluster_recorded_at'] = now
                    else:
                        merged.pop('cluster_recorded_at', None)
                elif ('cluster_recorded_at' not in merged and previous.get('recorded_at') and
                      any(merged.get(field) for field in cluster_evidence_fields)):
                    merged['cluster_recorded_at'] = previous['recorded_at']
                if 'source_uuids' in inspected:
                    merged['replication_recorded_at'] = now
                if inspected & {'server_uuid', 'wsrep_node_uuid'}:
                    merged['server_recorded_at'] = now
                if any(merged.get(field) for field in ('clusterset_id', 'wsrep_cluster_uuid', 'cluster_id', 'gr_group_name')):
                    merged['recorded_at'] = merged.get('cluster_recorded_at') or now
                elif merged.get('source_uuids'):
                    merged['recorded_at'] = merged.get('replication_recorded_at') or now
                else:
                    merged['recorded_at'] = (
                        merged.get('replication_recorded_at') or merged.get('server_recorded_at') or now
                    )
                value['topology_identity'] = merged
                conn.execute('UPDATE records SET payload=? WHERE id=? AND kind=?',
                             (json.dumps(value, allow_nan=False), profile_id, 'profile'))
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()

    def set_profile_safety(self, key, connection_type=None, read_only=None):
        """Change a profile's type ('production' or 'development') and/or
        read-only flag; the saved password and endpoint stay as they are."""
        safety = _check_safety(connection_type, read_only)
        if connection_type is None and read_only is None:
            raise ValueError('Choose a connection type or the read-only setting to change.')
        if not isinstance(key, str) or not self.path.exists():
            raise ValueError('The connection profile no longer exists.')
        conn = self._transaction()
        try:
            kind, existing = self._record(conn, key)
            if kind != 'profile':
                raise ValueError('The connection profile no longer exists.')
            existing.update(_safety_fields(safety, existing))
            conn.execute('UPDATE records SET updated=?, payload=? WHERE id=?',
                         (_now(), json.dumps(existing, allow_nan=False), key))
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return self.get('profile', key)

    def set_profile_ssh(self, key, ssh, connection_type=None, read_only=None):
        """Point a saved profile through SSH (*ssh*: ``ssh_host`` and optional
        ``ssh_user`` and ``ssh_port``) or, with *ssh* None, directly again.
        Returns ``(profile, forgot_password)``. The SSH target is part of the
        endpoint: a saved password belongs to the endpoint it was saved for,
        so a change of SSH target forgets it, and the type becomes production
        unless *connection_type* is given (as for every save that points a
        profile at another endpoint)."""
        from .live import connection_options
        existing = self._profile(key) if isinstance(key, str) else None
        if existing is None:
            raise ValueError('The connection profile no longer exists.')
        payload = {f: existing[f] for f in PROFILE_FIELDS if f in existing and f not in _SSH_ENDPOINT_FIELDS}
        payload.update({k: v for k, v in (ssh or {}).items() if k in _SSH_ENDPOINT_FIELDS and v not in (None, '')})
        if connection_type is not None:
            payload['type'] = connection_type
        if read_only is not None:
            payload['read_only'] = read_only
        options = connection_options(payload)
        moved = not _same_endpoint(options, existing)
        forget = bool(moved and existing.get('remember_password'))
        saved = self._save_profile(payload, key, None, False if forget else None)
        return saved, forget

    def forget_password(self, key):
        """Delete a profile's saved password and record that none is saved."""
        self._remove_profile_secret(key, delete_record=False)
        return self.get('profile', key)

    def delete(self, kind, key):
        if kind == 'ssh_connection':
            return self._delete_ssh_connection(key)
        if self.path.exists():
            if kind == 'profile':
                self._remove_profile_secret(str(key), delete_record=True)
                _cleanup_profile(self, str(key))
                return {'deleted': True}
            with closing(self._connect()) as conn, conn:
                count = conn.execute('DELETE FROM records WHERE id=? AND kind=?', (str(key), kind)).rowcount
                if count and kind == HISTORY_KIND:
                    _reset_scrub_source(conn, 'history_')
                if count and kind == SAVED_QUERY_KIND:
                    _reset_scrub_source(conn, 'saved_')
                if count and kind == INVESTIGATION_KIND:
                    _reset_scrub_source(conn, 'investigations_')
                if kind == INVESTIGATION_KIND:
                    conn.execute('DELETE FROM investigation_summaries WHERE id=?', (str(key),))
        return {'deleted': True}

    # -- Remote management link (local metadata only) ------------------------

    @staticmethod
    def _remote_access_read(conn, profile_id):
        row = conn.execute('SELECT payload FROM records WHERE id=? AND kind=?',
                           (_remote_key(profile_id), REMOTE_ACCESS_KIND)).fetchone()
        if row is None:
            return None
        try:
            return _remote_value(profile_id, json.loads(row[0]), stored=True)
        except (ValueError, TypeError, KeyError):
            return None

    def remote_access_get(self, profile_id):
        _remote_key(profile_id)
        if not self.path.exists():
            return None
        with closing(self._connect()) as conn:
            return self._remote_access_read(conn, profile_id)

    def remote_access_effective(self, profile_id):
        _remote_key(profile_id)
        if not self.path.exists():
            return None
        with closing(self._connect()) as conn, conn:
            conn.execute('BEGIN')
            value = self._remote_access_read(conn, profile_id)
            kind, profile = self._record(conn, profile_id)
            if value is None or kind != 'profile':
                return None
            return value if value['bound'] == {'endpoint_fingerprint': _endpoint_fingerprint(profile)} else None

    def remote_access_links(self):
        """Every Remote management link to an SSH connection, by profile ID.

        Saved metadata only: no secret, host key or server read. ``state`` is
        ``stale`` when the profile's endpoint changed after the link was saved
        (base_report's invalid_link), else ``missing`` when the SSH connection
        no longer exists, else ``linked``.
        """
        if not self.path.exists():
            return []
        links = []
        with closing(self._connect()) as conn, conn:
            conn.execute('BEGIN')
            ssh_ids = {row[0] for row in conn.execute("SELECT id FROM records WHERE kind='ssh_connection'")}
            for key, payload in conn.execute('SELECT id, payload FROM records WHERE kind=?',
                                             (REMOTE_ACCESS_KIND,)).fetchall():
                try:
                    value = json.loads(payload)
                    profile_id = value['profile_id']
                    if key != _remote_key(profile_id):
                        continue
                    value = _remote_value(profile_id, value, stored=True)
                    if value['ssh_connection_id'] is None:
                        continue
                    kind, profile = self._record(conn, profile_id)
                    if kind != 'profile' or not isinstance(profile, dict):
                        continue
                    bound = {'endpoint_fingerprint': _endpoint_fingerprint(profile)}
                except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
                    continue
                stale_reason = None
                if value['bound'] != bound:
                    state = 'stale'
                    stale_reason = _stale_reason(value['bound'], bound)
                elif value['ssh_connection_id'] not in ssh_ids:
                    state = 'missing'
                else:
                    state = 'linked'
                row = {'profile_id': profile_id, 'ssh_connection_id': value['ssh_connection_id'],
                       'unit': value['unit'], 'state': state}
                if stale_reason is not None:
                    row['stale_reason'] = stale_reason
                links.append(row)
        return sorted(links, key=lambda link: link['profile_id'])

    def galera_node_links(self):
        """Every Cluster Node access SSH setting, by profile ID.

        Saved metadata only: no secret, host key or server read. ``state`` is
        ``stale`` when the node access binding (endpoint, topology and its
        generation) no longer matches the profile, so Cluster does not use it
        (galera_node_effective), else ``missing`` when its SSH connection no
        longer exists, else ``linked``. ``ssh_connection_id`` is null for node
        access saved without an SSH connection.
        """
        if not self.path.exists():
            return []
        nodes = []
        with closing(self._connect()) as conn, conn:
            conn.execute('BEGIN')
            ssh_ids = {row[0] for row in conn.execute("SELECT id FROM records WHERE kind='ssh_connection'")}
            for key, payload in conn.execute('SELECT id, payload FROM records WHERE kind=?',
                                             (GALERA_NODE_KIND,)).fetchall():
                try:
                    value = json.loads(payload)
                    profile_id = value['profile_id']
                    if key != _galera_key(profile_id):
                        continue
                    value = _galera_stored(profile_id, value)
                    kind, profile = self._record(conn, profile_id)
                    if kind != 'profile' or not isinstance(profile, dict):
                        continue
                except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
                    continue
                try:
                    current = self._galera_profile_bound(profile)
                except (ValueError, TypeError):
                    current = None
                ssh_id = value['ssh_connection_id']
                stale_reason = None
                if value['bound'] != current:
                    state = 'stale'
                    stale_reason = _stale_reason(value['bound'], current)
                elif ssh_id is not None and ssh_id not in ssh_ids:
                    state = 'missing'
                else:
                    state = 'linked'
                row = {'profile_id': profile_id, 'ssh_connection_id': ssh_id, 'state': state}
                if stale_reason is not None:
                    row['stale_reason'] = stale_reason
                nodes.append(row)
        return sorted(nodes, key=lambda node: node['profile_id'])

    @staticmethod
    def _write_remote_access(conn, value):
        key = _remote_key(value['profile_id'])
        kind = conn.execute('SELECT kind FROM records WHERE id=?', (key,)).fetchone()
        if kind is not None and kind[0] != REMOTE_ACCESS_KIND:
            raise ValueError('Record type does not match.')
        conn.execute('INSERT OR REPLACE INTO records VALUES (?, ?, ?, ?)',
                     (key, REMOTE_ACCESS_KIND, _now(), json.dumps(value, allow_nan=False)))
        conn.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)', (key + '.revision', str(value['revision'])))

    @staticmethod
    def _ssh_transport_tuple(record):
        return (record.get('host'), record.get('user'), record.get('port') or 0,
                record.get('auth'), record.get('key_path'))

    def _clear_remote_proof_for_profile(self, conn, profile_id):
        try:
            key = _remote_key(profile_id)
        except ValueError:
            return
        previous = self._remote_access_read(conn, profile_id)
        if previous is None or previous.get('last_proved') is None:
            return
        # An unreadable revision clock never keeps the proof (fail closed).
        revision = self._cascade_revision(conn, key, previous)
        previous.update(last_proved=None, revision=revision)
        self._write_remote_access(conn, previous)

    def _clear_remote_proofs_for_ssh(self, conn, ssh_connection_id):
        for key, payload in conn.execute('SELECT id, payload FROM records WHERE kind=?', (REMOTE_ACCESS_KIND,)).fetchall():
            try:
                value = json.loads(payload)
                if not isinstance(value, dict) or value.get('ssh_connection_id') != ssh_connection_id:
                    continue
                profile_id = value['profile_id']
                if key != _remote_key(profile_id):
                    continue
                value = _remote_value(profile_id, value, stored=True)
                if value.get('last_proved') is None:
                    continue
                # An unreadable revision clock never keeps the proof.
                revision = self._cascade_revision(conn, key, value)
            except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
                continue
            value.update(last_proved=None, revision=revision)
            self._write_remote_access(conn, value)

    def _remote_from_galera(self, conn, profile_id, profile, ssh_id):
        """The shared SSH field changes under the caller's existing write lock."""
        previous = self._remote_access_read(conn, profile_id)
        bound = {'endpoint_fingerprint': _endpoint_fingerprint(profile)}
        if previous is None:
            if ssh_id is None:
                return
        elif previous['bound'] != bound or previous['ssh_connection_id'] == ssh_id:
            return
        value = {'profile_id': profile_id, 'ssh_connection_id': ssh_id,
                 'unit': previous['unit'] if previous else None, 'bound': bound,
                 'revision': self._galera_revision(conn, _remote_key(profile_id), previous) + 1,
                 'last_proved': None}
        self._write_remote_access(conn, value)

    def _migrate_remote_access(self, conn):
        # No global completion flag: older versions can add another Galera
        # record later. Absence is checked again under the cross-process lock.
        rows = conn.execute('SELECT id, payload FROM records WHERE kind=?', (GALERA_NODE_KIND,)).fetchall()
        candidates = []
        for key, payload in rows:
            try:
                value = json.loads(payload)
                if not isinstance(value, dict):
                    continue
                profile_id = value['profile_id']
                value = _galera_stored(profile_id, value)
                if key == _galera_key(profile_id) and value['ssh_connection_id']:
                    if conn.execute('SELECT 1 FROM records WHERE id=?', (_remote_key(profile_id),)).fetchone() is None:
                        candidates.append(profile_id)
            except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
                continue
        if not candidates:
            return
        conn.execute('BEGIN IMMEDIATE')
        try:
            for profile_id in candidates:
                try:
                    remote_key = _remote_key(profile_id)
                    if conn.execute('SELECT 1 FROM records WHERE id=?', (remote_key,)).fetchone():
                        continue
                    node = self._galera_node_read(conn, _galera_key(profile_id), profile_id)
                    kind, profile = self._record(conn, profile_id)
                    if not (node and node['ssh_connection_id'] and kind == 'profile' and isinstance(profile, dict)):
                        continue
                    # Keep the Galera node's own endpoint binding so a link that
                    # was already stale before the upgrade stays invalid_link.
                    migrated_bound = {'endpoint_fingerprint': node['bound']['endpoint_fingerprint']}
                    if 'stale_reason' in node['bound']:
                        migrated_bound['stale_reason'] = node['bound']['stale_reason']
                    value = _remote_value(profile_id, {
                        'profile_id': profile_id,
                        'ssh_connection_id': node['ssh_connection_id'],
                        'unit': None,
                        'bound': migrated_bound,
                        'revision': self._galera_revision(conn, remote_key, None) + 1,
                    }, stored=True)
                    self._write_remote_access(conn, value)
                except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
                    continue
            conn.commit()
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise

    @staticmethod
    def _remote_expect(previous, expect_revision):
        if expect_revision is not None and (type(expect_revision) is not int or expect_revision < 1):
            raise ValueError('expect_revision must be a positive integer or null.')
        if (previous['revision'] if previous else None) != expect_revision:
            raise RemoteAccessConflict()

    def _sync_galera_ssh(self, conn, profile_id, ssh_id):
        key = _galera_key(profile_id)
        node = self._galera_node_read(conn, key, profile_id)
        if node is not None:
            # Sudo opt-in stays only while the synced SSH link is unchanged.
            if ssh_id is None or node['ssh_connection_id'] != ssh_id:
                node['sudo'] = False
            node.update(ssh_connection_id=ssh_id, revision=self._galera_revision(conn, key, node) + 1)
            self._write_galera_node(conn, key, node)

    def remote_access_save(self, profile_id, value, expect_revision=None):
        key = _remote_key(profile_id)
        clean = _remote_value(profile_id, value)
        conn = self._transaction()
        try:
            kind, profile = self._record(conn, profile_id)
            if kind != 'profile':
                raise ValueError('No saved database connection has that profile ID.')
            if self._record(conn, key)[0] not in (None, REMOTE_ACCESS_KIND):
                raise ValueError('Record type does not match.')
            previous = self._remote_access_read(conn, profile_id)
            self._remote_expect(previous, expect_revision)
            ssh_id = clean['ssh_connection_id']
            if ssh_id is not None and self._record(conn, ssh_id)[0] != 'ssh_connection':
                raise ValueError('No saved SSH connection has that ID.')
            bound = {'endpoint_fingerprint': _endpoint_fingerprint(profile)}
            if 'bound' in clean and clean['bound'] != bound:
                raise ValueError('This remote access belongs to an earlier endpoint; link it again.')
            last_proved = None
            if (previous is not None and previous.get('last_proved') is not None
                    and previous['bound'] == bound
                    and ssh_id is not None and previous['ssh_connection_id'] == ssh_id
                    and previous['unit'] == clean['unit']
                    and previous['last_proved']['endpoint_fingerprint'] == bound['endpoint_fingerprint']
                    and previous['last_proved']['ssh_connection_id'] == ssh_id):
                last_proved = dict(previous['last_proved'])
            clean.update(bound=bound, revision=self._galera_revision(conn, key, previous) + 1,
                         last_proved=last_proved)
            self._write_remote_access(conn, clean)
            self._sync_galera_ssh(conn, profile_id, ssh_id)
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return dict(clean, bound=dict(clean['bound']),
                    last_proved=dict(clean['last_proved']) if clean['last_proved'] is not None else None)

    def remote_access_record_proof(self, profile_id, proof, expect_revision):
        """Persist live same-server proof on an existing Remote management record.

        Only live proof callers write ``last_proved``; ``remote_access_save``
        refuses it. Any concurrent edit to the link, endpoint or SSH record
        refuses atomically, and every write bumps ``revision``.
        """
        key = _remote_key(profile_id)
        if type(expect_revision) is not int or expect_revision < 1:
            raise ValueError('expect_revision must be a positive integer.')
        if (not isinstance(proof, dict) or set(proof) - _REMOTE_LAST_PROVED_FIELDS
                or _REMOTE_PROOF_REQUIRED_FIELDS - set(proof)):
            raise ValueError('Remote management proof must contain ssh_connection_id, unit, '
                             'host_key_fingerprint and hostname.')
        placeholder_endpoint = proof.get('endpoint_fingerprint', '0' * 24)
        checked = _remote_last_proved({
            'endpoint_fingerprint': placeholder_endpoint,
            'ssh_connection_id': proof.get('ssh_connection_id'),
            'unit': proof.get('unit'),
            'host_key_fingerprint': proof.get('host_key_fingerprint'),
            'hostname': proof.get('hostname'),
            'proved_at': proof['proved_at'] if 'proved_at' in proof else _now(),
        })
        conn = self._transaction()
        try:
            kind, profile = self._record(conn, profile_id)
            if kind != 'profile':
                raise ValueError('No saved database connection has that profile ID.')
            if self._record(conn, key)[0] not in (None, REMOTE_ACCESS_KIND):
                raise ValueError('Record type does not match.')
            previous = self._remote_access_read(conn, profile_id)
            self._remote_expect(previous, expect_revision)
            bound = {'endpoint_fingerprint': _endpoint_fingerprint(profile)}
            if previous['bound'] != bound:
                raise ValueError('This remote access belongs to an earlier endpoint; link it again.')
            if 'endpoint_fingerprint' in proof and proof['endpoint_fingerprint'] != bound['endpoint_fingerprint']:
                raise ValueError('The live proof belongs to a different database endpoint.')
            ssh_id = checked['ssh_connection_id']
            if previous['ssh_connection_id'] != ssh_id or self._record(conn, ssh_id)[0] != 'ssh_connection':
                raise ValueError('The live proof does not match the saved SSH connection.')
            last_proved = _remote_last_proved(dict(checked, endpoint_fingerprint=bound['endpoint_fingerprint']))
            updated = {
                'profile_id': profile_id,
                'ssh_connection_id': ssh_id,
                'unit': previous['unit'],
                'bound': dict(bound),
                'revision': self._galera_revision(conn, key, previous) + 1,
                'last_proved': last_proved,
            }
            self._write_remote_access(conn, updated)
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return dict(updated, bound=dict(updated['bound']), last_proved=dict(updated['last_proved']))

    def _remove_remote_access(self, conn, key):
        kind, previous = self._record(conn, key)
        if kind not in (None, REMOTE_ACCESS_KIND):
            raise ValueError('Record type does not match.')
        if kind == REMOTE_ACCESS_KIND:
            revision = self._cascade_revision(conn, key, previous)
            conn.execute('DELETE FROM records WHERE id=? AND kind=?', (key, REMOTE_ACCESS_KIND))
            conn.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)', (key + '.revision', str(revision)))

    def remote_access_delete(self, profile_id, expect_revision=None):
        key = _remote_key(profile_id)
        conn = self._transaction()
        try:
            if self._record(conn, key)[0] not in (None, REMOTE_ACCESS_KIND):
                raise ValueError('Record type does not match.')
            previous = self._remote_access_read(conn, profile_id)
            self._remote_expect(previous, expect_revision)
            self._remove_remote_access(conn, key)
            self._sync_galera_ssh(conn, profile_id, None)
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return {'deleted': True}

    # -- Galera node access --------------------------------------------------

    def galera_node_get(self, profile_id):
        """Saved node access, including stale bindings; no login or secret read.

        Use galera_node_effective for current access. Reads never create the
        store, and malformed persisted records are treated as absent.
        """
        key = _galera_key(profile_id)
        if not self.path.exists():
            return None
        with closing(self._connect()) as conn:
            return self._galera_node_read(conn, key, profile_id)

    @staticmethod
    def _galera_node_read(conn, key, profile_id):
        row = conn.execute('SELECT payload FROM records WHERE id=? AND kind=?',
                           (key, GALERA_NODE_KIND)).fetchone()
        if row is None:
            return None
        try:
            return _galera_stored(profile_id, json.loads(row[0]))
        except (ValueError, TypeError, KeyError):
            return None

    @staticmethod
    def _galera_profile_bound(profile):
        if not isinstance(profile, dict):
            raise ValueError('Node access requires a saved database connection in a topology.')
        return _galera_bound({'endpoint_fingerprint': _endpoint_fingerprint(profile),
                              'group': profile.get('group'), 'group_generation': profile.get('group_generation')})

    def galera_node_effective(self, profile_id):
        """Access only while endpoint, group and generation still match.

        Both records are read in one SQLite snapshot. This is not permission
        to log in later: callers recheck group consent immediately at login.
        """
        key = _galera_key(profile_id)
        if not self.path.exists():
            return None
        with closing(self._connect()) as conn, conn:
            conn.execute('BEGIN')
            record = self._galera_node_read(conn, key, profile_id)
            if record is None:
                return None
            kind, profile = self._record(conn, profile_id)
            if kind != 'profile':
                return None
            try:
                current = self._galera_profile_bound(profile)
            except (ValueError, TypeError):
                return None
            return record if record['bound'] == current else None

    @staticmethod
    def _galera_revision(conn, key, previous=None):
        # Keep the clock outside the record so delete/recreate never makes an
        # earlier review's revision usable again. BEGIN IMMEDIATE serializes
        # save, delete and SSH-delete cascades across all store instances.
        row = conn.execute('SELECT value FROM settings WHERE key=?', (key + '.revision',)).fetchone()
        try:
            revision = int(row[0]) if row else 0
        except (TypeError, ValueError):
            raise ValueError('The saved Galera node revision is invalid.') from None
        if revision < 0:
            raise ValueError('The saved Galera node revision is invalid.')
        if previous is not None:
            prior = previous.get('revision')
            if type(prior) is not int or prior < 1:
                raise ValueError('The saved Galera node revision is invalid.')
            revision = max(revision, prior)
        return revision

    @staticmethod
    def _write_galera_node(conn, key, value):
        conn.execute('INSERT OR REPLACE INTO records VALUES (?, ?, ?, ?)',
                     (key, GALERA_NODE_KIND, _now(), json.dumps(value, allow_nan=False)))
        conn.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)',
                     (key + '.revision', str(value['revision'])))

    def galera_node_save(self, profile_id, value, *, clear_stale=False):
        """Replace node access with validated facts and bump its revision.

        Missing fields use safe defaults (including sudo=False). The binding
        is derived from the saved profile in this transaction. Optional bound
        and revision fields are compare-and-save guards, never overrides.
        A record whose stored bound carries stale_reason is refused unless
        clear_stale=True (passed only from Cluster's Node access save path).
        Saving links reads only local records and never retrieves credentials.
        """
        key = _galera_key(profile_id)
        clean = _galera_value(profile_id, value)
        conn = self._transaction()
        try:
            kind, profile = self._record(conn, profile_id)
            if kind != 'profile':
                raise ValueError('No saved database connection has that profile ID.')
            bound = self._galera_profile_bound(profile)
            if 'bound' in value and value['bound'] != bound:
                raise ValueError('This node access belongs to an earlier endpoint or topology; link it again.')
            old_kind, previous = self._record(conn, key)
            if old_kind not in (None, GALERA_NODE_KIND):
                raise ValueError('Record type does not match.')
            if not clear_stale and isinstance(previous, dict):
                prev_bound = previous.get('bound')
                if isinstance(prev_bound, dict) and 'stale_reason' in prev_bound:
                    if prev_bound.get('stale_reason') == 'ssh_target_changed':
                        raise ValueError("The SSH connection's host or port changed. Link it again.")
                    raise ValueError('This node access is stale; link it again from Node access.')
            revision = self._galera_revision(conn, key, previous)
            if 'revision' in value and value['revision'] != revision:
                raise ValueError('Node access changed; read it again before saving.')
            shared = self._remote_access_read(conn, profile_id)
            remote_bound = {'endpoint_fingerprint': _endpoint_fingerprint(profile)}
            shared_stale = shared is not None and shared['bound'] != remote_bound
            if 'ssh_connection_id' not in value and shared is not None and not shared_stale:
                clean['ssh_connection_id'] = shared['ssh_connection_id']
            ssh_id = clean['ssh_connection_id']
            if shared_stale and ssh_id is not None:
                if _stale_reason(shared['bound'], remote_bound) == 'ssh_target_changed':
                    raise ValueError("The SSH connection's host or port changed. Link it again.")
                raise ValueError('The Remote management endpoint changed; save the SSH link again.')
            if ssh_id is not None:
                ssh_kind, _ssh_record = self._record(conn, ssh_id)
                if ssh_kind != 'ssh_connection':
                    raise ValueError('No saved SSH connection has that ID.')
            clean.update(bound=bound, revision=revision + 1)
            self._write_galera_node(conn, key, clean)
            if not shared_stale:
                self._remote_from_galera(conn, profile_id, profile, ssh_id)
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return clean

    def _remove_galera_node(self, conn, key):
        """Remove node access inside the caller's transaction and retire its revision."""
        kind, previous = self._record(conn, key)
        if kind not in (None, GALERA_NODE_KIND):
            raise ValueError('Record type does not match.')
        if kind == GALERA_NODE_KIND:
            revision = self._cascade_revision(conn, key, previous)
            conn.execute('DELETE FROM records WHERE id=? AND kind=?', (key, GALERA_NODE_KIND))
            conn.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)', (key + '.revision', str(revision)))
            return revision
        try:
            return self._galera_revision(conn, key, None)
        except (ValueError, TypeError):
            return 0

    def galera_node_delete(self, profile_id):
        """Remove access and advance its durable revision, without a login."""
        key = _galera_key(profile_id)
        if not self.path.exists():
            return {'deleted': True, 'revision': 0}
        conn = self._transaction()
        try:
            revision = self._remove_galera_node(conn, key)
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return {'deleted': True, 'revision': revision}

    @staticmethod
    def _remote_access_for_ssh(conn, ssh_connection_id):
        result = []
        for key, payload in conn.execute('SELECT id, payload FROM records WHERE kind=?', (REMOTE_ACCESS_KIND,)).fetchall():
            try:
                value = json.loads(payload)
                if not isinstance(value, dict) or value.get('ssh_connection_id') != ssh_connection_id:
                    continue
                profile_id = value['profile_id']
                if key != _remote_key(profile_id):
                    continue
                result.append((key, _remote_value(profile_id, value, stored=True)))
            except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
                continue
        return result

    @staticmethod
    def _galera_nodes_for_ssh(conn, ssh_connection_id):
        result = []
        for key, payload in conn.execute('SELECT id, payload FROM records WHERE kind=?', (GALERA_NODE_KIND,)).fetchall():
            try:
                value = json.loads(payload)
                if not isinstance(value, dict) or value.get('ssh_connection_id') != ssh_connection_id:
                    continue
                profile_id = value['profile_id']
                if key != _galera_key(profile_id):
                    continue
                result.append((key, _galera_stored(profile_id, value)))
            except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
                continue
        return result

    def galera_nodes_by_ssh_connection(self, ssh_connection_id):
        """All links to an SSH connection, including stale group bindings."""
        from .ssh_connections import identifier
        identifier(ssh_connection_id)
        if not self.path.exists():
            return []
        with closing(self._connect()) as conn:
            rows = self._galera_nodes_for_ssh(conn, ssh_connection_id)
        return sorted((value for _key, value in rows), key=lambda value: value['profile_id'])

    def _delete_ssh_connection(self, ssh_connection_id):
        """Delete the SSH record and clear every Remote management and Galera link in one commit."""
        from .ssh_connections import identifier
        identifier(ssh_connection_id)
        if not self.path.exists():
            return {'deleted': True}
        conn = self._transaction()
        try:
            conn.execute("DELETE FROM records WHERE id=? AND kind='ssh_connection'", (ssh_connection_id,))
            for key, value in self._remote_access_for_ssh(conn, ssh_connection_id):
                revision = self._cascade_revision(conn, key, value)
                value.update(ssh_connection_id=None, last_proved=None, revision=revision)
                self._write_remote_access(conn, value)
            for key, value in self._galera_nodes_for_ssh(conn, ssh_connection_id):
                revision = self._cascade_revision(conn, key, value)
                value.update(ssh_connection_id=None, sudo=False, revision=revision)
                self._write_galera_node(conn, key, value)
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return {'deleted': True}

    # -- Application update checks (app_update.py) ----------------------------

    def app_update_last_check(self):
        """The stored result of the last update check (a dict), or None.
        Never creates the database."""
        if not self.path.exists():
            return None
        with closing(self._connect()) as conn, conn:
            row = conn.execute("SELECT value FROM settings WHERE key = 'app_update_last_check'").fetchone()
        value = _loads(row[0]) if row else None
        return value if isinstance(value, dict) else None

    def set_app_update_last_check(self, record):
        """Keep *record* (app_update.last_check_record) as the last check."""
        if not isinstance(record, dict) or not isinstance(record.get('checked_at'), str):
            raise ValueError('Expected an update check record.')
        text = json.dumps(record, allow_nan=False, sort_keys=True)
        if len(text) > 4096:
            raise ValueError('The update check record is too large.')
        with closing(self._connect()) as conn, conn:
            conn.execute("INSERT OR REPLACE INTO settings VALUES ('app_update_last_check', ?)", (text,))
        return record

    def app_update_auto(self):
        """True unless the user turned automatic checks off. Never creates the database."""
        if not self.path.exists():
            return True
        with closing(self._connect()) as conn, conn:
            row = conn.execute("SELECT value FROM settings WHERE key = 'app_update_auto'").fetchone()
        return not row or row[0] != 'off'

    def set_app_update_auto(self, enabled):
        if not isinstance(enabled, bool):
            raise ValueError('enabled must be true or false.')
        with closing(self._connect()) as conn, conn:
            conn.execute("INSERT OR REPLACE INTO settings VALUES ('app_update_auto', ?)", ('on' if enabled else 'off',))
        return enabled

    # -- Query editor settings (EDITOR_SETTING_DEFAULTS) ----------------------

    def editor_settings(self):
        """The Query editor settings: EDITOR_SETTING_DEFAULTS merged with the
        stored rows ('editor.<key>' = 'on'/'off'). Unknown keys and malformed
        values fall back to the default. Never creates the database."""
        merged = dict(EDITOR_SETTING_DEFAULTS)
        if not self.path.exists():
            return merged
        with closing(self._connect()) as conn, conn:
            rows = conn.execute("SELECT key, value FROM settings WHERE key LIKE 'editor.%'").fetchall()
        for key, value in rows:
            name = key[len('editor.'):]
            if name in merged and value in ('on', 'off'):
                merged[name] = value == 'on'
        return merged

    def set_editor_settings(self, changes):
        """Write *changes* (a dict of EDITOR_SETTING_DEFAULTS keys to booleans)
        in one transaction; an unknown key or a non-boolean value is refused."""
        if not isinstance(changes, dict):
            raise ValueError('Expected a dict of editor settings.')
        for key, value in changes.items():
            if key not in EDITOR_SETTING_DEFAULTS:
                raise ValueError('Unknown editor setting %r.' % (key,))
            if not isinstance(value, bool):
                raise ValueError('The editor setting %s must be true or false.' % key)
        with closing(self._connect()) as conn, conn:
            for key, value in changes.items():
                conn.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)',
                             ('editor.' + key, 'on' if value else 'off'))
        return self.editor_settings()

    # -- Shell preferences (UI_PREFERENCE_DEFAULTS) ---------------------------

    def ui_preferences(self):
        """Validated shell preferences. A read never creates the database.
        Unknown or malformed stored values keep their defaults."""
        merged = dict(UI_PREFERENCE_DEFAULTS)
        if not self.path.exists():
            return merged
        with closing(self._connect()) as conn, conn:
            rows = conn.execute("SELECT key, value FROM settings WHERE substr(key, 1, 3) = 'ui.'").fetchall()
        for key, text in rows:
            name = key[len('ui.'):]
            try:
                value = json.loads(text)
            except (TypeError, ValueError):
                # Unlike _loads, do not accept unquoted text as a theme id.
                continue
            if _valid_ui_preference(name, value):
                merged[name] = value
        return merged

    def set_ui_preferences(self, changes):
        """Validate the whole write before opening storage; commit once."""
        if not isinstance(changes, dict):
            raise ValueError('Expected a dict of UI preferences.')
        for key, value in changes.items():
            if key not in UI_PREFERENCE_DEFAULTS:
                raise ValueError('Unknown UI preference %r.' % (key,))
            if not _valid_ui_preference(key, value):
                raise ValueError('Invalid value for UI preference %s.' % key)
        if not changes:
            return self.ui_preferences()
        with closing(self._connect()) as conn, conn:
            for key, value in changes.items():
                conn.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)',
                             ('ui.' + key, json.dumps(value, allow_nan=False)))
        return self.ui_preferences()

    def ui_theme_for_index(self):
        """Best-effort startup read, without creating or migrating storage.

        The index must remain available while a writer holds the store lock.
        The handler falls back to an unthemed page on any storage error.
        """
        from .secret_store import _open_private_file, _storage_stat
        if not self.path.exists():
            return None
        _storage_stat(self.path.parent, directory=True)
        fd, _created = _open_private_file(self.path, os.O_RDONLY, protect=False)
        os.close(fd)
        # as_uri quotes path characters before adding SQLite's read-only mode.
        uri = self.path.absolute().as_uri() + '?mode=ro'
        with closing(sqlite3.connect(uri, uri=True, timeout=0.5)) as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = 'ui.theme'").fetchone()
        if row:
            try:
                value = json.loads(row[0])
            except (TypeError, ValueError):
                return None
            if _valid_ui_preference('theme', value):
                return value
        return None

    # -- Application database client ----------------------------------------

    def client_choice(self, engine):
        """Stored tools for one engine; reading never creates the database."""
        if engine not in ('mysql', 'mariadb'):
            raise ValueError('Choose engine mysql or mariadb.')
        if not self.path.exists():
            return None
        with closing(self._connect()) as conn, conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?",
                               ('client_choice_' + engine,)).fetchone()
        return row[0] if row and row[0] else None

    def set_client_choice(self, engine, value):
        """Store the chosen spelling (including stable installer symlinks)."""
        if engine not in ('mysql', 'mariadb'):
            raise ValueError('Choose engine mysql or mariadb.')
        if value is not None and (not isinstance(value, str) or not value or
                                  (value != 'bundled' and not os.path.isabs(value)) or
                                  len(value) > 4096 or any(c in value for c in '\0\r\n')):
            raise ValueError('The client tools path must be absolute, bundled, or null.')
        if value is None and not self.path.exists():
            return None
        with closing(self._connect()) as conn, conn:
            key = 'client_choice_' + engine
            if value is None:
                conn.execute("DELETE FROM settings WHERE key = ?", (key,))
            else:
                conn.execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (key, value))
        return value

    def migrate_client_choices(self):
        """Move the former single client choice once, preserving broken choices."""
        if not self.path.exists():
            return
        from . import connector, server_info
        with closing(self._connect()) as conn, conn:
            row = conn.execute("SELECT value FROM settings WHERE key = 'client_binary'").fetchone()
            if row is None:
                return
            value = row[0]
            if value:
                engine = 'mariadb' if os.path.basename(value).lower().startswith('mariadb') else 'mysql'
                try:
                    engine = server_info.detect_flavor(connector.probe_client(value)['version'])
                except (ValueError, OSError):
                    pass
                bundle = connector.bundled_client_dir()
                if bundle and connector._same_dir(os.path.dirname(value), bundle):
                    value = 'bundled'
                # A newer per-engine choice takes precedence over a legacy key.
                conn.execute("INSERT OR IGNORE INTO settings VALUES (?, ?)",
                             ('client_choice_' + engine, value))
            conn.execute("DELETE FROM settings WHERE key = 'client_binary'")

    # -- Home news (news.py): Settings, "Show MySQL and MariaDB news on Home" --

    def news_enabled(self):
        """True unless the user turned news off (the default is on). Never creates the database."""
        if not self.path.exists():
            return True
        with closing(self._connect()) as conn, conn:
            row = conn.execute("SELECT value FROM settings WHERE key = 'home_news'").fetchone()
        return not row or row[0] != 'off'

    def set_news_enabled(self, enabled):
        if not isinstance(enabled, bool):
            raise ValueError('enabled must be true or false.')
        with closing(self._connect()) as conn, conn:
            conn.execute("INSERT OR REPLACE INTO settings VALUES ('home_news', ?)", ('on' if enabled else 'off',))
        return enabled

    # -- Audit trail of server writes (rows shaped by dbops.py) ----------------

    def audit_retention_days(self):
        """Days audit records are kept (default 90). Never creates the database."""
        if not self.path.exists():
            return AUDIT_DEFAULT_RETENTION_DAYS
        with closing(self._connect()) as conn, conn:
            return _retention(conn)

    def set_audit_retention_days(self, days):
        """Keep audit records for *days* (1 to 3650) and purge older ones now."""
        if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= AUDIT_MAX_RETENTION_DAYS:
            raise ValueError('Keep audit records for 1 to %d days.' % AUDIT_MAX_RETENTION_DAYS)
        conn = self._transaction()
        try:
            conn.execute("INSERT OR REPLACE INTO settings VALUES ('audit_retention_days', ?)", (str(days),))
            conn.execute('DELETE FROM audit WHERE attempted_at < ?', (_cutoff(days),))
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return days

    def audit_insert(self, row):
        """Insert one audit row, first purging rows older than the retention."""
        columns = [c for c in AUDIT_COLUMNS if c in row]
        conn = self._transaction()
        try:
            conn.execute('DELETE FROM audit WHERE attempted_at < ?', (_cutoff(_retention(conn)),))
            conn.execute('INSERT INTO audit (%s) VALUES (%s)' % (', '.join(columns), ', '.join('?' * len(columns))),
                         [row[c] for c in columns])
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return row['id']

    def audit_complete(self, audit_id, fields):
        """Finish a pending row. Returns False when it is gone or already finished."""
        columns = [c for c in AUDIT_COLUMNS if c in fields and c != 'id']
        if not self.path.exists() or not columns:
            return False
        with closing(self._connect()) as conn, conn:
            cursor = conn.execute('UPDATE audit SET %s WHERE id = ? AND status = ?'
                                  % ', '.join('%s = ?' % c for c in columns),
                                  [fields[c] for c in columns] + [audit_id, 'pending'])
            return cursor.rowcount == 1

    def audit_object_records(self, server, kind, key, ssh=None):
        """One bounded local SELECT, five newest exact targets, no server I/O.

        A Python predicate avoids requiring SQLite's optional JSON extension.
        The progress budget bounds a scan of the retained local audit trail.
        """
        from .dbops import audit_object_matches
        if not self.path.exists():
            return []
        import time
        deadline = time.monotonic() + 0.25
        budget = [200]

        def stop():
            budget[0] -= 1
            return budget[0] <= 0 or time.monotonic() > deadline

        with closing(self._connect()) as conn:
            conn.create_function('audit_object_match', 3,
                                 lambda operation, target, engine: audit_object_matches(operation, target, engine, kind, key))
            conn.set_progress_handler(stop, 1000)
            try:
                rows = conn.execute(
                    # The scrub marker in the same statement: a row the pass
                    # has not rewritten yet is shown as it would store it.
                    "SELECT %s, rowid, (SELECT value FROM settings WHERE key = ?) FROM audit "
                    "WHERE lower(host || ':' || port) = ? "
                    "AND COALESCE(ssh, '') = ? AND status IN ('ok', 'unknown') "
                    "AND audit_object_match(operation, target, engine) "
                    "ORDER BY attempted_at DESC, rowid DESC LIMIT 5" % ', '.join(AUDIT_COLUMNS),
                    (_AUDIT_REDACTION_SETTING, server.lower(), ssh or '')).fetchall()
            except sqlite3.OperationalError as exc:
                if str(exc) == 'interrupted':
                    raise ValueError('Local change history took too long to read. Open the Audit log.')
                raise
        scrubbed_to = _scrub_certified_rowid(_scrub_state_of(rows[0][-1], self), '') if rows else 0
        return [_audit_record(dict(zip(AUDIT_COLUMNS, row)), uncertified=row[-2] > scrubbed_to) for row in rows]

    def audit_records(self, since_days=None, server=None, limit=None, status=None, before=None, record_id=None):
        """Audit records, newest first (audit-1.0 shape). *server* matches the
        saved connection name, the host, or host:port, ignoring case. *status*
        keeps one audit status; like every filter it applies before *limit*.
        *before* is the id of a record already listed: only records older than
        it are returned (the next page)."""
        from .dbops import AUDIT_STATUSES
        if record_id is not None and (not isinstance(record_id, str) or not _RECORD_ID.fullmatch(record_id)):
            raise ValueError('id must be the id of an audit record.')
        if status is not None and status not in AUDIT_STATUSES:
            raise ValueError('status must be one of: %s.' % ', '.join(AUDIT_STATUSES))
        if before is not None and (not isinstance(before, str) or not 0 < len(before) <= 64):
            raise ValueError('before must be the id of an audit record.')
        if since_days is not None and (isinstance(since_days, bool) or not isinstance(since_days, (int, float))
                                       or not 0 < since_days <= 36500):
            raise ValueError('since_days must be a number of days from 1 to 36500.')
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100000):
            raise ValueError('limit must be an integer from 1 to 100000.')
        if server is not None and (not isinstance(server, str) or len(server) > 300):
            raise ValueError('server must be text.')
        if not self.path.exists():
            return []
        where, args = [], []
        if record_id is not None:
            where.append('id = ?')
            args.append(record_id)
        if since_days is not None:
            where.append('attempted_at >= ?')
            args.append(_cutoff(since_days))
        if server:
            where.append("(lower(profile_name) = ? OR lower(host) = ? OR lower(host || ':' || port) = ?)")
            args.extend([server.lower()] * 3)
        if status is not None:
            where.append('status = ?')
            args.append(status)
        with closing(self._connect()) as conn, conn:
            if before is not None:
                # Keyset paging in the list's own order (attempted_at, then rowid).
                mark = conn.execute('SELECT attempted_at, rowid FROM audit WHERE id = ?', (before,)).fetchone()
                if mark is None:
                    raise ValueError('That audit record is no longer kept. Refresh the list.')
                where.append('(attempted_at < ? OR (attempted_at = ? AND rowid < ?))')
                args.extend([mark[0], mark[0], mark[1]])
            sql = 'SELECT %s, rowid FROM audit%s ORDER BY attempted_at DESC, rowid DESC' % (
                ', '.join(AUDIT_COLUMNS), ' WHERE ' + ' AND '.join(where) if where else '')
            if limit:
                sql += ' LIMIT %d' % limit
            # A row the at-rest pass has not rewritten yet is shown as the pass
            # would store it: the audit source is scanned after the small ones
            # (FXSEC-R2 R4). The marker is read first: a row it certifies was
            # rewritten before the rows are read.
            scrubbed_to = self._scrub_certified_to(conn, '')
            rows = conn.execute(sql, args).fetchall()
        return [_audit_record(dict(zip(AUDIT_COLUMNS, row)), uncertified=row[-1] > scrubbed_to) for row in rows]

    def audit_purge(self, older_than_days):
        """Delete audit records older than *older_than_days* (0 deletes all). Returns the count."""
        if isinstance(older_than_days, bool) or not isinstance(older_than_days, (int, float)) \
                or not 0 <= older_than_days <= 36500:
            raise ValueError('Choose a number of days from 0 to 36500.')
        if not self.path.exists():
            return 0
        with closing(self._connect()) as conn, conn:
            if older_than_days == 0:
                count = conn.execute('DELETE FROM audit').rowcount
                state = _load_scrub_state(conn)
                if state and (state['scrubbed_rowid'] or state['last_rowid']):
                    # Reset atomically with a full purge. If an old writer
                    # inserts rowid 1 before the next open, MAX(rowid) alone
                    # cannot distinguish it from an already scrubbed row 1.
                    state.update(scrubbed_rowid=0, last_rowid=0)
                    _save_scrub_state(conn, state)
                return count
            return conn.execute('DELETE FROM audit WHERE attempted_at < ?', (_cutoff(older_than_days),)).rowcount

    # -- Query editor history (records of kind 'editor_history', editor_session.py) ----

    def history_add(self, entry, max_entries, max_bytes):
        """Add one run to the Query editor history and drop the oldest runs
        beyond *max_entries* or *max_bytes* (stored JSON). Returns its ID.
        The entry is built by editor_session.history_entry: redacted SQL, the
        connection's name, host and port, never a password."""
        if not isinstance(entry, dict):
            raise ValueError('A history entry must be an object.')
        clean = {k: v for k, v in entry.items() if str(k).lower() not in SECRET_KEYS}
        payload = json.dumps(clean, allow_nan=False, ensure_ascii=False)
        key = uuid.uuid4().hex
        conn = self._transaction()
        try:
            conn.execute('INSERT INTO records VALUES (?, ?, ?, ?)', (key, HISTORY_KIND, _now(), payload))
            rows = conn.execute('SELECT id, length(payload) FROM records WHERE kind = ? '
                                'ORDER BY updated DESC, rowid DESC', (HISTORY_KIND,)).fetchall()
            total, drop = 0, []
            for index, (record_id, size) in enumerate(rows):
                total += size or 0
                if index >= max_entries or (total > max_bytes and record_id != key):
                    drop.append(record_id)
            for start in range(0, len(drop), 500):
                part = drop[start:start + 500]
                conn.execute('DELETE FROM records WHERE kind = ? AND id IN (%s)' % ', '.join('?' * len(part)),
                             [HISTORY_KIND] + part)
            if drop:
                _reset_scrub_source(conn, 'history_')
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return key

    def history_list(self, limit=200, profile_id=None):
        """Query editor history, newest first; *profile_id* keeps one saved connection's runs."""
        from .dbops import redact
        if not self.path.exists():
            return []
        with closing(self._connect()) as conn, conn:
            rows = conn.execute('SELECT id, updated, payload FROM records WHERE kind = ? '
                                'ORDER BY updated DESC, rowid DESC', (HISTORY_KIND,)).fetchall()
        items = []
        for key, updated, payload in rows:
            try:
                value = json.loads(payload)
            except ValueError:
                continue
            if profile_id and (value.get('connection') or {}).get('profile_id') != profile_id:
                continue
            if isinstance(value.get('sql'), str):
                # Older versions may have saved a variable before its name
                # joined the secret inventory. Reapply today's policy on read.
                value['sql'] = redact(value['sql'])
            value['id'] = key
            items.append(value)
            if len(items) >= limit:
                break
        return items

    def history_clear(self):
        """Delete the whole Query editor history. Returns the count."""
        if not self.path.exists():
            return 0
        with closing(self._connect()) as conn, conn:
            count = conn.execute('DELETE FROM records WHERE kind = ?', (HISTORY_KIND,)).rowcount
            if count:
                _reset_scrub_source(conn, 'history_')
            return count

    # -- Query editor saved queries (records of kind 'saved_query') ------------

    def saved_query_save(self, entry, max_entries, max_bytes):
        """Add one saved query and return its ID. Unlike the history, a
        full store refuses (ValueError) rather than drop a query the user
        chose to keep: at most *max_entries* records and *max_bytes* of
        stored JSON. The entry is built by editor_session.saved_query_entry
        (redacted SQL, never credentials)."""
        if not isinstance(entry, dict):
            raise ValueError('A saved query must be an object.')
        clean = {k: v for k, v in entry.items() if str(k).lower() not in SECRET_KEYS and k != 'id'}
        payload = json.dumps(clean, allow_nan=False, ensure_ascii=False)
        key = uuid.uuid4().hex
        conn = self._transaction()
        try:
            count, size = conn.execute('SELECT COUNT(*), COALESCE(SUM(length(payload)), 0) FROM records '
                                       'WHERE kind = ?', (SAVED_QUERY_KIND,)).fetchone()
            if count >= max_entries:
                raise ValueError('This computer keeps at most {:,} saved queries. Delete some, then save again.'
                                 .format(max_entries))
            if size + len(payload) > max_bytes:
                raise ValueError('Saved queries are limited to {:,} MB on this computer. Delete some, then save '
                                 'again.'.format(max_bytes // (1024 * 1024)))
            conn.execute('INSERT INTO records VALUES (?, ?, ?, ?)', (key, SAVED_QUERY_KIND, _now(), payload))
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return key

    def saved_query_list(self, limit=500):
        """Saved queries, the most recently saved, renamed or moved first."""
        from .dbops import redact
        if not self.path.exists():
            return []
        with closing(self._connect()) as conn, conn:
            rows = conn.execute('SELECT id, updated, payload FROM records WHERE kind = ? '
                                'ORDER BY updated DESC, rowid DESC', (SAVED_QUERY_KIND,)).fetchall()
        items = []
        for key, updated, payload in rows:
            try:
                value = json.loads(payload)
            except ValueError:
                continue
            # Older versions stored a query before its credential shape was
            # redacted. Reapply today's policy on read, as history_list does.
            for field in ('sql', 'name', 'note'):
                if isinstance(value.get(field), str):
                    value[field] = redact(value[field])
            value['id'] = key
            items.append(value)
            if len(items) >= limit:
                break
        return items

    def saved_query_rename(self, record_id, name):
        """Rename one saved query. Returns the updated item."""
        return self._saved_query_update(record_id, 'name', name)

    def saved_query_move(self, record_id, folder):
        """Move one saved query to *folder*. Returns the updated item."""
        return self._saved_query_update(record_id, 'folder', folder)

    def _saved_query_update(self, record_id, field, value):
        if not isinstance(record_id, str) or not _RECORD_ID.fullmatch(record_id):
            raise ValueError('That saved query is no longer kept.')
        conn = self._transaction()
        try:
            row = conn.execute('SELECT payload FROM records WHERE kind = ? AND id = ?',
                               (SAVED_QUERY_KIND, record_id)).fetchone()
            if row is None:
                raise ValueError('That saved query is no longer kept.')
            value_obj = json.loads(row[0])
            if not isinstance(value_obj, dict):
                raise ValueError('That saved query could not be read.')
            value_obj[field] = value
            # The same form as the record's created time (editor_session._now).
            value_obj['updated'] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='milliseconds')
            conn.execute('UPDATE records SET updated = ?, payload = ? WHERE kind = ? AND id = ?',
                         (_now(), json.dumps(value_obj, allow_nan=False, ensure_ascii=False),
                          SAVED_QUERY_KIND, record_id))
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        value_obj['id'] = record_id
        return value_obj

    def saved_query_delete(self, record_id):
        """Delete one saved query. Returns the count (0 when it is gone)."""
        if not isinstance(record_id, str) or not _RECORD_ID.fullmatch(record_id):
            raise ValueError('That saved query is no longer kept.')
        if not self.path.exists():
            return 0
        with closing(self._connect()) as conn, conn:
            count = conn.execute('DELETE FROM records WHERE kind = ? AND id = ?',
                                 (SAVED_QUERY_KIND, record_id)).rowcount
            if count:
                _reset_scrub_source(conn, 'saved_')
            return count

    # -- Schema versions (schema_versions.py) ----------------------------------

    def schema_version_save(self, snapshot, name='', note=''):
        """Save a snapshot as the next version of its database (numbered per
        host, port and database). Returns its summary with ``same_as``: the
        latest earlier version of that database when it has the same
        checksum (nothing changed since), else null."""
        from .schema_snapshot import encode_snapshot, source_key, version_summary, validate_snapshot
        snapshot = validate_snapshot(snapshot)
        name, note = _version_label(name, note)
        key, payload, source = uuid.uuid4().hex, encode_snapshot(snapshot), source_key(snapshot)
        conn = self._transaction()
        try:
            latest = conn.execute('SELECT id, number, name, summary FROM schema_versions WHERE source_key = ? '
                                  'ORDER BY number DESC LIMIT 1', (source,)).fetchone()
            number = latest[1] + 1 if latest else 1
            summary = version_summary(snapshot)
            saved_at = _now()
            conn.execute('INSERT INTO schema_versions (id, saved_at, source_key, database, number, name, note, '
                         'summary, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                         (key, saved_at, source, snapshot['database'], number, name, note,
                          json.dumps(summary, allow_nan=False), payload))
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        item = _version_item(key, saved_at, source, number, name, note, summary)
        item['same_as'] = None
        if latest and json.loads(latest[3]).get('checksum') == summary['checksum']:
            item['same_as'] = {'id': latest[0], 'number': latest[1], 'name': latest[2]}
        return item

    def schema_version_list(self, source=None, database=None, limit=1000):
        """``schema-version-list-1.0``: summaries, newest first; never decodes
        a snapshot. *source* keeps one database's history (source_key)."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 5000:
            raise ValueError('Ask for 1 to 5000 schema versions at a time.')
        result = {'schema_version': 'schema-version-list-1.0', 'items': []}
        if not self.path.exists():
            return result
        where, args = [], []
        if source is not None:
            where.append('source_key = ?')
            args.append(str(source))
        if database is not None:
            where.append('database = ?')
            args.append(str(database))
        result['items'] = self._versions(where, args, 'ORDER BY saved_at DESC, number DESC LIMIT %d' % limit)
        return result

    def _versions(self, where, args, tail=''):
        """Summaries of the versions matching *where* (SQL with ? args)."""
        if not self.path.exists():
            return []
        sql = 'SELECT id, saved_at, source_key, number, name, note, summary FROM schema_versions'
        if where:
            sql += ' WHERE ' + ' AND '.join(where)
        with closing(self._connect()) as conn, conn:
            rows = conn.execute(sql + ' ' + tail, args).fetchall()
        return [_version_item(*row[:6], summary=json.loads(row[6])) for row in rows]

    def schema_version_get(self, key):
        """One saved version: its summary plus ``snapshot``, or None."""
        from .schema_snapshot import decode_snapshot
        if not self.path.exists() or not isinstance(key, str):
            return None
        with closing(self._connect()) as conn, conn:
            row = conn.execute('SELECT id, saved_at, source_key, number, name, note, summary, payload '
                               'FROM schema_versions WHERE id = ?', (key,)).fetchone()
        if row is None:
            return None
        item = _version_item(*row[:6], summary=json.loads(row[6]))
        item['snapshot'] = decode_snapshot(row[7])
        return item

    def schema_version_update(self, key, name=None, note=None):
        """Rename a version or change its note; returns the summary."""
        current = self.schema_version_list_item(key)
        if current is None:
            raise ValueError('No saved schema version with that ID.')
        name, note = _version_label(current['name'] if name is None else name,
                                    current['note'] if note is None else note)
        with closing(self._connect()) as conn, conn:
            conn.execute('UPDATE schema_versions SET name = ?, note = ? WHERE id = ?', (name, note, key))
        return self.schema_version_list_item(key)

    def schema_version_list_item(self, key):
        if not self.path.exists() or not isinstance(key, str):
            return None
        with closing(self._connect()) as conn, conn:
            row = conn.execute('SELECT id, saved_at, source_key, number, name, note, summary FROM schema_versions '
                               'WHERE id = ?', (key,)).fetchone()
        return _version_item(*row[:6], summary=json.loads(row[6])) if row else None

    def schema_version_delete(self, key):
        if self.path.exists():
            with closing(self._connect()) as conn, conn:
                conn.execute('DELETE FROM schema_versions WHERE id = ?', (str(key),))
        return {'deleted': True}

    def schema_version_find(self, ref, source=None):
        """Resolve a version by ID, an ID prefix of at least 6 characters,
        its exact name, or ``latest`` (of *source* when given). Raises
        ValueError when nothing or more than one version matches."""
        ref = str(ref or '').strip()
        if not ref:
            raise ValueError('Name a saved schema version.')
        if ref == 'latest':
            where, args = (['source_key = ?'], [str(source)]) if source is not None else ([], [])
            items = self._versions(where, args, 'ORDER BY number DESC, saved_at DESC LIMIT 1' if source is not None
                                   else 'ORDER BY saved_at DESC, number DESC LIMIT 1')
            if not items:
                raise ValueError('No saved schema version of %s yet. Save one with Save version… in '
                                 'Schema versions.'
                                 % (source or 'this database'))
            return items[0]
        exact = self._versions(['id = ?'], [ref])
        if exact:
            return exact[0]
        # IDs are lowercase hex (uuid4().hex), so a prefix needs no LIKE escaping.
        matches = []
        if 6 <= len(ref) <= 32 and all(c in '0123456789abcdef' for c in ref):
            matches = self._versions(['id LIKE ?'], [ref + '%'], 'LIMIT 2')
        if not matches:
            matches = self._versions(['name = ?'], [ref], 'LIMIT 2')
        if len(matches) > 1:
            raise ValueError('%d saved schema versions match %r; choose the exact one in Schema versions.'
                             % (len(matches), ref))
        if not matches:
            raise ValueError('No saved schema version matches %r; Schema versions lists them.' % ref)
        return matches[0]

    # -- Parameter snapshots (param_snapshot.py) -------------------------------

    def parameter_snapshot_save(self, snapshot, label=''):
        from .param_snapshot import validate_snapshot, source_key
        snapshot = dict(snapshot, label=label or snapshot.get('label', ''))
        snapshot = validate_snapshot(snapshot)
        key, source, saved_at = uuid.uuid4().hex, source_key(snapshot), _now()
        summary = {'server': snapshot['server'], 'captured_at': snapshot['captured_at'],
                   'complete': snapshot['complete'], 'count': len(snapshot['items'])}
        payload = zlib.compress(json.dumps(snapshot, ensure_ascii=False, allow_nan=False).encode('utf-8'))
        conn = self._transaction()
        try:
            latest = conn.execute('SELECT MAX(number) FROM parameter_snapshots WHERE source_key = ?',
                                  (source,)).fetchone()[0]
            number = (latest or 0) + 1
            conn.execute('INSERT INTO parameter_snapshots VALUES (?, ?, ?, ?, ?, ?, ?)',
                         (key, saved_at, source, number, snapshot['label'], json.dumps(summary), payload))
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return dict(summary, id=key, saved_at=saved_at, source_key=source, number=number, label=snapshot['label'])

    def parameter_snapshot_list(self, source=None, limit=1000):
        if type(limit) is not int or not 1 <= limit <= 5000:
            raise ValueError('Ask for 1 to 5000 parameter snapshots at a time.')
        if source is not None and (not isinstance(source, str) or len(source) > 2000):
            raise ValueError('Invalid source_key.')
        result = {'schema_version': 'parameter-snapshot-list-1.0', 'items': []}
        if not self.path.exists():
            return result
        where, args = (' WHERE source_key = ?', [source]) if source is not None else ('', [])
        with closing(self._connect()) as conn, conn:
            rows = conn.execute('SELECT id, saved_at, source_key, number, label, summary FROM parameter_snapshots' +
                                where + ' ORDER BY saved_at DESC, number DESC LIMIT ?', args + [limit]).fetchall()
        result['items'] = [dict(json.loads(r[5]), id=r[0], saved_at=r[1], source_key=r[2], number=r[3], label=r[4])
                           for r in rows]
        return result

    def parameter_snapshot_get(self, key):
        from .param_snapshot import validate_snapshot
        if not self.path.exists() or not isinstance(key, str):
            return None
        with closing(self._connect()) as conn, conn:
            row = conn.execute('SELECT id, saved_at, source_key, number, label, summary, payload '
                               'FROM parameter_snapshots WHERE id = ?', (key,)).fetchone()
        if row is None:
            return None
        snapshot = validate_snapshot(_parameter_snapshot_json(row[6]))
        return dict(json.loads(row[5]), id=row[0], saved_at=row[1], source_key=row[2], number=row[3], label=row[4],
                    snapshot=snapshot)

    def parameter_snapshot_find(self, ref, source=None):
        ref = str(ref or '').strip()
        if not ref:
            raise ValueError('Choose a parameter snapshot ID or latest.')
        if not self.path.exists():
            raise ValueError('No saved parameter snapshots. Save one with Save snapshot… in the Compare tab '
                             'of the Parameters view.')
        # Match IDs in SQLite, without imposing the list endpoint's page limit.
        with closing(self._connect()) as conn, conn:
            if ref == 'latest':
                where, args = (' WHERE source_key = ?', [source]) if source is not None else ('', [])
                row = conn.execute('SELECT id FROM parameter_snapshots' + where +
                                   ' ORDER BY saved_at DESC, number DESC LIMIT 1', args).fetchone()
            else:
                row = conn.execute('SELECT id FROM parameter_snapshots WHERE id = ?', (ref,)).fetchone()
        if row is None:
            raise ValueError('No saved parameter snapshot matches this ID; the Compare tab of the Parameters '
                             'view lists them.')
        return self.parameter_snapshot_get(row[0])

    def parameter_snapshot_delete(self, key):
        if self.parameter_snapshot_get(key) is None:
            raise ValueError('That parameter snapshot no longer exists.')
        with closing(self._connect()) as conn, conn:
            count = conn.execute('DELETE FROM parameter_snapshots WHERE id = ?', (key,)).rowcount
            if count:
                _reset_scrub_source(conn, 'snapshots_')
        return {'deleted': True, 'id': key}

    # -- Baselines (baselines.py) ---------------------------------------------
    # A Health reading or the Query digest totals of one server, kept to
    # compare a later reading with. server_key names the server itself
    # (baselines.server_key: server_uuid, else @@hostname and port), never the
    # connection that read it. The table is created on first use, so an older
    # myflames sharing this file is unaffected. Nothing is ever deleted to make
    # room: a full server refuses the next save (BaselineLimit).

    def _baseline_connection(self):
        conn = self._connect()
        try:
            conn.execute(_BASELINE_TABLE)
            conn.execute(_BASELINE_INDEX)
            conn.commit()
        except BaseException:
            conn.close()
            raise
        return conn

    def baseline_save(self, server_key, kind, name, summary, payload):
        """Keep one baseline and return its list item. *payload* is the value
        to keep (at most BASELINE_MAX_BYTES as JSON), *summary* what a list
        shows. A server that already keeps BASELINE_MAX_PER_SERVER baselines
        of *kind* refuses with BaselineLimit."""
        kind, server_key, name = _baseline_fields(kind, server_key, name)
        data = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode('utf-8')
        if len(data) > BASELINE_MAX_BYTES:
            raise ValueError('Could not save the baseline: it would take %.1f MiB, and a baseline holds at most '
                             '2 MiB. Load fewer statements, then save again.' % (len(data) / 1048576.0))
        summary_text = json.dumps(summary, ensure_ascii=False, allow_nan=False)
        key, created_at = uuid.uuid4().hex, _now()
        conn = self._baseline_connection()
        conn.isolation_level = None
        try:
            # IMMEDIATE takes the write lock first, so two saves cannot both
            # pass the count.
            conn.execute('BEGIN IMMEDIATE')
            count = conn.execute('SELECT COUNT(*) FROM baselines WHERE server_key = ? AND kind = ?',
                                 (server_key, kind)).fetchone()[0]
            if count >= BASELINE_MAX_PER_SERVER:
                raise BaselineLimit('Could not save the baseline: %d %s baselines of this server are already kept '
                                    'on this computer, the most allowed. Delete one in Compare with baseline, then '
                                    'save again.' % (BASELINE_MAX_PER_SERVER, BASELINE_KIND_NAMES[kind]))
            conn.execute('INSERT INTO baselines (id, created_at, server_key, kind, name, summary, payload) '
                         'VALUES (?, ?, ?, ?, ?, ?, ?)',
                         (key, created_at, server_key, kind, name, summary_text, zlib.compress(data, 6)))
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
        return _baseline_item(key, created_at, kind, name, summary, server_key)

    def baseline_list(self, server_key, kind):
        """The baselines of one server and kind, newest first (never decodes a payload)."""
        kind, server_key, _name = _baseline_fields(kind, server_key, 'list')
        if not self.path.exists():
            return []
        with closing(self._baseline_connection()) as conn, conn:
            rows = conn.execute('SELECT id, created_at, kind, name, summary, server_key FROM baselines '
                                'WHERE server_key = ? AND kind = ? ORDER BY created_at DESC, id LIMIT ?',
                                (server_key, kind, BASELINE_MAX_PER_SERVER * 5)).fetchall()
        return [_baseline_item(row[0], row[1], row[2], row[3], json.loads(row[4]), row[5]) for row in rows]

    def baseline_get(self, key):
        """One baseline with its ``payload``, or None."""
        if not isinstance(key, str) or not _RECORD_ID.fullmatch(key) or not self.path.exists():
            return None
        with closing(self._baseline_connection()) as conn, conn:
            row = conn.execute('SELECT id, created_at, kind, name, summary, payload, server_key FROM baselines '
                               'WHERE id = ?', (key,)).fetchone()
        if row is None:
            return None
        decoder = zlib.decompressobj()
        raw = decoder.decompress(row[5], BASELINE_MAX_BYTES + 1)
        if len(raw) > BASELINE_MAX_BYTES or not decoder.eof or decoder.unused_data:
            raise ValueError('This saved baseline is damaged or larger than 2 MiB.')
        item = _baseline_item(row[0], row[1], row[2], row[3], json.loads(row[4]), row[6])
        item['payload'] = json.loads(raw.decode('utf-8'))
        return item

    def baseline_delete(self, key):
        """Delete one baseline (only on the user's request); True when it existed."""
        if not isinstance(key, str) or not _RECORD_ID.fullmatch(key) or not self.path.exists():
            return False
        with closing(self._baseline_connection()) as conn, conn:
            return conn.execute('DELETE FROM baselines WHERE id = ?', (key,)).rowcount > 0

    def connection_with_saved_password(self, value):
        """Fill ``password`` from the profile named by ``value['profile_id']``.

        Only when the request has no password, the profile remembers one, and
        host, port, user, TLS mode, and CA path still match the profile, and
        the endpoint fingerprint in the secret's key matches them too. Returns
        a new dict; the caller uses it for one request and must not persist it.
        Capture the returned password in the active request's redaction context,
        so logging never needs a separate secret lookup.
        """
        from .live import connection_options
        from . import request_secrets
        if not isinstance(value, dict):
            raise ValueError('Enter connection settings.')
        for field in ('binary', 'socket', 'ssl_cert', 'ssl_key', 'init_command', 'defaults_file', 'extra_flags'):
            if field in value:
                raise ValueError('Unsupported saved connection field: ' + field)
        clean = connection_options(value)
        safety = _check_safety(value.get('type'), value.get('read_only'))
        for field in PROFILE_SAFETY_FIELDS:
            if safety[field] is not None:
                clean[field] = safety[field]
        profile_id = value.get('profile_id')
        if profile_id not in (None, ''):
            if not isinstance(profile_id, str) or len(profile_id) > 200:
                raise ValueError('Invalid connection field: profile_id')
            clean['profile_id'] = profile_id
        group_name = value.get('group_name')
        if group_name is not None:
            from .connection_groups import validate_group
            group_name = validate_group(group_name)
            clean['group_name'] = group_name
        value = clean
        if not profile_id:
            request_secrets.capture(value.get('password'))
            return value
        # One read: the endpoint and the secret reference come from the same
        # committed record. A group request checks membership with it too, also
        # when the request types the password: consent is the store, read now.
        profile = None
        if group_name is not None or not value.get('password'):
            profile = self._profile(profile_id)
            if profile is None:
                raise ValueError('The saved connection profile no longer exists. Choose it again or enter the password.')
        if group_name is not None and (not group_name or profile.get('group') != group_name):
            raise ValueError('This saved connection is outside the current topology.')
        if value.get('password'):
            request_secrets.capture(value['password'])
            return value
        if not profile.get('remember_password'):
            return value
        from . import secret_store
        name = profile.get('name') or profile_id
        if not _same_endpoint(value, profile):
            raise ValueError('The saved password for %r is only sent to its own host, port, user, and '
                             'TLS settings (and SSH host). Save the profile or enter the password.' % name)
        ref = profile.get('secret_ref')
        if ref is not None and not _ref_matches(ref, profile_id, profile):
            raise ValueError('The saved password for %r was saved for another host, port, user, or TLS '
                             'settings (or SSH host). Enter the password and save the profile again.' % name)
        backend = profile.get('secret_backend') or None
        secret = secret_store.get_secret(ref or profile_id, backend)
        if secret is None:
            raise ValueError('The saved password for %r is missing from the %s. Enter it and save the profile again.'
                             % (name, secret_store.backend_label(backend)))
        result = dict(value)
        result['password'] = secret
        request_secrets.capture(secret)
        return result


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _version_label(name, note):
    name, note = '' if name is None else name, '' if note is None else note
    if not isinstance(name, str) or len(name) > 200 or '\x00' in name or '\n' in name:
        raise ValueError('A schema version name is one line of at most 200 characters.')
    if not isinstance(note, str) or len(note) > 10000 or '\x00' in note:
        raise ValueError('A schema version note holds at most 10,000 characters.')
    return name.strip(), note


def _version_item(key, saved_at, source, number, name, note, summary):
    """One ``schema-version-list-1.0`` item."""
    item = {'id': key, 'saved_at': saved_at, 'source_key': source, 'number': number, 'name': name, 'note': note}
    item.update(summary)
    return item


#: Baselines (baselines.py): what can be kept, and the limits of one server.
BASELINE_KINDS = ('health', 'digest')
BASELINE_KIND_NAMES = {'health': 'Health', 'digest': 'Query digest'}
#: The largest baseline, measured as its JSON before compression.
BASELINE_MAX_BYTES = 2 * 1024 * 1024
#: Baselines of one kind kept per server; the next save is refused.
BASELINE_MAX_PER_SERVER = 20
BASELINE_NAME_MAX = 80
_BASELINE_TABLE = ('CREATE TABLE IF NOT EXISTS baselines (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, '
                   'server_key TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, summary TEXT NOT NULL, '
                   'payload BLOB NOT NULL)')
_BASELINE_INDEX = 'CREATE INDEX IF NOT EXISTS baselines_server ON baselines (server_key, kind, created_at)'
_CONTROL = re.compile(r'[\x00-\x1f\x7f]')


class BaselineLimit(ValueError):
    """The server already keeps BASELINE_MAX_PER_SERVER baselines of a kind."""


def _baseline_fields(kind, server_key, name):
    if kind not in BASELINE_KINDS:
        raise ValueError('Could not save the baseline: it is a Health reading or Query digest totals.')
    if not isinstance(server_key, str) or not server_key or len(server_key) > 400:
        raise ValueError('Could not identify the server of this baseline.')
    if not isinstance(name, str) or _CONTROL.search(name) or not name.strip() \
            or len(name.strip()) > BASELINE_NAME_MAX:
        raise ValueError('Could not save the baseline: name it with one line of 1 to %d characters.'
                         % BASELINE_NAME_MAX)
    return kind, server_key, name.strip()


def _baseline_item(key, created_at, kind, name, summary, server_key):
    """One ``baseline-list-1.0`` item: the summary's fields, then these
    (``server_key`` names the server, so a reading is compared only with a
    baseline of the server it came from)."""
    item = dict(summary)
    item.update({'id': key, 'created_at': created_at, 'kind': kind, 'name': name, 'server_key': server_key})
    return item


AUDIT_COLUMNS = ('id', 'attempted_at', 'finished_at', 'status', 'outcome', 'surface', 'os_user', 'operation',
                 'profile_id', 'profile_name', 'connection_type', 'read_only', 'host', 'port', 'db_user', 'engine',
                 'server_version', 'statements', 'target', 'verified', 'policy', 'error_code', 'message',
                 'rows_affected', 'after', 'duration_ms', 'ssh')
AUDIT_DEFAULT_RETENTION_DAYS = 90
AUDIT_MAX_RETENTION_DAYS = 3650
_AUDIT_REDACTION_SETTING = 'audit.redaction_inventory'
_AUDIT_SCRUB_BATCH = 200
_AUDIT_SCRUB_BUDGET_SECONDS = 0.5
# Version 3 revisits truncation previews that earlier scans treated as safe.
# Version 4 redacts every audit row (not only rows naming an inventory
# variable), stores the credential message for failed credential statements,
# and adds saved queries as a scrub source.
# Version 5 (3.7.1) re-scrubs copies stored by 3.7.0 with the wider redaction:
# RDS 8.4 procedure names, hex and bit call arguments, call values behind
# balanced groups and SSL material.
# Version 6 (3.7.1) adds saved investigations (evidence title, text, note and
# data) and the saved session state (editor tabs) as scrub sources.
# Version 7 (3.7.1) projects the applier texts of replication skip rows as
# the Replication view does (_project_skip_audit): 3.7.0 stored them through
# dbops.redact only. It also reaches stores a 3.7.1 pre-release left at 6.
# Version 8 (3.7.1) also projects the skip messages 3.7.0 stored without
# their closing mark (a statement that ends at the password: the text runs to
# the end of the message), and rescans stores a 3.7.1 pre-release marked
# done at 7 before its scan projected skip rows (FXSEC-R2 R1, R2).
# SQL fragments here are constants, never data loaded from the marker. A
# source other than the audit table names exactly one column: the one the
# scrub rewrites.
_AUDIT_SCRUB_VERSION = 8
# Scan order: the small sources first, so one open cleans them even behind a
# large audit log (FXSEC-AB L2); parameter snapshots, the largest, last.
_AUDIT_SCRUB_SOURCES = (
    # One row (id 1, never deleted), rewritten in place by save_session.
    ('session_', 'session', 'state', '', ()),
    ('investigations_', 'records', 'payload', ' AND kind = ?', (INVESTIGATION_KIND,)),
    ('saved_', 'records', 'payload', ' AND kind = ?', (SAVED_QUERY_KIND,)),
    ('history_', 'records', 'payload', ' AND kind = ?', (HISTORY_KIND,)),
    ('', 'audit', 'statements, target, verified, policy, message, after, operation, status, error_code', '', ()),
    ('snapshots_', 'parameter_snapshots', 'payload', '', ()),
)
#: What a damaged row raises while it is scrubbed: the row is skipped (an
#: audit row blanked). Anything else (MemoryError) may pass: the pass stops
#: before that row and the next open tries it once more (``retry``).
_SCRUB_DATA_ERRORS = (ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError,
                      OverflowError, UnicodeError, zlib.error)
_SENSITIVE_AUDIT_MESSAGE = 'Sensitive variable change: values are redacted.'


def _secret_inventory_hash():
    from .dbops import _SECRET_VARIABLES
    payload = '\n'.join(sorted(_SECRET_VARIABLES)).encode('utf-8')
    return hashlib.sha256(payload).hexdigest()


def _load_scrub_state(conn, store=None):
    """Read the marker every time, reusing only an unchanged raw value's parse."""
    row = conn.execute('SELECT value FROM settings WHERE key = ?', (_AUDIT_REDACTION_SETTING,)).fetchone()
    return _scrub_state_of(row[0] if row else None, store)


def _scrub_state_of(raw, store=None):
    """A copy of the marker text *raw* parsed, reusing *store*'s parse of
    the same text."""
    cached = getattr(store, '_audit_secret_scrub_state', None)
    if cached is not None and cached[0] == raw:
        value = cached[1]
    else:
        value = _parse_scrub_state(raw)
        if store is not None:
            store._audit_secret_scrub_state = (raw, value)
    # Callers update progress in place. Never let those edits alter the parse
    # associated with the cached text; purge/other writers change the raw key.
    return dict(value) if value is not None else None


def _parse_scrub_state(raw):
    if not isinstance(raw, str):
        return None
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(value, dict):
        return None
    for key in (prefix + suffix for prefix, *_ in _AUDIT_SCRUB_SOURCES
                for suffix in ('last_rowid', 'scrubbed_rowid')):
        rowid = value.get(key)
        # SQLite binds signed 64-bit rowids. Booleans, floats and oversized
        # integers in an untrusted marker must not fail every subsequent open.
        if type(rowid) is int and 0 <= rowid <= 2 ** 63 - 1:
            value[key] = rowid
        else:
            value[key] = 0
            if key.endswith('last_rowid') and value.get('phase') == 'vacuum':
                # Invalid scan progress cannot certify that the live rows were
                # visited. Restart them before attempting physical cleanup.
                value.update(phase='scan', done=False, needs_vacuum=True)
    retry = value.get('retry')
    if not (isinstance(retry, list) and len(retry) == 2
            and retry[0] in [prefix for prefix, *_ in _AUDIT_SCRUB_SOURCES]
            and type(retry[1]) is int and 0 < retry[1] <= 2 ** 63 - 1):
        value.pop('retry', None)
    return value


def _scrub_current(state, inventory):
    return (state is not None and state.get('inventory') == inventory
            and state.get('version') == _AUDIT_SCRUB_VERSION)


def _scrub_certified_rowid(state, prefix):
    """The highest rowid of the source *prefix* the pass of this version has
    rewritten, by the marker *state* (done: its watermark; under way: the
    scan's last_rowid; another version or inventory: 0)."""
    if not _scrub_current(state, _secret_inventory_hash()):
        return 0
    if state.get('phase') == 'done' and state.get('done') is True:
        return state[prefix + 'scrubbed_rowid']
    return state[prefix + 'last_rowid']


def _scrub_done(state, inventory):
    return (_scrub_current(state, inventory) and state.get('phase') == 'done'
            and state.get('done') is True)


def _scrub_max_rowid(conn, source):
    table, _columns, predicate, args = source
    return conn.execute('SELECT COALESCE(MAX(rowid), 0) FROM %s WHERE 1 = 1%s'
                        % (table, predicate), args).fetchone()[0]


def _scrub_progress_state(inventory, phase, last_rowids, scrubbed_rowids, needs_vacuum=True, retry=None):
    state = {'inventory': inventory, 'version': _AUDIT_SCRUB_VERSION,
             'phase': phase, 'done': phase == 'done'}
    if retry and phase == 'scan':
        state['retry'] = list(retry)
    for prefix, *_ in _AUDIT_SCRUB_SOURCES:
        state[prefix + 'scrubbed_rowid'] = (last_rowids[prefix] if phase == 'done'
                                           else scrubbed_rowids[prefix])
        if phase != 'done':
            state[prefix + 'last_rowid'] = last_rowids[prefix]
    if phase == 'scan':
        state['needs_vacuum'] = needs_vacuum
    return state


def _save_scrub_state(conn, state):
    """Write progress inside the caller's transaction with its row updates."""
    conn.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)',
                 (_AUDIT_REDACTION_SETTING, json.dumps(state, sort_keys=True)))


def _reset_scrub_source(conn, prefix):
    """Reset a source in the deletion transaction before SQLite can reuse rowids."""
    state = _load_scrub_state(conn)
    if state and (state[prefix + 'scrubbed_rowid'] or state[prefix + 'last_rowid']):
        state[prefix + 'scrubbed_rowid'] = 0
        state[prefix + 'last_rowid'] = 0
        if state.get('phase') == 'vacuum':
            # The next open must rescan reused rowids before completing the
            # cleanup that was pending when these records were deleted.
            state.update(phase='scan', done=False, needs_vacuum=True)
        _save_scrub_state(conn, state)


def _certify_scrubbed_write(conn, prefix, rowid, store=None):
    """Move a completed source's watermark over a row this version just wrote.

    The save path applied the redaction the scrub would, so the next open
    need not decode the row again (a bundle can be 10 MiB). Called inside the
    write's transaction. The watermark moves only when no row of the source
    lies between it and *rowid*: a row an older process appended stays
    unscanned until the next open reaches it.
    """
    state = _load_scrub_state(conn)
    if not _scrub_done(state, _secret_inventory_hash()):
        return
    table, _columns, predicate, args = next(source[1:] for source in _AUDIT_SCRUB_SOURCES
                                            if source[0] == prefix)
    watermark = state[prefix + 'scrubbed_rowid']
    if not isinstance(rowid, int) or rowid <= watermark or conn.execute(
            'SELECT 1 FROM %s WHERE rowid > ? AND rowid < ?%s LIMIT 1' % (table, predicate),
            (watermark, rowid) + args).fetchone() is not None:
        return
    state[prefix + 'scrubbed_rowid'] = rowid
    _save_scrub_state(conn, state)
    if store is not None:
        # The cache is keyed on the raw text: a rolled-back write never matches.
        store._audit_secret_scrub_state = (json.dumps(state, sort_keys=True), dict(state))


def _scrub_history_row(payload):
    """Rewrite only the stored SQL, preserving run metadata and clean bytes."""
    from .dbops import redact
    value = json.loads(payload)
    if not isinstance(value, dict) or not isinstance(value.get('sql'), str):
        return None
    sql = redact(value['sql'])
    if sql == value['sql']:
        return None
    value['sql'] = sql
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


def _scrub_saved_query_row(payload):
    """Rewrite a saved query's SQL, name and note, preserving clean bytes."""
    from .dbops import redact
    value = json.loads(payload)
    if not isinstance(value, dict):
        return None
    changed = False
    for field in ('sql', 'name', 'note'):
        text = value.get(field)
        if isinstance(text, str):
            clean = redact(text)
            if clean != text:
                value[field] = clean
                changed = True
    if not changed:
        return None
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


EVIDENCE_UNREADABLE_NOTE = 'This evidence item could not be read, so its details were removed.'


def _scrub_evidence_item(item):
    """(item as _validate_evidence stores it, changed). Title, text and note
    get the text redaction; data gets the session-state validation and
    redact_value. Raises one of _SCRUB_DATA_ERRORS for a damaged item."""
    from .dbops import redact, redact_value
    if not isinstance(item, dict):
        clean = redact_value(item)
        return clean, clean != item
    changed = False
    for field in ('title', 'text', 'note'):
        text = item.get(field)
        if isinstance(text, str):
            clean = redact(text)
            if clean != text:
                item[field] = clean
                changed = True
    data = item.get('data')
    if data is not None:
        clean = redact_value(validate_session_state(data) if isinstance(data, dict) else data)
        if clean != data:
            item['data'] = clean
            changed = True
    return item, changed


def _blank_evidence_item(item):
    """A damaged evidence item with its details replaced by a fixed note."""
    from .dbops import redact
    item = item if isinstance(item, dict) else {}
    blank = {field: redact(item[field][:200]) for field in ('id', 'kind', 'captured_at')
             if isinstance(item.get(field), str)}
    kind = blank.get('kind')
    blank.update(title=kind.capitalize() if kind in EVIDENCE_KINDS else 'Evidence',
                 text=EVIDENCE_UNREADABLE_NOTE, data=None, note=EVIDENCE_UNREADABLE_NOTE)
    return blank


def _scrub_investigation_row(payload):
    """Rewrite evidence as _validate_evidence stores it, item by item, and
    each plan capture's statement as validate_bundle does, preserving clean
    bytes. An evidence item that cannot be processed is blanked
    (_blank_evidence_item) rather than kept, so it never holds back the
    redaction of its neighbours."""
    from .dbops import redact
    value = json.loads(payload)
    if not isinstance(value, dict):
        return None
    changed = False
    evidence = value.get('evidence')
    for index, item in enumerate(evidence if isinstance(evidence, list) else ()):
        try:
            evidence[index], item_changed = _scrub_evidence_item(item)
        except _SCRUB_DATA_ERRORS:
            evidence[index], item_changed = _blank_evidence_item(item), True
        changed = changed or item_changed
    plans = value.get('plans')
    for plan in plans if isinstance(plans, list) else ():
        capture = plan.get('capture') if isinstance(plan, dict) else None
        if isinstance(capture, dict) and isinstance(capture.get('query'), str):
            query = redact(capture['query'])
            if query != capture['query']:
                capture['query'] = query
                changed = True
    if not changed:
        return None
    return json.dumps(value, allow_nan=False)


def _project_uncertified(scrub, stored):
    """What the at-rest pass would store for a row it has not rewritten yet
    (FXSEC-AB L2): *scrub*'s answer, or the stored text when it changes
    nothing. A damaged row raises, as reading it would."""
    clean = scrub(stored)
    return stored if clean is None else clean


def _scrub_session_state(state):
    """Re-apply save_session's validation to the stored state, preserving clean bytes."""
    if state is None:
        return None
    value = json.loads(state)
    if not isinstance(value, dict):
        return None
    clean = validate_session_state(value)
    if clean == value:
        return None
    return json.dumps(clean, allow_nan=False, separators=(',', ':'))


def _parameter_snapshot_json(payload):
    """Bound inflation identically for snapshot reads and the at-rest scrub."""
    from .param_snapshot import MAX_FILE_BYTES
    decoder = zlib.decompressobj()
    raw = decoder.decompress(payload, MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES or not decoder.eof or decoder.unused_data:
        raise ValueError('Invalid or excessive saved parameter snapshot.')
    return json.loads(raw.decode('utf-8'))


def _scrub_parameter_snapshot(payload):
    from .param_snapshot import validate_snapshot
    value = _parameter_snapshot_json(payload)
    clean = validate_snapshot(value)
    if clean == value:
        return None
    return zlib.compress(json.dumps(clean, ensure_ascii=False, allow_nan=False).encode('utf-8'))


_UNREADABLE_AUDIT_DETAILS = '[redacted: unreadable audit details]'
_AUDIT_DETAIL_COLUMNS = ('statements', 'target', 'verified', 'policy', 'message', 'after')


def _audit_text_has_secret(text):
    """Recognize inventory names even in truncated JSON and quoted SQL names."""
    from .dbops import _SECRET_VARIABLES
    if isinstance(text, bytes):
        text = text.decode('utf-8', errors='replace')
    if not isinstance(text, str):
        return False
    folded = text.lower()
    if any(name in folded for name in _SECRET_VARIABLES):
        return True
    # Dotted SQL names can quote their parts separately. Include JSON's
    # escaped quotes here; this is only a candidate check, never SQL parsing.
    compact = '.'.join(part.strip(' \t\r\n\f\v`"\'\\') for part in folded.split('.'))
    return compact != folded and any(name in compact for name in _SECRET_VARIABLES)


def _is_secret_target(target, sensitive, operation=None, raw_fields=()):
    from .variable_ops import OPERATIONS
    if operation is not None and operation not in OPERATIONS.values():
        return False
    if isinstance(target, dict):
        name = target.get('name')
        if isinstance(name, str):
            cleaned = name.strip()
            if sensitive(cleaned) or sensitive(cleaned.replace('-', '_')):
                return True
    # A truncated target can lose its name after the preview cutoff while
    # retaining earlier values. Any detail column can identify the variable.
    # A known non-variable operation returned above and only gets text redaction.
    return any(_audit_text_has_secret(raw) for raw in raw_fields) or _audit_text_has_secret(target)


def _safe_sensitive_audit_message(message):
    """Keep only the fixed stale-cancel warning or fixed refusal texts."""
    from .variable_ops import _SENSITIVE_PROBLEM_TEXT
    if message == ("Cancelled. This review had already been used or had expired, "
                   "so check the change's result before retrying."):
        return message
    if not isinstance(message, str) or not message.startswith(_SENSITIVE_AUDIT_MESSAGE):
        return _SENSITIVE_AUDIT_MESSAGE
    remaining = message[len(_SENSITIVE_AUDIT_MESSAGE):]
    allowed = set(_SENSITIVE_PROBLEM_TEXT.values())
    while remaining:
        for text in allowed:
            part = ' ' + text
            if remaining.startswith(part):
                remaining = remaining[len(part):]
                allowed.remove(text)
                break
        else:
            return _SENSITIVE_AUDIT_MESSAGE
    return message


def _redact_strings(value, redact_fn):
    """Copy/redact strings without recursion; discard details beyond 64 levels."""
    if isinstance(value, str):
        return redact_fn(value)
    if not isinstance(value, (list, dict)):
        return value
    out = {} if isinstance(value, dict) else []
    stack = [(value, out, 1)]
    changed = False
    while stack:
        source, dest, depth = stack.pop()
        if depth > 64:
            # Drop this whole field so downstream serializers and the
            # sensitive-value visitor also receive a bounded object.
            return _UNREADABLE_AUDIT_DETAILS
        items = source.items() if isinstance(source, dict) else enumerate(source)
        for key, item in items:
            if isinstance(item, (list, dict)):
                clean = {} if isinstance(item, dict) else []
                stack.append((item, clean, depth + 1))
            else:
                clean = redact_fn(item) if isinstance(item, str) else item
                if clean != item:
                    changed = True
            if isinstance(dest, dict):
                dest[key] = clean
            else:
                dest.append(clean)
    return out if changed else value


def _redact_audit_fields(statements, target, verified, policy, message, after,
                         operation=None, raw_fields=None, unreadable=(), always=False):
    """Redact secret rows, preserving unrelated historical values exactly.

    Raw fields identify secret rows even when a JSON column is truncated.
    Only variable operations get value-based redaction; other rows mentioning
    inventory names still get the shared SQL/diagnostic text redaction.
    ``always`` (the at-rest scrub) applies the text redaction to the
    statements of every row: copies stored before a redactor fix name no
    inventory variable at all. Other columns of a row that names no secret
    keep their bytes (a value that merely looks like a credential clause).
    """
    from .dbops import redact, sensitive
    from .variable_ops import OPERATIONS, _SensitiveAudit

    fields = (statements, target, verified, policy, message, after)
    raw_fields = fields if raw_fields is None else raw_fields
    secret_target = _is_secret_target(target, sensitive, operation=operation,
                                      raw_fields=raw_fields)
    candidate = secret_target or any(_audit_text_has_secret(v) for v in raw_fields)
    if not candidate:
        # Decoded SQL may contain JSON escapes in an inventory name. Check
        # those strings too, without applying redaction to unrelated values.
        def check_text(text):
            if _audit_text_has_secret(text):
                found[0] = True
            return text
        found = [False]
        for value in fields:
            _redact_strings(value, check_text)
        candidate = found[0]
        if candidate and operation in OPERATIONS.values():
            secret_target = True
    if not candidate and not always:
        return fields
    statements_only = always and not candidate

    clean = []
    for column, value in zip(_AUDIT_DETAIL_COLUMNS, fields):
        if statements_only and column != 'statements':
            clean.append(value)
            continue
        # The wrapper is valid JSON, but its preview has lost the structure
        # needed by _safe to distinguish secret values from harmless metadata.
        truncated = (column in ('target', 'verified', 'after') and isinstance(value, dict)
                     and value.get('truncated') is True
                     and set(value) == {'truncated', 'original_length', 'preview'})
        if secret_target and (column in unreadable or truncated):
            clean.append(_UNREADABLE_AUDIT_DETAILS)
        elif column == 'message' and secret_target:
            clean.append(_safe_sensitive_audit_message(value))
        else:
            if isinstance(value, bytes):
                # SQLite can hold a BLOB in a TEXT column. Decode malformed
                # legacy details before the text visitor so it cannot skip
                # an assignment merely because its UTF-8 was invalid.
                value = value.decode('utf-8', errors='replace')
            # Bound the object before _safe, which is itself recursive.
            value = _redact_strings(value, redact)
            if secret_target and column in ('target', 'verified', 'after'):
                value = _SensitiveAudit._safe(value)
            clean.append(value)
    return tuple(clean)


def _reject_audit_constant(value):
    raise ValueError('Non-finite audit JSON value')


def _audit_loads(text):
    """Return a decoded column and whether it was valid JSON, independently."""
    if text is None:
        return None, True
    try:
        return json.loads(text, parse_constant=_reject_audit_constant), True
    except RecursionError:
        return _UNREADABLE_AUDIT_DETAILS, False
    except (ValueError, TypeError):
        return text, False


def _audit_details(raw_fields, operation=None, always=False):
    fields, unreadable = [], set()
    for column, raw in zip(_AUDIT_DETAIL_COLUMNS, raw_fields):
        if column == 'message':
            value, readable = raw, True  # The message column is plain text.
        else:
            value, readable = _audit_loads(raw)
        fields.append(value)
        if not readable:
            unreadable.add(column)
    clean = _redact_audit_fields(*fields, operation=operation,
                                 raw_fields=raw_fields, unreadable=unreadable,
                                 always=always)
    if operation in _SKIP_OPERATIONS:
        clean = _project_skip_audit(fields, clean, operation)
    return fields, clean, unreadable


# Replication skips (myflames.replication OPERATION_SKIP, OPERATION_LOOP):
# rows stored by 3.7.0 keep the applier's text as dbops.redact left it, where
# a 1064 or 1231 echo can start at the password (FXSEC-CE N1). The text sits
# in target and after (last_sql_error beside last_sql_errno, worker_error's
# message beside its errno) and in three message forms of 3.7.0
# (myflames/replication.py at v3.7.0): the skip result "(error N: <text>)."
# (:2390-2392), the loop's "Error N: <text>" (:3316) and the refusal's
# "<label> is now <text>" diffs (:2268-2290).
_SKIP_OPERATIONS = ('replication_skip', 'replication_skip_loop')
_SKIP_RESULT_TEXT = re.compile(r"(?:Skipped|The skip script completed for) .*? \(error (\d+): ", re.S)
_SKIP_LOOP_TEXT = re.compile(r"Error (\d+): ")
_SKIP_REFUSAL_END = '): someone may have fixed or skipped it already.'
#: The last sentence of a 3.7.0 skip result (replication._skip_message at v3.7.0, :2406-2407).
_SKIP_RESULT_ENDS = (' The skipped transaction is missing on this replica now; verify the affected tables.',
                     ' Inspect replication and the counter before retrying; no progress was verified.')
_SKIP_REFUSAL_NEXT = re.compile(
    r"; the (?:error time|worker error (?:number|message|time|table)|failing GTID|relay log (?:file|position)|"
    r"applied source (?:log file|position)|source (?:host|port|UUID|server ID)) is now ")
#: ER_PARSE_ERROR stands in for a number the row does not hold: the echo
#: rule for 1064 and 1231 applies.
_SKIP_UNKNOWN_ERRNO = 1064


def _stored_error_text(text, number):
    """*text*, an applier error as a 3.7.0 audit row stored it, projected as
    applier_errors.display_error projects a raw text: the error number and
    applier_errors.TEXT_HIDDEN when the rule hides the text (TEXT_HIDDEN alone
    for a number the row does not hold), else None (the text stays). The
    stored copy went through dbops.redact, so [redacted] stands where a
    credential was; a same-length stand-in puts one back for the rule."""
    from .dbops import CREDENTIAL_MESSAGE_OMITTED, REDACTED
    from .applier_errors import TEXT_HIDDEN, display_error
    if (not isinstance(text, str) or not text or TEXT_HIDDEN in text
            or CREDENTIAL_MESSAGE_OMITTED in text):
        return None
    known = isinstance(number, int) and not isinstance(number, bool) and number > 0
    for probe in (text, text.replace(REDACTED, 'x' * len(REDACTED))):
        shown = display_error(probe, number if known else _SKIP_UNKNOWN_ERRNO)
        if TEXT_HIDDEN in shown:
            return shown if known else TEXT_HIDDEN
    return None


def _skip_message_spans(message, operation, target):
    """[(start, end, number)] of the applier texts a 3.7.0 skip message quotes."""
    target = target if isinstance(target, dict) else {}
    worker = target.get('worker_error') if isinstance(target.get('worker_error'), dict) else {}
    spans = []
    loop = _SKIP_LOOP_TEXT.match(message)
    result = _SKIP_RESULT_TEXT.match(message)
    if operation == 'replication_skip_loop' and loop:
        spans.append((loop.end(), len(message), int(loop.group(1))))
    elif result:
        # The sentences after the text hold no ")."; a later one only hides more.
        # 3.7.0 stored the message through redact, which hides the rest of a
        # message whose statement ends at the credential (the server's closing
        # quote reads as a doubled one), the ")." and the closing sentences
        # included: without them the text runs to the end of the message.
        end = message.rfind(').')
        if end <= result.end() or not message.endswith(_SKIP_RESULT_ENDS):
            end = len(message)
        spans.append((result.end(), end, int(result.group(1))))
    elif ' changed since you confirmed (' in message:
        tail, start = message.rfind(_SKIP_REFUSAL_END), 0
        if tail <= 0:
            tail = len(message)  # The closing sentence was hidden with the text (see above).
        for label, number_label, number in (
                ('the error message is now ', 'the error number is now ', target.get('last_sql_errno')),
                ('the worker error message is now ', 'the worker error number is now ', worker.get('errno'))):
            begin = message.find(label, start, tail)
            if begin < 0:
                continue
            given = re.compile(re.escape(number_label) + r'(\d+)').search(message, 0, begin)
            nxt = _SKIP_REFUSAL_NEXT.search(message, begin + len(label), tail)
            end = nxt.start() if nxt else tail
            spans.append((begin + len(label), end, int(given.group(1)) if given else number))
            start = end
    return spans


def _project_skip_audit(fields, clean, operation):
    """*clean* with the applier texts of a replication skip row projected
    (_stored_error_text); decisions read the stored *fields*."""
    from .dbops import redact
    clean = list(clean)
    target = fields[1]
    for index in (1, 5):
        stored, value = fields[index], clean[index]
        if not isinstance(stored, dict) or not isinstance(value, dict):
            continue
        shown = _stored_error_text(stored.get('last_sql_error'), stored.get('last_sql_errno'))
        if shown is not None:
            value = dict(value, last_sql_error=shown)
        worker = stored.get('worker_error')
        if isinstance(worker, dict) and isinstance(value.get('worker_error'), dict):
            shown = _stored_error_text(worker.get('message'), worker.get('errno'))
            if shown is not None:
                value = dict(value, worker_error=dict(value['worker_error'], message=shown))
        clean[index] = value
    message = fields[4]
    if isinstance(message, str) and message:
        projected = message
        for start, end, number in reversed(_skip_message_spans(message, operation, target)):
            shown = _stored_error_text(projected[start:end], number)
            if shown is not None:
                projected = projected[:start] + shown + projected[end:]
        if projected != message:
            clean[4] = redact(projected)
    return tuple(clean)


def _scrub_audit_row(statements, target, verified, policy, message, after, *, operation=None,
                     status=None, error_code=None):
    """Return only changed columns, without one malformed field blocking others.

    Every row goes through text redaction: copies stored before a redactor
    fix can carry a credential in any shape. When a statement changed and the
    outcome is error or unknown, the message keeps only the error code prefix
    and the credential sentence, as AuditTrail.complete stores it now.
    """
    from .dbops import _credential_message
    raw_fields = (statements, target, verified, policy, message, after)
    fields, clean, unreadable = _audit_details(raw_fields, operation=operation, always=True)
    changes = {}
    for column, raw, parsed, value in zip(_AUDIT_DETAIL_COLUMNS, raw_fields, fields, clean):
        original = raw if column in unreadable else parsed
        # Identity avoids recursively comparing an unchanged deep container.
        if value is original or value == original:
            continue
        if column == 'message':
            changes[column] = value
        elif column in unreadable and value != _UNREADABLE_AUDIT_DETAILS:
            # Unreadable non-secret details stay text, with any recognized
            # SQL credentials removed, rather than becoming invented JSON.
            changes[column] = value
        else:
            try:
                changes[column] = (None if value is None else
                                   json.dumps(value, ensure_ascii=False, allow_nan=False))
            except (ValueError, TypeError, RecursionError):
                changes[column] = json.dumps(_UNREADABLE_AUDIT_DETAILS)
    if 'statements' in changes and status in ('error', 'unknown') and isinstance(message, str) and message:
        changes['message'] = _credential_message(message, error_code)
    return changes


def _cutoff(days):
    moment = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)
    return moment.isoformat(timespec='microseconds')


def _retention(conn):
    row = conn.execute("SELECT value FROM settings WHERE key = 'audit_retention_days'").fetchone()
    try:
        days = int(row[0]) if row else AUDIT_DEFAULT_RETENTION_DAYS
    except (TypeError, ValueError):
        days = AUDIT_DEFAULT_RETENTION_DAYS
    return days if 1 <= days <= AUDIT_MAX_RETENTION_DAYS else AUDIT_DEFAULT_RETENTION_DAYS


def _loads(text):
    return _audit_loads(text)[0]


def _audit_record(row, uncertified=False):
    """One audit row in the audit-1.0 record shape; ``connection.ssh`` (the
    SSH target) only for a connection through SSH. An *uncertified* row (the
    at-rest pass has not rewritten it yet) is shown as _scrub_audit_row would
    store it."""
    record = {
        'id': row['id'], 'attempted_at': row['attempted_at'], 'finished_at': row['finished_at'],
        'status': row['status'], 'outcome': row['outcome'],
        # pending: myflames stopped before it could record the result; unknown:
        # it was interrupted (or timed out) after the statement may have been
        # sent. Either way, whether the server ran it is unknown.
        'outcome_unknown': row['status'] in ('pending', 'unknown'),
        'surface': row['surface'], 'os_user': row['os_user'], 'operation': row['operation'],
        'connection': {'profile_id': row['profile_id'], 'profile_name': row['profile_name'],
                       'type': row['connection_type'],
                       'read_only': None if row['read_only'] is None else bool(row['read_only']),
                       'host': row['host'], 'port': row['port'], 'user': row['db_user'],
                       'engine': row['engine'], 'server_version': row['server_version']},
        'statements': [], 'target': None, 'verified': None, 'policy': None,
        'error_code': row['error_code'],
        'message': 'Audit record could not be read; its details were removed.',
        'rows_affected': row['rows_affected'], 'after': None, 'duration_ms': row['duration_ms'],
    }
    if row.get('ssh'):
        record['connection']['ssh'] = row['ssh']
    try:
        raw_fields = tuple(row[column] for column in _AUDIT_DETAIL_COLUMNS)
        if uncertified:
            changes = _scrub_audit_row(*raw_fields, operation=row['operation'], status=row['status'],
                                       error_code=row['error_code'])
            raw_fields = tuple(changes.get(column, raw) for column, raw in zip(_AUDIT_DETAIL_COLUMNS, raw_fields))
        _fields, clean, _unreadable = _audit_details(raw_fields, operation=row['operation'])
        record.update(zip(_AUDIT_DETAIL_COLUMNS, clean))
        if record['statements'] is None:
            record['statements'] = []
    except Exception:
        # A corrupt historical row must not break the Audit log or expose its
        # raw details through an exception or a partially redacted result.
        pass
    return record


def _check_safety(connection_type, read_only):
    """Validated {'type', 'read_only'} from a request; None where not given."""
    if connection_type is not None and (not isinstance(connection_type, str)
                                        or connection_type.lower() not in CONNECTION_TYPES):
        raise ValueError("Choose connection type 'production' or 'development'.")
    if read_only is not None and not isinstance(read_only, bool):
        raise ValueError('read_only must be true or false.')
    return {'type': connection_type.lower() if connection_type else None, 'read_only': read_only}


def _safety_fields(requested, existing):
    """type and read_only to store: the requested values, else the existing
    ones, else production and read-write."""
    ctype = requested.get('type') if requested.get('type') in CONNECTION_TYPES else existing.get('type')
    read_only = requested.get('read_only')
    if not isinstance(read_only, bool):
        read_only = bool(existing.get('read_only'))
    return {'type': ctype if ctype in CONNECTION_TYPES else 'production', 'read_only': read_only}


def _protect_sidecar(path, mode=0o600):
    """Owner-only permissions on a SQLite sidecar (-wal, -shm, -journal), POSIX
    only (Windows has no POSIX mode contract; the vault sets its ACLs).

    SQLite creates and removes these files during other requests'
    transactions, so one can vanish or be replaced between the open and the
    identity check. That is SQLite's normal lifecycle, not tampering: a sidecar
    that is gone needs nothing, and a replacement is checked again from the
    start (at most 9 checks, then the request fails closed). A symbolic link,
    another user's file or a wrong file type at the path, before or after the
    open, is refused at once and never retried, before sqlite3.connect.
    """
    if os.name != 'posix':
        return
    from .secret_store import SecretStoreError, _storage_stat, _validate_storage_stat
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    link_codes = tuple(code for code in (errno.ELOOP, getattr(errno, 'EMLINK', None),
                                         getattr(errno, 'EFTYPE', None)) if code is not None)
    for _attempt in range(9):
        if _storage_stat(path) is None:
            return
        try:
            fd = os.open(str(path), flags)
        except FileNotFoundError:
            return
        except OSError as exc:
            if exc.errno in link_codes:
                raise SecretStoreError('Refusing a symbolic link for private storage: %s' % path)
            raise
        try:
            info = os.fstat(fd)
            _validate_storage_stat(path, info)
            current = _storage_stat(path)
            if current is None:
                return
            if (info.st_dev, info.st_ino) == (current.st_dev, current.st_ino):
                if stat.S_IMODE(info.st_mode) != mode:
                    os.fchmod(fd, mode)
                return
        finally:
            os.close(fd)
    raise SecretStoreError('Private storage changed while it was being opened: %s' % path)


def endpoint_value(value, field):
    """One of ENDPOINT_FIELDS as live.connection_options sends it now: a host
    or CA path saved with pasted spaces around it still matches its requests.
    An unset SSH port is 0, a set one an integer, however it was sent."""
    item = value.get(field) or ''
    if field in ('host', 'ssl_ca', 'ssh_host', 'ssh_user') and isinstance(item, str):
        from .live import trim
        item = trim(item)
    if field == 'ssh_port':
        try:
            item = int(item or 0)
        except (TypeError, ValueError):
            item = -1  # Never equal to a valid port.
    return item


def _same_endpoint(a, b):
    return all(endpoint_value(a, f) == endpoint_value(b, f) for f in ENDPOINT_FIELDS)


def _endpoint_fingerprint(value):
    """Hash of the host, port, user and TLS settings, and of the SSH target
    when there is one (ENDPOINT_FIELDS). Without SSH the text is the same as
    before SSH existed, so passwords saved then still match."""
    text = '\x00'.join(str(value.get(f) or '') for f in _BASE_ENDPOINT_FIELDS)
    if endpoint_value(value, 'ssh_host'):
        text += '\x00ssh\x00' + '\x00'.join(str(endpoint_value(value, f)) for f in _SSH_ENDPOINT_FIELDS)
    return hashlib.sha256(text.encode('utf-8')).hexdigest()[:24]


def _ref_base(key):
    # Secret store keys are at most 200 characters (secret_store.KEY_PATTERN).
    return key if len(key) <= 150 else hashlib.sha256(key.encode('utf-8')).hexdigest()[:32]


def _new_secret_ref(key, value):
    """Secret store key for a password saved now for *value*'s endpoint."""
    return '%s.%s.%s' % (_ref_base(key), _endpoint_fingerprint(value), uuid.uuid4().hex[:12])


def _ref_matches(ref, key, value):
    """True when *ref* belongs to profile *key* and was saved for *value*'s endpoint."""
    parts = ref.rsplit('.', 2) if isinstance(ref, str) else []
    return (len(parts) == 3 and parts[0] == _ref_base(key)
            and hmac.compare_digest(parts[1], _endpoint_fingerprint(value)))


def _stored_ref(key, record):
    """Where a record's saved password is: its secret_ref, or the profile ID
    for passwords saved before secret_ref existed."""
    return record.get('secret_ref') or key


def _delete_quietly(ref, backend):
    """Remove a secret no record refers to any more; a failure leaves an
    unreferenced entry, never a wrong pairing."""
    from . import secret_store
    try:
        secret_store.delete_secret(ref, backend or None)
    except ValueError:
        pass


def _present(kind, record):
    """Derived, secret-free fields for API/CLI consumers."""
    if kind == 'profile':
        from .secret_store import backend_label
        record.pop('secret_ref', None)
        record.setdefault('group', '')
        if not record['group']:
            record.pop('group_generation', None)
        record.setdefault('remember_password', False)
        record.setdefault('secret_backend', '')
        record['has_saved_password'] = bool(record['remember_password'])
        record['secret_backend_label'] = backend_label(record['secret_backend']) if record['secret_backend'] else ''
        record.update(_safety_fields(record, record))
    return record
