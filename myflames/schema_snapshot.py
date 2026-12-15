"""Saved schema version snapshot format, encoding and validation."""
import hashlib
import json

from .perf_common import check_schema

SNAPSHOT_VERSION = 'schema-snapshot-1.0'
MAX_OBJECTS = 5000
MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024
MAX_NAME = 256

#: Object types in report order.
TYPES = ('database', 'table', 'view', 'sequence', 'procedure', 'function', 'package', 'package_body',
         'trigger', 'event')
TYPE_LABELS = {'database': 'database', 'table': 'table', 'view': 'view', 'sequence': 'sequence',
               'procedure': 'procedure', 'function': 'function', 'package': 'package',
               'package_body': 'package body', 'trigger': 'trigger', 'event': 'event'}
#: Tables, views and sequences share one namespace on the server.
NAMESPACE = {'table': 'relation', 'view': 'relation', 'sequence': 'relation'}
ROUTINE_TYPES = ('procedure', 'function', 'package', 'package_body')

#: The SSH target a snapshot's server was read through (ssh_tunnel.py), in
#: its ``server`` only for a read through SSH, so a direct read's snapshot is
#: unchanged. Part of the server's identity: the same host and port behind
#: another SSH host, or none, is another server.
SSH_FIELDS = ('ssh_host', 'ssh_user', 'ssh_port')

#: Fields kept per object type besides type, name, ddl and reason.
_FIELDS = {
    'database': ('character_set', 'collation'),
    'table': ('columns',),
    'view': ('character_set_client', 'collation_connection'),
    'sequence': (),
    'procedure': ('sql_mode', 'character_set_client', 'collation_connection', 'database_collation'),
    'trigger': ('table', 'timing', 'event', 'order', 'sql_mode', 'character_set_client',
                'collation_connection', 'database_collation'),
    'event': ('sql_mode', 'time_zone', 'character_set_client', 'collation_connection', 'database_collation'),
}
for _kind in ('function', 'package', 'package_body'):
    _FIELDS[_kind] = _FIELDS['procedure']
#: Fields a comparison and the checksum look at (besides ddl).
_COMPARED = {'table': ('columns',), 'trigger': ('table', 'timing', 'event', 'order', 'sql_mode'),
             'event': ('sql_mode', 'time_zone')}
for _kind in ROUTINE_TYPES:
    _COMPARED[_kind] = ('sql_mode',)


def ssh_target(server):
    """``(host, user, port)`` of the SSH tunnel *server* (a snapshot's server
    record, or a read's source) was reached through, user '' and port 0 when
    not given, or None for a direct connection. The same parts as
    ``dbops.ssh_identity`` and ``sshKey()`` in apps/workspace/src/binding.ts."""
    host = (server or {}).get('ssh_host')
    if not host:
        return None
    try:
        port = int(server.get('ssh_port') or 0)
    except (TypeError, ValueError):
        port = 0
    return (host, server.get('ssh_user') or '', port)


def ssh_text(server):
    """' via deploy@bastion:2222' for a server reached through SSH, else ''."""
    target = ssh_target(server)
    if target is None:
        return ''
    host, user, port = target
    return ' via %s%s%s' % (user + '@' if user else '', host, ':%d' % port if port else '')


# ---- snapshots: validation, checksum ------------------------------------------------------------

def _order_key(obj):
    return TYPES.index(obj['type']), obj['name'], obj.get('table') or ''


def _compared(obj):
    fields = {'ddl': obj.get('ddl')}
    for name in _COMPARED.get(obj['type'], ()):
        fields[name] = obj.get(name)
    return [obj['type'], obj['name'], fields]


def checksum(snapshot):
    """sha256 over what a comparison looks at, so equal checksums mean no
    difference (definers included)."""
    data = json.dumps([_compared(obj) for obj in snapshot['objects']], sort_keys=True,
                      ensure_ascii=False, separators=(',', ':'))
    return 'sha256:' + hashlib.sha256(data.encode('utf-8')).hexdigest()


def counts(snapshot):
    out = {}
    for obj in snapshot['objects']:
        out[obj['type']] = out.get(obj['type'], 0) + 1
    out['unreadable'] = sum(1 for obj in snapshot['objects'] if obj.get('ddl') is None)
    return out


def finish(snapshot):
    """Sort objects, then fill counts and checksum."""
    snapshot['objects'].sort(key=_order_key)
    snapshot['counts'] = counts(snapshot)
    snapshot['checksum'] = checksum(snapshot)
    return snapshot


def _text(value, label, limit=MAX_NAME, empty=False, null=False):
    if value is None and null:
        return None
    if not isinstance(value, str) or len(value) > limit or (not empty and not value) or '\x00' in value:
        raise ValueError('Invalid %s in the schema version.' % label)
    return value


def _ssh_fields(ssh):
    """The SSH target of a snapshot's server, checked like a connection's
    (ssh_tunnel.ssh_fields), or ValueError."""
    from .ssh_tunnel import ssh_fields
    port = ssh.get('ssh_port')
    if any(not isinstance(ssh.get(key), (str, type(None))) for key in ('ssh_host', 'ssh_user')) or \
            (port is not None and (isinstance(port, bool) or not isinstance(port, int))):
        raise ValueError('Invalid SSH target in the schema version.')
    try:
        clean = ssh_fields(ssh)
    except ValueError:
        raise ValueError('Invalid SSH target in the schema version.') from None
    if not clean:
        raise ValueError('Invalid SSH target in the schema version.')
    return clean


def validate_snapshot(value):
    """A clean copy of a ``schema-snapshot-1.0`` document, or ValueError.
    Used for imports and for every version read back from the store."""
    if not isinstance(value, dict) or value.get('schema_version') != SNAPSHOT_VERSION:
        raise ValueError('Expected a myflames schema-snapshot-1.0 document.')
    objects = value.get('objects')
    if not isinstance(objects, list) or len(objects) > MAX_OBJECTS + 1:
        raise ValueError('A schema version holds at most %s objects.' % '{:,}'.format(MAX_OBJECTS))
    server = value.get('server')
    if not isinstance(server, dict) or server.get('engine') not in ('mysql', 'mariadb'):
        raise ValueError('The schema version does not name its server engine.')
    for key in ('connection', 'read_settings', 'coverage'):
        if value.get(key) is not None and not isinstance(value.get(key), dict):
            raise ValueError('Invalid %s in the schema version.' % key.replace('_', ' '))
    out = {'schema_version': SNAPSHOT_VERSION,
           'myflames_version': _text(value.get('myflames_version', ''), 'myflames version', 64, empty=True),
           'taken_at': _text(value.get('taken_at'), 'read time', 64),
           'database': _text(check_schema(value.get('database')), 'database name', 64),
           'server': {}, 'connection': {}, 'read_settings': {}, 'coverage': {}, 'objects': [], 'notes': []}
    for key in ('flavor', 'server_product', 'server_version', 'hostname', 'host', 'lower_case_table_names'):
        out['server'][key] = _text(server.get(key), 'server field', 255, empty=True, null=True)
    if 'server_base' in server:
        if server['server_base'] not in ('mysql', 'percona', None):
            raise ValueError('Invalid server base in the schema version.')
        out['server']['server_base'] = server['server_base']
    out['server']['engine'] = server['engine']
    port = server.get('port')
    if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536):
        raise ValueError('Invalid server port in the schema version.')
    out['server']['port'] = port
    ssh = {key: server[key] for key in SSH_FIELDS if server.get(key) is not None}
    if ssh:
        out['server'].update(_ssh_fields(ssh))
    connection = value.get('connection') or {}
    if not isinstance(connection, dict):
        raise ValueError('Invalid connection in the schema version.')
    for key in ('profile_id', 'profile_name'):
        if connection.get(key) is not None:
            out['connection'][key] = _text(connection[key], 'connection field', 200)
    for name, item in (value.get('read_settings') or {}).items():
        out['read_settings'][_text(name, 'setting', 64)] = _text(item, 'setting', 255, empty=True, null=True)
    for kind, item in (value.get('coverage') or {}).items():
        if not isinstance(item, dict) or item.get('state') not in ('complete', 'unknown'):
            raise ValueError('Invalid coverage in the schema version.')
        out['coverage'][_text(kind, 'coverage kind', 32)] = {
            'state': item['state'], 'reason': _text(item.get('reason', ''), 'coverage reason', 2000, empty=True)}
    notes = value.get('notes') or []
    if not isinstance(notes, list) or len(notes) > 200:
        raise ValueError('Invalid notes in the schema version.')
    out['notes'] = [_text(note, 'note', 4000, empty=True) for note in notes]
    for key in ('name', 'note'):
        if value.get(key) is not None:
            out[key] = _text(value[key], key, 200 if key == 'name' else 10000, empty=True)
    seen, size = set(), 0
    for obj in objects:
        if not isinstance(obj, dict) or obj.get('type') not in TYPES:
            raise ValueError('Invalid object in the schema version.')
        kind = obj['type']
        clean = {'type': kind, 'name': _text(obj.get('name'), 'object name')}
        key = (NAMESPACE.get(kind, kind), clean['name'])
        if key in seen:
            raise ValueError('The schema version lists %s %s twice.' % (TYPE_LABELS[kind], clean['name']))
        seen.add(key)
        ddl = obj.get('ddl')
        clean['ddl'] = _text(ddl, 'definition', MAX_SNAPSHOT_BYTES, null=True)
        if ddl is None:
            clean['reason'] = _text(obj.get('reason', ''), 'reason', 4000, empty=True)
        for field in _FIELDS[kind]:
            item = obj.get(field)
            if field == 'order':
                if isinstance(item, bool) or not isinstance(item, int) or not 0 <= item < 1000000:
                    raise ValueError('Invalid trigger order in the schema version.')
                clean[field] = item
            elif field == 'columns':
                if not isinstance(item, dict) or len(item) > 10000:
                    raise ValueError('Invalid columns in the schema version.')
                clean[field] = {}
                for column, pair in item.items():
                    if not isinstance(pair, list) or len(pair) != 2:
                        raise ValueError('Invalid column character set in the schema version.')
                    clean[field][_text(column, 'column name')] = [_text(p, 'character set', 64, null=True)
                                                                  for p in pair]
            else:
                clean[field] = _text(item, field.replace('_', ' '), 4000, empty=True, null=True)
        size += len(ddl or '')
        out['objects'].append(clean)
    if size > MAX_SNAPSHOT_BYTES:
        raise ValueError('The schema version is larger than %d MiB.' % (MAX_SNAPSHOT_BYTES // (1024 * 1024)))
    databases = [obj for obj in out['objects'] if obj['type'] == 'database']
    if len(databases) != 1 or databases[0]['name'] != out['database']:
        raise ValueError('A schema version holds exactly one database, the one it names.')
    return finish(out)


# ---- storage helpers (workspace_store.py) --------------------------------------------------------

def source_key(snapshot):
    """The history a saved version belongs to: host, port, the SSH target of
    a read through SSH ("127.0.0.1:3306 via deploy@bastion/shop"; a direct
    read's key is unchanged) and database."""
    server = snapshot['server']
    host = (server.get('host') or server.get('hostname') or '?').lower().rstrip('.')
    return '%s:%s%s/%s' % (host, server.get('port') or '', ssh_text(server), snapshot['database'])


def version_summary(snapshot):
    """What a list of saved versions shows; never the definitions."""
    coverage_ = snapshot.get('coverage') or {}
    return {'database': snapshot['database'], 'taken_at': snapshot['taken_at'], 'server': dict(snapshot['server']),
            'connection': dict(snapshot.get('connection') or {}), 'counts': dict(snapshot['counts']),
            'checksum': snapshot['checksum'], 'myflames_version': snapshot.get('myflames_version') or '',
            'complete': bool(coverage_) and all(v.get('state') == 'complete' for v in coverage_.values())}


def encode_snapshot(snapshot):
    import zlib
    data = json.dumps(snapshot, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode('utf-8')
    if len(data) > MAX_SNAPSHOT_BYTES + 1024 * 1024:
        raise ValueError('The schema version is larger than %d MiB.' % (MAX_SNAPSHOT_BYTES // (1024 * 1024)))
    return zlib.compress(data, 6)


def decode_snapshot(blob):
    import zlib
    inflater = zlib.decompressobj()
    data = inflater.decompress(bytes(blob), MAX_SNAPSHOT_BYTES + 2 * 1024 * 1024)
    if inflater.unconsumed_tail:
        raise ValueError('A saved schema version is larger than expected.')
    return validate_snapshot(json.loads(data.decode('utf-8')))
