"""Saved parameter snapshot format and validation."""
import copy
import datetime
import json
import re

from . import dbops
from .perf_common import now

SNAPSHOT_SCHEMA = 'parameter-snapshot-1.0'
MAX_ITEMS = 10000
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_VALUE_CHARS = 65536
_ITEM_FIELDS = ('name', 'value', 'default', 'type', 'values', 'apply_type', 'dynamic', 'source',
                'source_label', 'scope', 'modifiable', 'group', 'truncated', 'redacted', 'sensitive')
_SERVER_FIELDS = ('host', 'port', 'engine', 'flavor', 'server_product', 'server_version', 'server_base',
                  'profile_id', 'profile_name')

sensitive = dbops.sensitive
# Use the same linear authority scan as SQL/audit redaction, including URLs
# with arbitrarily long passwords or empty usernames. A server value has
# no SQL literal delimiters, so quotes in its userinfo do not end the scan.
def _CREDENTIAL_URL(value):
    return dbops._URL_SECRET(value, quoted=False)


_CREDENTIAL_PAIR = re.compile(r'[^\s:/\\;=@]+:[^\s:/\\;]+')

# Earlier snapshots inherited these config-review explanations. Remove the
# known boilerplate on import as well as fixing capture's note provenance.
_CONFIG_NOTE_PREFIXES = ('Counters run from server start.', 'Statuses are rules of thumb,',
                         'The server started ', 'innodb_log_file_size is set explicitly;')


def _redact_parameter_value(value):
    if not isinstance(value, str):
        return value
    # Bare host:port and Windows paths are not evidence of credentials. Secret
    # variables still redact numeric passwords through the explicit inventory.
    pair = _CREDENTIAL_PAIR.fullmatch(value.strip())
    if next(_CREDENTIAL_URL(value), None) is not None or pair and not pair.group().split(':', 1)[1].isdigit():
        return dbops.REDACTED
    return dbops.redact(dbops.strip_credentials(value))


def validate_snapshot(value):
    """Validate and project untrusted files and stored values through a secret-free allowlist."""
    if not isinstance(value, dict) or value.get('schema_version') != SNAPSHOT_SCHEMA:
        raise ValueError('Expected a parameter-snapshot-1.0 object.')
    server, items = value.get('server'), value.get('items')
    if not isinstance(server, dict) or not isinstance(server.get('host'), str) or type(server.get('port')) is not int:
        raise ValueError('A parameter snapshot needs a server host and port.')
    if not 1 <= server['port'] <= 65535 or server.get('engine') not in ('mysql', 'mariadb'):
        raise ValueError('Invalid parameter snapshot server.')
    if not isinstance(items, list) or len(items) > MAX_ITEMS:
        raise ValueError('A parameter snapshot needs at most %d items.' % MAX_ITEMS)
    clean = {'schema_version': SNAPSHOT_SCHEMA, 'server': {k: server[k] for k in _SERVER_FIELDS if k in server},
             'captured_at': value.get('captured_at') or now(), 'label': value.get('label') or '',
             'complete': value.get('complete') is True, 'notes': list(value.get('notes') or []), 'items': []}
    if not isinstance(clean['label'], str) or len(clean['label']) > 200:
        raise ValueError('Use a snapshot label of at most 200 characters.')
    if not isinstance(clean['captured_at'], str) or not isinstance(clean['notes'], list) or not all(isinstance(n, str) for n in clean['notes']):
        raise ValueError('Invalid snapshot timestamp or notes.')
    for key, item in clean['server'].items():
        if key != 'port' and item is not None and not isinstance(item, str):
            raise ValueError('Invalid server metadata.')
    if clean['server'].get('server_base') not in ('mysql', 'percona', None):
        raise ValueError('Invalid server base in the parameter snapshot.')
    if not isinstance(value.get('notes', []), list) or type(value.get('complete')) is not bool:
        raise ValueError('Invalid snapshot notes or completeness.')
    clean['notes'] = [n for n in clean['notes'] if not n.startswith(_CONFIG_NOTE_PREFIXES)]
    try:
        captured = datetime.datetime.fromisoformat(clean['captured_at'].replace('Z', '+00:00'))
        if captured.tzinfo is None:
            raise ValueError()
        clean['captured_at'] = captured.astimezone(datetime.timezone.utc).isoformat()
    except (ValueError, TypeError):
        raise ValueError('Use an ISO 8601 snapshot timestamp with a time zone.') from None
    names = set()
    for item in items:
        if (not isinstance(item, dict) or not isinstance(item.get('name'), str) or
                len(item['name']) > MAX_VALUE_CHARS or not re.fullmatch(r'[a-zA-Z0-9_.]+', item['name'])):
            raise ValueError('Invalid parameter name.')
        name = item['name'].lower()
        if name in names:
            raise ValueError('Duplicate parameter name.')
        names.add(name)
        row = {k: copy.deepcopy(item[k]) for k in _ITEM_FIELDS if k in item}
        row['name'] = name
        if 'value' not in row:
            raise ValueError('Every parameter needs a raw value; use null for SQL NULL.')
        row.setdefault('default', None)
        for key in ('type', 'apply_type', 'source', 'source_label', 'scope', 'modifiable', 'group'):
            if row.get(key) is not None and not isinstance(row[key], str):
                raise ValueError('Invalid parameter metadata.')
        if row.get('values') is not None and (not isinstance(row['values'], list) or
                not all(isinstance(v, str) for v in row['values'])):
            raise ValueError('Invalid parameter allowed values.')
        for key in ('dynamic', 'truncated', 'redacted', 'sensitive'):
            if row.get(key) is not None and type(row[key]) is not bool:
                raise ValueError('Invalid parameter state.')
        for key in ('value', 'default'):
            if row.get(key) is not None and not isinstance(row[key], (str, int, float, bool)):
                raise ValueError('Parameter values must be scalar.')

        # Server metadata, including VARIABLE_SOURCE / GLOBAL_VALUE_ORIGIN,
        # reaches the final recursive redaction too. Bound every retained
        # string before any redaction, and never compare an incomplete row.
        # Names were bounded above: dropping their identity would be invalid.
        oversized = {key for key, raw in row.items()
                     if isinstance(raw, str) and len(raw) > MAX_VALUE_CHARS}
        for key in oversized:
            row[key], row['truncated'] = None, True
        if row.get('values') is not None and any(len(v) > MAX_VALUE_CHARS for v in row['values']):
            row['values'], row['truncated'] = None, True
        if 'dynamic' not in row and row.get('apply_type') in ('dynamic', 'static'):
            row['dynamic'] = row['apply_type'] == 'dynamic'
        item_sensitive = sensitive(name) or bool(row.get('sensitive'))
        if item_sensitive:
            row['values'] = None
            row['sensitive'] = True
        else:
            row.pop('sensitive', None)
        for key in ('value', 'default'):
            if key in oversized:
                continue
            if item_sensitive:
                row[key], row['redacted'] = '[redacted]', True
            elif isinstance(row.get(key), str):
                row[key] = _redact_parameter_value(row[key])
                if row[key] != item.get(key):
                    row['redacted'] = True
        if row.get('values') is not None:
            if any(_redact_parameter_value(v) != v for v in row['values']):
                row['values'], row['redacted'] = None, True
        clean['items'].append(row)
    # Reject excessive or non-JSON data before persistence or comparison.
    if len(json.dumps(clean, allow_nan=False).encode('utf-8')) > MAX_FILE_BYTES:
        raise ValueError('The parameter snapshot exceeds 8 MiB.')
    return dbops.redact_value(clean)


def source_key(snapshot):
    return json.dumps([snapshot['server']['host'], snapshot['server']['port']], separators=(',', ':'))
