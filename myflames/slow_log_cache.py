"""Private, disposable slow-log entries, shared by the file and table readers.

No SQL is issued here. Table callers supply a saved profile id, conn_identity,
the span SELECT's oldest row, unfiltered entries, and resolved inclusive bounds.
Call table_covers/table_report after the context SELECT, and table_store only
when the source read has completed. Cancellation/transport/time limits must set
complete=False (a successful row/text cap instead sets capped=True).

File entries store fingerprints, never sample SQL. Replay uses the existing
Aggregator and build_report, restoring only the displayed groups' samples before
build_report performs its normal redaction and analysis projection.

Format: magic + little-endian uint64 JSON-header length + UTF-8 JSON header +
little-endian array columns. Six numeric columns use signed int64 (null=-1);
the other columns use uint32 indexes into per-column intern dictionaries. Values
and flags are interned dictionaries too. Loading keeps packed columns; Entry
objects are materialized one at a time while replaying. No pickle or executable
serialization is accepted.
"""
import array
import collections
import contextlib
import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import threading
import time
import weakref

from . import __version__ as APP_VERSION
from . import file_picker, read_cancel, secret_store, slowlog, workspace_store

FORMAT_VERSION = 3
MAX_BYTES = 1024 ** 3
MAX_HEADER_BYTES = 256 * 1024 ** 2
FILE_LIMIT = 2000000
TABLE_LIMIT = 200000
_MAGIC = b'MFSLGC01'
_NUMERIC = ('offset', 'line', 'timestamp', 'thread_id', 'query_us', 'lock_us')
_INTERN = ('time', 'zone', 'user', 'host', 'db', 'values', 'flags', 'text', 'truncated', 'admin')
_FIELDS = _NUMERIC + _INTERN
_VALUE_KEYS = frozenset(slowlog._INT_KEYS.values())
_FLAG_KEYS = frozenset(slowlog._FLAG_KEYS.values())
# A parsed line can fill MAX_LINE_BYTES. Fingerprinting may expand Unicode
# keywords, operator spacing and collapsed value lists beyond the SQL length.
_STRING_LIMITS = {'time': 32, 'zone': 16, 'user': slowlog.MAX_LINE_BYTES,
                  'host': slowlog.MAX_LINE_BYTES, 'db': slowlog.MAX_LINE_BYTES,
                  'text': 3 * slowlog.MAX_TEXT_CHARS}
_DIRECTORY_LOCK = threading.RLock()
_LOCKS = weakref.WeakValueDictionary()
_STATES = weakref.WeakValueDictionary()
_REASONS = {'version': 'The cache format or app version changed.',
            'file': 'The file changed since it was cached.',
            'registered_file': file_picker.FILE_CHANGED,
            'identity': 'The server changed.',
            'oldest': 'The slow log table was emptied or rotated.',
            'invalid': 'The cached data could not be read.'}


def _hash(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


class _CacheLock(object):
    """Shared lock and clear generation, alive while any reader holds it."""
    def __init__(self):
        self.lock = threading.RLock()
        self.generation = 0

    def __enter__(self):
        self.lock.acquire()
        return self

    def __exit__(self, *exc):
        self.lock.release()


class _CacheState(object):
    """Transient markers shared by all live instances for one directory."""
    def __init__(self):
        self.too_large = {}
        self.invalid = set()


def _invalid_constant(token):
    raise ValueError('Invalid cache JSON constant: ' + token)


@contextlib.contextmanager
def _reading(lock, stop=None):
    # A waiting Run must release its running slot promptly after Stop.
    while True:
        read_cancel.check()
        if stop is not None and stop():
            raise slowlog.Stopped()
        if lock.lock.acquire(timeout=0.1):
            break
    try:
        yield
    finally:
        lock.lock.release()


def _key_lock(directory, key):
    with _DIRECTORY_LOCK:
        name = (str(directory), key)
        lock = _LOCKS.get(name)
        if lock is None:
            lock = _CacheLock()
            _LOCKS[name] = lock
        return lock


def file_key(path):
    """Opaque key for a resolved file path, device and inode."""
    resolved = os.path.realpath(path)
    info = os.stat(resolved)
    return registered_key(resolved, (info.st_dev, info.st_ino))


def registered_key(resolved, identity):
    """Use the path and identity captured at registration, without a new stat."""
    return _hash(json.dumps([resolved, identity[0], identity[1]], separators=(',', ':')))


def _signature(path, identity=None):
    if identity is None:
        info = os.stat(path)
    else:
        # Follow parent folders, but never a link replacing the chosen file.
        # The nonblocking opener also checks the descriptor's type and inode.
        with file_picker.open_registered_file(path, tuple(identity)) as stream:
            info = os.fstat(stream.fileno())
    return _stat_signature(info)


def _stat_signature(info):
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns]


def _read_file(path, identity, options, name=None):
    """Parse the checked descriptor, retaining the original last component."""
    options = dict(options)
    options.pop('identity', None)
    options.pop('label', None)
    try:
        with file_picker.open_registered_file(path, tuple(identity)) as stream:
            size = os.fstat(stream.fileno()).st_size
            if size > slowlog.MAX_FILE_BYTES:
                raise ValueError(_REASONS['file'])
            source = slowlog.file_source(path, name)
            # A live log can grow even during the fresh read after a miss.
            # Admit only the descriptor's opening size, including read-ahead.
            with io.BufferedReader(_SampleReader(stream.raw, size)) as bounded:
                return slowlog.read_stream(bounded, source, **options)
    except OSError as exc:
        raise ValueError('The file cannot be read (%s).' % (exc.strerror or exc))


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _local_time(value):
    if not value:
        return ''
    moment = datetime.datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(
        tzinfo=datetime.timezone.utc).astimezone()
    if moment.date() == datetime.datetime.now().astimezone().date():
        return moment.strftime('%H:%M')
    return '%s %d %s' % (moment.strftime('%b'), moment.day, moment.strftime('%H:%M'))


def _replace(temporary, path):
    """Windows readers/virus scanners can briefly deny an otherwise atomic replace."""
    for attempt in range(5):
        try:
            os.replace(temporary, path)
            return
        except PermissionError:
            if sys.platform != 'win32' or attempt == 4:
                raise
            time.sleep(0.02 * (attempt + 1))


def _stats_data(stats):
    data = dict(vars(stats))
    data.pop('line_offset', None)
    for name in ('hints', 'present'):
        data[name] = sorted(data[name])
    data['zones'] = list(stats.zones.items())
    return data


def _stats_from(data):
    stats = slowlog.ParseStats()
    for name in vars(stats):
        if name in data:
            setattr(stats, name, data[name])
    stats.hints = set(stats.hints)
    stats.present = set(stats.present)
    stats.zones = collections.Counter(dict(stats.zones))
    return stats


def _validate_header(header):
    """Reject incomplete or ill-typed headers before any status/report reader."""
    def require(condition):
        if not condition:
            raise ValueError('Invalid cache header.')

    def bound(value):
        return value is None or (isinstance(value, str) and
                                 slowlog.normalize_bound(value) == value)

    def interval(value):
        return (isinstance(value, dict) and set(value) == {'from', 'to'} and
                bound(value['from']) and bound(value['to']) and
                (value['from'] is None or value['to'] is None or value['from'] <= value['to']))

    def row_time(value):
        # The zero DATETIME sentinel still sorts like the source table's
        # rows. It is a row key, never a valid coverage or rotation bound.
        return value == '0000-00-00 00:00:00.000000' or bound(value)

    require(header['source_kind'] in ('table', 'file'))
    require(type(header['rows']) is int and header['rows'] >= 0)
    require(isinstance(header['read_at'], str) and bool(header['read_at']))
    _local_time(header['read_at'])
    require(isinstance(header['coverage'], list) and all(interval(p) for p in header['coverage']))
    require(isinstance(header['source'], dict) and header['source']['kind'] == header['source_kind'])
    require(isinstance(header['metadata'], dict))
    require(set(header['metadata']) <= {'engine', 'server_version', 'flavor', 'server_product',
                                       'anchor', 'clock', 'extra_notes'})
    require(isinstance(header['dictionaries'], list) and len(header['dictionaries']) == len(_INTERN))
    require(all(isinstance(d, list) for d in header['dictionaries']))
    for name, dictionary in zip(_INTERN, header['dictionaries']):
        for value in dictionary:
            if name in ('values', 'flags'):
                keys = _FLAG_KEYS if name == 'flags' else _VALUE_KEYS
                require(isinstance(value, dict) and len(value) <= len(keys) and set(value) <= keys)
                if name == 'flags':
                    require(all(type(v) is bool for v in value.values()))
                else:
                    require(all(type(v) is int and 0 <= v < 2 ** 63 for v in value.values()))
            elif name in ('truncated', 'admin'):
                require(type(value) is bool)
            else:
                require((isinstance(value, str) and len(value) <= _STRING_LIMITS[name]) or
                        (value is None and name != 'text'))
    metadata = header['metadata']
    for name in ('engine', 'server_version', 'flavor', 'server_product', 'anchor'):
        require(metadata.get(name) is None or isinstance(metadata[name], str))
    if 'extra_notes' in metadata:
        require(isinstance(metadata['extra_notes'], list) and all(isinstance(n, str) for n in metadata['extra_notes']))
    if metadata.get('clock') is not None:
        require(isinstance(metadata['clock'], dict))
    stats = header['stats']
    require(isinstance(stats, dict))
    for name, default in _stats_data(slowlog.ParseStats()).items():
        value = stats[name]
        if type(default) is int:
            require(type(value) is int and value >= 0)
        elif isinstance(default, list):
            require(isinstance(value, list))
        else:
            require(value is None or isinstance(value, str))
    require(all(isinstance(p, dict) and set(p) == {'line', 'reason'} and
                (p['line'] is None or type(p['line']) is int) and isinstance(p['reason'], str)
                for p in stats['problems']))
    require(all(isinstance(z, list) and len(z) == 2 and (z[0] is None or isinstance(z[0], str))
                and type(z[1]) is int and z[1] >= 0 for z in stats['zones']))
    require(all(isinstance(v, str) for name in ('hints', 'present') for v in stats[name]))
    if header['source_kind'] == 'table':
        require(bool(header['coverage']))
        require(interval(header['interval']) and type(header['exact']) is bool)
        require(bound(header['earliest']))
        require(header['identity'] is None or isinstance(header['identity'], dict))
        require(type(header['source']['rows_read']) is int and type(header['source']['capped']) is bool)
        require(isinstance(header['malformed'], list))
        require(all(isinstance(p, list) and len(p) == 2 and row_time(p[0]) and isinstance(p[1], str)
                    for p in header['malformed']))
        require(type(header['malformed_known']) is bool)
    else:
        require(header['coverage'] == [])
        require(isinstance(header['signature'], list) and len(header['signature']) == 4 and
                all(type(v) is int for v in header['signature']))
        require(all(v >= 0 for v in header['signature'][:3]) and
                header['signature'][2] <= slowlog.MAX_FILE_BYTES and
                -(2 ** 63) <= header['signature'][3] < 2 ** 63)
        require(isinstance(header['path_hash'], str) and len(header['path_hash']) == 64)
        require(isinstance(header['source']['name'], str))


class _TooLarge(Exception):
    """Collection has exhausted the snapshot byte budget."""


def _intern_bytes(value):
    # Include JSON escaping, quotes and a separator, not just character count.
    # Only one new interned value is encoded here, never the entire header.
    return len(json.dumps(value, ensure_ascii=False, separators=(',', ':'),
                          allow_nan=False).encode('utf-8')) + 1


class Entries(object):
    """Compact entry columns. File text is an interned fingerprint, not SQL."""

    def __init__(self, file=False, max_bytes=None):
        self.file = file
        self.max_bytes = max_bytes
        self.columns = [array.array('q' if name in _NUMERIC else 'I') for name in _FIELDS]
        self._row_bytes = sum(column.itemsize for column in self.columns)
        # Magic/length, packed columns and interned JSON values. The small
        # remaining metadata is checked against the exact size at publication.
        self.estimated_bytes = 16
        self.header_bytes = 0
        self.dictionaries = [[] for _ in _INTERN]
        self._indexes = [{} for _ in _INTERN]
        self._fingerprint = slowlog.Fingerprints()

    def __len__(self):
        return len(self.columns[0])

    def _reserve(self, size, header=False):
        self.estimated_bytes += size
        if header:
            self.header_bytes += size
            if self.header_bytes > MAX_HEADER_BYTES:
                raise _TooLarge()
        if self.max_bytes is not None and self.estimated_bytes > self.max_bytes:
            raise _TooLarge()

    def append(self, entry):
        # Validate before touching any column: a rejected row stays atomic.
        if any(value is not None and not -(2 ** 63) <= value < 2 ** 63
               for value in [getattr(entry, name) for name in _NUMERIC] + list(entry.values.values())):
            raise OverflowError('Entry exceeds the cache numeric format.')
        interned = []
        for name in _INTERN:
            value = getattr(entry, name)
            if self.file and name == 'text' and not entry.admin:
                value = self._fingerprint(value)
            if name in _STRING_LIMITS and not (
                    (isinstance(value, str) and len(value) <= _STRING_LIMITS[name]) or
                    (value is None and name != 'text')):
                raise OverflowError('Entry exceeds the cache string format.')
            interned.append(value)
        self._reserve(self._row_bytes)
        for i, name in enumerate(_NUMERIC):
            value = getattr(entry, name)
            self.columns[i].append(-1 if value is None else value)
        for i, value in enumerate(interned):
            key = tuple(sorted(value.items())) if isinstance(value, dict) else value
            index = self._indexes[i].get(key)
            if index is None:
                self._reserve(_intern_bytes(value), header=True)
                index = len(self.dictionaries[i])
                self._indexes[i][key] = index
                self.dictionaries[i].append(dict(value) if isinstance(value, dict) else value)
            self.columns[len(_NUMERIC) + i].append(index)

    def __getitem__(self, index):
        entry = slowlog.Entry()
        for i, name in enumerate(_NUMERIC):
            value = self.columns[i][index]
            setattr(entry, name, None if value == -1 else value)
        for i, name in enumerate(_INTERN):
            value = self.dictionaries[i][self.columns[len(_NUMERIC) + i][index]]
            # Callers may retain or edit entries without mutating interned values.
            setattr(entry, name, dict(value) if isinstance(value, dict) else value)
        return entry

    def __iter__(self):
        for index in range(len(self)):
            yield self[index]


class Snapshot(object):
    def __init__(self, entries, stats, header):
        self.entries = entries
        self.stats = stats
        self.header = header


class _SampleReader(io.RawIOBase):
    """Borrow a checked raw file, capping OS reads before buffering them."""

    def __init__(self, raw, remaining):
        super(_SampleReader, self).__init__()
        self.raw = raw
        self.remaining = remaining

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.remaining <= 0:
            return 0
        count = self.raw.readinto(memoryview(buffer)[:self.remaining])
        self.remaining -= count
        return count


def sample_text(path, entry, identity=None, signature=None, stop=None):
    """Reparse one entry from its byte offset; reject a mismatching sample."""
    class Found(Exception):
        pass
    found = []

    def accept(parsed):
        text = parsed.text if parsed.admin else slowlog.fingerprint(parsed.text)
        if (parsed.line != entry.line or parsed.query_us != entry.query_us or
                parsed.admin != entry.admin or text != entry.text):
            raise ValueError(_REASONS['file'])
        found.append(parsed.text)
        raise Found()

    parser = slowlog.Parser(accept)
    # No earlier lines need to be read for a sample's text. These inherited
    # fields allow entries without their own Time/use lines to close normally.
    parser.db = entry.db
    parser.seen_time = True
    parser.last_time = (entry.time, entry.zone) if entry.time else None
    parser.stats.hints.add('old_time')
    identity = identity or (signature[:2] if signature is not None else file_picker.file_identity(path))
    if stop is not None and stop():
        raise slowlog.Stopped()
    with file_picker.open_registered_file(path, tuple(identity)) as stream:
        opened = _stat_signature(os.fstat(stream.fileno()))
        if signature is None:
            signature = opened
        if (opened != signature or opened[2] > slowlog.MAX_FILE_BYTES or
                type(entry.offset) is not int or not 0 <= entry.offset < opened[2] or
                type(entry.line) is not int or entry.line < 1):
            # The registered opener alone owns FILE_CHANGED: growth and
            # timestamp changes of the same inode require a cache rebuild.
            raise ValueError(_REASONS['file'])
        stream.seek(entry.offset)
        # The original buffered handle has not read any bytes. Borrow its raw
        # descriptor so even BufferedReader read-ahead stays within admission.
        with io.BufferedReader(_SampleReader(stream.raw, max(0, signature[2] - entry.offset))) as bounded:
            try:
                for number, text, long_line in slowlog.iter_lines(bounded, parser.stats, stop=stop):
                    parser.line(entry.line + number - 1, text, long_line,
                                entry.offset + parser.stats.line_offset)
                parser.finish()
            except Found:
                pass
        if _stat_signature(os.fstat(stream.fileno())) != signature:
            raise ValueError(_REASONS['file'])
    if stop is not None and stop():
        raise slowlog.Stopped()
    if not found:
        raise ValueError(_REASONS['file'])
    return found[0]


def _interval(low, high):
    return {'from': low, 'to': high}


def _inside(key, low, high):
    return key is not None and (low is None or key >= low) and (high is None or key <= high)


def _table_time_key(value):
    """Only real dates can anchor coverage or rotation; zero dates cannot."""
    try:
        return slowlog.normalize_bound(slowlog.time_key(value))
    except ValueError:
        return None


def _step(value, delta):
    try:
        moment = datetime.datetime.strptime(value, '%Y-%m-%d %H:%M:%S.%f')
        return (moment + datetime.timedelta(microseconds=delta)).isoformat(' ', timespec='microseconds')
    except (ValueError, OverflowError):
        return value


def _union(intervals):
    result = []
    for item in sorted(intervals, key=lambda part: part['from'] or ''):
        item = dict(item)
        if result and (result[-1]['to'] is None or item['from'] is None or
                       item['from'] <= _step(result[-1]['to'], 1)):
            previous = result[-1]
            previous['to'] = None if previous['to'] is None or item['to'] is None else max(previous['to'], item['to'])
        else:
            result.append(item)
    return result


def _subtract(intervals, low, high):
    result = []
    for part in intervals:
        start, end = part['from'], part['to']
        if (end is not None and low is not None and end < low) or (
                high is not None and start is not None and start > high):
            result.append(part)
            continue
        if low is not None and (start is None or start < low):
            result.append(_interval(start, _step(low, -1)))
        if high is not None and (end is None or end > high):
            result.append(_interval(_step(high, 1), end))
    return result


def _covered(coverage, low, high):
    return any((part['from'] is None or (low is not None and low >= part['from'])) and
               (part['to'] is None or (high is not None and high <= part['to'])) for part in coverage)


def _table_reason(snapshot, identity, oldest):
    if snapshot is None:
        return None
    header = snapshot.header
    if identity is not None and header.get('identity') != identity:
        return 'identity'
    if oldest is not None:
        earliest = header.get('earliest')
        if earliest and slowlog.time_key(oldest) > earliest:
            return 'oldest'
    return None


class SlowLogCache(object):
    """One workspace's cache, with shared in-process locks across instances."""

    def __init__(self, store, max_bytes=MAX_BYTES, file_limit=FILE_LIMIT, table_limit=TABLE_LIMIT):
        self.directory = Path(store.path).parent / 'cache' / 'slow-log'
        self.max_bytes = max_bytes
        self.file_limit = file_limit
        self.table_limit = table_limit
        # Profile cleanup constructs a new instance. It must clear the live
        # workspace's markers too; retain the weakly registered state here.
        with _DIRECTORY_LOCK:
            name = str(self.directory)
            self._state = _STATES.get(name)
            if self._state is None:
                self._state = _CacheState()
                _STATES[name] = self._state
            self._too_large = self._state.too_large
            self._invalid = self._state.invalid
        self._cleanup_temporary()

    def _cleanup_temporary(self):
        """Discard crash leftovers, never links or a recent writer's file."""
        with _DIRECTORY_LOCK:
            try:
                self._check_paths()
                if not self.directory.exists():
                    return
                cutoff = time.time() - 3600
                for path in self.directory.iterdir():
                    if not path.name.startswith('.'):
                        continue
                    try:
                        info = secret_store._storage_stat(path)
                        if info is not None and info.st_mtime < cutoff:
                            path.unlink()
                    except (OSError, secret_store.SecretStoreError):
                        continue
            except (OSError, secret_store.SecretStoreError):
                pass

    @contextlib.contextmanager
    def table_read(self, profile_id):
        """Serialize context, lookup and scan without blocking local status."""
        # Capture before queueing and retain the weakly registered lock until
        # publication, so Clear also invalidates a Run that is still waiting.
        state_lock = self._lock('table', profile_id)
        with state_lock:
            generation = state_lock.generation
        with _reading(self._lock('table-read', profile_id)):
            yield generation

    def _path(self, source, key):
        return self.directory / _hash(source + ':' + str(key))

    def _lock(self, source, key):
        return _key_lock(self.directory, source + ':' + str(key))

    def _check_paths(self, path=None, create=False):
        """Validate the private chain from the workspace directory down.

        System ancestors (for example macOS /var) need not belong to this
        user. The workspace directory and every cache component must do so.
        Check before creating/protecting anything, and again before publishing.
        """
        folders = (self.directory.parent.parent, self.directory.parent, self.directory)
        for folder in folders:
            secret_store._storage_stat(folder, directory=True)
        if path is not None:
            secret_store._storage_stat(path)
        if create:
            for folder in folders:
                secret_store._ensure_private_directory(folder)

    def _read(self, path, header_only=False):
        self._check_paths(path)
        fd, _ = secret_store._open_private_file(path, os.O_RDONLY)
        with os.fdopen(fd, 'rb') as handle:
            size = os.fstat(handle.fileno()).st_size
            # Path cleanup must still recognize snapshots saved under a
            # larger instance budget; it only reads their bounded header.
            if size > (MAX_BYTES if header_only else self.max_bytes) or handle.read(8) != _MAGIC:
                raise ValueError('Invalid cache size or magic.')
            length = struct.unpack('<Q', handle.read(8))[0]
            if length > min(size - 16, MAX_HEADER_BYTES):
                raise ValueError('Invalid cache header.')
            header = json.loads(handle.read(length).decode('utf-8'), parse_constant=_invalid_constant)
            if not isinstance(header, dict):
                raise ValueError('Invalid cache header.')
            if header.get('format_version') != FORMAT_VERSION or header.get('app_version') != APP_VERSION:
                return None, 'version'
            _validate_header(header)
            if header_only:
                return header, None
            entries = Entries(file=header['source_kind'] == 'file')
            count = header['rows']
            row_bytes = sum(column.itemsize for column in entries.columns)
            if not isinstance(count, int) or count < 0 or size - 16 - length != count * row_bytes:
                raise ValueError('Invalid cache columns.')
            limit = self.file_limit if entries.file else self.table_limit
            if count > limit:
                raise ValueError('Invalid cache entry count.')
            entries.dictionaries = header.pop('dictionaries')
            if len(entries.dictionaries) != len(_INTERN):
                raise ValueError('Invalid cache dictionaries.')
            # The on-disk size already accounts for every column and value;
            # a cache hit need not serialize the dictionaries again to count.
            entries.estimated_bytes = size
            for column in entries.columns:
                column.fromfile(handle, count)
                if sys.byteorder != 'little':
                    column.byteswap()
            for name, column in zip(_NUMERIC, entries.columns):
                minimum = 0 if name in ('offset', 'query_us') else -1
                if entries.file and name == 'line':
                    minimum = 1
                if column and min(column) < minimum:
                    raise ValueError('Invalid cache numeric column.')
            if entries.file and count and max(entries.columns[0]) >= header['signature'][2]:
                raise ValueError('Invalid cache file offset.')
            for column, dictionary in zip(entries.columns[len(_NUMERIC):], entries.dictionaries):
                if column and max(column) >= len(dictionary):
                    raise ValueError('Invalid cache dictionary index.')
            return Snapshot(entries, _stats_from(header['stats']), header), None

    def _load(self, source, key, touch=True):
        if (source, str(key)) in self._invalid:
            return None, 'invalid'
        path = self._path(source, key)
        try:
            snapshot, reason = self._read(path)
            if snapshot is not None and snapshot.header['source_kind'] != source:
                return None, 'invalid'
            if snapshot is not None and touch:
                with contextlib.suppress(OSError, NotImplementedError):
                    os.utime(str(path), None, follow_symlinks=False)
            return snapshot, reason
        except FileNotFoundError:
            return None, None
        except secret_store.SecretStoreError:
            return None, 'unavailable'
        except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, struct.error, EOFError):
            return None, 'invalid'

    def load(self, source, key):
        """Load packed entries, or None when absent, incompatible or damaged."""
        with self._lock(source, key):
            return self._load(source, key)[0]

    def _write(self, source, key, snapshot, stop=None):
        """Serialize, then atomically publish under the shared eviction lock."""
        # Sweep before either byte-budget check, even if this write cannot
        # fit. No temporary file for this writer has been created yet.
        self._cleanup_temporary()
        if (snapshot.entries.estimated_bytes > self.max_bytes or
                snapshot.entries.header_bytes > MAX_HEADER_BYTES):
            return False
        self._check_paths(self._path(source, key), create=True)
        header = dict(snapshot.header, dictionaries=snapshot.entries.dictionaries,
                      stats=_stats_data(snapshot.stats), rows=len(snapshot.entries),
                      format_version=FORMAT_VERSION, app_version=APP_VERSION, source_kind=source)
        encoded = json.dumps(header, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8')
        size = 16 + len(encoded) + sum(len(column) * column.itemsize for column in snapshot.entries.columns)
        if len(encoded) > MAX_HEADER_BYTES or size > self.max_bytes:
            return False
        fd, temporary = tempfile.mkstemp(prefix='.tmp', dir=str(self.directory))
        try:
            with os.fdopen(fd, 'wb') as handle:
                secret_store._protect_private_path(temporary, 0o600)
                handle.write(_MAGIC)
                handle.write(struct.pack('<Q', len(encoded)))
                handle.write(encoded)
                for column in snapshot.entries.columns:
                    if sys.byteorder == 'little':
                        column.tofile(handle)
                    else:
                        swapped = array.array(column.typecode, column)
                        swapped.byteswap()
                        swapped.tofile(handle)
                handle.flush()
                os.fsync(handle.fileno())
            with _DIRECTORY_LOCK:
                destination = self._path(source, key)
                self._check_paths(destination)
                existing = []
                total = size
                for path in self.directory.iterdir():
                    if path == destination or len(path.name) != 64 or any(c not in '0123456789abcdef' for c in path.name):
                        continue
                    info = secret_store._storage_stat(path)
                    if info is None:
                        continue
                    total += info.st_size
                    existing.append((info.st_mtime_ns, path, info.st_size))
                read_cancel.check()
                if stop is not None and stop():
                    raise slowlog.Stopped()
                for _, path, held in sorted(existing):
                    if total <= self.max_bytes:
                        break
                    try:
                        path.unlink()
                    except FileNotFoundError:
                        pass
                    except PermissionError:
                        continue
                    total -= held
                if total > self.max_bytes:
                    raise OSError('Cache budget is held by busy readers.')
                _replace(temporary, str(destination))
            self._too_large.pop((source, str(key)), None)
            self._invalid.discard((source, str(key)))
            return True
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass

    def _remove(self, source, key):
        with _DIRECTORY_LOCK:
            self._check_paths(self._path(source, key))
            try:
                self._path(source, key).unlink()
            except FileNotFoundError:
                pass
            self._too_large.pop((source, str(key)), None)
            self._invalid.discard((source, str(key)))

    def _discard_table(self, profile_id, state):
        """A failed cleanup cannot prevent the completed server report."""
        try:
            self._remove('table', profile_id)
        except (OSError, secret_store.SecretStoreError):
            return self._result('unavailable')
        if state == 'too_large':
            with _DIRECTORY_LOCK:
                self._too_large[('table', str(profile_id))] = None
        return self._result(state)

    def _result(self, state, snapshot=None, reason=None, source='table'):
        header = snapshot.header if snapshot else {}
        count = len(snapshot.entries) if snapshot else 0
        read_at = header.get('read_at') or (None if state == 'off' else _now())
        source = header.get('source', {}).get('kind', source)
        noun = 'file' if source == 'file' else 'server'
        read = 'Read from the %s at %s' % (noun, _local_time(read_at))
        wording = {'hit': 'From the cache · read from the %s at %s' % (noun, _local_time(read_at)),
                   'read': read + ' · saved to the cache',
                   'off': 'The cache needs a saved connection.',
                   'rebuilt': read + ' · the cache was rebuilt',
                   'too_large': read + ' · too large for the cache, so each Run reads the ' + noun,
                   'unavailable': read + ' · the cache could not be used'}
        line = wording[state]
        if state == 'rebuilt' and reason:
            line = _REASONS[reason] + ' ' + line
        return dict(state=state, read_at=read_at, coverage=header.get('coverage', []), rows=count, line=line)

    def _save(self, source, key, snapshot, reason=None, stop=None):
        try:
            if not self._write(source, key, snapshot, stop=stop):
                self._remove(source, key)
                if source == 'file':
                    self._remove_file_path(snapshot.header['path_hash'])
                self._too_large[(source, str(key))] = dict(signature=snapshot.header.get('signature'),
                                                             path_hash=snapshot.header.get('path_hash'))
                return self._result('too_large', source=source)
        except (OSError, ValueError, OverflowError):
            # The source read succeeded and replaced this interval. Keeping
            # its old rows would let a later Run answer from stale data.
            with contextlib.suppress(OSError, secret_store.SecretStoreError):
                self._remove(source, key)
            return self._result('unavailable', source=source)
        return self._result('rebuilt' if reason else 'read', snapshot, reason)

    def _file_matches(self, path_hash):
        """Find previous inodes for this path without putting paths in names."""
        self._check_paths()
        if not self.directory.exists():
            return []
        matches = []
        for candidate in self.directory.iterdir():
            if len(candidate.name) != 64:
                continue
            try:
                header, _ = self._read(candidate, header_only=True)
                if header and header.get('path_hash') == path_hash:
                    matches.append(candidate)
            except secret_store.SecretStoreError:
                raise
            except (FileNotFoundError, ValueError, KeyError, TypeError, struct.error):
                continue
        return matches

    def _remove_file_path(self, path_hash, keep_key=None):
        """Remove prior inodes using the captured hash, never a fresh resolve."""
        with _DIRECTORY_LOCK:
            keep = self._path('file', keep_key) if keep_key is not None else None
            for candidate in self._file_matches(path_hash):
                if candidate != keep:
                    with contextlib.suppress(FileNotFoundError):
                        candidate.unlink()
            for held, marker in list(self._too_large.items()):
                if held[0] == 'file' and marker.get('path_hash') == path_hash:
                    self._too_large.pop(held, None)

    def file_report(self, path, refresh=False, **options):
        """Single-flight parsing; status and Clear only take the short state lock."""
        slowlog.check_options(options.get('order', 'total'), options.get('limit', slowlog.DEFAULT_LIMIT),
                              options.get('user'), options.get('database'))
        low, high = slowlog.check_range(options.get('range_from'), options.get('range_to'))
        identity = options.get('identity')
        if identity is not None:
            _signature(path, identity)
        resolved = slowlog.check_path(path, options.get('label'))
        read_path = path if identity is not None else resolved
        name = os.path.basename(path)
        stop = options.get('stop')
        state_lock = self._lock('file-path', _hash(resolved))
        with state_lock:
            generation = state_lock.generation
        with _reading(self._lock('file-read', _hash(resolved)), stop):
            with state_lock:
                signature = _signature(read_path, identity)
                read_identity = identity if identity is not None else tuple(signature[:2])
                key = registered_key(resolved, read_identity)
                snapshot, reason = self._load('file', key)
            try:
                if snapshot is None and reason is None and self._file_matches(_hash(resolved)):
                    reason = 'file'
            except (OSError, secret_store.SecretStoreError):
                reason = 'unavailable'
            if reason == 'unavailable':
                report = _read_file(read_path, read_identity, options, name)
                if identity is not None:
                    _signature(read_path, identity)
                report['cache'] = self._result('unavailable', source='file')
                return report
            if snapshot and snapshot.header.get('signature') != signature:
                snapshot, reason = None, 'file'
            if stop is not None and stop():
                raise slowlog.Stopped()
            if snapshot is not None and not refresh:
                try:
                    report = self._replay_file(read_path, snapshot, signature, low, high, options)
                    if _signature(read_path, identity) != signature:
                        raise ValueError(_REASONS['file'])
                    report['cache'] = self._result('hit', snapshot)
                    return report
                except (ValueError, TypeError, OSError, KeyError, AttributeError, IndexError, OverflowError) as exc:
                    # Registered identity is consent, even during fallback.
                    if identity is not None and str(exc) == file_picker.FILE_CHANGED:
                        raise
                    if identity is None:
                        resolved = slowlog.check_path(path, options.get('label'))
                        read_path = resolved
                        next_lock = self._lock('file-path', _hash(resolved))
                        if next_lock is not state_lock:
                            state_lock = next_lock
                            with state_lock:
                                generation = state_lock.generation
                    signature = _signature(read_path, identity)
                    read_identity = identity if identity is not None else tuple(signature[:2])
                    key = registered_key(resolved, read_identity)
                    reason = 'file' if str(exc) in (_REASONS['file'], file_picker.FILE_CHANGED) else 'invalid'
            entries = Entries(file=True, max_bytes=self.max_bytes)
            completed = []
            failure = [None]

            def collect(entry):
                if failure[0]:
                    return
                if len(entries) >= self.file_limit:
                    failure[0] = 'too_large'
                else:
                    try:
                        entries.append(entry)
                    except _TooLarge:
                        failure[0] = 'too_large'
                    except OverflowError:
                        failure[0] = 'unavailable'
                if failure[0]:
                    entries.columns = [array.array(column.typecode) for column in entries.columns]
                    entries.dictionaries = [[] for _ in _INTERN]
                    entries._indexes = [{} for _ in _INTERN]
                    entries._fingerprint.cache.clear()

            def complete(stats, metadata):
                completed.append((stats, metadata))

            report = _read_file(read_path, read_identity, dict(options, on_entry=collect, on_complete=complete), name)
            if stop is not None and stop():
                raise slowlog.Stopped()
            if _signature(read_path, identity) != signature:
                report['cache'] = self._result('unavailable', source='file')
                report['cache']['line'] = 'The file changed while it was read. The read was not cached.'
                return report
            with state_lock:
                if state_lock.generation != generation:
                    # Clear won the race: the completed report can still return.
                    report['cache'] = self._result('unavailable', source='file')
                    return report
                if failure[0]:
                    try:
                        self._remove('file', key)
                        self._remove_file_path(_hash(resolved))
                    except (OSError, secret_store.SecretStoreError):
                        report['cache'] = self._result('unavailable', source='file')
                        return report
                    if failure[0] == 'too_large':
                        self._too_large[('file', key)] = dict(signature=signature, path_hash=_hash(resolved))
                    report['cache'] = self._result(failure[0], source='file')
                    return report
                stats, metadata = completed[0]
                header = dict(source=slowlog.file_source(resolved, name), metadata=metadata,
                              read_at=_now(), coverage=[], signature=signature, path_hash=_hash(resolved))
                snapshot = Snapshot(entries, stats, header)
                report['cache'] = self._save('file', key, snapshot, reason, stop=stop)
                if report['cache']['state'] in ('read', 'rebuilt'):
                    try:
                        self._remove_file_path(_hash(resolved), keep_key=key)
                    except (OSError, secret_store.SecretStoreError):
                        report['cache'] = self._result('unavailable', source='file')
            if identity is not None:
                _signature(read_path, identity)
            return report

    def _replay_file(self, path, snapshot, signature, low, high, options):
        identity = options.get('identity')
        if _signature(path, identity) != signature:
            raise ValueError(_REASONS['file'])
        aggregator = slowlog.Aggregator(low, high, options.get('user'), options.get('database'))
        aggregator.fingerprint = lambda text: text
        samples = {}
        stop = options.get('stop')
        for index, entry in enumerate(snapshot.entries):
            if index % 4096 == 0 and stop is not None and stop():
                raise slowlog.Stopped()
            aggregator.add(entry)
            # Samples follow exactly Aggregator's strictly-greater tie rule.
            group_key = (entry.db, 'administrator command: ' + entry.text if entry.admin else entry.text)
            group = aggregator.groups.get(group_key)
            if group is not None and group.sample and group.sample['line'] == (entry.line or None):
                samples[group_key] = entry
        present = snapshot.stats.present
        zero = slowlog._MARIADB_PLAN_VALUES if 'mariadb' in snapshot.stats.hints else frozenset()
        items = aggregator.statements(present, zero)
        order = options.get('order', 'total')
        items.sort(key=lambda item: (-slowlog._sort_value(item, slowlog.ORDERS[order]),
                                     -item['total_ms'], item['digest_text']))
        for item in items[:options.get('limit', slowlog.DEFAULT_LIMIT)]:
            group_key = (item['schema'], item['digest_text'])
            entry = samples[group_key]
            text = sample_text(path, entry, identity=identity, signature=signature, stop=stop)
            group = aggregator.groups[group_key]
            group.sample['text'] = text[:slowlog.SAMPLE_CHARS]
            group.sample['truncated'] = entry.truncated or len(text) > slowlog.SAMPLE_CHARS
        if _signature(path, identity) != signature:
            raise ValueError(_REASONS['file'])
        report = slowlog.build_report(aggregator, snapshot.stats, snapshot.header['source'],
                                     order, options.get('limit', slowlog.DEFAULT_LIMIT), **snapshot.header['metadata'])
        if stop is not None and stop():
            raise slowlog.Stopped()
        if options.get('progress') is not None:
            options['progress'](snapshot.stats.bytes)
        return report

    def table_store(self, profile_id, entries, stats, source, range_from=None, range_to=None,
                    identity=None, oldest=None, capped=False, complete=True, stopped=False,
                    malformed=None, stats_exact=True, expected_generation=None, replace_untimed=None, **metadata):
        """Replace the requested interval after a successful unfiltered table read.

        A successful row/text cap saves only times strictly after the oldest
        returned instant, dropping all ties there. A stopped/failed/deadline read
        (complete=False or stopped=True) leaves even the previous cache untouched.
        Bounds must already be resolved against the server clock for quick ranges.
        """
        if not profile_id:
            return self._result('off')
        if not complete or stopped:
            return self._result('unavailable')
        low, high = slowlog.check_range(range_from, range_to)
        with self._lock('table', profile_id) as state_lock:
            if expected_generation is not None and state_lock.generation != expected_generation:
                return self._result('unavailable')
            old, reason = self._load('table', profile_id, touch=False)
            if reason == 'unavailable':
                return self._result('unavailable')
            reason = reason or _table_reason(old, identity, oldest)
            if old is not None and source.get('rows') == 0 and (len(old.entries) or old.header['malformed']):
                reason = reason or 'oldest'
            if reason:
                old = None
            incoming = []
            for entry in entries:
                incoming.append(entry)
                if len(incoming) > self.table_limit:
                    return self._discard_table(profile_id, 'too_large')
            incoming_problems = list(malformed or [])
            if len(incoming) + len(incoming_problems) > self.table_limit:
                return self._discard_table(profile_id, 'too_large')
            cover_low = low
            if capped:
                times = [key for key in (_table_time_key(entry.time) for entry in incoming) if key]
                times.extend(key for key in (_table_time_key(p[0]) for p in incoming_problems) if key)
                if not times:
                    return self._discard_table(profile_id, 'unavailable')
                oldest_read = min(times)
                cover_low = _step(oldest_read, 1)
                incoming = [entry for entry in incoming if entry.time and slowlog.time_key(entry.time) > oldest_read]
                incoming_problems = [p for p in incoming_problems if p[0] and p[0] > oldest_read]

            def replaced(key):
                return (key is None and replace_untimed) or _inside(key, low, high)

            if replace_untimed is None:
                replace_untimed = low is None and high is None
            kept = [entry for entry in old.entries if not replaced(slowlog.time_key(entry.time))] if old else []
            kept_problems = [p for p in old.header['malformed'] if not replaced(p[0])] if old else []
            if len(kept) + len(incoming) + len(kept_problems) + len(incoming_problems) > self.table_limit:
                return self._discard_table(profile_id, 'too_large')
            packed = Entries(max_bytes=self.max_bytes)
            # Stable chronological order preserves sample ties for each read.
            try:
                for entry in sorted(kept + incoming, key=lambda item: slowlog.time_key(item.time) or ''):
                    packed.append(entry)
            except (OverflowError, _TooLarge) as exc:
                return self._discard_table(profile_id, 'too_large' if isinstance(exc, _TooLarge) else 'unavailable')
            coverage = _subtract(old.header['coverage'], low, high) if old else []
            if not capped or (cover_low > oldest_read and (high is None or cover_low <= high)):
                coverage.append(_interval(cover_low, high))
            coverage = _union(coverage)
            if not coverage:
                return self._discard_table(profile_id, 'unavailable')
            # Requested starts may predate every row in the table. Anchor
            # rotation to observed data, never to a requested range start.
            times = [key for key in (_table_time_key(entry.time) for entry in packed) if key]
            times.extend(key for key in (_table_time_key(p[0]) for p in kept_problems + incoming_problems) if key)
            earliest = min(times) if times else _table_time_key(oldest or stats.first)
            header = dict(source=source, metadata=metadata, identity=identity, coverage=coverage,
                          read_at=_now(), earliest=earliest, interval=_interval(low, high),
                          exact=stats_exact and not capped and not kept and not kept_problems,
                          malformed=sorted(kept_problems + incoming_problems, key=lambda p: p[0] or ''),
                          malformed_known=(malformed is not None or not stats.malformed) and
                          (old is None or old.header['malformed_known']))
            return self._save('table', profile_id, Snapshot(packed, stats, header), reason)

    def table_covers(self, profile_id, range_from=None, range_to=None, identity=None, oldest=None):
        """Whether one fully read interval covers both inclusive resolved bounds."""
        low, high = slowlog.check_range(range_from, range_to)
        with self._lock('table', profile_id):
            snapshot, _ = self._load('table', profile_id)
            return bool(snapshot and not _table_reason(snapshot, identity, oldest) and
                        _covered(snapshot.header['coverage'], low, high))

    def table_report(self, profile_id, range_from=None, range_to=None, user=None, database=None,
                     order='total', limit=slowlog.DEFAULT_LIMIT, identity=None, oldest=None, **metadata):
        """Replay a covered range, or None. Live context may override build metadata.

        Pass source/stats explicitly if the context/span SELECT supplied updated
        source facts. Other keyword arguments are build_report's metadata fields.
        """
        slowlog.check_options(order, limit, user, database)
        low, high = slowlog.check_range(range_from, range_to)
        with self._lock('table', profile_id):
            snapshot, _ = self._load('table', profile_id)
            if not snapshot:
                return None
            try:
                if _table_reason(snapshot, identity, oldest) or not _covered(snapshot.header['coverage'], low, high):
                    return None
                return self._replay_table(snapshot, low, high, user, database, order, limit, metadata)
            except (ValueError, TypeError, OSError, KeyError, AttributeError, IndexError, OverflowError):
                self._invalid.add(('table', str(profile_id)))
                return None

    def _replay_table(self, snapshot, low, high, user, database, order, limit, metadata):
        aggregator = slowlog.Aggregator(low, high, user, database)

        def selected():
            # Consume each materialized Entry once; retaining all rows clones
            # their interned dictionaries even when only totals are needed.
            for entry in snapshot.entries:
                if (low is None and high is None) or _inside(slowlog.time_key(entry.time), low, high):
                    aggregator.add(entry)
                    yield entry

        exact = snapshot.header.get('exact') and snapshot.header.get('interval') == _interval(low, high)
        if not exact and not snapshot.header['malformed_known']:
            return None
        stats = self._table_stats(selected(), snapshot.stats)
        if exact:
            stats = snapshot.stats
        else:
            for key, problem in snapshot.header['malformed']:
                if (low is None and high is None) or _inside(key, low, high):
                    stats.problem(None, problem)
        source = dict(snapshot.header['source'])
        if not exact:
            source.update(rows_read=stats.entries + stats.malformed, capped=False)
        supplied = dict(snapshot.header['metadata'], **metadata)
        stats = supplied.pop('stats', stats)
        source = supplied.pop('source', source)
        quick = supplied.pop('quick', None)
        report = slowlog.build_report(aggregator, stats, source, order, limit, **supplied)
        report['range']['quick'] = quick
        report['cache'] = self._result('hit', snapshot)
        return report

    @staticmethod
    def _table_stats(entries, previous):
        stats = slowlog.ParseStats()
        stats.first, stats.last = previous.first, previous.last
        stats.hints = set(previous.hints)
        stats.versions = list(previous.versions)
        for entry in entries:
            stats.entries += 1
            stats.truncated += int(entry.truncated)
            stats.admin += int(entry.admin)
            stats.present.update(entry.values)
            stats.present.update(entry.flags)
            if entry.time is None:
                stats.no_time += 1
            else:
                stats.zones[entry.zone] += 1
        return stats

    def _status(self, source, key, snapshot=None, reason=None, covers=None):
        state = 'changed' if reason else ('ready' if snapshot else 'empty')
        if reason == 'unavailable':
            state = 'empty'
        if not reason and (source, str(key)) in self._too_large:
            state = 'too_large'
        header = snapshot.header if snapshot else {}
        rows = len(snapshot.entries) if snapshot else 0
        held = 0
        if snapshot:
            with contextlib.suppress(OSError):
                held = self._path(source, key).stat().st_size
        read_at = header.get('read_at')
        line = {'empty': 'The cache is empty.', 'changed': _REASONS.get(reason, _REASONS['file']),
                'unavailable': 'The cache is unavailable. Run reads the source.',
                'too_large': 'The read is too large for the cache.',
                'ready': 'Cache: %s rows' % format(rows, ',')}[state]
        coverage = header.get('coverage', [])
        if state == 'ready':
            if coverage:
                spans = ['%s to %s' % (part['from'] or 'the beginning', part['to'] or 'the end') for part in coverage]
                line = 'Cache: %s · %s rows' % ('; '.join(spans), format(rows, ','))
            line += ' · read %s local time' % _local_time(read_at)
        hint = ('In the cache: Run answers at once.' if covers else
                'Not all in the cache: Run reads mysql.slow_log.' if source == 'table' else
                'Run reads the file and builds the cache.')
        if reason == 'unavailable':
            line = 'The cache is unavailable. Run reads the %s.' % ('file' if source == 'file' else 'server')
            hint = 'Run reads the %s.' % ('file' if source == 'file' else 'server')
        elif reason in ('version', 'invalid') and source == 'file':
            hint = 'Run reads the file and rebuilds the cache.'
        if reason == 'file' and source == 'file':
            hint = 'The file changed since it was cached: Run reads it again.'
        if reason == 'registered_file':
            hint = 'Choose the file again to read it.'
        return dict(state=state, coverage=coverage, rows=rows, bytes=held, read_at=read_at,
                    covers=covers, line=line, hint=hint)

    def file_status(self, path, identity=None):
        with self._lock('file-path', _hash(os.path.realpath(path))):
            try:
                signature = _signature(path, identity)
                key = file_key(path)
                marker = self._too_large.get(('file', key))
                if marker and marker['signature'] != signature:
                    self._too_large.pop(('file', key), None)
                snapshot, reason = self._load('file', key, touch=False)
                if snapshot and snapshot.header.get('signature') != signature:
                    reason = 'file'
                if snapshot is None and reason is None and self._file_matches(_hash(os.path.realpath(path))):
                    reason = 'file'
                if identity is not None and _signature(path, identity) != signature:
                    reason = 'file'
            except ValueError:
                if identity is None:
                    raise
                key, snapshot, reason = '', None, 'registered_file'
            except (OSError, secret_store.SecretStoreError):
                key, snapshot, reason = '', None, 'file'
            return self._status('file', key, snapshot, reason, bool(snapshot and not reason))

    def clear_file(self, path, identity=None, key=None, resolved=None):
        """Clear a registered key even after deletion, without following a swap."""
        if resolved is None:
            # A supplied registration must not resolve a replacement symlink.
            if identity is not None:
                parent, base = os.path.split(os.path.abspath(path))
                resolved = os.path.join(os.path.realpath(parent), base)
            else:
                resolved = os.path.realpath(path)
        if key is None and identity is not None:
            key = registered_key(resolved, identity)
        with self._lock('file-path', _hash(resolved)) as state_lock:
            state_lock.generation += 1
            try:
                self._check_paths()
                with _DIRECTORY_LOCK:
                    if key is not None:
                        self._remove('file', key)
                    else:
                        try:
                            self._remove('file', file_key(resolved))
                        except FileNotFoundError:
                            pass
                    self._remove_file_path(_hash(resolved))
            except (OSError, secret_store.SecretStoreError):
                return self._status('file', '', reason='unavailable', covers=False)
            return self._status('file', '', covers=False)

    def table_status(self, profile_id, range_from=None, range_to=None, quick=None):
        if not profile_id:
            result = self._status('table', '', covers=False)
            result.update(state='off', line='The cache needs a saved connection.',
                          hint='Save this connection to build and read from the cache.')
            return result
        low, high = slowlog.check_range(range_from, range_to)
        with self._lock('table', profile_id):
            snapshot, reason = self._load('table', profile_id, touch=False)
            covers = bool(not quick and snapshot and _covered(snapshot.header['coverage'], low, high))
            result = self._status('table', profile_id, snapshot, reason, covers)
            if quick:
                result['hint'] = 'Quick ranges move with the server clock: Run reads the server.'
            return result

    def clear_table(self, profile_id):
        """Remove one saved connection's cache, including on profile deletion."""
        if not profile_id:
            return self.table_status(None)
        with self._lock('table', profile_id) as state_lock:
            state_lock.generation += 1
            try:
                self._remove('table', profile_id)
            except (OSError, secret_store.SecretStoreError):
                return self._status('table', profile_id, reason='unavailable', covers=False)
            return self._status('table', profile_id, covers=False)


def clear_table(store, profile_id):
    """Profile-deletion hook; never opens a server connection."""
    return SlowLogCache(store).clear_table(profile_id)


workspace_store.register_profile_cleanup(clear_table)
