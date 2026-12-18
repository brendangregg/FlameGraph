"""DuckDB reports use recorded server counters and route-specific variables."""
import os
import unittest

from myflames import health, parameters, variables
from myflames import alisql_duckdb_sysvars

ROOT = os.path.join(os.path.dirname(__file__), 'fixtures', 'duckdb')
URLS = {
    'mariadb': 'https://github.com/MariaDB/server/blob/11.4/storage/duckdb/README.md',
    'alisql': 'https://github.com/alibaba/AliSQL/blob/AliSQL-8.0.44-3/wiki/duckdb/duckdb-en.md',
}


def fixture(server, name):
    with open(os.path.join(ROOT, server, name + '.tsv'), encoding='utf-8') as f:
        return dict(line.rstrip('\n').split('\t', 1) for line in list(f)[1:])


class DuckDBHealthParameters(unittest.TestCase):
    def test_alisql_generated_catalog_matches_lab_inventory_and_pins_source_flags(self):
        expected = {name for name in fixture('alisql-8.0.44-3', 'variables')
                    if name.startswith('duckdb_') or name == 'force_innodb_to_duckdb'}
        self.assertEqual(set(alisql_duckdb_sysvars.SYSVARS), expected)
        self.assertEqual(len(expected), 45)
        with open(os.path.join(os.path.dirname(variables.__file__), 'alisql_duckdb_sysvars.py'),
                  encoding='utf-8') as source:
            self.assertIn("duckdb_mode ro at sql/sys_vars_ext.cc:46", source.read())

    def test_health_fixtures(self):
        for server in ('mariadb-11.8.10', 'alisql-8.0.44-3'):
            status = fixture(server, 'status')
            before = dict(status)
            before['Duckdb_commit'] = str(int(status['Duckdb_commit']) - 4)
            settings = fixture(server, 'variables')
            report = health.compute_health({'status': before, 't': 1}, {'status': status, 't': 3}, settings)
            metrics = {m['key']: m for m in report['metrics']}
            self.assertIn({'key': 'duckdb', 'label': 'DuckDB'}, report['groups'])
            self.assertEqual(metrics['duckdb_commit']['rate'], 2)
            self.assertEqual(metrics['duckdb_commit']['status'], 'info')
            # 0 means DuckDB chooses (MariaDB plugin and AliSQL source): never "0 B" or "0 threads".
            for name in ('duckdb_memory_limit', 'duckdb_max_threads', 'duckdb_threads'):
                if name not in settings:
                    continue
                if name in ('duckdb_max_threads', 'duckdb_threads'):
                    self.assertEqual(metrics[name]['label'], 'Threads')
                if int(settings[name]) == 0:
                    self.assertIsNone(metrics[name]['value'])
                    self.assertEqual(metrics[name]['detail'], '0 (automatic)')
                    self.assertIn('DuckDB chooses', metrics[name]['explain'])
                else:
                    self.assertEqual(metrics[name]['value'], int(settings[name]))
            if server == 'alisql-8.0.44-3':
                self.assertEqual(metrics['duckdb_threads']['value'], 2)
                self.assertEqual(metrics['duckdb_threads']['label'], 'Threads')
            self.assertEqual('duckdb_version' in metrics, 'Duckdb_version' in status)
            self.assertIn('duckdb_rows_insert_in_batch', metrics)
        # Engine-specific thread variables with identity: duckdb_threads on AliSQL (0 = auto),
        # duckdb_max_threads on MariaDB.
        self.assertIn('duckdb_threads', health.VARIABLES)
        ali_status = fixture('alisql-8.0.44-3', 'status')
        ali_vars = dict(fixture('alisql-8.0.44-3', 'variables'),
                        version='8.0.44-3-alisql-dev', version_comment='Source distribution',
                        duckdb_threads='0', duckdb_max_threads='9')
        ali_report = health.compute_health({'status': ali_status, 't': 1}, {'status': ali_status, 't': 3}, ali_vars)
        ali_metrics = {m['key']: m for m in ali_report['metrics']}
        self.assertEqual(ali_metrics['duckdb_threads']['label'], 'Threads')
        self.assertIsNone(ali_metrics['duckdb_threads']['value'])
        self.assertEqual(ali_metrics['duckdb_threads']['detail'], '0 (automatic)')
        self.assertNotIn('duckdb_max_threads', ali_metrics)

        mdb_status = fixture('mariadb-11.8.10', 'status')
        mdb_vars = dict(fixture('mariadb-11.8.10', 'variables'),
                        version='11.8.10-MariaDB', duckdb_threads='4')
        mdb_report = health.compute_health({'status': mdb_status, 't': 1}, {'status': mdb_status, 't': 3}, mdb_vars)
        mdb_metrics = {m['key']: m for m in mdb_report['metrics']}
        self.assertEqual(mdb_metrics['duckdb_max_threads']['label'], 'Threads')
        self.assertIsNone(mdb_metrics['duckdb_max_threads']['value'])
        self.assertEqual(mdb_metrics['duckdb_max_threads']['detail'], '0 (automatic)')
        self.assertNotIn('duckdb_threads', mdb_metrics)

        plain = health.compute_health({'status': {}, 't': 1}, {'status': {}, 't': 3}, {})
        self.assertNotIn('duckdb', [g['key'] for g in plain['groups']])
        self.assertFalse(any(m['group'] == 'duckdb' for m in plain['metrics']))

    def test_alisql_duckdb_mode_gates_duckdb_group(self):
        self.assertEqual(health.VARIABLES[-4:],
                         ('duckdb_memory_limit', 'duckdb_max_threads', 'duckdb_threads', 'duckdb_mode'))
        ali_status = fixture('alisql-8.0.44-3', 'status')
        base_vars = dict(fixture('alisql-8.0.44-3', 'variables'),
                         version='8.0.44-3-alisql-dev', version_comment='Source distribution')

        # AliSQL with duckdb_mode=ON builds the DuckDB group.
        on_vars = dict(base_vars, duckdb_mode='ON')
        on_report = health.compute_health({'status': ali_status, 't': 1}, {'status': ali_status, 't': 3}, on_vars)
        self.assertEqual(on_report['flavor'], 'alisql')
        self.assertIn({'key': 'duckdb', 'label': 'DuckDB'}, on_report['groups'])
        self.assertTrue(any(m['group'] == 'duckdb' for m in on_report['metrics']))

        # AliSQL with duckdb_mode=NONE (or absent) omits the DuckDB group even when
        # the plugin's Duckdb_* status variables are registered.
        for label, extra in (('NONE', {'duckdb_mode': 'NONE'}), ('absent', None)):
            with self.subTest(duckdb_mode=label):
                off_vars = dict(base_vars)
                if extra is None:
                    off_vars.pop('duckdb_mode', None)
                else:
                    off_vars.update(extra)
                off_report = health.compute_health({'status': ali_status, 't': 1},
                                                   {'status': ali_status, 't': 3}, off_vars)
                self.assertEqual(off_report['flavor'], 'alisql')
                self.assertNotIn('duckdb', [g['key'] for g in off_report['groups']])
                self.assertFalse(any(m['group'] == 'duckdb' for m in off_report['metrics']))

        # MariaDB has no duckdb_mode and keeps its status-counter rule unchanged.
        mdb_status = fixture('mariadb-11.8.10', 'status')
        mdb_vars = dict(fixture('mariadb-11.8.10', 'variables'), version='11.8.10-MariaDB')
        self.assertNotIn('duckdb_mode', mdb_vars)
        mdb_report = health.compute_health({'status': mdb_status, 't': 1}, {'status': mdb_status, 't': 3}, mdb_vars)
        self.assertEqual(mdb_report['flavor'], 'mariadb')
        self.assertIn({'key': 'duckdb', 'label': 'DuckDB'}, mdb_report['groups'])
        self.assertTrue(any(m['group'] == 'duckdb' for m in mdb_report['metrics']))

    def test_format_value_bytes_and_null_detail(self):
        # AliSQL duckdb_memory_limit (1073741824) formats as binary size 1.0 GiB.
        ali_status = fixture('alisql-8.0.44-3', 'status')
        ali_vars = dict(fixture('alisql-8.0.44-3', 'variables'),
                        version='8.0.44-3-alisql-dev', version_comment='Source distribution')
        ali_report = health.compute_health({'status': ali_status, 't': 1}, {'status': ali_status, 't': 3}, ali_vars)
        ali_metrics = {m['key']: m for m in ali_report['metrics']}
        self.assertEqual(health.format_value(ali_metrics['duckdb_memory_limit']), '1.0 GiB')
        ali_text = health.format_text(ali_report)
        mem_line = next(line for line in ali_text.splitlines() if 'Memory limit' in line)
        self.assertIn('1.0 GiB', mem_line)

        self.assertEqual(health.format_value({'value': 536870912, 'unit': 'bytes', 'status': 'info', 'detail': ''}),
                         '512.0 MiB')
        self.assertEqual(health.format_value({'value': 1536, 'unit': 'bytes', 'status': 'info', 'detail': ''}),
                         '1.5 KiB')
        self.assertEqual(health.format_value({'value': 512, 'unit': 'bytes', 'status': 'info', 'detail': ''}),
                         '512 B')

        # MariaDB default 0 (automatic) values show detail text, not an em dash, and
        # format_text does not repeat the detail twice on the line.
        mdb_status = fixture('mariadb-11.8.10', 'status')
        mdb_vars = dict(fixture('mariadb-11.8.10', 'variables'), version='11.8.10-MariaDB')
        mdb_report = health.compute_health({'status': mdb_status, 't': 1}, {'status': mdb_status, 't': 3}, mdb_vars)
        mdb_metrics = {m['key']: m for m in mdb_report['metrics']}
        self.assertEqual(health.format_value(mdb_metrics['duckdb_memory_limit']), '0 (automatic)')
        self.assertEqual(health.format_value(mdb_metrics['duckdb_max_threads']), '0 (automatic)')
        self.assertEqual(health.format_value(mdb_metrics['duckdb_version']), mdb_status['Duckdb_version'])
        mdb_text = health.format_text(mdb_report)
        duckdb_section = mdb_text.split('\nDUCKDB\n', 1)[1]
        for label in ('Memory limit', 'Threads'):
            line = next(l for l in duckdb_section.splitlines() if label in l)
            self.assertEqual(line.count('0 (automatic)'), 1, line)

        # Missing/empty detail stays an em dash; unknown status keeps an em dash.
        self.assertEqual(health.format_value({'value': None, 'unit': 'ms', 'status': 'ok', 'detail': ''}), '—')
        self.assertEqual(health.format_value({'value': None, 'unit': 'connections', 'status': 'unknown',
                                              'detail': 'of max_connections 151'}), '—')

        # Health.tsx formats "bytes" as binary sizes and renders detail text on null values.
        ui_path = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                               'apps', 'workspace', 'src', 'Health.tsx')
        with open(ui_path, encoding='utf-8') as f:
            health_tsx = f.read()
        self.assertIn('if (unit === "bytes" || unit === "B") return bytes(value);', health_tsx)
        self.assertIn('metric.status !== "unknown" && metric.detail ? metric.detail : "—"', health_tsx)

    def test_inventory_routes_and_links(self):
        for engine, flavor, expected in [('mariadb', 'mariadb', URLS['mariadb']),
                                         ('mysql', 'alisql', URLS['alisql']),
                                         ('mysql', 'mysql', None)]:
            report = parameters.compute_parameters(engine, (8, 0, 44), rows=[['duckdb_memory_limit', '1']],
                                                   flavor=flavor, info_rows=[], persisted_rows=[])
            item = report['items'][0]
            self.assertEqual(item['vendor'], 'duckdb' if expected else None)
            self.assertEqual(item['documentation']['url'] if item['documentation'] else None, expected)
        # force_innodb_to_duckdb is DuckDB-attributed only on AliSQL.
        ali_vars = fixture('alisql-8.0.44-3', 'variables')
        self.assertEqual(ali_vars['force_innodb_to_duckdb'], 'ON')
        ali_rows = sorted(ali_vars.items()) + [('version', '8.0.44-3-alisql-dev'),
                                               ('version_comment', 'Source distribution')]
        ali_report = parameters.compute_parameters('mysql', (8, 0, 44), rows=ali_rows,
                                                   info_rows=[], persisted_rows=[])
        by_name = {i['name']: i for i in ali_report['items']}
        self.assertEqual(by_name['force_innodb_to_duckdb']['vendor'], 'duckdb')
        self.assertEqual(by_name['force_innodb_to_duckdb']['documentation']['url'], URLS['alisql'])
        self.assertEqual(by_name['duckdb_threads']['vendor'], 'duckdb')
        for engine, flavor in (('mariadb', 'mariadb'), ('mysql', 'mysql'),
                               ('mysql', 'percona'), ('mysql', 'villagesql')):
            report = parameters.compute_parameters(engine, (8, 0, 44), rows=[['force_innodb_to_duckdb', 'ON']],
                                                   catalog_rows=[['force_innodb_to_duckdb', 'ON', 'COMPILE-TIME',
                                                                  'ON', 'GLOBAL', 'BOOLEAN', None, None, None, None,
                                                                  'NO', None, '', '']],
                                                   flavor=flavor, info_rows=[], persisted_rows=[])
            item = report['items'][0]
            self.assertIsNone(item['vendor'], (engine, flavor))
            self.assertIsNone(item['documentation'], (engine, flavor))

    def test_single_variable_route(self):
        for engine, flavor, expected in [('mariadb', 'mariadb', URLS['mariadb']),
                                         ('mysql', 'alisql', URLS['alisql']),
                                         ('mysql', 'mysql', None)]:
            info = {'name': 'duckdb_memory_limit', 'engine': engine, 'flavor': flavor,
                    'version_tuple': (8, 0, 44), 'server_version': '8.0.44',
                    'in_global': True, 'in_session': False, 'global_value': '1', 'session_value': None}
            item = variables.describe(info)
            self.assertEqual(item['vendor'], 'duckdb' if expected else None)
            if expected:
                self.assertEqual(item['documentation']['url'], expected)
        for engine, flavor, expected in [('mysql', 'alisql', URLS['alisql']),
                                         ('mariadb', 'mariadb', None),
                                         ('mysql', 'mysql', None),
                                         ('mysql', 'percona', None),
                                         ('mysql', 'villagesql', None)]:
            info = {'name': 'force_innodb_to_duckdb', 'engine': engine, 'flavor': flavor,
                    'version_tuple': (8, 0, 44), 'server_version': '8.0.44',
                    'in_global': True, 'in_session': False, 'global_value': 'ON', 'session_value': None}
            item = variables.describe(info)
            self.assertEqual(item['vendor'], 'duckdb' if expected else None, (engine, flavor))
            self.assertEqual(item['documentation']['url'] if 'documentation' in item and item['documentation'] else None,
                             expected, (engine, flavor))


if __name__ == '__main__':
    unittest.main()
