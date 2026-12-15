"""API side isolation, saved-password binding and redaction in comparisons."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from myflames import compare_api as API, param_compare as P, param_snapshot as PS, ui
from myflames.connector import ConnectorError
from myflames.workspace_store import WorkspaceStore
from test_param_compare import snapshot, item
from test_account_compare import account, side


class Isolated(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        patch=mock.patch.dict(os.environ,{'HOME':tmp.name,'USERPROFILE':tmp.name,'MYFLAMES_SECRET_BACKEND':'vault'})
        patch.start(); self.addCleanup(patch.stop)
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE',None)
        self.store=WorkspaceStore()
        self.temp=Path(tmp.name)


class ApiTest(Isolated):
    def test_local_snapshot_crud_and_ui_dispatch(self):
        workspace=mock.Mock(store=self.store)
        with mock.patch.object(API,'read_live',return_value=snapshot([item('x','1')])):
            saved=ui.api_response('/api/config/snapshots/save',{'connection':{},'label':'test'},workspace)
        self.assertEqual(saved['label'],'test')
        got=ui.api_response('/api/config/snapshots/get',{'id':saved['id']},workspace)
        self.assertEqual(got['snapshot']['items'][0]['value'],'1')
        self.assertEqual(len(ui.api_response('/api/config/snapshots/list',{},workspace)['items']),1)
        self.assertTrue(ui.api_response('/api/config/snapshots/delete',{'id':saved['id']},workspace)['deleted'])
        for path in API.PATHS:
            self.assertIn(path,ui._COMPARE_PATHS)
        with self.assertRaises(ValueError):
            API.response('/api/config/snapshots/get',{'id':'missing'},self.store)

    def test_saved_password_resolved_separately_per_side(self):
        seen=[]
        def fill(value):
            connection=dict(value['connection'])
            seen.append(connection['host'])
            connection['password']='secret-'+connection['host']
            return {'connection':connection}
        def capture(conn,server):
            return snapshot([item('x','1')],host=server['host'])
        with mock.patch.object(API,'MySQLConnection') as connect, mock.patch.object(P,'capture',side_effect=capture):
            report=API.response('/api/config/compare',{
              'source':{'live':{'connection':{'host':'source','user':'root'}}},
              'target':{'live':{'connection':{'host':'target','user':'root'}}}},self.store,fill)
        self.assertEqual(seen,['source','target'])
        self.assertEqual([c[1]['password'] for c in connect.call_args_list],['secret-source','secret-target'])
        self.assertEqual(report['source']['server']['host'],'source')
        self.assertEqual(report['target']['server']['host'],'target')
        self.assertNotIn('secret-source',json.dumps(report))
        self.assertNotIn('secret-target',json.dumps(report))

    def test_saved_profile_and_error_redaction_with_other_side_retained(self):
        # Actual profile storage and field validation, not a fabricated profile lookup.
        profile=self.store.save('profile',{'name':'prod','host':'source','port':3306,'user':'admin'})
        saved=self.store.parameter_snapshot_save(snapshot([item('x','1')]))
        with mock.patch.object(API,'MySQLConnection',side_effect=ConnectorError('denied password-needle')):
            report=API.response('/api/config/compare',{'source':{'profile':'prod'},'target':{'snapshot':saved['id']}},
               self.store,lambda value:{'connection':dict(value['connection'],password='password-needle')})
        self.assertEqual(report['items'][0]['status'],'not_compared')
        self.assertEqual(report['items'][0]['target']['value'],'1')
        self.assertIn('[redacted]',report['source']['error'])
        self.assertNotIn('password-needle',json.dumps(report))
        self.assertEqual(API.profile_connection(self.store,'prod')['profile_id'],profile['id'])

    def test_latest_scoped_to_other_side_endpoint_and_file_contents_only(self):
        a=self.store.parameter_snapshot_save(snapshot([item('x','1')]))
        self.store.parameter_snapshot_save(snapshot([item('x','99')],host='unrelated'))
        report=API.response('/api/config/compare',{'source':{'snapshot':'latest'},'target':{'file':json.dumps(snapshot([item('x','1')]))}},self.store)
        self.assertEqual(report['source']['id'],a['id'])
        self.assertTrue(report['identical'])
        with self.assertRaises(ValueError):
            API.side({'file':'/etc/passwd'},self.store,None)
        with self.assertRaises(ValueError):
            API.side({'snapshot':a['id']},self.store,None,'accounts')
        with self.assertRaises(ValueError):
            API.read_pair({'snapshot':'latest'},{'snapshot':'latest'},self.store,None)

    def test_accounts_compare_and_export_through_ui(self):
        report=side([account('app',grants=['GRANT SELECT ON *.* TO `app`@`%`'])])
        workspace=mock.Mock(store=self.store)
        with mock.patch.object(API,'read_live',return_value=report):
            result=ui.api_response('/api/accounts/compare',{'source':{'live':{'connection':{}}},'target':{'live':{'connection':{}}}},workspace)
            export=ui.api_response('/api/accounts/export',{'side':{'live':{'connection':{}}},'accounts':['app@%']},workspace)
        self.assertEqual(result['schema_version'],'account-compare-1.0')
        self.assertIn('CREATE USER IF NOT EXISTS',export['text'])
        self.assertEqual(export['filename'],'account-grants.sql')
        self.assertNotIn('password',export['side'])

    def test_bad_requests_refused_without_connection(self):
        for path,payload in [('/api/config/snapshots/save',{'label':3}),('/api/config/snapshots/get',{'id':3}),
                             ('/api/config/snapshots/list',{'limit':False}),('/api/accounts/export',{'side':{'file':'x'}})]:
            with self.subTest(path=path),mock.patch.object(API,'MySQLConnection') as connect,self.assertRaises(ValueError):
                API.response(path,payload,self.store)
            connect.assert_not_called()
        for value in ({'live':{},'profile':'prod'},None,{'unknown':'x'}):
            with self.assertRaises(ValueError):
                API.side(value,self.store,None)


class PortedSafetyTest(Isolated):
    """Safety properties the command line drove through compare_cli, now on the API path."""

    def test_oversized_file_text_is_refused_and_the_other_side_is_kept(self):
        saved = self.store.parameter_snapshot_save(snapshot([item('x', '1')]))
        with mock.patch.object(P, 'MAX_FILE_BYTES', 4096), mock.patch.object(PS, 'MAX_FILE_BYTES', 4096):
            report = API.response('/api/config/compare', {
                'source': {'file': 'é' * 3000}, 'target': {'snapshot': saved['id']}}, self.store)
        self.assertEqual(report['items'][0]['status'], 'not_compared')
        self.assertEqual(report['items'][0]['target']['value'], '1')
        self.assertIn('file of at most 8 MiB', report['source']['error'])

    def test_file_size_limit_is_measured_in_bytes_with_an_inclusive_boundary(self):
        saved = self.store.parameter_snapshot_save(snapshot([item('x', '1')]))
        with mock.patch.object(P, 'MAX_FILE_BYTES', 4096), mock.patch.object(PS, 'MAX_FILE_BYTES', 4096):
            # Exactly 4096 bytes of UTF-8: past the size gate, refused as JSON.
            report = API.response('/api/config/compare', {
                'source': {'file': 'é' * 2048}, 'target': {'snapshot': saved['id']}}, self.store)
        self.assertIn('Invalid parameter-snapshot-1.0 file.', report['source']['error'])

    def test_unreadable_sides_keep_their_errors_as_notes(self):
        report = API.response('/api/config/compare', {
            'source': {'file': 'not json'}, 'target': {'file': '{'}}, self.store)
        self.assertEqual(len(report['notes']), 2)
        self.assertFalse(report['identical'])

    def test_a_redacted_secret_is_never_compared_and_never_leaks(self):
        a = self.store.parameter_snapshot_save(snapshot([item('x', '1'), item('report_password', 'one')]))
        b = self.store.parameter_snapshot_save(snapshot([item('x', '1'), item('report_password', 'two')]))
        report = API.response('/api/config/compare', {
            'source': {'snapshot': a['id']}, 'target': {'snapshot': b['id']}}, self.store)
        rows = {r['name']: r for r in report['items']}
        self.assertEqual(rows['report_password']['status'], 'not_compared')
        self.assertEqual(rows['x']['status'], 'identical')
        self.assertNotIn('one', json.dumps(report))
        self.assertNotIn('two', json.dumps(report))

    def test_a_value_redacted_for_its_shape_is_not_compared(self):
        # Two different cipher lists look like credentials (a:b) and are
        # redacted, so they are not known to be equal.
        a = self.store.parameter_snapshot_save(snapshot([item('tls_ciphersuites', 'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384')]))
        b = self.store.parameter_snapshot_save(snapshot([item('tls_ciphersuites', 'TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256')]))
        report = API.response('/api/config/compare', {
            'source': {'snapshot': a['id']}, 'target': {'snapshot': b['id']}}, self.store)
        self.assertEqual(report['items'][0]['status'], 'not_compared')
        self.assertNotIn('TLS_AES_256_GCM_SHA384', json.dumps(report))
        self.assertNotIn('TLS_CHACHA20_POLY1305_SHA256', json.dumps(report))
