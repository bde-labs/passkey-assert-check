import copy
import hashlib
import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch
from pathlib import Path

from passkey_assert_check import SchemaError, replay, validate
from passkey_assert_check.__main__ import main

ROOT = Path(__file__).resolve().parent.parent
VALID = json.loads((ROOT / 'samples/valid.json').read_text())


def base():
    data = copy.deepcopy(VALID)
    data['credentials'] = [dict(id='cred', sign_count=0, backup_eligible=False, backup_state=False, uv_initialized=False)]
    event = copy.deepcopy(data['events'][1])
    event.update(credential='cred', uv_init_authorized=False)
    event['authenticator_data_hex'] = hashlib.sha256(b'example.com').hexdigest() + '05' + '00000000'
    event['stated'] = dict(accepted=True, clone_signal=False, record=dict(sign_count=0, backup_state=False, uv_initialized=False))
    data['events'] = [event]
    return data


def flags(data, value, count=0, suffix=''):
    event = data['events'][0]
    event['authenticator_data_hex'] = hashlib.sha256(b'example.com').hexdigest() + f'{value:02x}{count:08x}' + suffix
    event['stated']['record']['sign_count'] = count
    event['stated']['record']['backup_state'] = bool(value & 16)


def run(data):
    return replay(validate(data), 'test.json')


def cli(*args):
    return subprocess.run([sys.executable, '-B', '-m', 'passkey_assert_check', *args], cwd=ROOT, capture_output=True, text=True)


class ReplayTests(unittest.TestCase):
    def test_hash_example_com_matches_sha256(self):
        self.assertEqual(hashlib.sha256(b'example.com').hexdigest(), 'a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947')
        self.assertEqual(run(base()), [])

    def test_hash_mismatch_login_example_com_accepted_error(self):
        d = base(); d['events'][0]['authenticator_data_hex'] = hashlib.sha256(b'login.example.com').hexdigest() + '0500000000'
        self.assertEqual([f['check_id'] for f in run(d)], ['authdata'])

    def test_hash_mismatch_rejected_passes(self):
        d = base(); e = d['events'][0]; e['authenticator_data_hex'] = hashlib.sha256(b'login.example.com').hexdigest() + '0500000000'; e['stated']['accepted'] = False
        self.assertEqual(run(d), [])

    def test_authdata_37_bytes_0x05_passes(self):
        self.assertEqual(run(base()), [])

    def test_authdata_38_bytes_0x05_accepted_error(self):
        d = base(); flags(d, 5, suffix='00'); self.assertEqual(run(d)[0]['check_id'], 'authdata')

    def test_authdata_38_bytes_0x05_rejected_passes(self):
        d = base(); flags(d, 5, suffix='00'); d['events'][0]['stated']['accepted'] = False; self.assertEqual(run(d), [])

    def test_authdata_too_short_accepted_and_rejected(self):
        d = base(); e = d['events'][0]; e['authenticator_data_hex'] = '00' * 36; e['stated']['record']['sign_count'] = 9
        self.assertEqual([f['check_id'] for f in run(d)], ['authdata', 'counter-and-record'])
        second = copy.deepcopy(base()['events'][0]); d['events'].append(second)
        self.assertEqual([(f['event_index'], f['check_id']) for f in run(d)], [(0, 'authdata'), (0, 'counter-and-record')])
        d['events'].pop()
        e['stated']['accepted'] = False; e['stated']['clone_signal'] = True
        self.assertEqual(len(run(d)), 2)
        e['stated']['clone_signal'] = False; e['stated']['record']['sign_count'] = 0
        self.assertEqual(run(d), [])
        second = copy.deepcopy(base()['events'][0]); d['events'].append(second)
        self.assertEqual(run(d), [])

    def test_authdata_at_ed_flags_info_not_parsed(self):
        for value, suffix, names in ((0x45, '', 'AT'), (0x85, '000000', 'ED'), (0xc5, '', 'AT,ED')):
            d = base(); flags(d, value, suffix=suffix); found = run(d)
            self.assertEqual(len(found), 1); self.assertEqual(found[0]['severity'], 'info'); self.assertIn('not parsed', found[0]['message']); self.assertIn(names, found[0]['stated'])
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch('builtins.open', return_value=io.StringIO(json.dumps(d))), redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(main(['input.json']), 0)
            self.assertEqual(stderr.getvalue(), '')
            self.assertIn(names, stdout.getvalue())

    def test_authdata_rfu_bits_warning(self):
        for value, names in ((7, 'RFU1'), (0x25, 'RFU2'), (0x27, 'RFU1,RFU2')):
            d = base(); flags(d, value); found = run(d); self.assertEqual([(f['severity'], f['stated']) for f in found], [('warning', names)])
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch('builtins.open', return_value=io.StringIO(json.dumps(d))), redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(main(['input.json']), 0)
            self.assertEqual(stderr.getvalue(), '')
            self.assertIn(names, stdout.getvalue())

    def test_client_data_type_create_accepted_error(self):
        d = base(); d['events'][0]['client_data']['type'] = 'webauthn.create'; self.assertEqual(run(d)[0]['check_id'], 'client-data')

    def test_client_data_wrong_challenge_accepted_error(self):
        d = base(); d['events'][0]['client_data']['challenge'] = 'wrong'; self.assertEqual(run(d)[0]['check_id'], 'client-data')

    def test_client_data_wrong_origin_accepted_error(self):
        d = base(); d['events'][0]['client_data']['origin'] = 'https://example.com:8443'; self.assertEqual(run(d)[0]['check_id'], 'client-data')

    def test_client_data_cross_origin_and_top_origin_rules(self):
        d = base(); c = d['events'][0]['client_data']; c['crossOrigin'] = True; self.assertEqual(len(run(d)), 1)
        d['rp']['allow_cross_origin'] = True; d['rp']['top_origins'] = ['https://embed.example.com']; self.assertEqual(len(run(d)), 1)
        c['topOrigin'] = 'https://embed.example.com'; self.assertEqual(run(d), [])
        c['topOrigin'] = 'https://login.example.com'; self.assertEqual(len(run(d)), 1)
        c['topOrigin'] = 'https://embed.example.com'; c['crossOrigin'] = False; self.assertEqual(len(run(d)), 1)
        del c['crossOrigin']; self.assertEqual(len(run(d)), 1)

    def test_flags_0x02_no_up_accepted_error(self):
        d = base(); flags(d, 2); self.assertEqual([f['severity'] for f in run(d)], ['warning', 'error', 'error'])
        d['rp']['uv_required'] = False; self.assertEqual(len(run(d)), 2)

    def test_flags_0x01_uv_required_vs_not_required(self):
        d = base(); flags(d, 1); self.assertEqual(len(run(d)), 1); d['rp']['uv_required'] = False; self.assertEqual(run(d), [])

    def test_flags_0x11_bs_without_be_accepted_error(self):
        d = base(); flags(d, 0x11); d['rp']['uv_required'] = False
        self.assertEqual([f['check_id'] for f in run(d)], ['flags-policy', 'counter-and-record'])
        d['events'][0]['stated']['record']['backup_state'] = False
        self.assertEqual([f['check_id'] for f in run(d)], ['flags-policy'])

    def test_flags_stored_be_mismatch_uses_backup_state(self):
        d = base(); d['credentials'][0]['backup_eligible'] = True; self.assertEqual(len(run(d)), 1); d['rp']['uses_backup_state'] = False; self.assertEqual(run(d), [])

    def test_flags_0x1d_for_be_credential_passes(self):
        d = base(); d['credentials'][0]['backup_eligible'] = True; flags(d, 0x1d); self.assertEqual(run(d), [])

    def test_flags_passing_event_stated_rejected_info(self):
        d = base(); d['events'][0]['stated']['accepted'] = False; self.assertEqual([f['severity'] for f in run(d)], ['info'])
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch('builtins.open', return_value=io.StringIO(json.dumps(d))), redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(main(['input.json']), 0)
        self.assertEqual(stderr.getvalue(), '')
        self.assertIn('passing event stated rejected', stdout.getvalue())

    def test_counter_7_to_8_valid_and_record_updated(self):
        d = base(); d['credentials'][0]['sign_count'] = 7; flags(d, 5, 8); self.assertEqual(run(d), [])

    def test_counter_7_to_7_reject_vs_flag_policy(self):
        d = base(); d['credentials'][0]['sign_count'] = 7; flags(d, 5, 7); s = d['events'][0]['stated']; s['clone_signal'] = True
        self.assertEqual(len(run(d)), 1); s['accepted'] = False; self.assertEqual(run(d), [])
        d['rp']['counter_policy'] = 'flag'; s['accepted'] = True; self.assertEqual(run(d), []); s['accepted'] = False; self.assertEqual(run(d), [])
        s['clone_signal'] = False; self.assertEqual(len(run(d)), 1)

    def test_counter_0_to_0_no_signal_and_5_to_0_signal(self):
        d = base(); self.assertEqual(run(d), []); d['credentials'][0]['sign_count'] = 5; self.assertEqual(run(d)[0]['check_id'], 'counter-and-record')

    def test_record_backup_state_and_uv_initialized_transitions(self):
        d = base(); d['credentials'][0]['backup_eligible'] = True; flags(d, 0x0d)
        e = copy.deepcopy(d['events'][0]); e['authenticator_data_hex'] = e['authenticator_data_hex'][:64] + '1d' + e['authenticator_data_hex'][66:]; e['stated']['record']['backup_state'] = True; d['events'].append(e)
        self.assertEqual(run(d), []); e['stated']['record']['uv_initialized'] = True; self.assertEqual(len(run(d)), 1)
        e['uv_init_authorized'] = True; self.assertEqual(run(d), [])
        third = copy.deepcopy(e); third['authenticator_data_hex'] = third['authenticator_data_hex'][:64] + '19' + third['authenticator_data_hex'][66:]; d['rp']['uv_required'] = False; d['events'].append(third); self.assertEqual(run(d), [])
        third['stated']['accepted'] = False; third['stated']['record'] = dict(sign_count=1, backup_state=False, uv_initialized=False)
        self.assertEqual([f['message'].split(' mismatch')[0] for f in run(d)[-3:]], ['record sign_count', 'record backup_state', 'record uv_initialized'])

    def test_early_aborted_pre_counter_failure_and_multi_error_reporting(self):
        d = base(); d['credentials'][0]['sign_count'] = 5; e = d['events'][0]; e['client_data']['challenge'] = 'wrong'; e['stated']['accepted'] = False; e['stated']['record']['sign_count'] = 5; self.assertEqual(run(d), [])
        e['stated']['accepted'] = True; e['authenticator_data_hex'] = '00'*32 + '0200000000'; e['stated']['clone_signal'] = False; e['stated']['record']['sign_count'] = 0
        self.assertEqual([f['check_id'] for f in run(d)], ['authdata', 'authdata', 'client-data', 'flags-policy', 'flags-policy', 'counter-and-record', 'counter-and-record', 'counter-and-record'])
        # Failed assertion accepted with mutated state must not advance tracked replay state.
        follow = copy.deepcopy(base()['events'][0])
        follow['authenticator_data_hex'] = hashlib.sha256(b'example.com').hexdigest() + '0500000006'
        follow['stated']['record']['sign_count'] = 6
        d['events'].append(follow)
        self.assertEqual([f['event_index'] for f in run(d)], [0, 0, 0, 0, 0, 0, 0, 0])
        # Accepted clone under counter_policy=reject also must not advance replay state.
        d2 = base(); d2['credentials'][0]['sign_count'] = 7; flags(d2, 5, 5); d2['events'][0]['stated']['clone_signal'] = True
        follow2 = copy.deepcopy(base()['events'][0])
        follow2['authenticator_data_hex'] = hashlib.sha256(b'example.com').hexdigest() + '0500000006'
        follow2['stated']['clone_signal'] = True
        follow2['stated']['accepted'] = False
        follow2['stated']['record']['sign_count'] = 7
        d2['events'].append(follow2)
        self.assertEqual([(f['event_index'], f['check_id']) for f in run(d2)], [(0, 'counter-and-record'), (0, 'counter-and-record')])

    def test_schema_missing_unknown_keys_and_types_exit_2(self):
        for path in ((), ('rp',), ('credentials', 0), ('events', 0), ('events', 0, 'client_data'), ('events', 0, 'stated'), ('events', 0, 'stated', 'record')):
            original = base(); obj = original
            for part in path: obj = obj[part]
            for key in list(obj):
                d = copy.deepcopy(original); target = d
                for part in path: target = target[part]
                del target[key]
                with self.subTest(path=path, key=key), self.assertRaises(SchemaError): validate(d)
            d = copy.deepcopy(original); target = d
            for part in path: target = target[part]
            target['extra'] = 1
            with self.assertRaises(SchemaError): validate(d)
        mutations = [lambda d: d['events'][0]['client_data'].update(crossOrigin=None), lambda d: d['events'][0]['client_data'].update(topOrigin=None), lambda d: d['credentials'][0].update(sign_count=True), lambda d: d['rp'].update(uv_required=1), lambda d: d['rp'].update(counter_policy='other'), lambda d: d['rp'].update(id='  '), lambda d: d['credentials'][0].update(id=' '), lambda d: d['credentials'].append(copy.deepcopy(d['credentials'][0])), lambda d: d['events'][0].update(credential='missing'), lambda d: d['credentials'][0].update(sign_count=-1), lambda d: d['credentials'][0].update(sign_count=4294967296), lambda d: d['events'][0]['stated']['record'].update(sign_count=True)]
        for mutate in mutations:
            d = base(); mutate(d)
            with self.assertRaises(SchemaError): validate(d)
        d = base(); d['rp']['id'] = '\ud800'; d['events'] = []
        self.assertEqual(run(d), [])
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch('builtins.open', return_value=io.StringIO(json.dumps(d))), redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(main(['input.json']), 0)
        self.assertEqual((stdout.getvalue(), stderr.getvalue()), ('', ''))
        d = base(); d['rp']['id'] = '\ud800'
        with self.assertRaises(SchemaError): run(d)
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch('builtins.open', return_value=io.StringIO(json.dumps(d))), redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(main(['input.json']), 2)
        self.assertEqual(stdout.getvalue(), '')
        self.assertIn('UTF-8', stderr.getvalue())
        d = base(); d['events'][0]['client_data']['origin'] = '\ud800'
        self.assertEqual(run(d)[0]['stated'], '\ud800')
        d = base(); d['rp']['origins'] = []; d['rp']['top_origins'] = []; d['events'] = []; d['credentials'][0]['backup_state'] = True
        validate(d)

    def test_schema_hex_and_b64url_allowlist_exit_2(self):
        for value in ('', 'abc', '00 00', '00\n', '0x00', 'gg'):
            d = base(); d['events'][0]['authenticator_data_hex'] = value
            with self.assertRaises(SchemaError): validate(d)
        for value in ('', 'abc=', 'a+b', 'a/b', 'a b', 'abc\n'):
            d = base(); d['events'][0]['expected_challenge_b64url'] = value
            with self.assertRaises(SchemaError): validate(d)

    def test_text_output_escapes_line_breaks_in_file_names(self):
        d = base(); d['events'][0]['client_data']['type'] = 'webauthn.create'
        name = 'evil\nfake.json:0 forged error: x\r\u2028\x85.json'
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch('builtins.open', return_value=io.StringIO(json.dumps(d))), redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(main([name]), 1)
        self.assertEqual(stderr.getvalue(), '')
        lines = stdout.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith(r'evil\nfake.json:0 forged error: x\r\u2028\x85.json:0 '))
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch('builtins.open', return_value=io.StringIO(json.dumps(d))), redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(main(['--json', name]), 1)
        self.assertEqual(json.loads(stdout.getvalue())['findings'][0]['file'], name)

    def test_stderr_escapes_line_breaks_in_paths_and_options(self):
        name = 'missing\nforged: line\u2029.json'
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(main([name]), 2)
            self.assertEqual(main(['--bad\nforged']), 2)
        self.assertEqual(stdout.getvalue(), '')
        lines = stderr.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith(r'missing\nforged: line\u2029.json: '))
        self.assertEqual(lines[1], r'unknown option: --bad\nforged')

    def test_cli_options_exit_codes_json_and_multifile_isolation(self):
        d = base(); d['events'][0]['client_data']['type'] = 'bad\nvalue\r\u2028end'
        for args in (['input.json'], ['--json', 'input.json']):
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch('builtins.open', return_value=io.StringIO(json.dumps(d))), redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(main(args), 1)
            self.assertEqual(stderr.getvalue(), '')
            if '--json' in args:
                self.assertEqual(json.loads(stdout.getvalue())['findings'][0]['stated'], 'bad\nvalue\r\u2028end')
            else:
                self.assertEqual(len(stdout.getvalue().splitlines()), 1)
                self.assertIn(r'bad\nvalue\r\u2028end', stdout.getvalue())
        for json_output in (False, True):
            d = base(); d['events'][0]['client_data']['type'] = '\ud800'
            stdout, stderr = io.StringIO(), io.StringIO()
            args = ['--json', 'input.json'] if json_output else ['input.json']
            with patch('builtins.open', return_value=io.StringIO(json.dumps(d))), redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(main(args), 1)
            self.assertEqual(stderr.getvalue(), '')
            if json_output:
                self.assertEqual(json.loads(stdout.getvalue())['findings'][0]['stated'], '\ud800')
            else:
                self.assertIn(r'\ud800', stdout.getvalue())
        result = cli('samples/valid.json'); self.assertEqual((result.returncode, result.stdout), (0, ''))
        result = cli('samples/valid.json', '--json', '--json'); self.assertEqual(result.returncode, 0); self.assertEqual(json.loads(result.stdout)['summary']['events'], 3)
        result = cli('samples/fail.json'); self.assertEqual(result.returncode, 1); self.assertEqual(len(result.stdout.splitlines()), 15)
        result = cli('--json', 'samples/fail.json'); self.assertEqual(json.loads(result.stdout)['summary'], dict(files=1, events=12, errors=14, warnings=1, infos=0))
        for name in ('invalid_json', 'odd_hex', 'unknown_credential'):
            result = cli('tests/fixtures/' + name + '.json'); self.assertEqual((result.returncode, result.stdout), (2, ''))
        for args in ((), ('--bad',), ('--bad', '-h'), ('missing.json',), ('samples/valid.json', 'tests/fixtures/invalid_json.json'), ('--', '--json')):
            result = cli(*args); self.assertEqual((result.returncode, result.stdout), (2, ''))
        for option in ('-h', '--help'):
            self.assertEqual(cli(option).returncode, 0)
        self.assertEqual(cli('--', 'samples/valid.json').returncode, 0)
        result = cli('--json', 'samples/valid.json', 'samples/valid.json'); self.assertEqual(result.returncode, 0); self.assertEqual(json.loads(result.stdout)['summary']['events'], 6)
