"""Report reproducibility and evidence/confidence boundary regressions."""
import copy
import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from api_security_toolkit.__main__ import load_json
from api_security_toolkit.assessment import InputError, assess
from api_security_toolkit.client_report import SOURCES, generate, rating

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'fixtures'


class ClientReportTests(unittest.TestCase):
    def test_committed_report_matches_generator_and_cli(self):
        expected = (ROOT / 'sample-report/security-assessment.md').read_bytes()
        self.assertEqual(generate(FIXTURES).encode(), expected)
        result = subprocess.run([sys.executable, '-m', 'api_security_toolkit.client_report'],
                                cwd=ROOT, capture_output=True, check=True)
        self.assertEqual(result.stdout, expected)

    def test_relocation_is_byte_identical(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / 'fixtures'
            shutil.copytree(FIXTURES, destination)
            self.assertEqual(generate(FIXTURES), generate(destination))

    def test_evidence_register_and_all_observations(self):
        text = generate(FIXTURES)
        for name in SOURCES:
            self.assertIn(hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest(), text)
        for case in load_json(FIXTURES / 'evidence.json')['cases']:
            for observation in case['observations']:
                self.assertIn('`' + observation['ref'] + '`', text)
        for asset in ('api.example.test', '192.0.2.10', '2001:db8::10'):
            self.assertIn(asset, text)

    def test_removed_control_downgrades_confidence_and_severity(self):
        evidence = copy.deepcopy(load_json(FIXTURES / 'evidence.json'))
        evidence['cases'][0]['observations'] = [evidence['cases'][0]['observations'][0]]
        cases = assess(evidence, load_json(FIXTURES / 'policy.json'))['cases']
        self.assertEqual(cases[0]['classification'], 'suspected')
        self.assertEqual(rating(cases[0]), 'Unrated — validation required')
        self.assertEqual(rating(cases[4]), 'Not applicable')
        self.assertEqual(rating(cases[5]), 'Unrated — insufficient evidence')

    def test_contradictory_evidence_aborts_report(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / 'fixtures'
            shutil.copytree(FIXTURES, destination)
            shutil.copyfile(destination / 'contradictory-evidence.json', destination / 'evidence.json')
            with self.assertRaises(InputError):
                generate(destination)

    def test_generation_does_not_connect_to_network(self):
        with patch('socket.socket', side_effect=AssertionError('network forbidden')):
            self.assertIn('## Assessment limitations', generate(FIXTURES))


class PublicationTests(unittest.TestCase):
    def test_success_is_complete_and_deterministic(self):
        from api_security_toolkit.client_report import main
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / 'report.md'
            destination.write_bytes(b'previous report')
            for _ in range(2):
                self.assertEqual(main(['--output', str(destination)]), 0)
                self.assertEqual(destination.read_bytes(), generate(FIXTURES).encode('utf-8'))
                self.assertEqual(list(Path(directory).iterdir()), [destination])

    def test_failures_preserve_existing_report_or_absence(self):
        import contextlib
        import io
        from api_security_toolkit.client_report import main
        module = 'api_security_toolkit.client_report.'
        real_temporary = tempfile.NamedTemporaryFile
        for stage in ('validation', 'creation', 'write', 'flush', 'sync', 'replace'):
            for existing in (False, True):
                with self.subTest(stage=stage, existing=existing), tempfile.TemporaryDirectory() as directory:
                    destination = Path(directory) / 'report.md'
                    if existing:
                        destination.write_bytes(b'previous report\x00\xff')
                    before = {p.name: p.read_bytes() for p in Path(directory).iterdir()}
                    def temporary_with_failure(*args, **kwargs):
                        stream = real_temporary(*args, **kwargs)
                        if stage == 'write':
                            original = stream.write
                            def partial_write(content):
                                original(content[:20])
                                raise OSError('injected partial write failure')
                            stream.write = partial_write
                        else:
                            stream.flush = lambda: (_ for _ in ()).throw(OSError('injected flush failure'))
                        return stream
                    targets = {
                        'validation': (module + 'generate', InputError('injected invalid evidence')),
                        'creation': (module + 'tempfile.NamedTemporaryFile', OSError('injected create failure')),
                        'write': (module + 'tempfile.NamedTemporaryFile', temporary_with_failure),
                        'flush': (module + 'tempfile.NamedTemporaryFile', temporary_with_failure),
                        'sync': (module + 'os.fsync', OSError('injected sync failure')),
                        'replace': (module + 'Path.replace', OSError('injected replace failure')),
                    }
                    target, effect = targets[stage]
                    stdout, stderr = io.StringIO(), io.StringIO()
                    with patch(target, side_effect=effect), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                        self.assertEqual(main(['--output', str(destination)]), 2)
                    self.assertEqual(stdout.getvalue(), '')
                    self.assertIn('error:', stderr.getvalue())
                    self.assertEqual({p.name: p.read_bytes() for p in Path(directory).iterdir()}, before)

    def test_missing_parent_does_not_create_output(self):
        from api_security_toolkit.client_report import main
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / 'missing/report.md'
            self.assertEqual(main(['--output', str(destination)]), 2)
            self.assertFalse(destination.parent.exists())

    def test_fixture_destination_is_rejected_before_generation(self):
        from api_security_toolkit.client_report import main
        with patch('api_security_toolkit.client_report.generate') as render:
            self.assertEqual(main(['--output', str(FIXTURES / 'evidence.json')]), 2)
            render.assert_not_called()

    def test_rendered_confidence_downgrades(self):
        import json
        for change, classification, severity in (
            ('missing_control', 'suspected', 'Unrated — validation required'),
            ('inconclusive_control', 'suspected', 'Unrated — validation required'),
            ('missing_policy', 'insufficient_evidence', 'Unrated — insufficient evidence'),
            ('inconclusive_subject', 'insufficient_evidence', 'Unrated — insufficient evidence'),
        ):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                fixtures = Path(directory) / 'fixtures'
                shutil.copytree(FIXTURES, fixtures)
                evidence = load_json(fixtures / 'evidence.json')
                policy = load_json(fixtures / 'policy.json')
                case = evidence['cases'][0]
                if change == 'missing_control':
                    case['observations'].pop()
                elif change == 'inconclusive_control':
                    case['observations'][1]['outcome'] = 'inconclusive'
                elif change == 'missing_policy':
                    policy['rules'] = [r for r in policy['rules'] if r['id'] != 'p-read-peer']
                else:
                    case['observations'][0]['outcome'] = 'inconclusive'
                (fixtures / 'evidence.json').write_text(json.dumps(evidence), encoding='utf-8')
                (fixtures / 'policy.json').write_text(json.dumps(policy), encoding='utf-8')
                text = generate(fixtures)
                self.assertIn(f'| `01-bola` | `{classification}` | {severity} |', text)
                self.assertNotIn('| `01-bola` | `confirmed` |', text)
                self.assertIn('**2 confirmed synthetic findings**', text)
                self.assertEqual(text, generate(fixtures))
