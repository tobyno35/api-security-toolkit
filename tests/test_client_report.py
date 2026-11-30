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
