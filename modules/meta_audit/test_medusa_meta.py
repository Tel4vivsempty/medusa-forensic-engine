import copy
import json
import unittest
from pathlib import Path
from medusa_meta import classify

class AuditTests(unittest.TestCase):
    def setUp(self):
        self.case = json.loads(Path(__file__).with_name('case_redacted.json').read_text())

    def test_reported_disabled(self):
        r = classify(self.case)
        self.assertEqual(r['reported_account_state'], 'DISABLED')
        self.assertEqual(r['days_since_last_visible_login'], 8)
        self.assertIsNone(r['provider_error_code'])
        self.assertEqual(r['attribution'], 'NOT_ESTABLISHED')

    def test_missing_notice(self):
        c = copy.deepcopy(self.case)
        c['observations']['disabled_notice_visible'] = False
        self.assertEqual(classify(c)['reported_account_state'], 'UNKNOWN')

    def test_invalid_date(self):
        self.case['observations']['last_visible_login_date'] = '2027-01-01'
        with self.assertRaises(ValueError):
            classify(self.case)

    def test_invalid_flag(self):
        self.case['observations']['profile_recognized'] = 'true'
        with self.assertRaises(ValueError):
            classify(self.case)

    def test_no_passthrough(self):
        self.case['private_value'] = 'DO_NOT_PUBLISH'
        self.assertNotIn('DO_NOT_PUBLISH', json.dumps(classify(self.case)))
