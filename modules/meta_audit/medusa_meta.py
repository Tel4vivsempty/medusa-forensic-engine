#!/usr/bin/env python3
"""Offline classification of a redacted account-state observation record."""
import argparse
import json
from datetime import date
from pathlib import Path

FLAGS = (
    'profile_recognized', 'disabled_notice_visible', 'recovery_options_visible',
    'historical_sessions_visible', 'unspecified_logout_ip_visible',
    'facebook_absent_from_email_account_list',
)

def classify(case):
    o = case['observations']
    for key in FLAGS:
        if type(o.get(key)) is not bool:
            raise ValueError(f'Expected boolean: {key}')
    if type(case['evidence_count']) is not int or case['evidence_count'] < 1:
        raise ValueError('Invalid evidence count')
    observed = date.fromisoformat(case['observed_on'])
    last = date.fromisoformat(o['last_visible_login_date'])
    if last > observed:
        raise ValueError('Login date follows observation date')
    disabled = o['disabled_notice_visible']
    return {
        'engine': 'MEDUSA-META-AUDIT',
        'schema_version': 1,
        'internal_code': 'META-ACCOUNT-DISABLED-001' if disabled else 'META-STATE-UNKNOWN',
        'provider_error_code': None,
        'reported_account_state': 'DISABLED' if disabled else 'UNKNOWN',
        'profile_recognized_in_capture': o['profile_recognized'],
        'evidence_count_declared': case['evidence_count'],
        'days_since_last_visible_login': (observed - last).days,
        'attribution': 'NOT_ESTABLISHED',
        'disablement_reason': 'UNKNOWN',
        'permanent_deletion': 'NOT_ESTABLISHED',
        'recovery_status': 'NOT_ATTEMPTED_BY_MODULE',
        'source_authenticity': 'NOT_INDEPENDENTLY_VERIFIED',
        'decision': 'HUMAN_REVIEW',
        'scope': 'OFFLINE_SCREENSHOT_OBSERVATIONS_ONLY',
    }

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case', type=Path)
    args = parser.parse_args()
    print(json.dumps(classify(json.loads(args.case.read_text(encoding='utf-8'))), indent=2))
