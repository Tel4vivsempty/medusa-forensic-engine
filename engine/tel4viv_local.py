"""Read-only local commands; no automatic network or publication."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime
from decimal import Decimal, localcontext
from pathlib import Path

from .jessa_grounding_gate import validate_claims

ROOT = Path(__file__).resolve().parents[1]
LIMIT = 2 * 1024 * 1024
HEX = re.compile(r'[0-9a-fA-F]{64}\Z')
MEDIA = set('jpg jpeg jpe png gif webp heic heif avif bmp tif tiff ico svg raw dng cr2 nef arw mp4 mov mkv avi webm mpeg mpg m4v 3gp wmv flv mts m2ts ts ogv vob mp3 wav m4a aac flac ogg opus amr zip 7z rar tar gz bz2 xz apk pdf doc docx xls xlsx ppt pptx pcap dump pem key'.split())


def read_bytes(path):
    with Path(path).open('rb') as stream:
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError('INPUT_TOO_LARGE')
    return data


def crypto(data, expected):
    digest = hashlib.sha256(data).hexdigest()
    if not HEX.fullmatch(expected) or digest != expected.lower():
        raise ValueError('CASE_HASH_MISMATCH')
    case = json.loads(data, parse_float=Decimal)
    if case['schema'] != 'tel4viv.crypto.case.v1':
        raise ValueError('UNKNOWN_SCHEMA')
    before, after = case['before'], case['after']
    for row in (before, after):
        if not HEX.fullmatch(row['original_sha256']):
            raise ValueError('INVALID_SOURCE_HASH_REFERENCE')
    times = [datetime.fromisoformat(row['observed_at']) for row in (before, after)]
    if any(t.utcoffset() is None for t in times) or times[1] <= times[0]:
        raise ValueError('INVALID_CHRONOLOGY')

    def change(key):
        old, new = (Decimal(str(row[key])) for row in (before, after))
        if not old.is_finite() or not new.is_finite() or old <= 0 or new < 0:
            raise ValueError('INVALID_VALUE')
        with localcontext() as ctx:
            ctx.prec = 80
            return (new / old - 1) * 100

    price, liquidity = change('price_usd'), change('liquidity_usd')
    alerts = []
    if abs(price) >= 20:
        alerts.append('EXTREME_PRICE_CHANGE')
    if liquidity <= -50:
        alerts.append('LIQUIDITY_COLLAPSE')
    return {'case_sha256': digest, 'case_integrity': 'MATCH',
            'source_authenticity_verified': False, 'independent_validation': False,
            'elapsed_seconds': (times[1] - times[0]).total_seconds(),
            'price_change_pct': str(price), 'liquidity_change_pct': str(liquidity),
            'alerts': alerts, 'fraud_confirmed': False,
            'decision': 'HUMAN_REVIEW', 'automatic_action': False}


def blocked(path, data):
    if Path(path).suffix.lower().lstrip('.') in MEDIA or b'\x00' in data:
        return True
    try:
        data.decode('utf-8', errors='strict')
    except UnicodeError:
        return True
    return bool(re.search(b'data' + rb':\s*(?:image|video|audio)/', data, re.I))


def privacy(root=ROOT):
    def git(*args):
        return subprocess.check_output(['git', '-C', str(root), *args])
    entries = git('ls-files', '--stage', '-z').split(b'\0')
    total = violations = 0
    for entry in filter(None, entries):
        meta, raw_path = entry.split(b'\t', 1)
        mode, oid, stage = meta.split()
        total += 1
        if mode not in (b'100644', b'100755') or stage != b'0':
            violations += 1
            continue
        size = int(git('cat-file', '-s', oid.decode()))
        if size > LIMIT:
            violations += 1
            continue
        data = git('cat-file', 'blob', oid.decode())
        if blocked(raw_path.decode('utf-8', 'surrogateescape'), data):
            violations += 1
    return {'scope': 'git_index', 'files_checked': total, 'violations': violations,
            'decision': 'BLOCK' if violations or not total else 'HUMAN_REVIEW',
            'automatic_publication': False,
            'limitations': 'Not a secret scan; cannot certify encoded media, historical blobs or personal information.'}


def offline_smoke():
    data = {'schema': 'tel4viv.crypto.case.v1',
            'before': {'observed_at': '2026-01-01T00:00:00+00:00',
                       'original_sha256': '0'*64, 'price_usd': '100', 'liquidity_usd': '100'},
            'after': {'observed_at': '2026-01-01T00:01:00+00:00',
                      'original_sha256': '1'*64, 'price_usd': '50', 'liquidity_usd': '10'}}
    raw = json.dumps(data).encode()
    checks = {'crypto': len(crypto(raw, hashlib.sha256(raw).hexdigest())['alerts']) == 2,
              'jessa': validate_claims({'1': {'x': True}}, [{'documento': 1, 'afirmacion': 'x'}])['supported'] == 1,
              'privacy': blocked('renamed.txt', b'\x00\x01')}
    return {'checks': checks, 'scope': 'local_smoke_only', 'network_isolation_verified': False,
            'all_projects_verified': False, 'decision': 'HUMAN_REVIEW' if all(checks.values()) else 'BLOCK'}


def main(argv):
    p = argparse.ArgumentParser(prog='tel4viv')
    sub = p.add_subparsers(dest='command', required=True)
    j = sub.add_parser('jessa')
    j.add_argument('action', choices=['ground'])
    j.add_argument('--input', required=True, type=Path)
    c = sub.add_parser('crypto')
    c.add_argument('action', choices=['verify'])
    c.add_argument('--case', required=True, type=Path)
    c.add_argument('--sha256', required=True)
    for name, action in (('privacy', 'check'), ('offline', 'smoke')):
        sub.add_parser(name).add_argument('action', choices=[action])
    args = p.parse_args(argv)
    try:
        if args.command == 'jessa':
            data = json.loads(read_bytes(args.input))
            report = validate_claims(data['observations'], data['claims'])
        elif args.command == 'crypto':
            report = crypto(read_bytes(args.case), args.sha256)
        elif args.command == 'privacy':
            report = privacy()
        else:
            report = offline_smoke()
        print(json.dumps(report, ensure_ascii=True, indent=2))
        return 1 if report.get('decision') == 'BLOCK' else 0
    except (OSError, ValueError, KeyError, TypeError, ArithmeticError, subprocess.CalledProcessError):
        print('LOCAL_VALIDATION_FAILED', file=sys.stderr)
        return 2
