import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from engine.tel4viv_local import blocked, crypto, offline_smoke, privacy

ROOT = Path(__file__).resolve().parents[1]


def test_offline_smoke_without_python_network(monkeypatch):
    import socket
    def denied(*args, **kwargs):
        raise AssertionError('network access')
    monkeypatch.setattr(socket, 'socket', denied)
    monkeypatch.setattr(socket, 'create_connection', denied)
    assert all(offline_smoke()['checks'].values())


@pytest.mark.parametrize('path,data', [
    ('a.JPG', b'abc'), ('a.mov', b'abc'), ('a.webp', b'abc'),
    ('renamed.py', b'\xff\xd8\xff'), ('renamed.json', b'\x00'),
    ('a.html', b'data' + b':image/png;base64,AAAA'),
])
def test_media_blocked(path, data):
    assert blocked(path, data)


def test_source_allowed():
    assert not blocked('example.py', b"print('hello')")


def test_crypto_rejects_unmatched_digest():
    with pytest.raises(ValueError, match='CASE_HASH_MISMATCH'):
        crypto(b'{}', '0'*64)


def test_crypto_verified_case_and_policy():
    case = {'schema': 'tel4viv.crypto.case.v1',
            'before': {'observed_at': '2026-01-01T00:00:00+00:00',
                       'original_sha256': '0'*64, 'price_usd': '1', 'liquidity_usd': '10'},
            'after': {'observed_at': '2026-01-01T00:00:01+00:00',
                      'original_sha256': '1'*64, 'price_usd': '0.5', 'liquidity_usd': '0'}}
    raw = json.dumps(case).encode()
    report = crypto(raw, hashlib.sha256(raw).hexdigest())
    assert len(report['alerts']) == 2
    assert not report['fraud_confirmed']
    assert not report['source_authenticity_verified']
    assert report['decision'] == 'HUMAN_REVIEW'
    case['after']['observed_at'] = case['before']['observed_at']
    raw = json.dumps(case).encode()
    with pytest.raises(ValueError, match='INVALID_CHRONOLOGY'):
        crypto(raw, hashlib.sha256(raw).hexdigest())


def test_jessa_cli(tmp_path):
    path = tmp_path / 'ground.json'
    path.write_text(json.dumps({'observations': {'1': {'x': True}},
                                'claims': [{'documento': 1, 'afirmacion': 'x'}]}))
    r = subprocess.run([sys.executable, str(ROOT / 'tel4viv.py'), 'jessa', 'ground',
                        '--input', str(path)], capture_output=True, text=True)
    assert r.returncode == 0
    assert json.loads(r.stdout)['supported'] == 1


def test_index_gate_blocks_staged_media(tmp_path):
    subprocess.run(['git', 'init', '-q', str(tmp_path)], check=True)
    (tmp_path / 'hidden.jpg').write_bytes(b'example')
    subprocess.run(['git', '-C', str(tmp_path), 'add', 'hidden.jpg'], check=True)
    assert privacy(tmp_path)['decision'] == 'BLOCK'


def test_index_gate_current_repository():
    assert privacy(ROOT)['violations'] == 0
