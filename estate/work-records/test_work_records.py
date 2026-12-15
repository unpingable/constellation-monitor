from contextlib import contextmanager
from datetime import timedelta
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen

import pytest


module = importlib.util.spec_from_file_location('work_records', Path(__file__).with_name('constellation-work-records.py'))
monitor = importlib.util.module_from_spec(module)
module.loader.exec_module(monitor)
NOW = monitor.clock('2026-12-14T10:45:00Z')
CURRENTNESS_VECTOR_SOURCE = '/data/git/.lanes/constellation-audit-20261214/contracts/currentness-vectors.json'
CURRENTNESS_VECTOR_SHA256 = 'dd9fc61176b1abd36edd86981632fb7a95457d47a40d20f49b959bd156fb2c16'
CURRENTNESS_VECTOR_BYTES = Path(__file__).with_name('currentness-vectors.json').read_bytes()
CURRENTNESS_VECTORS = json.loads(CURRENTNESS_VECTOR_BYTES)


def test_offset_and_nanosecond_clock_parse_with_jammy_datetime():
    assert monitor.iso(monitor.clock('2026-12-14T05:45:00.532949933-05:00')) == '2026-12-14T10:45:00.532949Z'
    assert monitor.iso(NOW) == '2026-12-14T10:45:00Z'


def row(state, age=0, quality='CURRENT', **details):
    return {'quality': quality, **monitor.observation(state, NOW - timedelta(seconds=age), **details)}


def kinds(result):
    return {notice['kind'] for notice in result['findings']}


def test_board_disagreement_requires_elapsed_grace_and_resolves():
    records = {'board': row('RUNNING', 3600), 'completion': row('COMPLETED', 1511)}
    assert 'BOARD_DISAGREES' in kinds(monitor.evaluate({}, records, NOW))
    assert 'BOARD_DISAGREES' not in kinds(monitor.evaluate({}, records, NOW - timedelta(seconds=900)))
    records['board'] = row('COMPLETED')
    assert not kinds(monitor.evaluate({}, records, NOW))


def test_wait_and_owned_refusal_depend_on_exact_binding():
    records = {
        'execution': row('LIVE'), 'progress': row('ADVANCING', 3600),
        'consumption': row('REFUSED', head='version-two'),
        'dependency': row('WAITING', wait_on='build', owner='steward', revision='version-one'),
    }
    result = monitor.evaluate({}, records, NOW)
    assert result['lifecycle'] == 'WAITING'
    assert kinds(result) == {'CONSUMER_REFUSED', 'OWNER_UNKNOWN'}
    records['dependency'] = row('OWED', owner='steward', revision='version-two', due_at=monitor.iso(NOW))
    assert kinds(monitor.evaluate({'progress_seconds': 1800}, records, NOW)) == {'CONSUMER_REFUSED', 'ACTION_OVERDUE', 'PROGRESS_STALE'}


def test_exit_error_marker_is_not_quoted_prose_and_filters_exit_zero():
    when = 'exit 0 at Mon Dec 14 10:19:49 AM UTC 2026'
    opts = {'since': '2026-12-14T10:10:29Z'}
    for marker, state in [('assistant quotes ERROR: cyber_policy', 'COMPLETED'),
                          ('ERROR: This content was flagged for possible cybersecurity risk.', 'PROVIDER_FAILURE')]:
        result = monitor.exit_log(opts, f'{marker}\n{when}', NOW, NOW, True)
        assert result['state'] == state
        assert result['at'] == '2026-12-14T10:19:49Z'
    assert monitor.exit_log(opts, when, NOW, NOW - timedelta(seconds=3600), True)['state'] == 'UNKNOWN'


def test_mapped_receipt_and_partial_stages(tmp_path):
    file = tmp_path / 'receipt.json'
    file.write_text(json.dumps({'identity': {'key': 'registry/v2'}, 'processed': '2026-12-14T10:42:00Z',
                                'result': [{'disposition': 'imported'}]}))
    source = {'format': 'mapped-json', 'path': file.name, 'options': {
        'axis': 'consumption', 'match': {'/identity/key': 'registry/v2'}, 'timestamp': '/processed',
        'outcome': '/result/0/disposition', 'outcomes': {'imported': 'ACCEPTED'},
    }}
    spec = {'sources': {'consumption': source}}
    result = monitor.facts(spec, tmp_path, NOW, True)
    assert result['axes']['consumption']['state'] == 'ACCEPTED'
    assert all(result['axes'][axis]['quality'] == 'UNSUPPORTED' for axis in monitor.AXES if axis != 'consumption')
    source['options']['match']['/identity/key'] = 'registry/v3'
    assert monitor.facts(spec, tmp_path, NOW, True)['axes']['consumption']['state'] == 'UNKNOWN'


def test_missing_telemetry_holds_an_existing_failure():
    records = {'consumption': row('UNKNOWN', quality='STALE'), 'storage': row('ADEQUATE')}
    result = monitor.evaluate({}, records, NOW)
    document = {'project': 'demo', 'concerns': [{'id': 'test', 'observation': {'facts': result}}]}
    lines = '\n'.join(monitor.prometheus(document, NOW))
    assert 'finding="observation_stale"} 1' in lines
    assert 'finding="consumer_refused"} 3' in lines
    assert 'finding="storage_headroom"} 0' in lines
    assert 'finding="identity_mismatch"' not in lines


def test_receipt_without_observation_and_single_storage_sample():
    receipt = {'at': monitor.iso(NOW), 'event': 'launched', 'lease': 'test'}
    assert monitor.lease({'lease': 'test'}, json.dumps(receipt), NOW, NOW, True)['state'] == 'UNKNOWN'
    sample = {'samples': [{'at': monitor.iso(NOW), 'free_bytes': 54 * 2**30, 'total_bytes': 1800 * 2**30}]}
    result = monitor.capacity({'min_free_gib': 60, 'max_used_percent': 95}, json.dumps(sample), NOW, NOW, True)
    assert result['state'] == 'LOW'
    assert result['days_to_full'] is None


def test_ready_source_clock_controls_staleness_and_recovery(tmp_path):
    board = tmp_path / 'ready.tsv'
    board.write_text('work\tRUNNING\ta\tb\tc\td\te\n')
    old = NOW - timedelta(hours=22)
    os.utime(board, (old.timestamp(), old.timestamp()))
    source = {'format': 'ready-tsv', 'path': board.name, 'source_max_age_seconds': 600,
              'options': {'row': 'work'}}

    record = monitor.acquire(source, tmp_path, NOW, True)
    assert record['quality'] == 'STALE'
    assert record['source_age_seconds'] == 79200
    assert record['state'] == 'UNKNOWN'
    assert record['last_state'] == 'RUNNING'
    assert record['at'] == monitor.iso(old)
    assert 'OBSERVATION_STALE' in kinds(monitor.evaluate({}, {'board': record}, NOW))

    assert monitor.acquire(source, tmp_path, NOW, True)['quality'] == 'STALE'
    board.write_text('work\tCOMPLETED\ta\tb\tc\td\te\n')
    os.utime(board, (NOW.timestamp(), NOW.timestamp()))
    recovered = monitor.acquire(source, tmp_path, NOW, True)
    assert recovered['quality'] == 'CURRENT'
    assert recovered['state'] == 'COMPLETED'
    assert not kinds(monitor.evaluate({}, {'board': recovered}, NOW))


def engine_request(url, data=None):
    request = Request(url, data=data, method='POST' if data is not None else 'GET')
    with urlopen(request, timeout=2) as response:
        return response.status, response.read()


@contextmanager
def promql_engine(tmp_path):
    binary = os.environ.get('VICTORIA_METRICS') or shutil.which('victoria-metrics')
    if not binary:
        pytest.skip('set VICTORIA_METRICS to a VictoriaMetrics binary for real PromQL evaluation')
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        port = listener.getsockname()[1]
    log = (tmp_path / 'victoria-metrics.log').open('wb')
    process = subprocess.Popen([
        binary, f'-httpListenAddr=127.0.0.1:{port}',
        f'-storageDataPath={tmp_path / "storage"}', '-memory.allowedPercent=2',
        '-search.latencyOffset=0s',
    ], stdout=log, stderr=subprocess.STDOUT, env={**os.environ, 'GOMAXPROCS': '2'})
    url = f'http://127.0.0.1:{port}'
    try:
        for _ in range(200):
            if process.poll() is not None:
                break
            try:
                if engine_request(url + '/-/healthy')[0] == 200:
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise AssertionError('VictoriaMetrics did not become healthy')
        if process.poll() is not None:
            raise AssertionError('VictoriaMetrics exited before becoming healthy')
        yield url
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        log.close()


def engine_samples(site, consumer, observation_stale, at):
    labels = f'job="node",instance="shared:9100",project="demo",concern="test",site="{site}"'
    stamp = int(at.timestamp() * 1000)
    return '\n'.join([
        f'constellation_work_records_timestamp_seconds{{{labels}}} {stamp / 1000} {stamp}',
        f'constellation_work_record_state{{{labels},finding="consumer_refused"}} {consumer} {stamp}',
        f'constellation_work_record_state{{{labels},finding="observation_stale"}} {observation_stale} {stamp}',
    ])


def test_rule_group_evaluates_future_stale_and_two_site_samples(tmp_path):
    assert sha256(CURRENTNESS_VECTOR_BYTES).hexdigest() == CURRENTNESS_VECTOR_SHA256
    fresh = NOW - timedelta(seconds=30)
    samples = [
        engine_samples('future', 0, 0, NOW + timedelta(hours=1)),
        engine_samples('stale', 0, 0, NOW - timedelta(hours=1)),
    ]
    expected = {
        'future': {'consumer_refused': True, 'observation_stale': True},
        'stale': {'consumer_refused': True, 'observation_stale': True},
    }
    for number, vector in enumerate(CURRENTNESS_VECTORS['sites']['vector']):
        for key in ('A', 'B'):
            site = f'vector-{number}-{key.lower()}'
            source = vector[key]
            state = {'clear': 0, 'unknown': 3, 'failing': 1}[source['state']]
            stale = 0 if source['fresh'] else 1
            at = fresh if source['fresh'] else NOW - timedelta(hours=1)
            samples.append(engine_samples(site, state, stale, at))
            result = vector['expect'][key]
            expected[site] = {
                'consumer_refused': result != 'clear',
                'observation_stale': result == 'stale',
            }
    corpus = '\n'.join(samples) + '\n'
    report = {'project': 'demo', 'concerns': [{'id': 'test'}]}
    with promql_engine(tmp_path) as url:
        status, _ = engine_request(url + '/api/v1/import/prometheus', corpus.encode())
        assert status == 204
        status, _ = engine_request(url + '/internal/force_flush', b'')
        assert status == 200
        for site, findings in expected.items():
            settings = {'metrics': {'site': site, 'job': 'node', 'instance': 'shared:9100',
                                    'runbook': 'https://example.invalid/work#records'},
                        'concerns': {'test': {'sources': {'consumption': {}}}}}
            group, = monitor.rules(report, settings)['groups']
            assert group['interval'] == '30s'
            rules = {rule['annotations']['summary'].split(' ', 1)[1].replace(' ', '_'): rule
                     for rule in group['rules']}
            for finding, wanted in findings.items():
                query = urlencode({'query': rules[finding]['expr'], 'time': monitor.iso(NOW)})
                status, body = engine_request(url + '/api/v1/query?' + query)
                answer = json.loads(body)
                assert status == 200 and answer['status'] == 'success', answer
                result = answer['data']['result']
                assert len(result) <= 1, answer
                assert bool(result) == wanted, (site, finding, answer)
                if result:
                    assert float(result[0]['value'][1]) != 0, (site, finding, answer)
