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


def work_manifest():
    return {'schema': 'project.concerns/v1', 'project': 'demo', 'concerns': [{
        'id': 'test', 'question': 'work.records.concordance/v1', 'profile': 'work.records/v1',
        'required': True, 'description': 'Exercise work-record currentness.',
    }]}


def work_configuration(sources):
    return {
        'schema': 'constellation.work-records/v1', 'producer': 'demo.local',
        'valid_for_seconds': 180,
        'metrics': {'site': 'example', 'job': 'node', 'instance': 'shared:9100',
                    'stale_seconds': 180, 'runbook': 'https://example.invalid/work#records'},
        'concerns': {'test': {'sources': sources}},
    }


def test_board_disagreement_requires_compatible_current_sources(tmp_path):
    board = tmp_path / 'ready.tsv'
    board.write_text('work\tRUNNING\ta\tb\tc\td\te\n')
    board_at = NOW - timedelta(seconds=900)
    os.utime(board, (board_at.timestamp(), board_at.timestamp()))
    completion = tmp_path / 'completion.json'
    completion.write_text(json.dumps({
        'at': monitor.iso(board_at), 'subject': 'demo', 'state': 'COMPLETED',
    }))
    sources = {
        'board': {'format': 'ready-tsv', 'path': board.name, 'options': {'row': 'work'}},
        'completion': {'format': 'record-json', 'path': completion.name,
                       'options': {'axis': 'completion', 'subject': 'demo'}},
    }
    with pytest.raises(ValueError, match='READY source lifetime.*board_grace_seconds'):
        monitor.check(work_manifest(), work_configuration(sources), tmp_path, NOW, True,
                      acquire_sources=False)

    sources['board']['source_max_age_seconds'] = 1800
    spec = work_configuration(sources)['concerns']['test']
    early = monitor.facts(spec, tmp_path, NOW - timedelta(seconds=1), True)
    assert early['records']['board']['quality'] == early['records']['completion']['quality'] == 'CURRENT'
    assert 'BOARD_DISAGREES' not in kinds(early)

    result = monitor.facts(spec, tmp_path, NOW, True)
    assert result['records']['board']['quality'] == result['records']['completion']['quality'] == 'CURRENT'
    assert result['board']['state'] == 'RUNNING'
    assert result['axes']['completion']['state'] == 'COMPLETED'
    assert 'BOARD_DISAGREES' in kinds(result)
    assert 'OBSERVATION_STALE' not in kinds(result)

    board.write_text('work\tCOMPLETED\ta\tb\tc\td\te\n')
    os.utime(board, (NOW.timestamp(), NOW.timestamp()))
    assert not kinds(monitor.facts(spec, tmp_path, NOW, True))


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
    document = {'project': 'demo', 'concerns': [{'id': 'test', 'observation': {
        'observed_at': monitor.iso(NOW), 'valid_for_seconds': 180, 'facts': result,
    }}]}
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
    os.utime(board, (NOW.timestamp(), NOW.timestamp()))
    reasserted = monitor.acquire(source, tmp_path, NOW, True)
    assert reasserted['quality'] == 'CURRENT'
    assert reasserted['state'] == 'RUNNING'

    board.write_text('work\tCOMPLETED\ta\tb\tc\td\te\n')
    os.utime(board, (NOW.timestamp(), NOW.timestamp()))
    recovered = monitor.acquire(source, tmp_path, NOW, True)
    assert recovered['quality'] == 'CURRENT'
    assert recovered['state'] == 'COMPLETED'
    assert not kinds(monitor.evaluate({}, {'board': recovered}, NOW))


def test_ready_publication_and_rules_expire_at_source_deadline(tmp_path):
    board = tmp_path / 'ready.tsv'
    board.write_text('work\tRUNNING\ta\tb\tc\td\te\n')
    source_at = NOW - timedelta(seconds=599)
    os.utime(board, (source_at.timestamp(), source_at.timestamp()))
    configuration = work_configuration({'board': {
        'format': 'ready-tsv', 'path': board.name, 'source_max_age_seconds': 600,
        'options': {'row': 'work'},
    }})
    document = monitor.check(work_manifest(), configuration, tmp_path, NOW, True)
    observation = document['concerns'][0]['observation']
    assert observation['observed_at'] == monitor.iso(NOW)
    assert observation['valid_for_seconds'] == 1

    scrape_at = NOW - timedelta(seconds=30)
    scrape_labels = 'site="example",job="node",instance="shared:9100",'
    corpus = '\n'.join(
        f'{line.replace("{", "{" + scrape_labels, 1)} {int(scrape_at.timestamp() * 1000)}'
        for line in monitor.prometheus(document, NOW)
    ) + '\n'
    labels = 'site="example",job="node",instance="shared:9100",project="demo",concern="test"'
    assert f'constellation_work_records_fresh_until_seconds{{{labels}}} {int((NOW + timedelta(seconds=1)).timestamp())}' in corpus

    group, = monitor.rules(document, configuration)['groups']
    rules = {rule['annotations']['summary'].split(' ', 1)[1].replace(' ', '_'): rule
             for rule in group['rules']}
    with promql_engine(tmp_path) as url:
        status, _ = engine_request(url + '/api/v1/import/prometheus', corpus.encode())
        assert status == 204
        status, _ = engine_request(url + '/internal/force_flush', b'')
        assert status == 200
        for at, wanted in ((NOW, None), (NOW + timedelta(seconds=30), 1)):
            result = engine_query(url, rules['observation_stale']['expr'], at)
            assert_engine_result(result, wanted)

    subsecond = NOW - timedelta(seconds=599.5)
    os.utime(board, (subsecond.timestamp(), subsecond.timestamp()))
    expiring = monitor.check(work_manifest(), configuration, tmp_path, NOW, True)
    assert expiring['concerns'][0]['observation']['valid_for_seconds'] == 0
    assert expiring['concerns'][0]['observation']['local_state'] == 'UNKNOWN'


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


def engine_labels(site):
    return f'job="node",instance="shared:9100",project="demo",concern="test",site="{site}"'


def engine_samples(site, consumer, observation_stale, producer_at):
    labels = engine_labels(site)
    scrape_stamp = int((NOW - timedelta(seconds=30)).timestamp() * 1000)
    fresh_until = int((NOW + timedelta(seconds=180)).timestamp())
    return '\n'.join([
        f'constellation_work_records_timestamp_seconds{{{labels}}} {int(producer_at.timestamp())} {scrape_stamp}',
        f'constellation_work_records_fresh_until_seconds{{{labels}}} {fresh_until} {scrape_stamp}',
        f'constellation_work_record_state{{{labels},finding="consumer_refused"}} {consumer} {scrape_stamp}',
        f'constellation_work_record_state{{{labels},finding="observation_stale"}} {observation_stale} {scrape_stamp}',
    ])


def engine_query(url, expression, at):
    query = urlencode({'query': expression, 'time': monitor.iso(at)})
    status, body = engine_request(url + '/api/v1/query?' + query)
    answer = json.loads(body)
    assert status == 200 and answer['status'] == 'success', answer
    return answer['data']['result']


def assert_engine_result(result, wanted):
    if wanted is None:
        assert result == []
    else:
        assert len(result) == 1, result
        assert float(result[0]['value'][1]) == wanted, result


def test_rule_group_evaluates_all_currentness_vectors_at_fixed_time(tmp_path):
    assert sha256(CURRENTNESS_VECTOR_BYTES).hexdigest() == CURRENTNESS_VECTOR_SHA256
    general_expected = {
        'fresh-accepted-ok': (None, None),
        'fresh-accepted-failing': (1, None),
        'live-collector-old-source': (3, 1),
        'fresh-scrape-no-source-clock': (3, 1),
        'future-source-clock': (3, 1),
        'binding-refused-raw-active': (3, 1),
        'contradictory-fresh': (3, 1),
        'collector-dead': (None, None),
    }
    assert {case['id'] for case in CURRENTNESS_VECTORS['cases']} == set(general_expected)
    samples = []
    inputs = {}
    expected = {}
    for case_number, case in enumerate(CURRENTNESS_VECTORS['cases']):
        source = case['in']
        age = source['source_age_s']
        producer_at = NOW - timedelta(seconds=age or 0)
        usable = (source['accepted'] is True and source['contradiction'] is None
                  and source['refusal'] is None and age is not None
                  and 0 <= age <= source['max_age_s'])
        consumer = ({'ok': 0, 'failing': 1}[source['judgment']] if usable else 3)
        observation_stale = 0 if usable else 1
        site = f'case-{case_number}'
        samples.append(engine_samples(site, consumer, observation_stale, producer_at))
        inputs[site] = (producer_at, consumer, observation_stale)
        expected[site] = general_expected[case['id']]

    for number, vector in enumerate(CURRENTNESS_VECTORS['sites']['vector']):
        for key in ('A', 'B'):
            site = f'vector-{number}-{key.lower()}'
            source = vector[key]
            consumer = {'clear': 0, 'unknown': 3, 'failing': 1}[source['state']]
            observation_stale = 0 if source['fresh'] else 1
            producer_at = NOW - timedelta(seconds=30 if source['fresh'] else 3600)
            samples.append(engine_samples(site, consumer, observation_stale, producer_at))
            inputs[site] = (producer_at, consumer, observation_stale)
            expected[site] = {
                'clear': (None, None), 'stale': (3, 1), 'failing': (1, None),
            }[vector['expect'][key]]

    corpus = '\n'.join(samples) + '\n'
    report = {'project': 'demo', 'concerns': [{'id': 'test'}]}
    with promql_engine(tmp_path) as url:
        status, _ = engine_request(url + '/api/v1/import/prometheus', corpus.encode())
        assert status == 204
        status, _ = engine_request(url + '/internal/force_flush', b'')
        assert status == 200
        for site, (producer_at, consumer, observation_stale) in inputs.items():
            labels = engine_labels(site)
            raw_inputs = (
                (f'constellation_work_records_timestamp_seconds{{{labels}}}', int(producer_at.timestamp())),
                (f'constellation_work_records_fresh_until_seconds{{{labels}}}', int((NOW + timedelta(seconds=180)).timestamp())),
                (f'constellation_work_record_state{{{labels},finding="consumer_refused"}}', consumer),
                (f'constellation_work_record_state{{{labels},finding="observation_stale"}}', observation_stale),
            )
            for expression, wanted in raw_inputs:
                assert_engine_result(engine_query(url, expression, NOW), wanted)

            settings = {'metrics': {'site': site, 'job': 'node', 'instance': 'shared:9100',
                                    'runbook': 'https://example.invalid/work#records'},
                        'concerns': {'test': {'sources': {'consumption': {}}}}}
            group, = monitor.rules(report, settings)['groups']
            assert group['interval'] == '30s'
            rules = {rule['annotations']['summary'].split(' ', 1)[1].replace(' ', '_'): rule
                     for rule in group['rules']}
            for finding, wanted in zip(('consumer_refused', 'observation_stale'), expected[site]):
                assert_engine_result(engine_query(url, rules[finding]['expr'], NOW), wanted)
