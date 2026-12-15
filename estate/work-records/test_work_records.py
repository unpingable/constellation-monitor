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


def record_source(directory, axis, state, age=0, lifetime=600, **fields):
    path = directory / f'{axis}.json'
    path.write_text(json.dumps({
        'subject': 'demo', 'state': state, 'at': monitor.iso(NOW - timedelta(seconds=age)), **fields,
    }))
    return {'format': 'record-json', 'path': path.name, 'source_max_age_seconds': lifetime,
            'options': {'axis': axis, 'subject': 'demo'}}


def collect(directory, sources, at=NOW, **options):
    configuration = work_configuration(sources)
    configuration['concerns']['test'].update(options)
    document = monitor.check(work_manifest(), configuration, directory, at, True)
    observation = document['concerns'][0]['observation']
    metrics = list(monitor.prometheus(document, at))
    states = {line.split('finding="')[1].split('"')[0]: int(line.split()[-1])
              for line in metrics if line.startswith('constellation_work_record_state{')}
    return observation, states


@pytest.mark.parametrize('adapter', ['record-json', 'mapped-json', 'gate-json'])
def test_receipt_clock_bounds_recovery_even_after_recapture(tmp_path, adapter):
    source = record_source(tmp_path, 'consumption', 'ACCEPTED')
    source['format'] = adapter
    if adapter == 'mapped-json':
        source['options'] = {'axis': 'consumption', 'match': {'/subject': 'demo'}, 'timestamp': '/at',
                             'outcome': '/state', 'outcomes': {'ACCEPTED': 'ACCEPTED'}}
    if adapter == 'gate-json':
        source['options'] = {'gate_id': 'import', 'head': 'v2', 'base': 'v1'}
    for age in (79200, 599, 30):
        stamp = monitor.iso(NOW - timedelta(seconds=age))
        payload = {'subject': 'demo', 'at': stamp, 'state': 'ACCEPTED'}
        if adapter == 'gate-json':
            payload = {'time': stamp, 'head': 'v2', 'base': 'v1',
                       'gates': [{'id': 'import', 'outcome': 'OK', 'rc': 0}]}
        (tmp_path / source['path']).write_text(json.dumps(payload))
        for captured in (None, monitor.iso(NOW)):
            source['captured_at'] = captured
            observation, states = collect(tmp_path, {'consumption': source})
            receipt = observation['facts']['records']['consumption']
            assert receipt['at'] == stamp
            if age == 79200:
                assert (receipt['quality'], receipt['source_age_seconds']) == ('STALE', 79200)
                assert (receipt['state'], receipt['last_state']) == ('UNKNOWN', 'ACCEPTED')
                assert observation['valid_for_seconds'] == 0
                assert (states['consumer_refused'], states['observation_stale']) == (3, 1)
            else:
                assert (receipt['quality'], receipt['source_age_seconds']) == ('CURRENT', age)
                assert observation['valid_for_seconds'] == (1 if age == 599 else 180)
                assert (states['consumer_refused'], states['observation_stale']) == (0, 0)


@pytest.mark.parametrize('axis', ['slot', 'consumption'])
def test_timestamped_unknown_cannot_clear_freshness_with_healthy_storage(tmp_path, axis):
    if axis == 'slot':
        (tmp_path / 'lease').write_text(json.dumps({'lease': 'test', 'at': monitor.iso(NOW),
                                                    'event': 'launched'}))
        source = {'format': 'lease-jsonl', 'path': 'lease', 'options': {'lease': 'test'}}
    else:
        source = record_source(tmp_path, axis, 'pending')
        source.update(format='mapped-json', options={
            'axis': axis, 'match': {'/subject': 'demo'}, 'timestamp': '/at', 'outcome': '/state',
            'outcomes': {'imported': 'ACCEPTED'},
        })
    (tmp_path / 'storage').write_text(json.dumps({'samples': [{
        'at': monitor.iso(NOW), 'total_bytes': 100 * 2**30, 'free_bytes': 80 * 2**30,
    }]}))
    storage = {'format': 'capacity-json', 'path': 'storage',
               'options': {'min_free_gib': 10, 'max_used_percent': 90}}
    observation, states = collect(tmp_path, {axis: source, 'storage': storage})
    assert states['observation_stale'] == 1
    assert states['storage_headroom'] == 0
    assert states['slot_overrun' if axis == 'slot' else 'consumer_refused'] == 3
    assert observation['local_state'] == 'FINDING'
    assert observation['facts']['records'][axis]['quality'] == 'UNAVAILABLE'


@pytest.mark.parametrize('change', ['expiry', 'disappearance', 'deadline'])
def test_owner_recovery_requires_current_disagreement_evidence(tmp_path, change):
    board = tmp_path / 'ready.tsv'
    board.write_text('work\tRUNNING\ta\tb\tc\td\te\n')
    stamp = (NOW - timedelta(seconds=119)).timestamp()
    os.utime(board, (stamp, stamp))
    sources = {'board': {'format': 'ready-tsv', 'path': board.name, 'source_max_age_seconds': 120,
                         'options': {'row': 'work'}},
               'completion': record_source(tmp_path, 'completion', 'COMPLETED', 119),
               'dependency': record_source(tmp_path, 'dependency', 'CLEAR')}
    observation, states = collect(tmp_path, sources, board_grace_seconds=60)
    assert (states['board_disagrees'], states['owner_unknown']) == (1, 1)
    if change == 'deadline':
        assert observation['facts']['finding_expires_at']['owner_unknown'] == '2026-12-14T10:45:01Z'
    if change == 'disappearance':
        board.write_text('other\tRUNNING\ta\tb\tc\td\te\n')
        os.utime(board, (stamp, stamp))
    at = NOW if change == 'disappearance' else NOW + timedelta(seconds=2)
    _, states = collect(tmp_path, sources, at, board_grace_seconds=60)
    assert (states['board_disagrees'], states['owner_unknown'], states['observation_stale']) == (3, 3, 1)
    sources['dependency'] = record_source(tmp_path, 'dependency', 'CLEAR', owner='steward')
    _, states = collect(tmp_path, sources, at, board_grace_seconds=60)
    assert states['owner_unknown'] == 0


@pytest.mark.parametrize('execution,finding', [('LIVE', 'progress_stale'), ('ABSENT', 'abandoned_suspected')])
def test_wait_suppression_expires_with_dependency(tmp_path, execution, finding):
    sources = {'execution': record_source(tmp_path, 'execution', execution),
               'dependency': record_source(tmp_path, 'dependency', 'WAITING', lifetime=1, wait_on='build'),
               'progress': record_source(tmp_path, 'progress', 'RUNNING', 100)}
    observation, states = collect(tmp_path, sources, progress_seconds=60)
    assert states[finding] == 0
    assert observation['facts']['finding_expires_at'][finding] == '2026-12-14T10:45:01Z'
    _, states = collect(tmp_path, sources, NOW + timedelta(seconds=2), progress_seconds=60)
    assert states[finding] == 3
    sources['dependency'] = record_source(tmp_path, 'dependency', 'CLEAR')
    _, states = collect(tmp_path, sources, progress_seconds=60)
    assert states[finding] == 1


def test_direct_result_failure_survives_expired_auxiliary(tmp_path):
    (tmp_path / 'result').write_text('witness')
    stamp = NOW.timestamp()
    os.utime(tmp_path / 'result', (stamp, stamp))
    sources = {'completion': record_source(tmp_path, 'completion', 'RESULT_UNPROVEN', 10),
               'auxiliary': {'format': 'file-mtime', 'path': 'result', 'options': {'state': 'PRESENT'},
                             'captured_at': monitor.iso(NOW - timedelta(seconds=601)),
                             'source_max_age_seconds': 600}}
    observation, states = collect(tmp_path, sources, require_result=True)
    assert states['result_unproven'] == states['observation_stale'] == 1
    assert observation['facts']['finding_expires_at']['result_unproven'] == '2026-12-14T10:48:00Z'
    sources['completion'] = record_source(tmp_path, 'completion', 'COMPLETED', 10)
    _, states = collect(tmp_path, sources, require_result=True)
    assert states['result_unproven'] == 3
    _, states = collect(tmp_path, sources, require_result=False)
    assert states['result_unproven'] == 0


def test_publication_and_owner_follow_independent_refusal(tmp_path):
    sources = {'completion': record_source(tmp_path, 'completion', 'COMPLETED', 601),
               'publication': record_source(tmp_path, 'publication', 'MISSING', checks={'artifact': 'MISSING'}),
               'consumption': record_source(tmp_path, 'consumption', 'REFUSED', lifetime=5),
               'dependency': record_source(tmp_path, 'dependency', 'CLEAR')}
    sources['publication']['options']['required'] = ['artifact']
    observation, states = collect(tmp_path, sources)
    for finding in ('publication_missing', 'owner_unknown'):
        assert states[finding] == 1
        assert observation['facts']['finding_expires_at'][finding] == '2026-12-14T10:45:05Z'
    _, states = collect(tmp_path, sources, NOW + timedelta(seconds=6))
    assert states['owner_unknown'] == states['publication_missing'] == 3


def test_completion_lifetime_must_leave_a_disagreement_window(tmp_path):
    sources = {'completion': record_source(tmp_path, 'completion', 'COMPLETED', lifetime=900),
               'board': {'format': 'ready-tsv', 'path': 'ready', 'source_max_age_seconds': 1800,
                         'options': {'row': 'work'}}}
    observation, states = collect(tmp_path, sources)
    assert observation['local_state'] == 'UNKNOWN'
    assert 'board_grace_seconds' in observation['reason']
    assert states['board_disagrees'] == 3


def test_generated_rules_use_evidence_for_each_decision(tmp_path):
    # Use the actual collector export. Query it again without a second acquisition.
    (tmp_path / 'aux').write_text('sample')
    stamp = (NOW - timedelta(seconds=601)).timestamp()
    os.utime(tmp_path / 'aux', (stamp, stamp))
    (tmp_path / 'slot').write_text(json.dumps({'at': monitor.iso(NOW), 'event': 'launched', 'lease': 'test'}))
    sources = {
        'consumption': record_source(tmp_path, 'consumption', 'ACCEPTED', 79200),
        'completion': record_source(tmp_path, 'completion', 'RESULT_UNPROVEN', 10),
        'auxiliary': {'format': 'file-mtime', 'path': 'aux', 'options': {'state': 'PRESENT'},
                      'captured_at': monitor.iso(NOW - timedelta(seconds=601)), 'source_max_age_seconds': 600},
        'slot': {'format': 'lease-jsonl', 'path': 'slot', 'options': {'lease': 'test'}},
        'dependency': record_source(tmp_path, 'dependency', 'OWED', lifetime=1),
    }
    configuration = work_configuration(sources)
    configuration['concerns']['test']['require_result'] = True
    document = monitor.check(work_manifest(), configuration, tmp_path, NOW, True)
    lines = [line.replace('{', '{site="example",job="node",instance="shared:9100",', 1)
             for line in monitor.prometheus(document, NOW)]
    corpus = ''.join(f'{line} {int(NOW.timestamp() * 1000)}\n' for line in lines)
    group, = monitor.rules(document, configuration)['groups']
    rules = {rule['annotations']['summary'].split(' ', 1)[1].replace(' ', '_'): rule['expr']
             for rule in group['rules']}
    with promql_engine(tmp_path) as url:
        assert engine_request(url + '/api/v1/import/prometheus', corpus.encode())[0] == 204
        assert engine_request(url + '/internal/force_flush', b'')[0] == 200
        for finding, codes in {'result_unproven': (1, 1), 'owner_unknown': (1, 3),
                               'consumer_refused': (3, 3), 'slot_overrun': (3, 3),
                               'observation_stale': (1, 1)}.items():
            for seconds, code in zip((0, 2), codes):
                assert_engine_result(engine_query(url, rules[finding], NOW + timedelta(seconds=seconds)), code)


def test_independent_suppression_uses_longest_current_witness(tmp_path):
    sources = {'execution': record_source(tmp_path, 'execution', 'LIVE'),
               'progress': record_source(tmp_path, 'progress', 'RUNNING', 100),
               'dependency': record_source(tmp_path, 'dependency', 'WAITING', lifetime=1, wait_on='build'),
               'completion': record_source(tmp_path, 'completion', 'COMPLETED', lifetime=15)}
    observation, states = collect(tmp_path, sources, progress_seconds=60)
    assert states['progress_stale'] == 0
    assert observation['facts']['finding_expires_at']['progress_stale'] == '2026-12-14T10:45:15Z'
    _, states = collect(tmp_path, sources, NOW + timedelta(seconds=16), progress_seconds=60)
    assert states['progress_stale'] == 3


def test_missing_gate_cannot_clear_revision_mismatch(tmp_path):
    (tmp_path / 'gate').write_text(json.dumps({
        'time': monitor.iso(NOW), 'head': 'v2', 'base': 'v1',
        'gates': [{'id': 'import', 'outcome': 'OK', 'rc': 0}],
    }))
    sources = {'consumption': {'format': 'gate-json', 'path': 'gate', 'source_max_age_seconds': 1,
                               'options': {'head': 'v2', 'base': 'v1', 'gate_id': 'import'}},
               'dependency': record_source(tmp_path, 'dependency', 'OWED', owner='steward', revision='v1')}
    sources['dependency']['options']['revision'] = 'v1'
    observation, states = collect(tmp_path, sources)
    assert states['owner_unknown'] == 1
    assert observation['facts']['finding_expires_at']['owner_unknown'] == '2026-12-14T10:45:01Z'
    _, states = collect(tmp_path, sources, NOW + timedelta(seconds=2))
    assert states['owner_unknown'] == 3


@pytest.mark.parametrize('change,quality', [('future', 'CONTRADICTORY'), ('wrong-subject', 'REFUSED')])
def test_unusable_receipt_names_reason_and_suppresses_payload(tmp_path, change, quality):
    source = record_source(tmp_path, 'consumption', 'ACCEPTED', -3600 if change == 'future' else 10)
    if change == 'wrong-subject':
        source['options']['subject'] = 'other'
    observation, states = collect(tmp_path, {'consumption': source})
    row = observation['facts']['records']['consumption']
    assert row['quality'] == quality
    assert row['reason'] and row['state'] == 'UNKNOWN' and 'last_state' not in row
    assert (states['observation_stale'], states['consumer_refused']) == (1, 3)


@pytest.mark.parametrize('finding', ['action_overdue', 'progress_stale', 'board_disagrees'])
def test_clear_expires_when_time_can_change_the_decision(tmp_path, finding):
    sources = {'dependency': record_source(tmp_path, 'dependency', 'OWED', due_at='2026-12-14T10:45:01Z')}
    if finding == 'progress_stale':
        sources.update(execution=record_source(tmp_path, 'execution', 'LIVE'),
                       progress=record_source(tmp_path, 'progress', 'RUNNING', 59))
    if finding == 'board_disagrees':
        sources.update(board=record_source(tmp_path, 'board', 'RUNNING', 59),
                       completion=record_source(tmp_path, 'completion', 'COMPLETED', 65))
    observation, states = collect(tmp_path, sources, progress_seconds=60, board_grace_seconds=60)
    assert states[finding] == 0
    assert observation['facts']['finding_expires_at'][finding] == '2026-12-14T10:45:01Z'
    _, states = collect(tmp_path, sources, NOW + timedelta(seconds=1), progress_seconds=60, board_grace_seconds=60)
    assert states[finding] == 1


def test_missing_required_witness_does_not_report_healthy_completion(tmp_path):
    sources = {'completion': record_source(tmp_path, 'completion', 'COMPLETED')}
    observation, states = collect(tmp_path, sources, require_result=True)
    assert states['result_unproven'] == 3
    assert states['observation_stale'] == 1
    assert observation['local_state'] == 'FINDING'


def test_owed_without_due_time_is_not_evidence_of_timeliness(tmp_path):
    sources = {'dependency': record_source(tmp_path, 'dependency', 'OWED', owner='lead')}
    _, states = collect(tmp_path, sources)
    assert states['action_overdue'] == 3
    assert states['owner_unknown'] == 0


def test_handback_supports_disagreement_only_until_its_own_expiry(tmp_path):
    sources = {'board': record_source(tmp_path, 'board', 'RUNNING', 119),
               'handback': record_source(tmp_path, 'handback', 'COMPLETED', 119, lifetime=120),
               'dependency': record_source(tmp_path, 'dependency', 'CLEAR')}
    observation, states = collect(tmp_path, sources, board_grace_seconds=60)
    assert states['board_disagrees'] == states['owner_unknown'] == 1
    assert observation['facts']['finding_expires_at']['owner_unknown'] == '2026-12-14T10:45:01Z'
    _, states = collect(tmp_path, sources, NOW + timedelta(seconds=2), board_grace_seconds=60)
    assert states['board_disagrees'] == states['owner_unknown'] == 3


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
    for incompatible_lifetime in (300, 900):
        sources['board']['source_max_age_seconds'] = incompatible_lifetime
        refused = monitor.check(work_manifest(), work_configuration(sources), tmp_path, NOW, True,
                                acquire_sources=False)
        observation = refused['concerns'][0]['observation']
        assert observation['local_state'] == 'UNKNOWN'
        assert observation['valid_for_seconds'] == 0
        assert 'READY source lifetime must exceed board_grace_seconds' in observation['reason']
        assert 'source_max_age_seconds' in observation['reason']

    sources['completion']['source_max_age_seconds'] = 1800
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


def test_incompatible_ready_concern_does_not_abort_other_concerns(tmp_path):
    board = tmp_path / 'ready.tsv'
    board.write_text('work\tRUNNING\ta\tb\tc\td\te\n')
    completion = tmp_path / 'completion.json'
    completion.write_text(json.dumps({'at': monitor.iso(NOW), 'subject': 'demo', 'state': 'COMPLETED'}))
    capacity = tmp_path / 'capacity.json'
    capacity.write_text(json.dumps({'samples': [{
        'at': monitor.iso(NOW), 'free_bytes': 100 * 2**30, 'total_bytes': 1000 * 2**30,
    }]}))
    manifest = work_manifest()
    manifest['concerns'].append({
        'id': 'healthy', 'question': 'work.records.concordance/v1', 'profile': 'work.records/v1',
        'required': True, 'description': 'A concern with compatible sources.',
    })
    configuration = work_configuration({
        'board': {'format': 'ready-tsv', 'path': board.name, 'source_max_age_seconds': 900,
                  'options': {'row': 'work'}},
        'completion': {'format': 'record-json', 'path': completion.name,
                       'options': {'axis': 'completion', 'subject': 'demo'}},
    })
    configuration['concerns']['healthy'] = {'sources': {'storage': {
        'format': 'capacity-json', 'path': capacity.name,
        'options': {'min_free_gib': 60, 'max_used_percent': 95},
    }}}

    document = monitor.check(manifest, configuration, tmp_path, NOW, True)
    observations = {row['id']: row['observation'] for row in document['concerns']}
    assert observations['test']['local_state'] == 'UNKNOWN'
    assert observations['test']['valid_for_seconds'] == 0
    assert 'increase source_max_age_seconds or reduce board_grace_seconds' in observations['test']['reason']
    assert observations['healthy']['local_state'] == 'OBSERVED'
    assert observations['healthy']['facts']['records']['storage']['state'] == 'ADEQUATE'

    metrics = '\n'.join(monitor.prometheus(document, NOW))
    assert 'concern="test",finding="observation_stale"} 1' in metrics
    assert 'concern="test",finding="board_disagrees"} 3' in metrics
    assert 'concern="healthy",finding="observation_stale"} 0' in metrics
    assert 'concern="healthy",finding="storage_headroom"} 0' in metrics
    group, = monitor.rules(document, configuration)['groups']
    assert {rule['annotations']['summary'].split(' ', 1)[0] for rule in group['rules']} == {
        'demo/test', 'demo/healthy',
    }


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


def test_stale_unrelated_source_does_not_suppress_fresh_storage_failure(tmp_path):
    board = tmp_path / 'ready.tsv'
    board.write_text('work\tRUNNING\ta\tb\tc\td\te\n')
    board_at = NOW - timedelta(seconds=629)
    os.utime(board, (board_at.timestamp(), board_at.timestamp()))
    capacity = tmp_path / 'capacity.json'
    capacity.write_text(json.dumps({'samples': [{
        'at': monitor.iso(NOW), 'free_bytes': 54 * 2**30, 'total_bytes': 1800 * 2**30,
    }]}))
    configuration = work_configuration({
        'board': {'format': 'ready-tsv', 'path': board.name, 'source_max_age_seconds': 600,
                  'options': {'row': 'work'}},
        'storage': {'format': 'capacity-json', 'path': capacity.name,
                    'options': {'min_free_gib': 60, 'max_used_percent': 95}},
    })
    document = monitor.check(work_manifest(), configuration, tmp_path, NOW, True)
    observation = document['concerns'][0]['observation']
    records = observation['facts']['records']
    assert records['board']['quality'] == 'STALE'
    assert records['storage']['quality'] == 'CURRENT'
    assert records['storage']['state'] == 'LOW'
    assert observation['valid_for_seconds'] == 0
    metrics = '\n'.join(monitor.prometheus(document, NOW))
    assert 'finding="observation_stale"} 1' in metrics
    assert 'finding="storage_headroom"} 1' in metrics

    scrape_at = NOW - timedelta(seconds=30)
    scrape_labels = 'site="example",job="node",instance="shared:9100",'
    corpus = '\n'.join(
        f'{line.replace("{", "{" + scrape_labels, 1)} {int(scrape_at.timestamp() * 1000)}'
        for line in monitor.prometheus(document, NOW)
    ) + '\n'
    group, = monitor.rules(document, configuration)['groups']
    rules = {rule['annotations']['summary'].split(' ', 1)[1].replace(' ', '_'): rule
             for rule in group['rules']}
    with promql_engine(tmp_path) as url:
        status, _ = engine_request(url + '/api/v1/import/prometheus', corpus.encode())
        assert status == 204
        status, _ = engine_request(url + '/internal/force_flush', b'')
        assert status == 200
        assert_engine_result(engine_query(url, rules['storage_headroom']['expr'], NOW), 1)
        assert_engine_result(engine_query(url, rules['observation_stale']['expr'], NOW), 1)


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


def test_absent_ready_row_is_unknown_and_rule_does_not_clear(tmp_path):
    board = tmp_path / 'ready.tsv'
    board.write_text('other\tRUNNING\ta\tb\tc\td\te\n')
    os.utime(board, (NOW.timestamp(), NOW.timestamp()))
    configuration = work_configuration({'board': {
        'format': 'ready-tsv', 'path': board.name, 'source_max_age_seconds': 600,
        'options': {'row': 'work'},
    }})
    document = monitor.check(work_manifest(), configuration, tmp_path, NOW, True)
    record = document['concerns'][0]['observation']['facts']['records']['board']
    assert record['quality'] == 'UNAVAILABLE'
    assert record['state'] == 'UNKNOWN'
    assert record['at'] is None
    metrics = '\n'.join(monitor.prometheus(document, NOW))
    assert 'finding="observation_stale"} 1' in metrics

    scrape_at = NOW - timedelta(seconds=30)
    scrape_labels = 'site="example",job="node",instance="shared:9100",'
    corpus = '\n'.join(
        f'{line.replace("{", "{" + scrape_labels, 1)} {int(scrape_at.timestamp() * 1000)}'
        for line in monitor.prometheus(document, NOW)
    ) + '\n'
    group, = monitor.rules(document, configuration)['groups']
    rules = {rule['annotations']['summary'].split(' ', 1)[1].replace(' ', '_'): rule
             for rule in group['rules']}
    with promql_engine(tmp_path) as url:
        status, _ = engine_request(url + '/api/v1/import/prometheus', corpus.encode())
        assert status == 204
        status, _ = engine_request(url + '/internal/force_flush', b'')
        assert status == 200
        assert_engine_result(engine_query(url, rules['observation_stale']['expr'], NOW), 1)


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


def engine_samples(site, consumer, observation_stale, producer_at, collector_live=True):
    labels = engine_labels(site)
    scrape_stamp = int((NOW - timedelta(seconds=30)).timestamp() * 1000)
    fresh_until = int((NOW + timedelta(seconds=180)).timestamp())
    samples = [
        f'currentness_vector_collector_live{{{labels}}} {int(collector_live)} {scrape_stamp}',
        f'constellation_work_records_fresh_until_seconds{{{labels}}} {fresh_until} {scrape_stamp}',
        f'constellation_work_record_fresh_until_seconds{{{labels},finding="consumer_refused"}} {fresh_until} {scrape_stamp}',
        f'constellation_work_record_fresh_until_seconds{{{labels},finding="observation_stale"}} {fresh_until} {scrape_stamp}',
        f'constellation_work_record_state{{{labels},finding="consumer_refused"}} {consumer} {scrape_stamp}',
        f'constellation_work_record_state{{{labels},finding="observation_stale"}} {observation_stale} {scrape_stamp}',
    ]
    if producer_at is not None:
        samples.insert(1, f'constellation_work_records_timestamp_seconds{{{labels}}} {int(producer_at.timestamp())} {scrape_stamp}')
    return '\n'.join(samples)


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
    finding_inputs = {
        'fresh-accepted-ok': (0, 0),
        'fresh-accepted-failing': (1, 0),
        'live-collector-old-source': (0, 0),
        'fresh-scrape-no-source-clock': (0, 0),
        'future-source-clock': (0, 0),
        'binding-refused-raw-active': (3, 1),
        'contradictory-fresh': (3, 1),
        'collector-dead': (0, 0),
    }
    samples = []
    inputs = {}
    expected = {}
    for case_number, case in enumerate(CURRENTNESS_VECTORS['cases']):
        source = case['in']
        age = source['source_age_s']
        producer_at = None if age is None else NOW - timedelta(seconds=age)
        consumer, observation_stale = finding_inputs[case['id']]
        collector_live = source['collector_live']
        site = f'case-{case_number}'
        samples.append(engine_samples(site, consumer, observation_stale, producer_at, collector_live))
        inputs[site] = (producer_at, consumer, observation_stale, collector_live)
        expected[site] = general_expected[case['id']]

    for number, vector in enumerate(CURRENTNESS_VECTORS['sites']['vector']):
        for key in ('A', 'B'):
            site = f'vector-{number}-{key.lower()}'
            source = vector[key]
            consumer = {'clear': 0, 'unknown': 3, 'failing': 1}[source['state']]
            observation_stale = 0 if source['fresh'] else 1
            producer_at = NOW - timedelta(seconds=30 if source['fresh'] else 3600)
            samples.append(engine_samples(site, consumer, observation_stale, producer_at))
            inputs[site] = (producer_at, consumer, observation_stale, True)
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
        for site, (producer_at, consumer, observation_stale, collector_live) in inputs.items():
            labels = engine_labels(site)
            raw_inputs = (
                (f'currentness_vector_collector_live{{{labels}}}', int(collector_live)),
                (f'constellation_work_records_timestamp_seconds{{{labels}}}',
                 None if producer_at is None else int(producer_at.timestamp())),
                (f'constellation_work_records_fresh_until_seconds{{{labels}}}', int((NOW + timedelta(seconds=180)).timestamp())),
                (f'constellation_work_record_fresh_until_seconds{{{labels},finding="consumer_refused"}}',
                 int((NOW + timedelta(seconds=180)).timestamp())),
                (f'constellation_work_record_fresh_until_seconds{{{labels},finding="observation_stale"}}',
                 int((NOW + timedelta(seconds=180)).timestamp())),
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
