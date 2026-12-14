from datetime import timedelta
import importlib.util
import json
from pathlib import Path


module = importlib.util.spec_from_file_location('work_records', Path(__file__).with_name('constellation-work-records.py'))
monitor = importlib.util.module_from_spec(module)
module.loader.exec_module(monitor)
NOW = monitor.clock('2026-12-14T10:45:00Z')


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


def test_rule_group_has_explicit_interval_and_future_samples_cannot_clear():
    report = {'project': 'demo', 'concerns': [{'id': 'test'}]}
    settings = {'metrics': {'site': 'example', 'job': 'node', 'instance': 'example:9100',
                            'runbook': 'https://example.invalid/work#records'},
                'concerns': {'test': {'sources': {'consumption': {}}}}}
    group, = monitor.rules(report, settings)['groups']
    assert group['interval'] == '30s'
    assert all(' >= 0)' in rule['expr'] for rule in group['rules'])
