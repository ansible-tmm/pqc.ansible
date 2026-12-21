# GNU General Public License v3.0+

"""Drift comparison for two fleet reports and their CBOMs."""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import pytest

from ansible_collections.pqc.ansible.plugins.module_utils.pqc_drift import (
    compare_posture,
)


def _host(name, policy, kex):
    return {
        'host': {
            'name': name,
            'policy': policy,
            'first_kex': {'name': kex, 'posture': 'classical'},
        },
        'decisions': [],
    }


def _verdict(host, profile, verdict):
    return {'host': host, 'profile': profile, 'verdict': verdict}


def _report(hosts, verdicts):
    return {'hosts': hosts, 'verdicts': verdicts}


def _algorithm(name, primitive):
    return {
        'name': name,
        'cryptoProperties': {
            'assetType': 'algorithm',
            'algorithmProperties': {'primitive': primitive},
        },
    }


def _cbom(*components):
    return {'components': list(components)}


def _steady():
    report = _report(
        [_host('rhel01.example.com', 'DEFAULT', 'mlkem768x25519-sha256')],
        [_verdict('rhel01.example.com', 'nist-ir-8547', 'allow')],
    )
    cboms = {
        'rhel01.example.com.cbom.json': _cbom(_algorithm('RSA', 'pke')),
    }
    return report, cboms


def test_identical_posture_has_no_drift():
    report, cboms = _steady()
    result = compare_posture(report, report, cboms, cboms)
    assert result['drift'] == []
    assert result['regressions'] == []
    assert result['compared_cboms'] == 1
    assert result['unmatched_hosts'] == []
    assert result['unmatched_cboms'] == []


def _observed(*rows):
    host = _host('app', 'DEFAULT', 'mlkem768x25519-sha256')
    host['host']['runtime_evidence'] = [
        dict(service=service, port=port, status='negotiated' if kex else 'unavailable', key_exchange=kex)
        for service, port, kex in rows
    ]
    return _report([host], [])


def test_service_downgrade_hidden_by_unchanged_host_algorithm_inventory():
    hybrid = 'X25519MLKEM768'
    stable = [('tls', 8443, hybrid), ('tls', 9443, 'X25519')]
    baseline = _observed(('tls', 443, hybrid), *stable)
    current = _observed(*stable, ('tls', 443, 'X25519'))
    cboms = {'app': _cbom(_algorithm(hybrid, 'kem'), _algorithm('X25519', 'key-agree'))}
    result = compare_posture(baseline, current, cboms, cboms)
    assert not result['drift'] and not result['runtime_gaps']
    finding, = result['regressions']
    assert (finding['kind'], finding['host'], finding['service'], finding['port']) == ('runtime_kex', 'app', 'tls', 443)
    assert (finding['baseline'], finding['current']) == (hybrid, 'X25519')
    assert not compare_posture(current, baseline, cboms, cboms)['regressions']


@pytest.mark.parametrize('rows', [
    [], [('tls', 22, 'X25519')], [('ssh', 22, None)], [('ssh', 22, 'unknown')],
    [('ssh', 22, 'curve25519-sha256'), ('ssh', 22, 'mlkem768x25519-sha256')],
])
def test_missing_or_conflicting_runtime_evidence_is_not_a_downgrade(rows):
    baseline = _observed(('ssh', 22, 'mlkem768x25519-sha256'))
    result = compare_posture(baseline, _observed(*rows), {}, {})
    assert not result['regressions']
    assert [gap['port'] for gap in result['runtime_gaps']] == [22]


def test_allow_to_deny_is_drift():
    baseline, cboms = _steady()
    current = _report(
        [_host('rhel01.example.com', 'DEFAULT', 'mlkem768x25519-sha256')],
        [_verdict('rhel01.example.com', 'nist-ir-8547', 'deny')],
    )
    result = compare_posture(baseline, current, cboms, cboms)
    assert result['drift'] == [{
        'kind': 'verdict',
        'host': 'rhel01.example.com',
        'profile': 'nist-ir-8547',
        'baseline': 'allow',
        'current': 'deny',
    }]


def test_deprecated_to_deny_is_drift():
    baseline = _report(
        [_host('rhel01.example.com', 'DEFAULT', 'curve25519-sha256')],
        [_verdict('rhel01.example.com', 'nist-ir-8547', 'deprecated')],
    )
    current = _report(
        [_host('rhel01.example.com', 'DEFAULT', 'curve25519-sha256')],
        [_verdict('rhel01.example.com', 'nist-ir-8547', 'deny')],
    )
    result = compare_posture(baseline, current, {}, {})
    assert [item['kind'] for item in result['drift']] == ['verdict']
    assert result['drift'][0]['baseline'] == 'deprecated'
    assert result['drift'][0]['current'] == 'deny'


def test_allow_to_deprecated_is_not_drift():
    baseline, cboms = _steady()
    current = _report(
        [_host('rhel01.example.com', 'DEFAULT', 'mlkem768x25519-sha256')],
        [_verdict('rhel01.example.com', 'nist-ir-8547', 'deprecated')],
    )
    result = compare_posture(baseline, current, cboms, cboms)
    assert result['drift'] == []


def test_not_applicable_is_ignored():
    baseline = _report(
        [_host('rhel01.example.com', 'DEFAULT', 'curve25519-sha256')],
        [_verdict('rhel01.example.com', 'eu-pqc-high-risk', 'not_applicable')],
    )
    current = _report(
        [_host('rhel01.example.com', 'DEFAULT', 'curve25519-sha256')],
        [_verdict('rhel01.example.com', 'eu-pqc-high-risk', 'deny')],
    )
    result = compare_posture(baseline, current, {}, {})
    assert result['drift'] == []


def test_profile_only_on_one_side_is_not_drift():
    baseline = _report(
        [_host('rhel01.example.com', 'DEFAULT', 'curve25519-sha256')],
        [_verdict('rhel01.example.com', 'nist-ir-8547', 'allow')],
    )
    current = _report(
        [_host('rhel01.example.com', 'DEFAULT', 'curve25519-sha256')],
        [
            _verdict('rhel01.example.com', 'nist-ir-8547', 'allow'),
            _verdict('rhel01.example.com', 'pci-dss-12.3.3', 'deny'),
        ],
    )
    result = compare_posture(baseline, current, {}, {})
    assert result['drift'] == []


def test_host_only_in_one_report_does_not_fail():
    baseline, cboms = _steady()
    current = _report([], [])
    result = compare_posture(baseline, current, cboms, cboms)
    assert result['drift'] == []
    assert result['unmatched_hosts'] == [{
        'host': 'rhel01.example.com',
        'side': 'baseline',
    }]


def test_policy_and_first_kex_changes_are_drift():
    baseline = _report(
        [_host('rhel01.example.com', 'DEFAULT', 'curve25519-sha256')],
        [_verdict('rhel01.example.com', 'nist-ir-8547', 'allow')],
    )
    current = _report(
        [_host('rhel01.example.com', 'DEFAULT:PQ', 'mlkem768x25519-sha256')],
        [_verdict('rhel01.example.com', 'nist-ir-8547', 'allow')],
    )
    result = compare_posture(baseline, current, {}, {})
    assert result['drift'] == [
        {
            'kind': 'first_kex',
            'host': 'rhel01.example.com',
            'baseline': 'curve25519-sha256',
            'current': 'mlkem768x25519-sha256',
        },
        {
            'kind': 'policy',
            'host': 'rhel01.example.com',
            'baseline': 'DEFAULT',
            'current': 'DEFAULT:PQ',
        },
    ]


def test_new_classical_public_key_is_drift():
    baseline_cbom = _cbom(_algorithm('RSA', 'pke'))
    current_cbom = _cbom(
        _algorithm('rsa', 'pke'),
        _algorithm('ECDSA', 'signature'),
        _algorithm('ML-KEM-768', 'kem'),
        _algorithm('X25519MLKEM768', 'kem'),
        _algorithm('AES-256-GCM', 'ae'),
    )
    report, _cboms = _steady()
    result = compare_posture(
        report,
        report,
        {'rhel01.example.com.cbom.json': baseline_cbom},
        {'rhel01.example.com.cbom.json': current_cbom},
    )
    assert result['drift'] == [{
        'kind': 'classical_algorithm',
        'cbom': 'rhel01.example.com.cbom.json',
        'name': 'ECDSA',
    }]


def test_cbom_only_in_one_directory_does_not_fail():
    report, _cboms = _steady()
    result = compare_posture(
        report,
        report,
        {'old.cbom.json': _cbom(_algorithm('RSA', 'pke'))},
        {'new.cbom.json': _cbom(_algorithm('ECDSA', 'signature'))},
    )
    assert result['drift'] == []
    assert result['unmatched_cboms'] == [
        {'cbom': 'new.cbom.json', 'side': 'current'},
        {'cbom': 'old.cbom.json', 'side': 'baseline'},
    ]


def test_inputs_must_be_dicts():
    with pytest.raises(TypeError, match='baseline_report must be a dict'):
        compare_posture([], {}, {}, {})


def test_assurance_rejects_incomplete_documents():
    report = _report([], [])
    with pytest.raises(ValueError, match='baseline report requires a hosts list'):
        compare_posture({}, report, {}, {}, require_evidence=True)
    with pytest.raises(ValueError, match='current db.cbom.json requires CycloneDX components'):
        compare_posture(report, report, {}, {'db.cbom.json': {'bomFormat': 'CycloneDX'}}, require_evidence=True)


def test_regressions_are_directional_and_actionable():
    good = _report(
        [_host('db', 'DEFAULT:PQ', 'mlkem768x25519-sha256')],
        [_verdict('db', 'nist-ir-8547', 'allow')],
    )
    bad = _report(
        [_host('db', 'DEFAULT', 'curve25519-sha256')],
        [_verdict('db', 'nist-ir-8547', 'deny')],
    )
    findings = compare_posture(good, bad, {}, {})['regressions']
    assert [item['kind'] for item in findings] == ['first_kex', 'policy', 'verdict']
    assert all(item['host'] == 'db' and item['action'] for item in findings)
    upgrade = compare_posture(bad, good, {}, {})
    assert len(upgrade['drift']) == 2
    assert not upgrade['regressions']
    unknown = _report([_host('db', 'unknown', '')], [])
    assert not compare_posture(good, unknown, {}, {})['regressions']


def test_loss_of_last_pq_exchange_even_with_existing_classical_fallback():
    fallback = _algorithm('X25519', 'key-agree')
    signature = _algorithm('ML-DSA-65', 'signature')
    hybrid = _algorithm('X25519MLKEM768', 'kem')
    before = {'db.cbom.json': _cbom(hybrid, fallback, signature, hybrid)}
    after = {'db.cbom.json': _cbom(signature, fallback)}
    result = compare_posture({}, {}, before, after)
    assert not result['drift']
    loss, = result['regressions']
    assert loss['kind'] == 'pqc_loss'
    assert loss['purpose'] == 'key_exchange'
    assert loss['cbom'] == 'db.cbom.json'
    assert loss['baseline'] == ['X25519MLKEM768']
    assert loss['current'] == []
    replacement = _algorithm('ML-KEM-1024', 'key-agree')
    after['db.cbom.json'] = _cbom(replacement, signature)
    assert not compare_posture({}, {}, before, after)['regressions']


def test_new_classical_regression_deduplicated_and_unmatched_cboms_ignored():
    before = {'db.cbom.json': _cbom(), 'gone.cbom.json': _cbom(_algorithm('ML-KEM-768', 'kem'))}
    after = {'db.cbom.json': _cbom(_algorithm('RSA', 'pke'), _algorithm('rsa', 'pke'))}
    result = compare_posture({}, {}, before, after)
    finding, = result['regressions']
    assert finding['kind'] == 'classical_algorithm'
    assert finding['name'] == 'RSA'
    assert result['compared_cboms'] == 1
