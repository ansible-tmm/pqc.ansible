# GNU General Public License v3.0+

"""Offline client transcripts and report-boundary tests."""

from datetime import date
from pathlib import Path

import pytest

from ansible_collections.pqc.ansible.plugins.module_utils.pqc_profiles import load_profile, qualify
from ansible_collections.pqc.ansible.plugins.module_utils.pqc_runtime import (
    policy_advisory,
    runtime_evidence,
    tls_handshake,
)
from ansible_collections.pqc.ansible.plugins.modules.generate_cbom import transform_report
from ansible_collections.pqc.ansible.plugins.modules.normalize_pqc import _collect_findings


OPENSSL_35 = """Peer Temp Key: X25519, 253 bits
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Negotiated TLS1.3 group: X25519MLKEM768
    Resumption PSK: never-export-this
"""
SSH_SELECTION = 'debug1: kex: algorithm: curve25519-sha256\n'


def test_openssl_35_prefers_explicit_group_and_summary_suite():
    assert runtime_evidence([{'item': 8443, 'rc': 0, 'stdout': OPENSSL_35}]) == [{
        'service': 'tls', 'port': 8443, 'status': 'negotiated',
        'protocol': 'TLSv1.3', 'cipher': 'TLS_AES_256_GCM_SHA384',
        'key_exchange': 'X25519MLKEM768',
    }]


@pytest.mark.parametrize('label', ['Server Temp Key', 'Peer Temp Key'])
def test_temp_key_without_negotiated_group(label):
    output = f'{label}: X25519, 253 bits\n    Protocol  : TLSv1.2\n    Cipher    : ECDHE-RSA-AES128-GCM-SHA256'
    assert tls_handshake(output) == {
        'protocol': 'TLSv1.2', 'cipher': 'ECDHE-RSA-AES128-GCM-SHA256', 'key_exchange': 'X25519',
    }


def test_older_ecdh_output_keeps_named_curve():
    output = 'Server Temp Key: ECDH, prime256v1, 256 bits\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256'
    assert tls_handshake(output)['key_exchange'] == 'prime256v1'


def test_rejected_tls13_request_is_not_negotiated_even_with_protocol_label():
    rejected = """no peer certificate available
New, (NONE), Cipher is (NONE)
Protocol: TLSv1.3
Verify return code: 0 (ok)
"""
    for output, rc in [(rejected, 1), (rejected, 0), (OPENSSL_35, 124)]:
        assert tls_handshake(output, rc)['protocol'] == 'unknown'
        assert runtime_evidence([{'item': 443, 'rc': rc, 'stdout': output}])[0]['status'] == 'unavailable'


def test_incomplete_negotiations_do_not_claim_kex():
    results = [
        {'skipped': True},
        {'item': 443, 'rc': 124, 'stdout': OPENSSL_35},
        {'item': 636, 'rc': 0, 'stdout': 'Protocol: TLSv1.3\nCipher: 0000'},
    ]
    log = SSH_SELECTION + 'Host key verification failed.'
    assert runtime_evidence(results, 22, {'rc': 255, 'stderr': log}) == [
        {'service': 'tls', 'port': 443, 'status': 'unavailable'},
        {'service': 'tls', 'port': 636, 'status': 'unavailable'},
        {'service': 'ssh', 'port': 22, 'status': 'unavailable'},
    ]
    assert not runtime_evidence([])


def test_advisory_properties_do_not_change_findings_or_profile_decisions():
    original = {
        'host': 'fixture', 'collected_at': '2026-01-01T00:00:00Z',
        'crypto_policy': {'profile': 'LEGACY:PQ'},
        'sshd_first_kex': {'name': 'mlkem768x25519-sha256', 'posture': 'hybrid'},
        'sshd_crypto_lines': ['KexAlgorithms mlkem768x25519-sha256,curve25519-sha256'],
    }
    log = SSH_SELECTION + 'debug1: SSH2_MSG_NEWKEYS received\nPermission denied.'
    enhanced = dict(original, policy_advisory=policy_advisory('LEGACY:PQ'),
                    runtime_evidence=runtime_evidence([], 2222, {'rc': 255, 'stderr': log}))
    assert policy_advisory('LEGACY') and not policy_advisory('DEFAULT:LEGACY')
    before, after = transform_report(original), transform_report(enhanced)
    props = {entry['name']: entry['value'] for entry in after['properties']}
    assert props['ssh:first-kex'] == 'mlkem768x25519-sha256'
    assert props['pqc:runtime:ssh:2222:key-exchange'] == 'curve25519-sha256'
    assert 'LEGACY' in props['rhel:crypto-policy:advisory']
    assert before['components'] == after['components']
    assert _collect_findings(original) == _collect_findings(enhanced)
    profiles = list((Path(__file__).resolve().parents[4] / 'profiles').glob('*.yml'))
    assert profiles
    for path in profiles:
        profile = load_profile(str(path))
        groups = profile['scope']['groups']
        assert qualify(profile, {}, before, date(2030, 1, 1), groups) == qualify(
            profile, {}, after, date(2030, 1, 1), groups,
        )
