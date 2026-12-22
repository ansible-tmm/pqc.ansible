# GNU General Public License v3.0+

"""Unit tests for normalize_pqc module."""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import json
import os
import tempfile
import pytest
from unittest.mock import patch

from ansible.module_utils import basic
from ansible.module_utils.common.text.converters import to_bytes


def set_module_args(args):
    """Prepare module args for AnsibleModule instantiation."""
    args = json.dumps({'ANSIBLE_MODULE_ARGS': args})
    basic._ANSIBLE_ARGS = to_bytes(args)
    if hasattr(basic, '_ANSIBLE_PROFILE'):
        # Ansible 2.19+ rejects the historical 'json' profile name.
        basic._ANSIBLE_PROFILE = 'legacy'


class AnsibleExitJson(Exception):
    pass


class AnsibleFailJson(Exception):
    pass


def exit_json(*args, **kwargs):
    if 'changed' not in kwargs:
        kwargs['changed'] = False
    raise AnsibleExitJson(kwargs)


def fail_json(*args, **kwargs):
    kwargs['failed'] = True
    raise AnsibleFailJson(kwargs)


@pytest.fixture(autouse=True)
def patch_module():
    with patch.object(basic.AnsibleModule, 'exit_json', exit_json):
        with patch.object(basic.AnsibleModule, 'fail_json', fail_json):
            yield


CRYPTO_REPORT_PQC_READY = {
    'host': 'pqc-ready-host',
    'collected_at': '2026-06-01T12:00:00Z',
    'openssl_version': 'OpenSSL 3.5.0 8 Apr 2025',
    'openssl_version_rc': 0,
    'openssl_tls1_3_groups': 'X25519MLKEM768:MLKEM768:X25519:P-256:P-384',
    'openssl_tls1_3_groups_rc': 0,
    'openssl_kem_algorithms': 'ML-KEM-768 @ default\nX25519MLKEM768 @ default\n',
    'openssl_kem_algorithms_rc': 0,
    'openssl_providers': 'Providers:\n  default\n    name: OpenSSL Default Provider\n    status: active\n',
    'openssl_providers_rc': 0,
    'os_release': {
        'present': True,
        'id': 'rhel',
        'id_like': 'fedora',
        'version_id': '10.1',
        'pretty_name': 'Red Hat Enterprise Linux 10.1',
    },
    'openssl_packages': {'openssl': [{'version': '3.5.0', 'release': '1.el9', 'arch': 'x86_64'}]},
    'crypto_policy': {
        'profile': 'DEFAULT:PQ',
        'fips_enabled': False,
        'fips_output': '',
        'local_overrides': ['/etc/crypto-policies/local.d/pqc.txt'],
    },
    'ssh_host_keys': [],
    'system_certificates': [],
    'tls_services': [],
    'nginx_present': False,
    'nginx_certificates': [],
    'sshd_crypto_lines': [
        'KexAlgorithms mlkem768x25519-sha256,curve25519-sha256',
        'HostKeyAlgorithms ssh-mldsa65,ssh-ed25519',
        'HostKey /etc/ssh/ssh_host_mldsa65_key',
    ],
    'sshd_crypto_lines_commented': [],
    'web_servers': {
        'nginx': {'present': True, 'protocol_lines': ['ssl_protocols TLSv1.3;']},
        'httpd': {'present': True, 'protocol_lines': ['SSLProtocol -all +TLSv1.3']},
    },
    'tls13_probes': [{
        'port': 443,
        'handshake_ok': True,
        'protocol': 'TLSv1.3',
        'cipher': 'TLS_AES_256_GCM_SHA384',
        'key_exchange': 'X25519MLKEM768',
    }],
    'rpm_pq': {
        'rpm_present': True,
        'rpm_version': 'RPM version 4.16.1.3',
        'query_lines': [
            'dnf-plugin-multisig-4.3.0-26.el9.noarch',
            'pqrpm-4.19.1.1-4.el9.x86_64',
        ],
        'pqrpm_rpmkeys': True,
    },
}

CRYPTO_REPORT_VULNERABLE = {
    'host': 'vulnerable-host',
    'collected_at': '2026-06-01T12:00:00Z',
    'openssl_version': 'OpenSSL 3.0.7 1 Nov 2022',
    'openssl_version_rc': 0,
    'openssl_tls1_3_groups': 'X25519:P-256:P-384',
    'openssl_tls1_3_groups_rc': 0,
    'openssl_packages': {'openssl': [{'version': '3.0.7', 'release': '1.el9', 'arch': 'x86_64'}]},
    'crypto_policy': {
        'profile': 'DEFAULT',
        'fips_enabled': False,
        'fips_output': 'FIPS mode is disabled.',
        'local_overrides': [],
    },
    'ssh_host_keys': [
        {'path': '/etc/ssh/ssh_host_rsa_key.pub', 'bits': 3072, 'fingerprint': 'SHA256:abc', 'algorithm': 'RSA', 'risk': 'quantum_vulnerable'},
        {'path': '/etc/ssh/ssh_host_ed25519_key.pub', 'bits': 256, 'fingerprint': 'SHA256:def', 'algorithm': 'ED25519', 'risk': 'quantum_vulnerable'},
    ],
    'system_certificates': [
        {'path': '/etc/pki/tls/certs/server.pem', 'subject': 'CN=vulnerable-host', 'issuer': 'CN=CA', 'expires': 'Dec 2027', 'signature_algorithm': 'sha256WithRSAEncryption', 'public_key_algorithm': 'rsaEncryption', 'public_key_size': 2048, 'risk': 'quantum_vulnerable'},
    ],
    'tls_services': [
        {'port': 443, 'protocol': 'TLSv1.3', 'cipher': 'TLS_AES_256_GCM_SHA384', 'key_exchange': 'X25519', 'key_exchange_risk': 'quantum_vulnerable', 'peer_signature': 'RSA-PSS', 'server_signature': 'RSA-PSS'},
    ],
    'nginx_present': False,
    'nginx_certificates': [],
    'sshd_crypto_lines': [
        'KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256',
        'HostKeyAlgorithms ssh-ed25519,rsa-sha2-512',
        'HostKey /etc/ssh/ssh_host_ed25519_key',
    ],
    'sshd_crypto_lines_commented': [],
    'os_release': {
        'present': True,
        'id': 'rhel',
        'version_id': '8.10',
        'pretty_name': 'Red Hat Enterprise Linux 8.10',
    },
    'openssl_kem_algorithms': 'RSA\nX25519\n',
    'openssl_kem_algorithms_rc': 0,
    'openssl_providers': 'Providers:\n  base\n    name: OpenSSL Base Provider\n    status: active\n',
    'openssl_providers_rc': 0,
    'web_servers': {
        'nginx': {'present': True, 'protocol_lines': ['ssl_protocols TLSv1.2 TLSv1.3;']},
        'httpd': {'present': False, 'protocol_lines': []},
    },
    'tls13_probes': [{
        'port': 443,
        'handshake_ok': False,
        'protocol': 'unknown',
        'cipher': 'unknown',
        'key_exchange': 'unknown',
    }],
    'rpm_pq': {
        'rpm_present': True,
        'rpm_version': 'RPM version 4.16.1.3',
        'query_lines': [
            'package dnf-plugin-multisig is not installed',
            'package python3-dnf-plugin-multisig is not installed',
            'package pqrpm is not installed',
        ],
        'pqrpm_rpmkeys': False,
    },
}

CRYPTO_REPORT_EMPTY = {
    'host': 'empty-host',
    'collected_at': '2026-06-01T12:00:00Z',
    'openssl_version': '',
    'openssl_version_rc': -1,
    'openssl_tls1_3_groups': '',
    'openssl_tls1_3_groups_rc': -1,
    'openssl_packages': {},
    'crypto_policy': {},
    'ssh_host_keys': [],
    'system_certificates': [],
    'tls_services': [],
    'nginx_present': False,
    'nginx_certificates': [],
    'sshd_crypto_lines': [],
    'sshd_crypto_lines_commented': [],
}


def _run_module(crypto_report, **extra_args):
    """Run normalize_pqc with the given crypto_report and return the result."""
    import importlib
    module_path = os.path.join(
        os.path.dirname(__file__), '..', '..', '..', '..',
        'plugins', 'modules', 'normalize_pqc.py',
    )
    spec = importlib.util.spec_from_file_location('normalize_pqc', module_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    args = {'crypto_report': crypto_report}
    args.update(extra_args)
    set_module_args(args)

    with pytest.raises(AnsibleExitJson) as exc_info:
        mod.main()

    return exc_info.value.args[0]


class TestNormalizePQCReadyHost:
    """Tests for a PQC-ready host (OpenSSL 3.5, ML-KEM groups)."""

    def test_openssl_mlkem_pass(self):
        result = _run_module(CRYPTO_REPORT_PQC_READY)
        mlkem_findings = [f for f in result['findings'] if f['rule_id'] == 'pqc_openssl_mlkem_support']
        assert len(mlkem_findings) == 1
        assert mlkem_findings[0]['status'] == 'pass'

    def test_openssl_version_pass(self):
        result = _run_module(CRYPTO_REPORT_PQC_READY)
        version_findings = [f for f in result['findings'] if f['rule_id'] == 'pqc_openssl_version']
        assert len(version_findings) == 1
        assert version_findings[0]['status'] == 'pass'

    def test_crypto_policy_pass(self):
        result = _run_module(CRYPTO_REPORT_PQC_READY)
        policy_findings = [f for f in result['findings'] if f['rule_id'] == 'pqc_crypto_policy_profile']
        assert len(policy_findings) == 1
        assert policy_findings[0]['status'] == 'pass'

    def test_checklist_passes(self):
        result = _run_module(CRYPTO_REPORT_PQC_READY)
        by_id = {f['rule_id']: f for f in result['findings']}
        for rule_id in (
            'pqc_os_release',
            'pqc_openssl_kem768',
            'pqc_openssl_providers',
            'pqc_sshd_kex_mlkem768_priority',
            'pqc_sshd_hostkey_algorithms',
            'pqc_nginx_tls13',
            'pqc_httpd_tls13',
            'pqc_tls13_handshake',
            'pqc_rpm_multisig_plugin',
            'pqc_rpm_v6_signatures',
        ):
            assert by_id[rule_id]['status'] == 'pass', rule_id

    def test_high_compliance_score(self):
        result = _run_module(CRYPTO_REPORT_PQC_READY)
        assert result['summary']['compliance_score'] == 100.0

    def test_host_field_set(self):
        result = _run_module(CRYPTO_REPORT_PQC_READY)
        for finding in result['findings']:
            assert finding['host'] == 'pqc-ready-host'


class TestNormalizePQCVulnerableHost:
    """Tests for a non-PQC-ready host (OpenSSL 3.0, classical algorithms)."""

    def test_openssl_mlkem_fail(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        mlkem = [f for f in result['findings'] if f['rule_id'] == 'pqc_openssl_mlkem_support']
        assert mlkem[0]['status'] == 'fail'

    def test_openssl_version_fail(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        version = [f for f in result['findings'] if f['rule_id'] == 'pqc_openssl_version']
        assert version[0]['status'] == 'fail'

    def test_ssh_keys_vulnerable(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        ssh_findings = [f for f in result['findings'] if f['rule_id'].startswith('pqc_ssh_hostkey_')]
        assert len(ssh_findings) == 2
        assert all(f['status'] == 'fail' for f in ssh_findings)

    def test_certificate_vulnerable(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        cert_findings = [f for f in result['findings'] if f['rule_id'].startswith('pqc_cert_')]
        assert len(cert_findings) == 1
        assert cert_findings[0]['status'] == 'fail'

    def test_tls_service_vulnerable(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        tls_findings = [f for f in result['findings'] if f['rule_id'].startswith('pqc_tls_service_port_')]
        assert len(tls_findings) == 1
        assert tls_findings[0]['status'] == 'fail'

    def test_sshd_kex_no_pqc(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        sshd = [f for f in result['findings'] if f['rule_id'] == 'pqc_sshd_kex_algorithms']
        assert sshd[0]['status'] == 'fail'

    def test_crypto_policy_fail(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        policy = [f for f in result['findings'] if f['rule_id'] == 'pqc_crypto_policy_profile']
        assert policy[0]['status'] == 'fail'

    def test_low_compliance_score(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        assert result['summary']['compliance_score'] < 10

    def test_total_findings_count(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        assert result['summary']['total'] >= 8


class TestNormalizePQCEmptyReport:
    """Tests for an empty/minimal crypto report."""

    def test_produces_at_least_openssl_findings(self):
        result = _run_module(CRYPTO_REPORT_EMPTY)
        assert result['summary']['total'] >= 2

    def test_openssl_fails_when_empty(self):
        result = _run_module(CRYPTO_REPORT_EMPTY)
        mlkem = [f for f in result['findings'] if f['rule_id'] == 'pqc_openssl_mlkem_support']
        assert mlkem[0]['status'] == 'fail'

    def test_no_certificates_means_no_cert_findings(self):
        result = _run_module(CRYPTO_REPORT_EMPTY)
        cert_findings = [f for f in result['findings'] if f['rule_id'].startswith('pqc_cert_')]
        assert len(cert_findings) == 0

    def test_sshd_not_checked_when_no_config(self):
        result = _run_module(CRYPTO_REPORT_EMPTY)
        sshd = [f for f in result['findings'] if f['rule_id'] == 'pqc_sshd_kex_algorithms']
        assert sshd[0]['status'] == 'not_checked'


class TestNormalizePQCCFFCompliance:
    """Verify CFF v1.0.0 structural compliance."""

    def test_all_findings_have_required_fields(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        for f in result['findings']:
            assert 'rule_id' in f
            assert 'stig_id' in f
            assert 'cis_id' in f
            assert 'cce_id' in f
            assert 'cci_id' in f
            assert 'title' in f
            assert 'status' in f
            assert 'severity' in f
            assert 'category' in f
            assert 'evidence' in f
            assert 'remediation' in f

    def test_all_findings_have_dashboard_metadata(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        for f in result['findings']:
            assert 'scanner' in f, f"Missing 'scanner' in {f['rule_id']}"
            assert f['scanner'] == 'custom'
            assert 'disruption' in f, f"Missing 'disruption' in {f['rule_id']}"
            assert f['disruption'] in ('low', 'medium', 'high')
            assert 'aap_impact' in f, f"Missing 'aap_impact' in {f['rule_id']}"
            assert f['aap_impact'] in ('safe', 'caution', 'breaks-connectivity')
            assert 'aap_impact_reason' in f, f"Missing 'aap_impact_reason' in {f['rule_id']}"

    def test_scan_metadata_has_certification(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        meta = result['scan_metadata']
        assert 'certification' in meta
        assert meta['certification']['status'] == 'uncertified'

    def test_scan_metadata_framework(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        assert result['scan_metadata']['framework'] == 'CUSTOM'

    def test_custom_scan_id(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE, scan_id='test-scan-123')
        assert result['scan_metadata']['scan_id'] == 'test-scan-123'

    def test_certification_parameters(self):
        result = _run_module(
            CRYPTO_REPORT_VULNERABLE,
            certification_status='conformant',
            certification_authority='Test Authority',
        )
        cert = result['scan_metadata']['certification']
        assert cert['status'] == 'conformant'
        assert cert['authority'] == 'Test Authority'

    def test_evidence_structure(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        for f in result['findings']:
            ev = f['evidence']
            assert 'actual_value' in ev
            assert 'expected_value' in ev

    def test_remediation_availability(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        by_id = {f['rule_id']: f for f in result['findings']}
        assert by_id['pqc_crypto_policy_profile']['remediation']['available'] is True
        assert by_id['pqc_crypto_policy_profile']['remediation']['role'] == 'remediate_crypto_policy'
        assert by_id['pqc_sshd_kex_algorithms']['remediation']['available'] is True
        assert by_id['pqc_sshd_kex_algorithms']['remediation']['role'] == 'remediate_crypto_policy'
        assert by_id['pqc_openssl_version']['remediation']['available'] is False
        cert_findings = [f for f in result['findings'] if f['rule_id'].startswith('pqc_cert_')]
        assert cert_findings[0]['remediation']['available'] is False
        tls_findings = [f for f in result['findings'] if f['rule_id'].startswith('pqc_tls_service_port_')]
        assert tls_findings[0]['remediation']['available'] is False


class TestNormalizePQCAAPimpact:
    """Verify AAP-impact classification for connectivity-sensitive rules."""

    def test_openssl_rules_are_caution(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        for rule_id in ('pqc_openssl_mlkem_support', 'pqc_openssl_version'):
            f = [f for f in result['findings'] if f['rule_id'] == rule_id][0]
            assert f['aap_impact'] == 'caution', f"{rule_id} should be caution"

    def test_sshd_kex_is_caution(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        f = [f for f in result['findings'] if f['rule_id'] == 'pqc_sshd_kex_algorithms'][0]
        assert f['aap_impact'] == 'caution'

    def test_crypto_policy_is_caution(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        f = [f for f in result['findings'] if f['rule_id'] == 'pqc_crypto_policy_profile'][0]
        assert f['aap_impact'] == 'caution'

    def test_ssh_hostkeys_are_caution(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        ssh_findings = [f for f in result['findings'] if f['rule_id'].startswith('pqc_ssh_hostkey_')]
        assert len(ssh_findings) > 0
        for f in ssh_findings:
            assert f['aap_impact'] == 'caution', f"{f['rule_id']} should be caution"

    def test_system_certs_are_caution(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        cert_findings = [f for f in result['findings'] if f['rule_id'].startswith('pqc_cert_')]
        assert len(cert_findings) > 0
        for f in cert_findings:
            assert f['aap_impact'] == 'caution', f"{f['rule_id']} should be caution"

    def test_tls_services_are_caution(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        tls_findings = [f for f in result['findings'] if f['rule_id'].startswith('pqc_tls_service_port_')]
        assert len(tls_findings) > 0
        for f in tls_findings:
            assert f['aap_impact'] == 'caution', f"{f['rule_id']} should be caution"

    def test_nginx_certs_would_be_safe(self):
        """Nginx certificates should be classified as safe (AAP uses SSH, not nginx)."""
        report = dict(CRYPTO_REPORT_VULNERABLE)
        report['nginx_certificates'] = [
            {'path': '/etc/nginx/ssl/cert.pem', 'public_key_type': 'RSA', 'public_key_size': '2048', 'signature_algorithm': 'sha256WithRSAEncryption'},
        ]
        result = _run_module(report)
        nginx_findings = [f for f in result['findings'] if f['rule_id'].startswith('pqc_nginx_cert_')]
        assert len(nginx_findings) > 0
        for f in nginx_findings:
            assert f['aap_impact'] == 'safe', f"{f['rule_id']} should be safe"


class TestNormalizePQCOutputFile:
    """Test output file writing."""

    def test_writes_json_file(self):
        with tempfile.NamedTemporaryFile(suffix='.json', delete=False) as tmp:
            tmp_path = tmp.name

        try:
            result = _run_module(CRYPTO_REPORT_PQC_READY, output_file=tmp_path)
            assert result['output_file'] == tmp_path
            with open(tmp_path) as f:
                data = json.load(f)
            assert data['version'] == '1.0.0'
            assert len(data['findings']) > 0
        finally:
            os.unlink(tmp_path)


class TestPqcScoringRules:
    """Version tuples and token matches, not substring searches."""

    def test_openssl_3_4_1_fails_version_rule(self):
        report = dict(CRYPTO_REPORT_VULNERABLE)
        report['openssl_version'] = 'OpenSSL 3.4.1 1 Jan 2025'
        result = _run_module(report)
        version = [f for f in result['findings'] if f['rule_id'] == 'pqc_openssl_version']
        assert version[0]['status'] == 'fail'

    def test_openssl_3_10_passes_version_rule(self):
        report = dict(CRYPTO_REPORT_VULNERABLE)
        report['openssl_version'] = 'OpenSSL 3.10.0 1 Jan 2026'
        result = _run_module(report)
        version = [f for f in result['findings'] if f['rule_id'] == 'pqc_openssl_version']
        assert version[0]['status'] == 'pass'

    def test_override_path_containing_pqc_does_not_pass(self):
        report = dict(CRYPTO_REPORT_VULNERABLE)
        report['crypto_policy'] = {
            'profile': 'DEFAULT',
            'fips_enabled': False,
            'fips_output': '',
            'local_overrides': ['/etc/crypto-policies/local.d/pqc.txt'],
        }
        result = _run_module(report)
        policy = [f for f in result['findings'] if f['rule_id'] == 'pqc_crypto_policy_profile']
        assert policy[0]['status'] == 'fail'

    def test_sntrup_kex_passes(self):
        report = dict(CRYPTO_REPORT_VULNERABLE)
        report['sshd_crypto_lines'] = [
            'KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256',
        ]
        result = _run_module(report)
        sshd = [f for f in result['findings'] if f['rule_id'] == 'pqc_sshd_kex_algorithms']
        assert sshd[0]['status'] == 'pass'

    def test_test_pq_subpolicy_passes_on_rhel_9_7(self):
        report = dict(CRYPTO_REPORT_VULNERABLE)
        report['os_release'] = {
            'present': True,
            'id': 'rhel',
            'version_id': '9.7',
            'pretty_name': 'Red Hat Enterprise Linux 9.7',
        }
        report['crypto_policy'] = {
            'profile': 'DEFAULT:TEST-PQ',
            'fips_enabled': False,
            'fips_output': '',
            'local_overrides': [],
        }
        result = _run_module(report)
        policy = [f for f in result['findings'] if f['rule_id'] == 'pqc_crypto_policy_profile']
        os_finding = [f for f in result['findings'] if f['rule_id'] == 'pqc_os_release']
        assert policy[0]['status'] == 'pass'
        assert os_finding[0]['status'] == 'pass'

    def test_default_policy_passes_only_on_native_rhel(self):
        native = dict(CRYPTO_REPORT_VULNERABLE)
        native['os_release'] = {'present': True, 'id': 'rhel', 'version_id': '10.1'}
        native['crypto_policy'] = {
            'profile': 'DEFAULT',
            'fips_enabled': False,
            'fips_output': '',
            'local_overrides': [],
        }
        native_result = _run_module(native)
        native_policy = [f for f in native_result['findings'] if f['rule_id'] == 'pqc_crypto_policy_profile']
        assert native_policy[0]['status'] == 'pass'

        transitional = dict(native)
        transitional['os_release'] = {'present': True, 'id': 'rhel', 'version_id': '9.7'}
        transitional_result = _run_module(transitional)
        transitional_policy = [
            f for f in transitional_result['findings'] if f['rule_id'] == 'pqc_crypto_policy_profile'
        ]
        assert transitional_policy[0]['status'] == 'fail'

    def test_no_pq_fails_on_native_rhel(self):
        report = dict(CRYPTO_REPORT_PQC_READY)
        report['crypto_policy'] = {
            'profile': 'DEFAULT:NO-PQ',
            'fips_enabled': False,
            'fips_output': '',
            'local_overrides': [],
        }
        result = _run_module(report)
        policy = [f for f in result['findings'] if f['rule_id'] == 'pqc_crypto_policy_profile']
        assert policy[0]['status'] == 'fail'

    def test_mlkem768_listed_but_not_first_fails(self):
        report = dict(CRYPTO_REPORT_PQC_READY)
        report['sshd_crypto_lines'] = [
            'KexAlgorithms curve25519-sha256,mlkem768x25519-sha256',
        ]
        result = _run_module(report)
        priority = [f for f in result['findings'] if f['rule_id'] == 'pqc_sshd_kex_mlkem768_priority']
        assert priority[0]['status'] == 'fail'
        assert 'not first' in priority[0]['evidence']['message']

    def test_rpm6_passes_without_pqrpm(self):
        report = dict(CRYPTO_REPORT_VULNERABLE)
        report['rpm_pq'] = {
            'rpm_present': True,
            'rpm_version': 'RPM version 6.0.0',
            'query_lines': ['package pqrpm is not installed'],
            'pqrpm_rpmkeys': False,
        }
        result = _run_module(report)
        signatures = [f for f in result['findings'] if f['rule_id'] == 'pqc_rpm_v6_signatures']
        plugin = [f for f in result['findings'] if f['rule_id'] == 'pqc_rpm_multisig_plugin']
        assert signatures[0]['status'] == 'pass'
        assert plugin[0]['status'] == 'fail'

    def test_absent_web_server_is_not_applicable(self):
        result = _run_module(CRYPTO_REPORT_VULNERABLE)
        httpd = [f for f in result['findings'] if f['rule_id'] == 'pqc_httpd_tls13']
        nginx = [f for f in result['findings'] if f['rule_id'] == 'pqc_nginx_tls13']
        assert httpd[0]['status'] == 'not_applicable'
        assert nginx[0]['status'] == 'fail'

    def test_nginx_tls_remediation_available_only_when_nginx_present(self):
        report = dict(CRYPTO_REPORT_VULNERABLE)
        report['nginx_present'] = True
        result = _run_module(report)
        tls = [f for f in result['findings'] if f['rule_id'].startswith('pqc_tls_service_port_')]
        assert tls[0]['remediation']['available'] is True
        assert tls[0]['remediation']['role'] == 'remediate_nginx_tls'
        assert 'does not reissue' in tls[0]['fix_text'].lower()


class TestRawAlgorithmScoring:
    """Score the strings discovery stores, not a precomputed risk label."""

    def test_ml_dsa_65_certificate_passes(self):
        report = dict(CRYPTO_REPORT_VULNERABLE)
        report['system_certificates'] = [{
            'path': '/etc/pki/tls/certs/server.pem',
            'subject': 'CN=pqc',
            'issuer': 'CN=CA',
            'expires': 'Dec 2027',
            'signature_algorithm': 'ML-DSA-65',
            'public_key_algorithm': 'ML-DSA-65',
            'public_key_size': 0,
            'risk': 'unknown',
        }]
        result = _run_module(report)
        certs = [f for f in result['findings'] if f['rule_id'].startswith('pqc_cert_')]
        assert certs[0]['status'] == 'pass'

    def test_mixed_certificate_fails_on_the_weaker_algorithm(self):
        report = dict(CRYPTO_REPORT_VULNERABLE)
        report['system_certificates'] = [{
            'path': '/etc/pki/tls/certs/server.pem',
            'subject': 'CN=mixed',
            'issuer': 'CN=CA',
            'expires': 'Dec 2027',
            'signature_algorithm': 'sha256WithRSAEncryption',
            'public_key_algorithm': 'ML-DSA-65',
            'public_key_size': 0,
        }]
        result = _run_module(report)
        certs = [f for f in result['findings'] if f['rule_id'].startswith('pqc_cert_')]
        assert certs[0]['status'] == 'fail'
        assert 'posture classical' in certs[0]['evidence']['actual_value']

    def test_certificate_with_unknown_signature_fails(self):
        report = dict(CRYPTO_REPORT_VULNERABLE)
        report['system_certificates'] = [{
            'path': '/etc/pki/tls/certs/server.pem',
            'subject': 'CN=partial',
            'issuer': 'CN=CA',
            'expires': 'Dec 2027',
            'public_key_algorithm': 'ML-DSA-65',
            'public_key_size': 0,
        }]
        result = _run_module(report)
        certs = [f for f in result['findings'] if f['rule_id'].startswith('pqc_cert_')]
        assert certs[0]['status'] == 'fail'
        assert 'posture unknown' in certs[0]['evidence']['actual_value']

    def test_negotiated_mlkem_group_passes(self):
        report = dict(CRYPTO_REPORT_VULNERABLE)
        report['tls_services'] = [{
            'port': 443,
            'protocol': 'TLSv1.3',
            'cipher': 'TLS_AES_256_GCM_SHA384',
            'key_exchange': 'X25519MLKEM768',
            'key_exchange_risk': 'unknown',
        }]
        result = _run_module(report)
        tls = [f for f in result['findings'] if f['rule_id'].startswith('pqc_tls_service_port_')]
        assert tls[0]['status'] == 'pass'

    def test_unknown_key_exchange_fails(self):
        report = dict(CRYPTO_REPORT_VULNERABLE)
        report['tls_services'] = [{
            'port': 443,
            'protocol': 'TLSv1.3',
            'cipher': 'TLS_AES_256_GCM_SHA384',
            'key_exchange': 'unknown',
        }]
        result = _run_module(report)
        tls = [f for f in result['findings'] if f['rule_id'].startswith('pqc_tls_service_port_')]
        assert tls[0]['status'] == 'fail'

    def test_nginx_certificate_uses_public_key_field(self):
        report = dict(CRYPTO_REPORT_VULNERABLE)
        report['nginx_certificates'] = [{
            'path': '/etc/nginx/server.pem',
            'public_key': 'ML-DSA-65',
            'signature_algorithm': 'ML-DSA-65',
        }]
        result = _run_module(report)
        certs = [f for f in result['findings'] if f['rule_id'].startswith('pqc_nginx_cert_')]
        assert certs[0]['status'] == 'pass'


class TestWindowsScoring:
    """Windows reports skip Linux OpenSSL, crypto-policy, and RPM checks."""

    def _windows_report(self):
        return {
            'host': 'win01',
            'collected_at': '2026-06-01T12:00:00Z',
            'platform': 'windows',
            'windows_tls_groups': ['curve25519', 'mlkem768'],
            'windows_certificates': [{
                'path': 'Cert:\\LocalMachine\\My\\abc',
                'subject': 'CN=win01',
                'public_key_algorithm': 'RSA',
                'signature_algorithm': 'sha256RSA',
            }],
            'windows_openssh': {
                'installed': True,
                'kex_algorithms': ['curve25519-sha256', 'mlkem768x25519-sha256'],
            },
        }

    def test_linux_checks_are_not_applicable(self):
        result = _run_module(self._windows_report())
        for rule_id in (
            'pqc_openssl_mlkem_support',
            'pqc_openssl_version',
            'pqc_crypto_policy_profile',
            'pqc_rpm_multisig_plugin',
        ):
            finding = [f for f in result['findings'] if f['rule_id'] == rule_id][0]
            assert finding['status'] == 'not_applicable'

    def test_schannel_group_and_ssh_kex_pass(self):
        result = _run_module(self._windows_report())
        groups = [f for f in result['findings'] if f['rule_id'] == 'pqc_windows_tls_groups']
        ssh = [f for f in result['findings'] if f['rule_id'] == 'pqc_windows_openssh_kex']
        assert groups[0]['status'] == 'pass'
        assert ssh[0]['status'] == 'pass'

    def test_classical_windows_certificate_fails(self):
        result = _run_module(self._windows_report())
        certs = [f for f in result['findings'] if f['rule_id'].startswith('pqc_windows_cert_')]
        assert certs[0]['status'] == 'fail'


class TestNextCryptoPolicy:
    """Append the first installed module and keep the other subpolicies."""

    _order = ('PQ', 'TEST-PQ')

    def test_default_ospp_appends_pq(self):
        from ansible_collections.pqc.ansible.plugins.module_utils.pqc_eval import (
            next_crypto_policy,
        )
        choice = next_crypto_policy(
            'DEFAULT:OSPP',
            {'present': True, 'id': 'rhel', 'version_id': '9.7', 'id_like': 'fedora'},
            ['PQ', 'PQC'],
            False,
            self._order,
            False,
        )
        assert choice['action'] == 'apply'
        assert choice['target'] == 'DEFAULT:OSPP:PQ'
        assert choice['module'] == 'PQ'

    def test_ready_policy_is_not_changed(self):
        from ansible_collections.pqc.ansible.plugins.module_utils.pqc_eval import (
            next_crypto_policy,
        )
        choice = next_crypto_policy(
            'DEFAULT',
            {'present': True, 'id': 'rhel', 'version_id': '10.1'},
            ['PQ'],
            False,
            self._order,
            False,
        )
        assert choice['action'] == 'skip'

    def test_fips_and_missing_module_skip(self):
        from ansible_collections.pqc.ansible.plugins.module_utils.pqc_eval import (
            next_crypto_policy,
        )
        fips = next_crypto_policy(
            'DEFAULT', {'id': 'rhel', 'version_id': '9.7'}, ['PQ'], True, self._order, False,
        )
        missing = next_crypto_policy(
            'DEFAULT:OSPP', {'id': 'rhel', 'version_id': '9.7'}, [], False, self._order, False,
        )
        assert fips['action'] == 'skip'
        assert 'FIPS' in fips['skip_reason']
        assert 'validation claim' in fips['skip_reason']
        assert missing['action'] == 'skip'
        assert 'is installed' in missing['skip_reason']

    def test_native_no_pq_is_removed_without_a_module(self):
        from ansible_collections.pqc.ansible.plugins.module_utils.pqc_eval import (
            next_crypto_policy,
        )
        choice = next_crypto_policy(
            'DEFAULT:NO-PQ',
            {'present': True, 'id': 'rhel', 'version_id': '10.1'},
            [],
            False,
            self._order,
            False,
        )
        assert choice['action'] == 'apply'
        assert choice['target'] == 'DEFAULT'
        assert choice['module'] == ''

    def test_native_fips_policy_is_already_ready(self):
        from ansible_collections.pqc.ansible.plugins.module_utils.pqc_eval import (
            next_crypto_policy,
        )
        choice = next_crypto_policy(
            'FIPS',
            {'present': True, 'id': 'rhel', 'version_id': '10.1'},
            [],
            True,
            self._order,
            False,
        )
        assert choice['action'] == 'skip'
        assert 'already enables' in choice['skip_reason']

    def test_fips_opt_in_appends_pq_only(self):
        from ansible_collections.pqc.ansible.plugins.module_utils.pqc_eval import (
            next_crypto_policy,
        )
        applied = next_crypto_policy(
            'FIPS',
            {'present': True, 'id': 'rhel', 'version_id': '9.7'},
            ['PQ', 'TEST-PQ'],
            True,
            self._order,
            True,
        )
        preview_only = next_crypto_policy(
            'FIPS',
            {'present': True, 'id': 'rhel', 'version_id': '9.7'},
            ['TEST-PQ'],
            True,
            self._order,
            True,
        )
        assert applied['action'] == 'apply'
        assert applied['target'] == 'FIPS:PQ'
        assert preview_only['action'] == 'skip'
        assert 'PQ.pmod' in preview_only['skip_reason']

    def test_rhel_9_7_ssh_text_differs_from_9_8(self):
        from ansible_collections.pqc.ansible.plugins.module_utils.pqc_eval import (
            ssh_kex_remediation,
        )
        role_97, text_97 = ssh_kex_remediation(
            {'present': True, 'id': 'rhel', 'version_id': '9.7'},
        )
        role_98, text_98 = ssh_kex_remediation(
            {'present': True, 'id': 'rhel', 'version_id': '9.8'},
        )
        assert role_97 == 'remediate_crypto_policy'
        assert 'does not add OpenSSH ML-KEM' in text_97
        assert role_98 == 'remediate_crypto_policy'
        assert 'mlkem768x25519-sha256' in text_98

    def test_stream_backend_passes_without_a_minor_version(self):
        report = dict(CRYPTO_REPORT_VULNERABLE)
        report['os_release'] = {
            'present': True,
            'id': 'centos',
            'version_id': '9',
            'pretty_name': 'CentOS Stream 9',
        }
        report['crypto_policy'] = {
            'profile': 'DEFAULT',
            'fips_enabled': False,
            'fips_output': '',
            'local_overrides': [],
            'backends': [{'name': 'openssl', 'present': True, 'posture': 'hybrid'}],
        }
        result = _run_module(report)
        policy = [f for f in result['findings'] if f['rule_id'] == 'pqc_crypto_policy_profile']
        assert policy[0]['status'] == 'pass'

    def test_no_pq_fails_even_when_a_backend_is_hybrid(self):
        report = dict(CRYPTO_REPORT_PQC_READY)
        report['crypto_policy'] = {
            'profile': 'DEFAULT:NO-PQ',
            'fips_enabled': False,
            'fips_output': '',
            'local_overrides': [],
            'backends': [{'name': 'openssl', 'present': True, 'posture': 'hybrid'}],
        }
        result = _run_module(report)
        policy = [f for f in result['findings'] if f['rule_id'] == 'pqc_crypto_policy_profile']
        assert policy[0]['status'] == 'fail'

    def test_ubuntu_os_class_is_not_checked(self):
        report = dict(CRYPTO_REPORT_VULNERABLE)
        report['os_release'] = {
            'present': True,
            'id': 'ubuntu',
            'id_like': 'debian',
            'version_id': '26.04',
            'pretty_name': 'Ubuntu 26.04',
        }
        result = _run_module(report)
        os_finding = [f for f in result['findings'] if f['rule_id'] == 'pqc_os_release']
        assert os_finding[0]['status'] == 'not_checked'
        assert 'do not apply' in os_finding[0]['evidence']['message']


class TestProfileVerdicts:
    """Missing evidence follows the milestone, and NIST names are ML-KEM, ML-DSA, or SLH-DSA."""

    def _qualify(self, profile_id, components, day, groups):
        from datetime import date
        from ansible_collections.pqc.ansible.plugins.module_utils.pqc_profiles import (
            collection_root,
            load_profile,
            qualify,
            resolve_profile_path,
        )
        profile = load_profile(resolve_profile_path(profile_id, collection_root()))
        cbom = {
            'metadata': {
                'timestamp': '2026-12-09T00:00:00Z',
                'component': {'name': 'host'},
            },
            'components': components,
        }
        return qualify(profile, {}, cbom, date.fromisoformat(day), groups)

    def _algorithm(self, name, primitive):
        return {
            'name': name,
            'bom-ref': 'algo-' + name,
            'cryptoProperties': {
                'assetType': 'algorithm',
                'algorithmProperties': {'primitive': primitive},
            },
        }

    def test_cnsa_missing_evidence_does_not_deny_in_2026(self):
        decision = self._qualify(
            'cnsa-2.0',
            [self._algorithm('X25519', 'key-agree')],
            '2026-12-09',
            ['all'],
        )
        assert decision['not_checked']
        assert decision['verdict'] == 'allow'

    def test_cnsa_missing_evidence_denies_when_disallowed(self):
        decision = self._qualify(
            'cnsa-2.0',
            [self._algorithm('X25519', 'key-agree')],
            '2032-01-01',
            ['all'],
        )
        assert decision['verdict'] == 'deny'

    def test_nist_accepts_mlkem_hybrid_and_not_sntrup(self):
        hybrid = self._qualify(
            'nist-ir-8547',
            [self._algorithm('X25519MLKEM768', 'kem')],
            '2026-12-09',
            ['all'],
        )
        sntrup = self._qualify(
            'nist-ir-8547',
            [self._algorithm('sntrup761x25519-sha512@openssh.com', 'kem')],
            '2026-12-09',
            ['all'],
        )
        hybrid_control = [item for item in hybrid['controls'] if item['id'] == 'public-key-algorithms'][0]
        sntrup_control = [item for item in sntrup['controls'] if item['id'] == 'public-key-algorithms'][0]
        assert hybrid_control['status'] == 'pass'
        assert sntrup_control['status'] == 'acceptable'

    def test_eu_pure_pqc_passes_and_bsi_key_agreement_stays_hybrid(self):
        eu = self._qualify(
            'eu-pqc-high-risk',
            [
                self._algorithm('ML-KEM-768', 'kem'),
                self._algorithm('ML-DSA-87', 'signature'),
            ],
            '2026-12-09',
            ['finance'],
        )
        bsi = self._qualify(
            'bsi-tr-02102-1',
            [
                self._algorithm('ML-KEM-768', 'kem'),
                self._algorithm('ML-DSA-87', 'signature'),
            ],
            '2026-12-09',
            ['all'],
        )
        eu_kex = [item for item in eu['controls'] if item['id'] == 'hybrid-key-agreement'][0]
        eu_sig = [item for item in eu['controls'] if item['id'] == 'hybrid-signatures'][0]
        bsi_kex = [item for item in bsi['controls'] if item['id'] == 'hybrid-key-agreement'][0]
        bsi_sig = [item for item in bsi['controls'] if item['id'] == 'hybrid-signatures'][0]
        assert eu_kex['status'] == 'pass'
        assert eu_sig['status'] == 'pass'
        assert bsi_kex['status'] == 'acceptable'
        assert bsi_sig['status'] == 'pass'


OPENSHIFT_CLUSTER_REPORT = {
    'host': 'openshift-api.example.com',
    'collected_at': '2026-12-22T14:07:30Z',
    'platform': 'openshift',
    'openshift_api_endpoint_probes': [
        {'endpoint': 'api.example.com:6443', 'protocol': 'TLSv1.3',
         'cipher': 'TLS_AES_128_GCM_SHA256', 'key_exchange': 'X25519',
         'key_exchange_risk': 'classical',
         'peer_signature': 'rsa_pss_rsae_sha256',
         'server_signature': 'rsa_pss_rsae_sha256'},
        {'endpoint': 'oauth-openshift.apps.example.com:443', 'protocol': 'TLSv1.3',
         'cipher': 'TLS_AES_128_GCM_SHA256', 'key_exchange': 'X25519MLKEM768',
         'key_exchange_risk': 'hybrid',
         'peer_signature': 'rsa_pss_rsae_sha256',
         'server_signature': 'rsa_pss_rsae_sha256'},
    ],
    'openshift_api_tls_profiles': [
        {'component': 'apiserver', 'profile_type': 'default',
         'min_tls_version': 'VersionTLS12', 'ciphers': []},
        {'component': 'ingress/legacy', 'profile_type': 'Old',
         'min_tls_version': 'VersionTLS10', 'ciphers': []},
        {'component': 'ingress/loose', 'profile_type': 'custom',
         'min_tls_version': 'VersionTLS11', 'ciphers': []},
    ],
    'openshift_secret_certificates': [{
        'path': 'demo-ns/demo-tls',
        'subject': 'CN=demo.apps.example.com',
        'issuer': 'CN=issuer',
        'expires': 'Dec  1 12:00:00 2027 GMT',
        'signature_algorithm': 'sha256WithRSAEncryption',
        'public_key_algorithm': 'rsaEncryption',
        'public_key_size': 2048,
    }],
    'openshift_ingress_api_certs': [],
    'openshift_private_keys': [
        {'path': 'demo-ns/unlocked-key', 'format': 'pkcs8',
         'encrypted': False, 'algorithm': 'rsa', 'size': 2048},
        {'path': 'demo-ns/locked-key', 'format': 'pkcs8-encrypted',
         'encrypted': True, 'algorithm': 'rsa', 'size': 2048},
    ],
    'openshift_etcd_encryption': {'type': 'aesgcm', 'enabled': True},
}


class TestOpenShiftClusterSurface:
    """Tests for the platform openshift evaluator branch."""

    def test_cluster_report_runs_only_openshift_evaluators(self):
        result = _run_module(OPENSHIFT_CLUSTER_REPORT)
        rule_ids = [f['rule_id'] for f in result['findings']]
        assert rule_ids
        for rule_id in rule_ids:
            assert rule_id.startswith(('pqc_ocp_', 'pqc_openshift_'))
        # The RHEL evaluators must not fall through onto cluster evidence.
        assert 'pqc_openssl_mlkem_support' not in rule_ids

    def test_endpoint_kex_scored_from_probe_risk(self):
        result = _run_module(OPENSHIFT_CLUSTER_REPORT)
        statuses = sorted(
            f['status'] for f in result['findings']
            if f['rule_id'].startswith('pqc_openshift_endpoint_kex_')
        )
        assert statuses == ['fail', 'pass']

    def test_tls_profile_floors_scored(self):
        result = _run_module(OPENSHIFT_CLUSTER_REPORT)
        profiles = {
            f['evidence']['actual_value']: f['status']
            for f in result['findings']
            if f['rule_id'].startswith('pqc_openshift_tls_profile_')
        }
        assert profiles['apiserver, profile default, minimum VersionTLS12'] == 'pass'
        assert profiles['ingress/legacy, profile Old, minimum VersionTLS10'] == 'fail'
        assert profiles['ingress/loose, profile custom, minimum VersionTLS11'] == 'fail'

    def test_certificates_scored(self):
        result = _run_module(OPENSHIFT_CLUSTER_REPORT)
        certs = [
            f for f in result['findings']
            if f['rule_id'].startswith('pqc_ocp_cert_')
        ]
        assert len(certs) == 1
        assert certs[0]['status'] == 'fail'

    def test_private_keys_scored_on_encryption(self):
        result = _run_module(OPENSHIFT_CLUSTER_REPORT)
        keys = {
            f['evidence']['message']: f['status']
            for f in result['findings']
            if f['rule_id'].startswith('pqc_ocp_key_')
        }
        assert keys['demo-ns/unlocked-key (algorithm rsa)'] == 'fail'
        assert keys['demo-ns/locked-key (algorithm rsa)'] == 'pass'

    def test_etcd_encryption_scored(self):
        result = _run_module(OPENSHIFT_CLUSTER_REPORT)
        etcd = [
            f for f in result['findings']
            if f['rule_id'] == 'pqc_openshift_etcd_encryption'
        ]
        assert len(etcd) == 1
        assert etcd[0]['status'] == 'pass'

    def test_uncollected_etcd_is_not_checked(self):
        report = dict(OPENSHIFT_CLUSTER_REPORT, openshift_etcd_encryption={})
        result = _run_module(report)
        etcd = [
            f for f in result['findings']
            if f['rule_id'] == 'pqc_openshift_etcd_encryption'
        ]
        assert etcd[0]['status'] == 'not_checked'

