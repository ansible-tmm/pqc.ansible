#!/usr/bin/python
# -*- coding: utf-8 -*-

# GNU General Public License v3.0+

DOCUMENTATION = r'''
---
module: normalize_pqc
short_description: Normalize PQC crypto posture report to Common Findings Format
description:
  - Accepts the pqc_crypto_report fact produced by the crypto_posture_snapshot role.
  - Transforms each cryptographic asset into a pass/fail finding using PQC readiness rules.
  - Output conforms to CFF v1.0.0 for compliance dashboards and report tooling.
  - Read-only evaluation — does not modify any system state.
version_added: "0.1.0"
options:
  crypto_report:
    description: The pqc_crypto_report fact dictionary from the discovery role.
    type: dict
    required: true
  profile_id:
    description: Compliance profile identifier.
    type: str
    default: pqc_readiness_v1
  profile_name:
    description: Human-readable profile name.
    type: str
    default: Post-Quantum Cryptography Readiness
  output_file:
    description: >
      Optional path to write the normalized CFF JSON output.
      If omitted, findings are returned only in the module result.
    type: str
    required: false
  scan_id:
    description: >
      Optional scan UUID. Overrides the auto-generated hash-based scan ID
      in scan_metadata.
    type: str
    required: false
  certification_status:
    description: Certification status of this profile.
    type: str
    default: uncertified
    choices: [certified, conformant, uncertified]
  certification_authority:
    description: Name of the certifying authority (if any).
    type: str
    default: ''
author:
  - Nuno Martins (@nunom11)
'''

EXAMPLES = r'''
- name: Normalize PQC report to CFF
  normalize_pqc:
    crypto_report: "{{ pqc_crypto_report }}"
  register: pqc_normalized

- name: Display summary
  ansible.builtin.debug:
    msg: >
      PQC assessment: {{ pqc_normalized.summary.compliance_score }}% ready
      ({{ pqc_normalized.summary.pass }} pass, {{ pqc_normalized.summary.fail }} fail)

- name: Write normalized report to file
  normalize_pqc:
    crypto_report: "{{ pqc_crypto_report }}"
    output_file: /tmp/pqc-cff-{{ inventory_hostname }}.json
'''

RETURN = r'''
findings:
  description: List of CFF v1.0.0 findings
  returned: always
  type: list
  elements: dict
summary:
  description: Aggregate counts (total, pass, fail, error, not_applicable, not_checked, compliance_score)
  returned: always
  type: dict
scan_metadata:
  description: CFF scan_metadata block
  returned: always
  type: dict
output_file:
  description: Path to the written output file (if requested)
  returned: when output_file is specified
  type: str
'''

import json
import os
import re

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pqc.ansible.plugins.module_utils.pqc_eval import (
    algorithm_is_pqc,
    algorithm_posture,
    apache_protocols_tls13_only,
    crypto_policy_ready,
    directive_tokens,
    fact_is_true,
    first_matching_line,
    kem_lists_mlkem768,
    mlkem768_kex_position,
    modern_provider_loaded,
    nginx_protocols_tls13_only,
    openssl_version_at_least,
    os_is_rhel_family,
    platform_class,
    ssh_kex_remediation,
    weakest_posture,
    rpm_major_at_least,
    rpm_package_installed,
)
from ansible_collections.pqc.ansible.plugins.module_utils.pqc_findings import (
    build_summary,
    get_aap_impact,
    short_hash,
)


def make_finding(rule_id, title, status, severity, category, description,
                 check_text, fix_text, actual_value, expected_value, message,
                 role, available, disruption):
    """Build one CFF finding. Every field is required."""
    return {
        'rule_id': rule_id,
        'title': title,
        'status': status,
        'severity': severity,
        'category': category,
        'description': description,
        'check_text': check_text,
        'fix_text': fix_text,
        'evidence': {
            'actual_value': actual_value,
            'expected_value': expected_value,
            'message': message,
            'scanner_rule_id': rule_id,
        },
        'remediation': {
            'role': role,
            'available': available,
            'disruption': disruption,
        },
    }


def evaluate_openssl(report):
    """Evaluate OpenSSL ML-KEM support."""
    findings = []
    version = report.get('openssl_version', '')
    tls_groups = report.get('openssl_tls1_3_groups', '')
    tls_groups_rc = int(report.get('openssl_tls1_3_groups_rc', -1))

    has_mlkem = algorithm_is_pqc(tls_groups)

    findings.append({
        'rule_id': 'pqc_openssl_mlkem_support',
        'title': 'OpenSSL ML-KEM Key Exchange Support',
        'status': 'pass' if has_mlkem else 'fail',
        'severity': 'high',
        'category': 'Cryptographic Libraries',
        'description': (
            'OpenSSL must support ML-KEM (Kyber) hybrid key exchange groups in TLS 1.3 '
            'to enable post-quantum key encapsulation.'
        ),
        'check_text': 'Run: openssl list -tls-groups -tls1_3 and verify ML-KEM groups are listed.',
        'fix_text': 'Upgrade OpenSSL to 3.5+ which includes ML-KEM support, or apply RHEL crypto-policy with PQC modules.',
        'evidence': {
            'actual_value': tls_groups if tls_groups else '(no TLS 1.3 groups available)',
            'expected_value': 'ML-KEM groups (MLKEM512, MLKEM768, MLKEM1024, or hybrids)',
            'message': f'OpenSSL version: {version}. TLS 1.3 groups command rc={tls_groups_rc}.',
            'scanner_rule_id': 'pqc_openssl_mlkem_support',
        },
        'remediation': {
            'role': 'upgrade_openssl',
            'available': False,
            'disruption': 'high',
        },
    })

    version_ok = openssl_version_at_least(version, (3, 5, 0))
    findings.append({
        'rule_id': 'pqc_openssl_version',
        'title': 'OpenSSL Version Supports PQC Algorithms',
        'status': 'pass' if version_ok else 'fail',
        'severity': 'medium',
        'category': 'Cryptographic Libraries',
        'description': 'OpenSSL 3.5+ is required for native ML-KEM and ML-DSA algorithm support.',
        'check_text': 'Run: openssl version',
        'fix_text': 'Upgrade to OpenSSL 3.5 or later (RHEL 9.7+ provides this).',
        'evidence': {
            'actual_value': version or '(not detected)',
            'expected_value': 'OpenSSL >= 3.5.0',
            'message': f'Detected: {version}' if version else 'OpenSSL version could not be determined.',
            'scanner_rule_id': 'pqc_openssl_version',
        },
        'remediation': {
            'role': 'upgrade_openssl',
            'available': False,
            'disruption': 'high',
        },
    })

    return findings


def _bits(value):
    """Return an integer bit length, or 0 when the value is not numeric."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _text_is_pqc(value):
    """Return True when a raw algorithm string names a PQC algorithm."""
    text = str(value or '').strip()
    if not text or text.lower() in ('unknown', 'none'):
        return False
    return algorithm_is_pqc(text)


def _certificate_field(cert, names):
    """Return the first non-empty certificate field from names."""
    for name in names:
        value = cert.get(name)
        if value is None:
            continue
        text = str(value).strip()
        if text:
            return text
    return ''


def _certificate_posture(cert):
    """Return the weaker public-key and signature posture.

    hybrid and pqc_only pass only when both algorithms are one of those.
    A missing or unrecognized algorithm is unknown and fails the certificate.
    """
    public_key = _certificate_field(cert, (
        'public_key_algorithm',
        'public_key',
        'public_key_type',
    ))
    signature = _certificate_field(cert, ('signature_algorithm',))
    return weakest_posture([
        algorithm_posture(public_key),
        algorithm_posture(signature),
    ])


def _certificate_findings(certs, rule_prefix, check_text):
    """Build one finding per certificate. Hybrid and pure PQC both pass."""
    findings = []
    for cert in certs:
        cert_path = cert.get('path', 'unknown')
        pub_algo = cert.get('public_key_algorithm', 'unknown')
        pub_size = _bits(cert.get('public_key_size', 0))
        sig_algo = cert.get('signature_algorithm', 'unknown')
        subject = cert.get('subject', 'unknown')
        expires = cert.get('expires', 'unknown')
        posture = _certificate_posture(cert)
        is_safe = posture in ('hybrid', 'pqc_only')
        rule_hash = short_hash(cert_path)
        rule_id = '%s_%s' % (rule_prefix, rule_hash)

        severity = 'medium'
        if not is_safe and pub_size < 2048:
            severity = 'high'

        findings.append({
            'rule_id': rule_id,
            'title': 'Certificate PQC Readiness: %s' % os.path.basename(cert_path),
            'status': 'pass' if is_safe else 'fail',
            'severity': severity,
            'category': 'Certificates',
            'description': (
                'Certificate at %s must use a post-quantum or hybrid public key '
                'and signature. Classical is a failure. Pure post-quantum and '
                'hybrid are recorded separately.' % cert_path
            ),
            'check_text': check_text,
            'fix_text': 'Re-issue certificate with a PQC or hybrid signature algorithm.',
            'evidence': {
                'actual_value': '%s %s-bit, %s, posture %s' % (pub_algo, pub_size, sig_algo, posture),
                'expected_value': 'hybrid or pqc_only',
                'message': 'Subject: %s, Expires: %s, posture: %s' % (subject, expires, posture),
                'scanner_rule_id': rule_id,
            },
            'remediation': {
                'role': 'reissue_certificate_pqc',
                'available': False,
                'disruption': 'high',
            },
        })
    return findings


def evaluate_certificates(report):
    """Evaluate PEM, NSS, and Java certificates for PQC readiness."""
    findings = []
    findings.extend(_certificate_findings(
        report.get('system_certificates') or [],
        'pqc_cert',
        'Inspect certificate: openssl x509 -in <path> -noout -text',
    ))
    findings.extend(_certificate_findings(
        report.get('nss_certificates') or [],
        'pqc_nss_cert',
        'Run: certutil -L -d sql:/etc/pki/nssdb',
    ))
    findings.extend(_certificate_findings(
        report.get('java_certificates') or [],
        'pqc_java_cert',
        'Run: keytool -list -keystore /etc/pki/java/cacerts -v',
    ))
    return findings


def evaluate_nginx_certificates(report):
    """Evaluate nginx TLS certificates for PQC readiness."""
    findings = []
    nginx_certs = report.get('nginx_certificates', [])

    if not nginx_certs:
        return findings

    for cert in nginx_certs:
        cert_path = cert.get('path', 'unknown')
        pub_type = (
            cert.get('public_key')
            or cert.get('public_key_algorithm')
            or cert.get('public_key_type')
            or 'unknown'
        )
        pub_size = cert.get('public_key_size', '0')
        sig_algo = cert.get('signature_algorithm', 'unknown')
        rule_hash = short_hash(cert_path)

        is_safe = _certificate_posture(cert) in ('hybrid', 'pqc_only')

        findings.append({
            'rule_id': f'pqc_nginx_cert_{rule_hash}',
            'title': f'Nginx TLS Certificate: {os.path.basename(cert_path)}',
            'status': 'pass' if is_safe else 'fail',
            'severity': 'high',
            'category': 'TLS Services',
            'description': (
                f'Nginx TLS certificate at {cert_path} must use a post-quantum algorithm '
                f'to protect web traffic against quantum-capable adversaries.'
            ),
            'check_text': f'Inspect: openssl x509 -in {cert_path} -noout -text',
            'fix_text': 'Re-issue the nginx TLS certificate with a PQC or hybrid signature.',
            'evidence': {
                'actual_value': f'{pub_type} {pub_size}-bit, {sig_algo}',
                'expected_value': 'PQC or hybrid signature algorithm',
                'message': f'Service-facing certificate using classical cryptography.',
                'scanner_rule_id': f'pqc_nginx_cert_{rule_hash}',
            },
            'remediation': {
                'role': 'reissue_certificate_pqc',
                'available': False,
                'disruption': 'medium',
            },
        })

    return findings


def evaluate_ssh_host_keys(report):
    """Evaluate SSH host keys for PQC readiness."""
    findings = []
    keys = report.get('ssh_host_keys', [])

    if not keys:
        return findings

    for key in keys:
        algo = key.get('algorithm', 'unknown')
        bits = key.get('bits', 0)
        key_path = key.get('path', 'unknown')

        is_safe = _text_is_pqc(algo)

        findings.append({
            'rule_id': f'pqc_ssh_hostkey_{algo.lower()}',
            'title': f'SSH Host Key Algorithm: {algo}',
            'status': 'pass' if is_safe else 'fail',
            'severity': 'medium',
            'category': 'SSH Configuration',
            'description': (
                f'SSH host key ({algo}, {bits}-bit) must use a post-quantum algorithm '
                f'to prevent harvest-now-decrypt-later attacks on SSH sessions.'
            ),
            'check_text': f'Run: ssh-keygen -l -f {key_path}',
            'fix_text': 'Generate PQC SSH host keys when ML-DSA host key support is available in OpenSSH.',
            'evidence': {
                'actual_value': f'{algo} ({bits}-bit)',
                'expected_value': 'ML-DSA or PQC-hybrid host key',
                'message': f'Key at {key_path}: {algo}',
                'scanner_rule_id': f'pqc_ssh_hostkey_{algo.lower()}',
            },
            'remediation': {
                'role': 'generate_pqc_ssh_hostkeys',
                'available': False,
                'disruption': 'medium',
            },
        })

    return findings


def evaluate_tls_services(report):
    """Evaluate TLS services (port probes) for PQC key exchange."""
    findings = []
    services = report.get('tls_services', [])
    nginx_present = bool(report.get('nginx_present'))

    if not services:
        return findings

    for svc in services:
        port = svc.get('port', 0)
        protocol = svc.get('protocol', 'unknown')
        cipher = svc.get('cipher', 'unknown')
        kex = svc.get('key_exchange', 'unknown')
        posture = algorithm_posture(kex)

        is_safe = posture in ('hybrid', 'pqc_only')

        findings.append({
            'rule_id': f'pqc_tls_service_port_{port}',
            'title': f'TLS Service Key Exchange on Port {port}',
            'status': 'pass' if is_safe else 'fail',
            'severity': 'high',
            'category': 'TLS Services',
            'description': (
                f'TLS service on port {port} must negotiate a PQC or hybrid key exchange '
                f'to protect session keys against quantum decryption.'
            ),
            'check_text': f'Run: openssl s_client -connect localhost:{port}',
            'fix_text': (
                'When nginx serves this port, remediate_nginx_tls sets TLS groups and protocols. '
                'It does not reissue certificates.'
            ),
            'evidence': {
                'actual_value': f'{kex}',
                'expected_value': 'ML-KEM hybrid or PQC key exchange',
                'message': f'Protocol: {protocol}, Cipher: {cipher}, KEX: {kex}, posture: {posture}',
                'scanner_rule_id': f'pqc_tls_service_port_{port}',
            },
            'remediation': {
                'role': 'remediate_nginx_tls',
                'available': nginx_present,
                'disruption': 'medium',
            },
        })

    return findings


def evaluate_sshd_config(report):
    """Evaluate sshd crypto configuration for PQC KEX algorithms."""
    findings = []
    crypto_lines = report.get('sshd_crypto_lines', [])

    kex_line = ''
    for line in crypto_lines:
        if line.strip().startswith('KexAlgorithms'):
            kex_line = line
            break

    has_pqc_kex = algorithm_is_pqc(kex_line) if kex_line else False

    status = 'pass' if has_pqc_kex else 'fail'
    if not kex_line:
        status = 'not_checked'

    findings.append({
        'rule_id': 'pqc_sshd_kex_algorithms',
        'title': 'SSHD Key Exchange Algorithms Include PQC',
        'status': status,
        'severity': 'medium',
        'category': 'SSH Configuration',
        'description': (
            'The sshd_config KexAlgorithms directive should include a post-quantum '
            'key exchange method (e.g., mlkem768x25519-sha256) when available.'
        ),
        'check_text': 'Check /etc/ssh/sshd_config for KexAlgorithms directive.',
        'fix_text': ssh_kex_remediation(report.get('os_release') or {})[1],
        'evidence': {
            'actual_value': kex_line if kex_line else '(KexAlgorithms not explicitly configured — using system default)',
            'expected_value': 'KexAlgorithms including mlkem or sntrup',
            'message': f'Active crypto lines: {len(crypto_lines)}',
            'scanner_rule_id': 'pqc_sshd_kex_algorithms',
        },
        'remediation': {
            'role': ssh_kex_remediation(report.get('os_release') or {})[0],
            'available': True,
            'disruption': 'low',
        },
    })

    return findings


def evaluate_crypto_policy(report):
    """Evaluate RHEL system-wide crypto-policy for PQC readiness."""
    findings = []
    policy = report.get('crypto_policy', {})

    if not policy:
        return findings

    profile = policy.get('profile', 'unknown')
    fips_enabled = policy.get('fips_enabled', False)
    local_overrides = policy.get('local_overrides', [])

    has_pqc_policy = crypto_policy_ready(
        profile,
        report.get('os_release'),
        policy.get('backends') or [],
    )
    release_class = platform_class(report.get('os_release') or {})

    findings.append({
        'rule_id': 'pqc_crypto_policy_profile',
        'title': 'System Crypto-Policy Supports PQC',
        'status': 'pass' if has_pqc_policy else 'fail',
        'severity': 'low',
        'category': 'System Configuration',
        'description': (
            'The active crypto-policy must enable post-quantum algorithms. '
            'On RHEL 10.1 and later, DEFAULT, LEGACY, FUTURE, and FIPS already do. '
            'On RHEL 10.0 and RHEL 9.7 and later, a PQ or TEST-PQ subpolicy is required. '
            'A hybrid or pqc_only back-end passes even when VERSION_ID has no minor. '
            'A NO-PQ subpolicy fails on every release.'
        ),
        'check_text': 'Run: update-crypto-policies --show',
        'fix_text': (
            'Append the first installed crypto-policy module in the order '
            'PQ, TEST-PQ. Keep the other subpolicies. '
            'Remove NO-PQ. On RHEL 10.1 and later, DEFAULT, LEGACY, FUTURE, '
            'and FIPS already enable post-quantum algorithms.'
        ),
        'evidence': {
            'actual_value': f'Profile: {profile}, FIPS: {fips_enabled}, platform: {release_class}',
            'expected_value': 'PQ or TEST-PQ subpolicy, or a native base policy on RHEL 10.1+',
            'message': f'Local overrides: {len(local_overrides)} files',
            'scanner_rule_id': 'pqc_crypto_policy_profile',
        },
        'remediation': {
            'role': 'remediate_crypto_policy',
            'available': True,
            'disruption': 'medium',
        },
    })

    return findings


def evaluate_os_release(report):
    """Evaluate whether /etc/os-release names a PQC-capable RHEL release."""
    os_release = report.get('os_release')
    if not isinstance(os_release, dict) or not os_release:
        return [make_finding(
            'pqc_os_release',
            'OS Release Is a PQC-Capable Platform',
            'not_checked',
            'high',
            'System Configuration',
            'The host must be RHEL 10.1 or later, or a transitional RHEL 10.0 or RHEL 9.7+ system.',
            'Run: cat /etc/os-release',
            'Use RHEL 10.1 or later. RHEL 10.0 and RHEL 9.7 and later are transitional.',
            '(os-release was not collected)',
            'RHEL >= 10.1, or RHEL 10.0, or RHEL >= 9.7',
            'os_release was absent from the crypto report.',
            'upgrade_os',
            False,
            'high',
        )]

    release_class = platform_class(os_release)
    pretty = os_release.get('pretty_name') or os_release.get('name') or os_release.get('id') or 'unknown'
    version_id = os_release.get('version_id') or 'unknown'
    actual = f'{pretty} (VERSION_ID={version_id}, class={release_class})'
    message = f'ID={os_release.get("id", "")} ID_LIKE={os_release.get("id_like", "")}'
    if release_class == 'unknown':
        status = 'not_checked'
    elif release_class == 'unsupported' and not os_is_rhel_family(os_release):
        status = 'not_checked'
        message = (
            'The RHEL 9.7 and RHEL 10.1 classes do not apply to this operating system. '
            'SSH and TLS evidence are scored on their own.'
        )
    elif release_class == 'unsupported':
        status = 'fail'
    else:
        status = 'pass'
    return [make_finding(
        'pqc_os_release',
        'OS Release Is a PQC-Capable Platform',
        status,
        'high',
        'System Configuration',
        'RHEL 10.1 and later enable post-quantum cryptography in the default policy. '
        'RHEL 10.0 and RHEL 9.7 and later can run it as a transitional configuration. '
        'Other operating systems are not scored by these RHEL classes.',
        'Run: cat /etc/os-release',
        'Use RHEL 10.1 or later. RHEL 10.0 and RHEL 9.7 and later are transitional.',
        actual,
        'RHEL >= 10.1 (native) or RHEL 10.0 / RHEL >= 9.7 (transitional)',
        message,
        'upgrade_os',
        False,
        'high',
    )]


def evaluate_openssl_kem(report):
    """Evaluate openssl list -kem-algorithms for ML-KEM-768."""
    if 'openssl_kem_algorithms_rc' not in report and 'openssl_kem_algorithms' not in report:
        status = 'not_checked'
        actual = '(KEM algorithms were not collected)'
        message = 'openssl list -kem-algorithms was not collected.'
    else:
        rc = int(report.get('openssl_kem_algorithms_rc', -1))
        listing = report.get('openssl_kem_algorithms', '') or ''
        if rc == -1:
            status = 'not_checked'
            actual = '(KEM algorithms were not collected)'
            message = 'openssl list -kem-algorithms was not collected.'
        elif rc != 0:
            status = 'fail'
            actual = listing or f'(command failed, rc={rc})'
            message = f'openssl list -kem-algorithms exited {rc}.'
        elif kem_lists_mlkem768(listing):
            status = 'pass'
            actual = listing
            message = 'ML-KEM-768 or an ML-KEM-768 hybrid is listed.'
        else:
            status = 'fail'
            actual = listing or '(no KEM algorithms listed)'
            message = 'ML-KEM-768 was not listed.'
    return [make_finding(
        'pqc_openssl_kem768',
        'OpenSSL Lists ML-KEM-768',
        status,
        'high',
        'Cryptographic Libraries',
        'OpenSSL must list ML-KEM-768 or a hybrid such as X25519MLKEM768.',
        'Run: openssl list -kem-algorithms',
        'Upgrade to OpenSSL 3.5 or later, which lists ML-KEM-768 from the default provider.',
        actual,
        'ML-KEM-768 or a hybrid such as X25519MLKEM768',
        message,
        'upgrade_openssl',
        False,
        'high',
    )]


def evaluate_openssl_providers(report):
    """Evaluate openssl list -providers for a loaded modern provider."""
    if 'openssl_providers_rc' not in report and 'openssl_providers' not in report:
        status = 'not_checked'
        actual = '(providers were not collected)'
        message = 'openssl list -providers was not collected.'
    else:
        rc = int(report.get('openssl_providers_rc', -1))
        listing = report.get('openssl_providers', '') or ''
        if rc == -1:
            status = 'not_checked'
            actual = '(providers were not collected)'
            message = 'openssl list -providers was not collected.'
        elif rc != 0:
            status = 'fail'
            actual = listing or f'(command failed, rc={rc})'
            message = f'openssl list -providers exited {rc}.'
        elif modern_provider_loaded(listing):
            status = 'pass'
            actual = listing
            message = 'The default provider or oqsprovider is active.'
        else:
            status = 'fail'
            actual = listing or '(no providers listed)'
            message = 'Neither the default provider nor oqsprovider is active.'
    return [make_finding(
        'pqc_openssl_providers',
        'OpenSSL Providers Are Loaded',
        status,
        'medium',
        'Cryptographic Libraries',
        'The OpenSSL default provider, or oqsprovider on RHEL 10.0, must be active.',
        'Run: openssl list -providers',
        'Install and enable the OpenSSL default provider. On RHEL 10.0, install oqsprovider.',
        actual,
        'default or oqsprovider with status active',
        message,
        'upgrade_openssl',
        False,
        'medium',
    )]


def evaluate_sshd_kex_priority(report):
    """Evaluate whether mlkem768x25519-sha256 is the first sshd KEX."""
    crypto_lines = report.get('sshd_crypto_lines')
    if crypto_lines is None:
        return [make_finding(
            'pqc_sshd_kex_mlkem768_priority',
            'SSH KEX Prioritizes mlkem768x25519-sha256',
            'not_checked',
            'medium',
            'SSH Configuration',
            'sshd must offer mlkem768x25519-sha256 as its first key exchange.',
            'Run: sshd -T | grep kexalgorithms',
            ssh_kex_remediation(report.get('os_release') or {})[1],
            '(sshd configuration was not collected)',
            'mlkem768x25519-sha256 first in kexalgorithms',
            'sshd_crypto_lines was absent from the crypto report.',
            ssh_kex_remediation(report.get('os_release') or {})[0],
            True,
            'low',
        )]

    kex_line = first_matching_line(crypto_lines, 'KexAlgorithms')
    if not kex_line:
        status = 'not_checked'
        message = 'sshd -T did not report kexalgorithms.'
        actual = '(KexAlgorithms not reported)'
    else:
        position = mlkem768_kex_position(directive_tokens(kex_line))
        actual = kex_line
        if position == 'prioritized':
            status = 'pass'
            message = 'mlkem768x25519-sha256 is the first key exchange.'
        elif position == 'listed':
            status = 'fail'
            message = 'mlkem768x25519-sha256 is listed but is not first.'
        else:
            status = 'fail'
            message = 'mlkem768x25519-sha256 is not in the effective key exchange list.'
    ssh_role, ssh_fix = ssh_kex_remediation(report.get('os_release') or {})
    return [make_finding(
        'pqc_sshd_kex_mlkem768_priority',
        'SSH KEX Prioritizes mlkem768x25519-sha256',
        status,
        'medium',
        'SSH Configuration',
        'The effective sshd key exchange list must start with mlkem768x25519-sha256.',
        'Run: sshd -T | grep kexalgorithms',
        ssh_fix,
        actual,
        'mlkem768x25519-sha256 first in kexalgorithms',
        message,
        ssh_role,
        True,
        'low',
    )]


def evaluate_sshd_first_kex(report):
    """Record whether the first sshd key exchange is hybrid, pure PQC, or classical."""
    recorded = report.get('sshd_first_kex') or {}
    name = str(recorded.get('name') or '').strip()
    posture = str(recorded.get('posture') or '').strip()
    if not name:
        line = first_matching_line(report.get('sshd_crypto_lines') or [], 'KexAlgorithms')
        tokens = directive_tokens(line) if line else []
        name = tokens[0] if tokens else ''
        posture = algorithm_posture(name) if name else 'unknown'
    elif posture not in ('hybrid', 'pqc_only', 'classical', 'unknown'):
        posture = algorithm_posture(name)
    if not name:
        status = 'not_checked'
        message = 'sshd -T did not report kexalgorithms.'
        actual = '(KexAlgorithms not reported)'
    elif posture in ('hybrid', 'pqc_only'):
        status = 'pass'
        message = 'The first key exchange is %s.' % posture
        actual = name
    elif posture == 'classical':
        status = 'fail'
        message = 'The first key exchange is classical.'
        actual = name
    else:
        status = 'not_checked'
        message = 'The first key exchange was not recognized.'
        actual = name
    ssh_role, ssh_fix = ssh_kex_remediation(report.get('os_release') or {})
    return [make_finding(
        'pqc_sshd_first_kex_posture',
        'First SSH Key Exchange Posture',
        status,
        'medium',
        'SSH Configuration',
        'The first effective sshd key exchange is classified as hybrid, pure post-quantum, or classical.',
        'Run: sshd -T | grep kexalgorithms',
        ssh_fix,
        actual,
        'hybrid or pqc_only',
        message,
        ssh_role,
        True,
        'low',
    )]


def evaluate_crypto_policy_backends(report):
    """Score OpenSSL, OpenSSH, GnuTLS, NSS, and Java crypto-policy back-ends."""
    backends = (report.get('crypto_policy') or {}).get('backends') or []
    findings = []
    for backend in backends:
        name = str(backend.get('name') or 'unknown')
        posture = str(backend.get('posture') or 'unknown')
        path = str(backend.get('path') or '')
        if posture in ('hybrid', 'pqc_only'):
            status = 'pass'
            message = 'The back-end offers a %s group.' % posture
        elif posture == 'classical':
            status = 'fail'
            message = 'The back-end lists classical algorithms only.'
        elif posture == 'absent':
            status = 'not_checked'
            message = 'The back-end file is not present.'
        else:
            status = 'not_checked'
            message = 'The back-end file has no recognized public-key algorithm.'
        findings.append(make_finding(
            'pqc_crypto_policy_backend_%s' % name.replace('-', '_'),
            'Crypto-policy back-end %s offers a post-quantum group' % name,
            status,
            'medium',
            'System Configuration',
            'Each crypto-policy back-end is scored on its own. A policy name can pass while NSS or Java stays classical.',
            'Read %s' % (path or '/etc/crypto-policies/back-ends/%s.config' % name),
            'Set a crypto-policy that adds a hybrid or ML-KEM group for this stack.',
            posture,
            'hybrid or pqc_only',
            message,
            'remediate_crypto_policy',
            True,
            'low',
        ))
    return findings


def evaluate_sshd_hostkey_algorithms(report):
    """Evaluate whether sshd host key algorithms include a hybrid or PQC name."""
    crypto_lines = report.get('sshd_crypto_lines')
    if crypto_lines is None:
        status = 'not_checked'
        actual = '(sshd configuration was not collected)'
        message = 'sshd_crypto_lines was absent from the crypto report.'
    else:
        algo_line = first_matching_line(crypto_lines, 'HostKeyAlgorithms')
        hostkey_lines = [str(line).strip() for line in crypto_lines if str(line).strip().startswith('HostKey ')]
        if not algo_line:
            status = 'not_checked'
            actual = '(HostKeyAlgorithms not reported)'
            message = 'sshd -T did not report hostkeyalgorithms.'
        else:
            algorithms = directive_tokens(algo_line)
            actual = algo_line
            if any(algorithm_is_pqc(algo) for algo in algorithms):
                status = 'pass'
                message = 'A post-quantum or hybrid host key algorithm is offered.'
            else:
                status = 'fail'
                message = 'Host key algorithms are classical only.'
            if hostkey_lines:
                message = message + ' HostKey files: ' + ', '.join(hostkey_lines) + '.'
    return [make_finding(
        'pqc_sshd_hostkey_algorithms',
        'SSH Host Key Algorithms Include a Hybrid Mechanism',
        status,
        'medium',
        'SSH Configuration',
        'Effective HostKeyAlgorithms must include a post-quantum or hybrid algorithm. '
        'A classical-only list is not prepared for hybrid host keys.',
        'Run: sshd -T | grep -E "hostkeyalgorithms|hostkey "',
        'When OpenSSH provides a hybrid host key algorithm, offer it from HostKeyAlgorithms.',
        actual,
        'HostKeyAlgorithms containing a PQC or hybrid algorithm',
        message,
        'generate_pqc_ssh_hostkeys',
        False,
        'medium',
    )]


def _web_server_tls13_finding(server_name, rule_id, title, check_text, fix_text, server):
    """Score one web server's protocol lines for a TLS 1.3-only configuration."""
    if not isinstance(server, dict) or not server:
        return make_finding(
            rule_id, title, 'not_checked', 'medium', 'TLS Services',
            f'{server_name} must allow only TLS 1.3. TLS 1.2 cannot negotiate ML-KEM.',
            check_text, fix_text,
            f'({server_name} configuration was not collected)',
            'TLS 1.3 only',
            f'{server_name} protocol lines were absent from the crypto report.',
            'configure_tls13', False, 'medium',
        )
    if not fact_is_true(server.get('present')):
        return make_finding(
            rule_id, title, 'not_applicable', 'medium', 'TLS Services',
            f'{server_name} must allow only TLS 1.3. TLS 1.2 cannot negotiate ML-KEM.',
            check_text, fix_text,
            f'{server_name} is not installed',
            'TLS 1.3 only',
            f'{server_name} is not installed, so it has no TLS listener to score.',
            'configure_tls13', False, 'medium',
        )
    lines = server.get('protocol_lines') or []
    checker = nginx_protocols_tls13_only if server_name == 'nginx' else apache_protocols_tls13_only
    actual = '; '.join(str(line).strip() for line in lines) or '(no protocol directive)'
    if checker(lines):
        status = 'pass'
        message = f'{server_name} allows only TLS 1.3.'
    else:
        status = 'fail'
        message = f'{server_name} does not strictly enforce TLS 1.3.'
    return make_finding(
        rule_id, title, status, 'medium', 'TLS Services',
        f'{server_name} must allow only TLS 1.3. TLS 1.2 cannot negotiate ML-KEM.',
        check_text, fix_text, actual, 'TLS 1.3 only', message,
        'configure_tls13', False, 'medium',
    )


def evaluate_web_tls13(report):
    """Evaluate nginx and Apache protocol configuration for TLS 1.3 only."""
    web = report.get('web_servers')
    if not isinstance(web, dict):
        web = {}
    return [
        _web_server_tls13_finding(
            'nginx',
            'pqc_nginx_tls13',
            'nginx Allows Only TLS 1.3',
            'Review ssl_protocols in the nginx configuration.',
            'Set ssl_protocols TLSv1.3; for every nginx server that terminates TLS.',
            web.get('nginx'),
        ),
        _web_server_tls13_finding(
            'httpd',
            'pqc_httpd_tls13',
            'Apache Allows Only TLS 1.3',
            'Review SSLProtocol in the Apache configuration.',
            'Set SSLProtocol -all +TLSv1.3 for every Apache server that terminates TLS.',
            web.get('httpd'),
        ),
    ]


def evaluate_tls13_handshake(report):
    """Evaluate a forced TLS 1.3 handshake to the local port 443 listener."""
    probes = report.get('tls13_probes')
    if probes is None:
        return [make_finding(
            'pqc_tls13_handshake',
            'Local Port 443 Completes a TLS 1.3 Handshake',
            'not_checked',
            'high',
            'TLS Services',
            'A local TLS listener on port 443 must complete a TLS 1.3 handshake.',
            'Run: openssl s_client -connect localhost:443 -tls1_3',
            'Configure the listener for TLS 1.3. ML-KEM is not available in TLS 1.2.',
            '(TLS 1.3 probe was not collected)',
            'TLS 1.3 handshake on 127.0.0.1:443',
            'tls13_probes was absent from the crypto report.',
            'remediate_nginx_tls',
            fact_is_true(report.get('nginx_present')),
            'medium',
        )]

    probe = None
    for item in probes:
        if int(item.get('port', 0)) == 443:
            probe = item
            break
    if probe is None:
        return [make_finding(
            'pqc_tls13_handshake',
            'Local Port 443 Completes a TLS 1.3 Handshake',
            'not_applicable',
            'high',
            'TLS Services',
            'A local TLS listener on port 443 must complete a TLS 1.3 handshake.',
            'Run: openssl s_client -connect localhost:443 -tls1_3',
            'Configure the listener for TLS 1.3. ML-KEM is not available in TLS 1.2.',
            'port 443 is not listening',
            'TLS 1.3 handshake on 127.0.0.1:443',
            'No listener was found on port 443.',
            'remediate_nginx_tls',
            fact_is_true(report.get('nginx_present')),
            'medium',
        )]

    protocol = probe.get('protocol', 'unknown')
    cipher = probe.get('cipher', 'unknown')
    kex = probe.get('key_exchange', 'unknown')
    ok = fact_is_true(probe.get('handshake_ok'))
    return [make_finding(
        'pqc_tls13_handshake',
        'Local Port 443 Completes a TLS 1.3 Handshake',
        'pass' if ok else 'fail',
        'high',
        'TLS Services',
        'openssl s_client -tls1_3 against 127.0.0.1:443 must complete a TLS 1.3 handshake.',
        'Run: openssl s_client -connect localhost:443 -tls1_3',
        'Configure the listener for TLS 1.3. ML-KEM is not available in TLS 1.2.',
        f'protocol={protocol}, cipher={cipher}, group={kex}',
        'TLS 1.3 handshake on 127.0.0.1:443',
        'Handshake completed.' if ok else 'TLS 1.3 handshake did not complete.',
        'remediate_nginx_tls',
        fact_is_true(report.get('nginx_present')),
        'medium',
    )]


def evaluate_rpm_supply_chain(report):
    """Evaluate pqrpm, the multisig DNF plugin, and RPMv6 signature support."""
    rpm_pq = report.get('rpm_pq')
    if not isinstance(rpm_pq, dict) or not rpm_pq:
        absent = 'rpm_pq was absent from the crypto report.'
        return [
            make_finding(
                'pqc_rpm_multisig_plugin',
                'RPM Multi-Signature Plugin Is Installed',
                'not_checked',
                'medium',
                'Supply Chain',
                'dnf-plugin-multisig and pqrpm verify RPMv6 post-quantum signatures on RHEL 9.',
                'Run: rpm -q dnf-plugin-multisig pqrpm',
                'Install dnf-plugin-multisig. That package also installs pqrpm.',
                '(RPM supply-chain facts were not collected)',
                'dnf-plugin-multisig and pqrpm installed',
                absent,
                'install_pqrpm',
                False,
                'low',
            ),
            make_finding(
                'pqc_rpm_v6_signatures',
                'Package Manager Can Verify RPMv6 Signatures',
                'not_checked',
                'medium',
                'Supply Chain',
                'The host must verify dual-signed RPMv4 and RPMv6 packages.',
                'Run: rpm --version and test -x /usr/lib/pqrpm/bin/rpmkeys',
                'On RHEL 9.7 and later, install pqrpm. On RHEL 10.1 and later, system RPM 6 verifies RPMv6.',
                '(RPM supply-chain facts were not collected)',
                'pqrpm rpmkeys, or system RPM 6 or newer',
                absent,
                'install_pqrpm',
                False,
                'low',
            ),
        ]

    if not fact_is_true(rpm_pq.get('rpm_present')):
        message = 'rpm is not installed, so RPM signature checks do not apply.'
        return [
            make_finding(
                'pqc_rpm_multisig_plugin',
                'RPM Multi-Signature Plugin Is Installed',
                'not_applicable',
                'medium',
                'Supply Chain',
                'dnf-plugin-multisig and pqrpm verify RPMv6 post-quantum signatures on RHEL 9.',
                'Run: rpm -q dnf-plugin-multisig pqrpm',
                'Install dnf-plugin-multisig. That package also installs pqrpm.',
                'rpm is not installed',
                'dnf-plugin-multisig and pqrpm installed',
                message,
                'install_pqrpm',
                False,
                'low',
            ),
            make_finding(
                'pqc_rpm_v6_signatures',
                'Package Manager Can Verify RPMv6 Signatures',
                'not_applicable',
                'medium',
                'Supply Chain',
                'The host must verify dual-signed RPMv4 and RPMv6 packages.',
                'Run: rpm --version and test -x /usr/lib/pqrpm/bin/rpmkeys',
                'On RHEL 9.7 and later, install pqrpm. On RHEL 10.1 and later, system RPM 6 verifies RPMv6.',
                'rpm is not installed',
                'pqrpm rpmkeys, or system RPM 6 or newer',
                message,
                'install_pqrpm',
                False,
                'low',
            ),
        ]

    lines = rpm_pq.get('query_lines') or []
    plugin_installed = (
        rpm_package_installed(lines, 'dnf-plugin-multisig')
        or rpm_package_installed(lines, 'python3-dnf-plugin-multisig')
    )
    pqrpm_installed = rpm_package_installed(lines, 'pqrpm')
    plugin_ok = plugin_installed and pqrpm_installed
    version = rpm_pq.get('rpm_version', '')
    rpmkeys = fact_is_true(rpm_pq.get('pqrpm_rpmkeys'))
    v6_ok = rpmkeys or rpm_major_at_least(version, 6)
    query_text = '; '.join(str(line) for line in lines) or '(no rpm -q output)'
    return [
        make_finding(
            'pqc_rpm_multisig_plugin',
            'RPM Multi-Signature Plugin Is Installed',
            'pass' if plugin_ok else 'fail',
            'medium',
            'Supply Chain',
            'dnf-plugin-multisig and pqrpm must both be installed so DNF can verify RPMv6 signatures.',
            'Run: rpm -q dnf-plugin-multisig pqrpm',
            'Install dnf-plugin-multisig. That package also installs pqrpm.',
            query_text,
            'dnf-plugin-multisig and pqrpm installed',
            'Both packages are installed.' if plugin_ok else 'The multisig plugin or pqrpm is not installed.',
            'install_pqrpm',
            False,
            'low',
        ),
        make_finding(
            'pqc_rpm_v6_signatures',
            'Package Manager Can Verify RPMv6 Signatures',
            'pass' if v6_ok else 'fail',
            'medium',
            'Supply Chain',
            'RPMv6 and dual signatures are verified by pqrpm on RHEL 9, or by system RPM 6 on RHEL 10.1 and later.',
            'Run: rpm --version and test -x /usr/lib/pqrpm/bin/rpmkeys',
            'On RHEL 9.7 and later, install pqrpm and import the classical and PQC release keys. '
            'On RHEL 10.1 and later, system RPM verifies RPMv6 signatures.',
            f'{version}; pqrpm rpmkeys={rpmkeys}',
            'pqrpm rpmkeys, or system RPM 6 or newer',
            'RPMv6 verification is available.' if v6_ok else 'Neither pqrpm nor RPM 6 is available.',
            'install_pqrpm',
            False,
            'low',
        ),
    ]


_LINUX_ONLY_ON_WINDOWS = (
    ('pqc_openssl_mlkem_support', 'OpenSSL ML-KEM Key Exchange Support', 'Cryptographic Libraries'),
    ('pqc_openssl_version', 'OpenSSL Version Supports PQC Algorithms', 'Cryptographic Libraries'),
    ('pqc_openssl_kem768', 'OpenSSL Lists ML-KEM-768', 'Cryptographic Libraries'),
    ('pqc_openssl_providers', 'OpenSSL Providers Are Loaded', 'Cryptographic Libraries'),
    ('pqc_crypto_policy_profile', 'System Crypto-Policy Supports PQC', 'System Configuration'),
    ('pqc_rpm_multisig_plugin', 'RPM Multi-Signature Plugin Is Installed', 'Supply Chain'),
    ('pqc_rpm_v6_signatures', 'Package Manager Can Verify RPMv6 Signatures', 'Supply Chain'),
)


def evaluate_linux_checks_not_applicable():
    """Mark Linux-only checks not_applicable on a Windows report."""
    findings = []
    for rule_id, title, category in _LINUX_ONLY_ON_WINDOWS:
        findings.append(make_finding(
            rule_id,
            title,
            'not_applicable',
            'low',
            category,
            'This check reads Linux OpenSSL, crypto-policy, or RPM facts.',
            'Not collected on Windows.',
            'No action required on Windows.',
            'not_applicable',
            'not_applicable',
            'The host platform is Windows.',
            '',
            False,
            'low',
        ))
    return findings


def evaluate_windows_tls_groups(report):
    """Score Schannel supported groups with the shared PQC classifier."""
    groups = report.get('windows_tls_groups') or []
    if isinstance(groups, str):
        groups = [groups]
    names = [str(item).strip() for item in groups if str(item).strip()]
    is_safe = any(_text_is_pqc(name) for name in names)
    shown = ', '.join(names) if names else '(no TLS groups collected)'
    return [make_finding(
        'pqc_windows_tls_groups',
        'Schannel TLS Groups Include a Post-Quantum Algorithm',
        'pass' if is_safe else 'fail',
        'high',
        'TLS Services',
        'Schannel must enable a post-quantum TLS group.',
        'Run: Get-TlsEccCurve',
        'Enable an ML-KEM group in Schannel when Windows provides one.',
        shown,
        'A group name that algorithm_is_pqc accepts',
        'Scored from the raw group names.',
        '',
        False,
        'medium',
    )]


def evaluate_windows_certificates(report):
    """Score Windows certificate public-key and signature names."""
    findings = []
    certs = report.get('windows_certificates') or []
    for cert in certs:
        if not isinstance(cert, dict):
            continue
        pub_algo = cert.get('public_key_algorithm', 'unknown')
        sig_algo = cert.get('signature_algorithm', 'unknown')
        subject = cert.get('subject', 'unknown')
        is_safe = _certificate_posture(cert) in ('hybrid', 'pqc_only')
        rule_hash = short_hash(cert.get('path', subject))
        findings.append(make_finding(
            f'pqc_windows_cert_{rule_hash}',
            'Windows Certificate Uses a Post-Quantum Algorithm',
            'pass' if is_safe else 'fail',
            'medium',
            'Certificates',
            'A Windows certificate passes when its public key and signature are both post-quantum or hybrid.',
            'Inspect the certificate store entry.',
            'Re-issue the certificate with an ML-DSA or SLH-DSA key when the platform can.',
            f'Public key: {pub_algo}, Signature: {sig_algo}',
            'ML-DSA, SLH-DSA, or another algorithm_is_pqc match',
            f'Subject: {subject}',
            '',
            False,
            'medium',
        ))
    return findings


def evaluate_windows_openssh(report):
    """Score ssh -Q kex on Windows. There is no version cutoff."""
    openssh = report.get('windows_openssh') or {}
    if not isinstance(openssh, dict) or not openssh:
        return [make_finding(
            'pqc_windows_openssh_kex',
            'Windows OpenSSH Advertises a Post-Quantum Key Exchange',
            'not_checked',
            'medium',
            'SSH Configuration',
            'Windows OpenSSH must advertise a post-quantum key exchange.',
            'Run: ssh -Q kex',
            'Install OpenSSH and use a build that advertises an ML-KEM hybrid.',
            '(OpenSSH facts were not collected)',
            'mlkem768x25519-sha256 or another algorithm_is_pqc match',
            'windows_openssh was absent from the crypto report.',
            '',
            False,
            'low',
        )]
    if not fact_is_true(openssh.get('installed')):
        return [make_finding(
            'pqc_windows_openssh_kex',
            'Windows OpenSSH Advertises a Post-Quantum Key Exchange',
            'not_applicable',
            'medium',
            'SSH Configuration',
            'Windows OpenSSH must advertise a post-quantum key exchange.',
            'Run: ssh -Q kex',
            'No action required when OpenSSH is not installed.',
            'OpenSSH is not installed',
            'not_applicable',
            'The OpenSSH client is not present, so ssh -Q kex was not run.',
            '',
            False,
            'low',
        )]
    algorithms = openssh.get('kex_algorithms') or []
    if isinstance(algorithms, str):
        algorithms = [algorithms]
    names = [str(item).strip() for item in algorithms if str(item).strip()]
    is_safe = any(_text_is_pqc(name) for name in names)
    shown = ', '.join(names) if names else '(ssh -Q kex returned no algorithms)'
    return [make_finding(
        'pqc_windows_openssh_kex',
        'Windows OpenSSH Advertises a Post-Quantum Key Exchange',
        'pass' if is_safe else 'fail',
        'high',
        'SSH Configuration',
        'Windows OpenSSH must advertise a post-quantum key exchange.',
        'Run: ssh -Q kex',
        'Use an OpenSSH build that advertises mlkem768x25519-sha256 or another PQC KEX.',
        shown,
        'A KEX name that algorithm_is_pqc accepts',
        'Scored from ssh -Q kex. No version number is used.',
        '',
        False,
        'low',
    )]


def _material_cert(value):
    """Return True when a certificate record has a path."""
    return isinstance(value, dict) and bool(value.get('path'))


def _key_is_scored(key):
    """Return True when a key record has a readable algorithm."""
    if not isinstance(key, dict) or not key.get('path'):
        return False
    if key.get('readable') is False:
        return False
    algorithm = str(key.get('algorithm') or '').strip().lower()
    return algorithm not in ('', 'unknown')


def _key_findings(keys, rule_prefix, category, check_text):
    """Build one finding per readable key. Hybrid and pure PQC both pass."""
    findings = []
    for key in keys or []:
        if not _key_is_scored(key):
            continue
        path = key.get('path', 'unknown')
        algo = key.get('algorithm', 'unknown')
        bits = _bits(key.get('bits', 0))
        posture = key.get('risk') or algorithm_posture(algo)
        is_safe = posture in ('hybrid', 'pqc_only')
        rule_id = '%s_%s' % (rule_prefix, short_hash(path))
        severity = 'high' if (not is_safe and bits and bits < 2048) else 'medium'
        findings.append({
            'rule_id': rule_id,
            'title': 'Key PQC Readiness: %s' % os.path.basename(str(path)),
            'status': 'pass' if is_safe else 'fail',
            'severity': severity,
            'category': category,
            'description': (
                'Key at %s must use a post-quantum or hybrid algorithm. '
                'Classical is a failure. An unreadable key is inventoried and not scored.'
                % path
            ),
            'check_text': check_text,
            'fix_text': 'Replace the key with a PQC or hybrid key when the service can load one.',
            'evidence': {
                'actual_value': '%s %s-bit, posture %s' % (algo, bits, posture),
                'expected_value': 'hybrid or pqc_only',
                'message': 'Key at %s, posture: %s' % (path, posture),
                'scanner_rule_id': rule_id,
            },
            'remediation': {
                'role': 'reissue_certificate_pqc',
                'available': False,
                'disruption': 'high',
            },
        })
    return findings


# --------------------------------------------------------------------------
# OpenShift cluster evaluators. A cluster report carries platform openshift
# and openshift_* keys; the RHEL evaluators above would only emit
# not_checked noise for it, so _collect_findings runs this block instead,
# mirroring the Windows branch.

_OPENSHIFT_TLS_FLOORS = {
    'default': 'VersionTLS12',
    'Intermediate': 'VersionTLS12',
    'Old': 'VersionTLS10',
    'Modern': 'VersionTLS13',
}


def evaluate_openshift_endpoint_probes(report):
    """Score the key exchange each cluster endpoint negotiated."""
    findings = []
    for probe in report.get('openshift_api_endpoint_probes') or []:
        if not isinstance(probe, dict):
            continue
        endpoint = str(probe.get('endpoint') or 'unknown')
        kex = str(probe.get('key_exchange') or 'unknown')
        protocol = str(probe.get('protocol') or 'unknown')
        risk = str(probe.get('key_exchange_risk') or 'unknown').strip().lower()
        if risk in ('hybrid', 'pqc_only'):
            status = 'pass'
        elif risk == 'classical':
            status = 'fail'
        else:
            status = 'not_checked'
        findings.append(make_finding(
            'pqc_openshift_endpoint_kex_%s' % short_hash(endpoint),
            'OpenShift Endpoint Negotiates a Post-Quantum Key Exchange',
            status,
            'high',
            'TLS Services',
            'Every cluster endpoint must negotiate a post-quantum or hybrid '
            'key exchange. A classical exchange is readable by a '
            'harvest-now-decrypt-later attacker.',
            'Run: echo | openssl s_client -connect <endpoint> | grep -E "Temp Key|Negotiated TLS1.3 group"',
            'Serve the endpoint from a server that offers X25519MLKEM768, or raise its TLS profile.',
            '%s, key exchange %s' % (protocol, kex),
            'A hybrid key exchange such as X25519MLKEM768',
            'Posture of %s: %s' % (kex, risk),
            '',
            False,
            'medium',
        ))
    return findings


def evaluate_openshift_tls_profiles(report):
    """Score each API and ingress TLS security profile protocol floor."""
    findings = []
    for profile in report.get('openshift_api_tls_profiles') or []:
        if not isinstance(profile, dict):
            continue
        component = str(profile.get('component') or 'unknown')
        ptype = str(profile.get('profile_type') or 'default')
        min_version = str(profile.get('min_tls_version') or '')
        if not min_version:
            min_version = _OPENSHIFT_TLS_FLOORS.get(ptype, '')
        match = re.search(r'1\.(\d)', min_version)
        minor = int(match.group(1)) if match else 0
        digits = ''.join(ch for ch in min_version if ch.isdigit())
        if not match and digits:
            minor = int(digits[-1])
        if ptype == 'Old':
            status = 'fail'
        elif ptype in ('Intermediate', 'Modern', 'default') or minor >= 2:
            status = 'pass'
        else:
            status = 'fail'
        findings.append(make_finding(
            'pqc_openshift_tls_profile_%s' % short_hash(component),
            'OpenShift TLS Profile Enforces TLS 1.2 or Newer',
            status,
            'high',
            'TLS Services',
            'The TLS security profile must disable TLS 1.0 and 1.1 so that '
            'captured traffic cannot be forced down to a broken protocol.',
            'Read: oc get apiserver cluster -o jsonpath={.spec.tlsSecurityProfile}',
            'Select the Modern TLS profile, or a custom profile with minTLSVersion VersionTLS12 or newer.',
            '%s, profile %s, minimum %s' % (component, ptype, min_version or '(none)'),
            'A profile floor of TLS 1.2 or newer',
            'Scored from the profile type and its minimum TLS version.',
            '',
            False,
            'low',
        ))
    return findings


def evaluate_openshift_certificates(report):
    """Score the certificates the cluster serves for PQC readiness."""
    certs = (
        report.get('openshift_secret_certificates') or []
    ) + (report.get('openshift_ingress_api_certs') or [])
    return _certificate_findings(
        certs,
        'pqc_ocp_cert',
        'Inspect the Secret: oc get secret <name> -n <namespace> -o jsonpath={.data.tls\\.crt} | base64 -d | openssl x509 -noout -text',
    )


def evaluate_openshift_private_keys(report):
    """Score private keys stored in cluster Secrets for encryption at rest."""
    findings = []
    for key in report.get('openshift_private_keys') or []:
        if not isinstance(key, dict) or not key.get('path'):
            continue
        path = str(key.get('path'))
        encrypted = bool(key.get('encrypted'))
        findings.append(make_finding(
            'pqc_ocp_key_%s' % short_hash(path),
            'Private Key in a Cluster Secret Is Protected at Rest',
            'pass' if encrypted else 'fail',
            'high' if not encrypted else 'low',
            'Key Material',
            'A private key stored unencrypted in a Secret can be harvested '
            'now and forged later once its algorithm is broken. etcd '
            'encryption at rest protects the raw key material.',
            'Check the key header: oc get secret <name> -n <namespace> -o jsonpath={.data.<field>} | base64 -d | head -1',
            'Enable etcd encryption (aescbc or aesgcm) or move the key into a KMS-backed Secret.',
            '%s, encrypted: %s' % (key.get('format') or 'unknown', encrypted),
            'An ENCRYPTED PKCS#8 header or etcd encryption enabled',
            '%s (algorithm %s)' % (path, key.get('algorithm') or 'unknown'),
            '',
            False,
            'medium',
        ))
    return findings


def evaluate_openshift_etcd(report):
    """Score the etcd encryption-at-rest configuration."""
    etype = str((report.get('openshift_etcd_encryption') or {}).get('type') or '').strip().lower()
    if not etype:
        status, severity = 'not_checked', 'medium'
    elif etype == 'identity':
        status, severity = 'fail', 'high'
    elif 'aes' in etype:
        status, severity = 'pass', 'low'
    else:
        status, severity = 'not_checked', 'medium'
    return [make_finding(
        'pqc_openshift_etcd_encryption',
        'etcd Encryption at Rest Is Enabled',
        status,
        severity,
        'Key Material',
        'etcd stores every Secret, including TLS private keys. Without '
        'encryption at rest, an etcd backup discloses all of them.',
        'Read: oc get configmap cluster-config-v1 -n kube-system -o jsonpath={.data.install-config}',
        'Enable etcd encryption with aescbc or aesgcm and wait for the encryption rollout to complete.',
        etype or '(not collected)',
        'aesgcm (or aescbc), not identity',
        'Scored from the apiserver encryption type.',
        '',
        False,
        'medium',
    )]


def _nested_certificates(rows, field):
    """Return certificate records stored on a list of parent rows."""
    certs = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        cert = row.get(field) or {}
        if _material_cert(cert):
            certs.append(cert)
    return certs


def _nested_keys(rows, field):
    """Return key records stored on a list of parent rows."""
    keys = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        key = row.get(field) or {}
        if isinstance(key, dict) and key.get('path'):
            keys.append(key)
    return keys


def evaluate_service_identities(report):
    """Evaluate service certificates and private keys.

    Nginx certificates are already scored by evaluate_nginx_certificates.
    """
    findings = []
    identities = report.get('service_identities') or []
    service_certs = []
    for row in identities:
        if not isinstance(row, dict) or row.get('service') == 'nginx':
            continue
        cert = row.get('certificate') or {}
        if _material_cert(cert):
            service_certs.append(cert)
    findings.extend(_certificate_findings(
        service_certs,
        'pqc_svc_cert',
        'Inspect certificate: openssl x509 -in <path> -noout -text',
    ))
    findings.extend(_key_findings(
        _nested_keys(identities, 'key') + (report.get('private_keys') or []),
        'pqc_private_key',
        'Key Material',
        'Run: openssl pkey -in <path> -noout -text_pub',
    ))
    return findings


def evaluate_ipsec_certificates(report):
    """Evaluate Libreswan NSS certificates."""
    return _certificate_findings(
        report.get('ipsec_certificates') or [],
        'pqc_ipsec_cert',
        'Run: certutil -L -d sql:/var/lib/ipsec/nss',
    )


def evaluate_certmonger(report):
    """Evaluate certificates and keys tracked by certmonger."""
    requests = report.get('certmonger_requests') or []
    findings = _certificate_findings(
        _nested_certificates(requests, 'certificate'),
        'pqc_certmonger_cert',
        'Run: getcert list',
    )
    findings.extend(_key_findings(
        _nested_keys(requests, 'key'),
        'pqc_certmonger_key',
        'Key Material',
        'Run: getcert list',
    ))
    return findings


def evaluate_idm_certificates(report):
    """Evaluate IdM and Dogtag certificates."""
    return _certificate_findings(
        report.get('idm_certificates') or [],
        'pqc_idm_cert',
        'Inspect /etc/ipa/ca.crt or certutil -L -d sql:/etc/pki/pki-tomcat/alias',
    )


def evaluate_keystores(report):
    """Evaluate certificates inside application keystores that opened."""
    certs = []
    for store in report.get('application_keystores') or []:
        if not isinstance(store, dict):
            continue
        for cert in store.get('certificates') or []:
            if _material_cert(cert):
                certs.append(cert)
    return _certificate_findings(
        certs,
        'pqc_keystore_cert',
        'Run: keytool -list -keystore <path> -v',
    )


def evaluate_directory_certificates(report):
    """Evaluate 389 Directory Server certificates."""
    return _certificate_findings(
        report.get('directory_certificates') or [],
        'pqc_dirsrv_cert',
        'Run: certutil -L -d sql:/etc/dirsrv/slapd-<instance>',
    )


def evaluate_dnssec_keys(report):
    """Evaluate BIND DNSSEC public keys."""
    return _key_findings(
        report.get('dnssec_keys') or [],
        'pqc_dnssec_key',
        'DNSSEC',
        'Read the public key file named K*.key. Do not open the .private file.',
    )


def _collect_findings(report):
    """Run the evaluators that apply to this report's platform."""
    if str(report.get('platform', '')).strip().lower() == 'windows':
        findings = []
        findings.extend(evaluate_linux_checks_not_applicable())
        findings.extend(evaluate_windows_tls_groups(report))
        findings.extend(evaluate_windows_certificates(report))
        findings.extend(evaluate_windows_openssh(report))
        return findings
    if str(report.get('platform', '')).strip().lower() == 'openshift':
        findings = []
        findings.extend(evaluate_openshift_endpoint_probes(report))
        findings.extend(evaluate_openshift_tls_profiles(report))
        findings.extend(evaluate_openshift_certificates(report))
        findings.extend(evaluate_openshift_private_keys(report))
        findings.extend(evaluate_openshift_etcd(report))
        return findings
    findings = []
    findings.extend(evaluate_os_release(report))
    findings.extend(evaluate_openssl(report))
    findings.extend(evaluate_openssl_kem(report))
    findings.extend(evaluate_openssl_providers(report))
    findings.extend(evaluate_certificates(report))
    findings.extend(evaluate_nginx_certificates(report))
    findings.extend(evaluate_service_identities(report))
    findings.extend(evaluate_ipsec_certificates(report))
    findings.extend(evaluate_certmonger(report))
    findings.extend(evaluate_idm_certificates(report))
    findings.extend(evaluate_keystores(report))
    findings.extend(evaluate_directory_certificates(report))
    findings.extend(evaluate_dnssec_keys(report))
    findings.extend(evaluate_ssh_host_keys(report))
    findings.extend(evaluate_tls_services(report))
    findings.extend(evaluate_web_tls13(report))
    findings.extend(evaluate_tls13_handshake(report))
    findings.extend(evaluate_sshd_config(report))
    findings.extend(evaluate_sshd_kex_priority(report))
    findings.extend(evaluate_sshd_first_kex(report))
    findings.extend(evaluate_sshd_hostkey_algorithms(report))
    findings.extend(evaluate_crypto_policy(report))
    findings.extend(evaluate_crypto_policy_backends(report))
    findings.extend(evaluate_rpm_supply_chain(report))
    return findings


def main():
    module = AnsibleModule(
        argument_spec=dict(
            crypto_report=dict(type='dict', required=True),
            profile_id=dict(type='str', default='pqc_readiness_v1'),
            profile_name=dict(type='str', default='Post-Quantum Cryptography Readiness'),
            output_file=dict(type='str', required=False, default=None),
            scan_id=dict(type='str', required=False, default=None),
            certification_status=dict(
                type='str', default='uncertified',
                choices=['certified', 'conformant', 'uncertified'],
            ),
            certification_authority=dict(type='str', default=''),
        ),
        supports_check_mode=True,
    )

    report = module.params['crypto_report']
    profile_id = module.params['profile_id']
    profile_name = module.params['profile_name']
    output_file = module.params['output_file']
    scan_id_override = module.params['scan_id']
    cert_status = module.params['certification_status']
    cert_authority = module.params['certification_authority']

    host = report.get('host', 'unknown')
    collected_at = report.get('collected_at', '')

    findings = _collect_findings(report)

    for f in findings:
        f['host'] = host
        f.setdefault('stig_id', '')
        f.setdefault('cis_id', '')
        f.setdefault('cce_id', '')
        f.setdefault('cci_id', '')
        ev = f.get('evidence', {})
        f['actual_value'] = ev.get('actual_value', '')
        f['expected_value'] = ev.get('expected_value', '')
        f['scanner'] = 'custom'
        f['disruption'] = f.get('remediation', {}).get('disruption', 'medium')
        impact = get_aap_impact(f['rule_id'])
        f['aap_impact'] = impact['impact']
        f['aap_impact_reason'] = impact['reason']

    summary = build_summary(findings)

    resolved_scan_id = scan_id_override if scan_id_override else f'pqc-{short_hash(host + collected_at)}'

    scan_metadata = {
        'scan_id': resolved_scan_id,
        'profile_id': profile_id,
        'profile_name': profile_name,
        'framework': 'CUSTOM',
        'scanner': {
            'name': 'custom',
            'version': '1.0.0',
            'tier': 1,
        },
        'timestamp': collected_at,
        'host': host,
        'certification': {
            'status': cert_status,
            'authority': cert_authority,
        },
    }

    cff_report = {
        'version': '1.0.0',
        'scan_metadata': scan_metadata,
        'findings': findings,
        'summary': summary,
    }

    if output_file and not module.check_mode:
        output_dir = os.path.dirname(output_file)
        if output_dir and not os.path.exists(output_dir):
            os.makedirs(output_dir)
        with open(output_file, 'w') as f:
            json.dump(cff_report, f, indent=2)

    module.exit_json(
        changed=False,
        findings=findings,
        summary=summary,
        scan_metadata=scan_metadata,
        output_file=output_file or '',
    )


if __name__ == '__main__':
    main()
