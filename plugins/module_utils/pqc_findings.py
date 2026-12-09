# -*- coding: utf-8 -*-

# GNU General Public License v3.0+

"""Shared findings plumbing for the pqc.ansible collection.

Contains the CFF finding builder and summary helpers shared by
``normalize_pqc`` and ``ingest_cbom``, the built-in (no-OPA) CBOM
evaluation that mirrors ``policies/cbom_pqc.rego``, and the remediation
plan builder that maps failed conditions to collection roles.
"""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import hashlib
import re

from ansible_collections.pqc.ansible.plugins.module_utils.pqc_eval import (
    algorithm_is_pqc,
    crypto_policy_ready,
    ssh_kex_remediation,
)

AAP_IMPACT = {
    'pqc_openssl_mlkem_support': {
        'impact': 'caution',
        'reason': 'Upgrading OpenSSL replaces the crypto library used by SSH and Python on managed hosts.',
    },
    'pqc_openssl_version': {
        'impact': 'caution',
        'reason': 'Core crypto library upgrade affects SSH and Python module execution on managed hosts.',
    },
    'pqc_sshd_kex_algorithms': {
        'impact': 'caution',
        'reason': 'Adding PQC KEX alongside existing algorithms is safe; replacing the list breaks AAP SSH if Controller lacks PQC support.',
    },
    'pqc_crypto_policy_profile': {
        'impact': 'caution',
        'reason': 'Crypto-policies affect SSH, OpenSSL, and GnuTLS system-wide; verify sub-policy does not restrict algorithms needed by Controller.',
    },
    'pqc_os_release': {
        'impact': 'caution',
        'reason': 'Moving the host to a PQC-capable RHEL release replaces the operating system under Automation Controller.',
    },
    'pqc_openssl_kem768': {
        'impact': 'caution',
        'reason': 'ML-KEM-768 support arrives with an OpenSSL upgrade that SSH and Python also use.',
    },
    'pqc_openssl_providers': {
        'impact': 'caution',
        'reason': 'Loading a different OpenSSL provider changes the cryptographic library used by SSH and Python.',
    },
    'pqc_sshd_kex_mlkem768_priority': {
        'impact': 'caution',
        'reason': 'Putting mlkem768x25519-sha256 first changes the SSH key exchange Automation Controller negotiates.',
    },
    'pqc_sshd_hostkey_algorithms': {
        'impact': 'caution',
        'reason': 'Host key algorithm changes can break known_hosts verification from Automation Controller.',
    },
    'pqc_tls13_handshake': {
        'impact': 'caution',
        'reason': 'The local TLS listener may be a service Automation Controller calls during a job.',
    },
}

AAP_IMPACT_DYNAMIC = {
    'pqc_cert_': {
        'impact': 'caution',
        'reason': 'Re-issuing certificates can break HTTPS calls that AAP modules make from the managed host.',
    },
    'pqc_nginx_cert_': {
        'impact': 'safe',
        'reason': 'AAP connects via SSH, not nginx; nginx certificates are application-layer only.',
    },
    'pqc_ssh_hostkey_': {
        'impact': 'caution',
        'reason': 'Generating new PQC host keys alongside existing ones is safe; removing old keys breaks known_hosts verification.',
    },
    'pqc_tls_service_port_': {
        'impact': 'caution',
        'reason': 'Could include services that AAP modules depend on during playbook execution.',
    },
    'pqc_cbom_': {
        'impact': 'caution',
        'reason': 'CBOM-driven remediation changes live crypto configuration; verify the mapped role does not affect Controller connectivity.',
    },
}


def get_aap_impact(rule_id):
    """Look up AAP-impact classification for a rule ID."""
    if rule_id in AAP_IMPACT:
        return AAP_IMPACT[rule_id]
    for prefix, entry in AAP_IMPACT_DYNAMIC.items():
        if rule_id.startswith(prefix):
            return entry
    return {'impact': 'safe', 'reason': ''}


def short_hash(value):
    """Create a short deterministic hash for path-based rule IDs."""
    return hashlib.sha256(value.encode()).hexdigest()[:8]


def build_summary(findings):
    """Compute CFF summary counts from a findings list."""
    counts = {
        'total': len(findings),
        'pass': 0,
        'fail': 0,
        'error': 0,
        'not_applicable': 0,
        'not_checked': 0,
    }
    for f in findings:
        status = f.get('status', 'error')
        if status in counts:
            counts[status] += 1

    applicable = counts['total'] - counts['not_applicable'] - counts['not_checked']
    if applicable > 0:
        counts['compliance_score'] = round((counts['pass'] / applicable) * 100, 1)
    else:
        counts['compliance_score'] = 0.0

    return counts


# ---------------------------------------------------------------------------
# CBOM classification — keep in sync with policies/cbom_pqc.rego.
# Post-quantum names are classified by algorithm_is_pqc before these
# classical markers, so a hybrid such as x25519mlkem768 stays PQC.
# ---------------------------------------------------------------------------

CLASSICAL_KEX_MARKERS = (
    'x25519', 'x448', 'ecdh', 'ecdhe', 'diffie-hellman',
    'ffdhe', 'secp', 'curve25519', 'curve448', 'dh',
)

CLASSICAL_SIGNATURE_MARKERS = (
    'rsa', 'ecdsa', 'dsa', 'md5', 'sha1',
)

_OPENSSL_COMPONENT_VERSION = re.compile(r'^(\d+)\.(\d+)\.(\d+)')
_TLS_VERSION_TOKEN = re.compile(r'1\.[0-3]')
_RHEL9_RELEASE = re.compile(r'rhel[-_ ]?9')
_RHEL10_RELEASE = re.compile(r'rhel[-_ ]?10')


def component_text(component):
    """Lowercased text blob for one CBOM component.

    Collects name, bom-ref, cryptoProperties fields (1.6 oid/algorithmRef and
    1.7 algorithmFamily/relatedCryptoAssets), and component properties.
    """
    parts = []
    cp = component.get('cryptoProperties') or {}
    ap = cp.get('algorithmProperties') or {}
    rmp = cp.get('relatedCryptoMaterialProperties') or {}
    protocol = cp.get('protocolProperties') or {}

    for value in (
        component.get('name'),
        component.get('bom-ref'),
        cp.get('type'),
        cp.get('assetType'),
        cp.get('oid'),
        protocol.get('type'),
        ap.get('parameterSetIdentifier'),
        ap.get('algorithmFamily'),
        ap.get('oid'),
        rmp.get('id'),
        rmp.get('algorithmRef'),
    ):
        if isinstance(value, str):
            parts.append(value.lower())

    for suite in protocol.get('cipherSuites') or []:
        if isinstance(suite, dict) and isinstance(suite.get('name'), str):
            parts.append(suite['name'].lower())

    for item in rmp.get('relatedCryptoAssets') or []:
        if isinstance(item, dict) and isinstance(item.get('ref'), str):
            parts.append(item['ref'].lower())

    for prop in component.get('properties') or []:
        if isinstance(prop, dict) and isinstance(prop.get('value'), str):
            parts.append(prop['value'].lower())

    return ' '.join(parts)


def has_any(text, markers):
    """Return True when any marker is a substring of text."""
    return any(marker in text for marker in markers)


def has_bounded_marker(text, markers):
    """Return True when a marker is a whole token, not a piece of a longer word."""
    lowered = str(text or '').lower()
    for marker in markers:
        if re.search(
                r'(?:^|[^a-z0-9])' + re.escape(marker) + r'(?:[^a-z0-9]|$)',
                lowered,
        ):
            return True
    return False


def _protocol_type(component):
    """Return the CycloneDX protocolProperties.type, lowercased."""
    crypto = component.get('cryptoProperties') or {}
    protocol = crypto.get('protocolProperties') or {}
    return str(protocol.get('type') or '').strip().lower()


def _property_values(component):
    """Return lowercased property values on one component."""
    values = []
    for prop in component.get('properties') or []:
        if isinstance(prop, dict) and isinstance(prop.get('value'), str):
            values.append(prop['value'].strip().lower())
    return values


def _named_property(component, name):
    """Return one property value, or an empty string."""
    for prop in component.get('properties') or []:
        if isinstance(prop, dict) and prop.get('name') == name and isinstance(prop.get('value'), str):
            return prop['value'].strip()
    return ''


def service_for(component):
    """Return ssh, nginx, or an empty string.

    A URL is not a service. The letters http inside https do not select nginx.
    """
    protocol = _protocol_type(component)
    named = _named_property(component, 'pqc:service').lower()
    values = _property_values(component)
    if protocol == 'ssh' or named == 'ssh':
        return 'ssh'
    if protocol == 'nginx' or named == 'nginx' or 'nginx' in values:
        return 'nginx'
    return ''


def is_tls_protocol(component):
    """Return True when the component is a TLS protocol asset."""
    crypto = component.get('cryptoProperties') or {}
    if crypto.get('assetType') != 'protocol':
        return False
    return _protocol_type(component) == 'tls'


def is_ssh_protocol(component):
    """Return True when the component is an SSH protocol asset."""
    crypto = component.get('cryptoProperties') or {}
    if crypto.get('assetType') != 'protocol':
        return False
    return service_for(component) == 'ssh'


def _listener_remediation(component, os_release):
    """Map a listener/protocol condition to its remediation."""
    kind = service_for(component)
    if kind == 'ssh':
        role, _fix_text = ssh_kex_remediation(os_release)
        return role, 'ansible', 'low'
    if kind == 'nginx':
        return 'remediate_nginx_tls', 'ansible', 'medium'
    return 'configure_tls13', 'manual', 'medium'


def _kex_remediation(component, os_release):
    """Map a key-exchange algorithm condition to its remediation and fix text."""
    kind = service_for(component)
    if kind == 'ssh':
        role, fix_text = ssh_kex_remediation(os_release)
        return role, 'ansible', 'low', fix_text
    if kind == 'nginx':
        return (
            'remediate_nginx_tls',
            'ansible',
            'medium',
            'When update-crypto-policies is installed, nginx follows that policy '
            'and pqc.ansible.remediate_nginx_tls does not set ssl_ecdh_curve. '
            'Otherwise the role writes a curve list only when OpenSSL advertises '
            'a hybrid group.',
        )
    return (
        '',
        'manual',
        'medium',
        'Enable an ML-KEM hybrid key exchange for the owning service.',
    )


def _openssl_component_version(component):
    """Return (major, minor, patch) for a library component named OpenSSL, else None."""
    if component.get('type') != 'library':
        return None
    if 'openssl' not in str(component.get('name', '')).lower():
        return None
    match = _OPENSSL_COMPONENT_VERSION.match(str(component.get('version', '')))
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _os_values(cbom):
    """OS indication strings from metadata.component (name and properties)."""
    metadata = cbom.get('metadata') or {}
    component = metadata.get('component') or {}
    values = []
    if isinstance(component.get('name'), str):
        values.append(component['name'].lower())
    for prop in component.get('properties') or []:
        if isinstance(prop, dict) and isinstance(prop.get('value'), str):
            values.append(prop['value'].lower())
    return values


def _cbom_finding(rule_id, title, status, severity, category, asset_ref,
                  description, check_text, fix_text, evidence, remediation):
    """Build one CBOM finding with the same shape the Rego policy emits."""
    return {
        'rule_id': rule_id,
        'title': title,
        'status': status,
        'severity': severity,
        'category': category,
        'asset_ref': asset_ref,
        'description': description,
        'check_text': check_text,
        'fix_text': fix_text,
        'evidence': evidence,
        'remediation': remediation,
    }


def _component_ref(component):
    return component.get('bom-ref') or component.get('name') or ''


def evaluate_cbom_builtin(cbom):
    """Evaluate a CBOM with the built-in rules.

    Mirrors policies/cbom_pqc.rego rule for rule so both paths emit the same
    findings. Used when OPA is unavailable or policy_engine=builtin.
    """
    findings = []
    components = cbom.get('components') or []
    os_release = _cbom_os_release(cbom)

    for comp in components:
        if not isinstance(comp, dict):
            continue
        cp = comp.get('cryptoProperties')
        text = component_text(comp)
        ref = _component_ref(comp)
        name = comp.get('name', '')

        # OpenSSL library check runs without cryptoProperties — a plain
        # library component (Rego: type==library and name contains openssl).
        version = _openssl_component_version(comp)
        if version is not None:
            ok = version >= (3, 5, 0)
            findings.append(_cbom_finding(
                'pqc_cbom_openssl_version',
                'OpenSSL Version Supports PQC' if ok else 'OpenSSL Version Does Not Support PQC',
                'pass' if ok else 'fail', 'medium', 'Cryptographic Libraries', ref,
                'OpenSSL 3.5+ is required on a RHEL system for native '
                'ML-KEM and ML-DSA support.' + ('' if ok else ' Older versions fail.'),
                'Run: openssl version',
                'No action required.' if ok else
                'Upgrade to OpenSSL 3.5 or later (RHEL 9.7+ and RHEL 10 provide this).',
                {'asset': name, 'version': comp.get('version', ''), 'asset_ref': ref,
                 'scanner_rule_id': 'pqc_cbom_openssl_version'},
                {'role': '' if ok else 'upgrade_openssl',
                 'automation': 'none' if ok else 'manual',
                 'disruption': 'low' if ok else 'high'},
            ))

        if not isinstance(cp, dict):
            continue

        asset_type = cp.get('assetType', '')

        if is_tls_protocol(comp):
            if algorithm_is_pqc(text):
                findings.append(_cbom_finding(
                    'pqc_cbom_protocol_mlkem',
                    'TLS Protocol Offers an ML-KEM Key Exchange',
                    'pass', 'high', 'TLS Services', ref,
                    'TLS protocol assets on a RHEL system must negotiate an '
                    'ML-KEM hybrid key exchange to resist harvest-now-decrypt-later attacks.',
                    'Confirm the offered TLS 1.3 groups include an ML-KEM hybrid (e.g. X25519MLKEM768).',
                    'No action required.',
                    {'asset': name, 'asset_ref': ref, 'scanner_rule_id': 'pqc_cbom_protocol_mlkem'},
                    {'role': '', 'automation': 'none', 'disruption': 'low'},
                ))
            else:
                role, automation, disruption = _listener_remediation(comp, os_release)
                findings.append(_cbom_finding(
                    'pqc_cbom_protocol_mlkem',
                    'TLS Protocol Offers No ML-KEM Key Exchange',
                    'fail', 'high', 'TLS Services', ref,
                    'TLS protocol assets on a RHEL system must negotiate an '
                    'ML-KEM hybrid key exchange to resist harvest-now-decrypt-later attacks.',
                    'Confirm the offered TLS 1.3 groups include an ML-KEM hybrid (e.g. X25519MLKEM768).',
                    'Enable ML-KEM hybrid groups for the TLS listener. '
                    'nginx is handled by pqc.ansible.remediate_nginx_tls.',
                    {'asset': name, 'asset_ref': ref, 'scanner_rule_id': 'pqc_cbom_protocol_mlkem'},
                    {'role': role, 'automation': automation, 'disruption': disruption},
                ))

            tokens = _TLS_VERSION_TOKEN.findall(
                ' '.join([str(comp.get('version') or ''), str(name)]))
            if tokens and tokens[-1] != '1.3':
                role, automation, disruption = _listener_remediation(comp, os_release)
                findings.append(_cbom_finding(
                    'pqc_cbom_protocol_tls13',
                    'TLS Protocol Version Is Below 1.3',
                    'fail', 'medium', 'TLS Services', ref,
                    'TLS 1.2 cannot negotiate ML-KEM. Every TLS protocol asset '
                    'on a RHEL system must be TLS 1.3.',
                    'Confirm the listener allows only TLSv1.3.',
                    'Set ssl_protocols TLSv1.3; (nginx) or SSLProtocol -all +TLSv1.3 (Apache).',
                    {'asset': name, 'version': tokens[-1], 'asset_ref': ref,
                     'scanner_rule_id': 'pqc_cbom_protocol_tls13'},
                    {'role': role, 'automation': automation, 'disruption': disruption},
                ))

        elif asset_type == 'algorithm':
            primitive = str((cp.get('algorithmProperties') or {}).get('primitive', ''))
            if primitive not in ('kem', 'key-agree'):
                continue
            if algorithm_is_pqc(text):
                findings.append(_cbom_finding(
                    'pqc_cbom_algorithm_kex',
                    'Key-Exchange Algorithm Is Post-Quantum',
                    'pass', 'high', 'Cryptographic Libraries', ref,
                    'Key-exchange algorithm assets must use ML-KEM or a hybrid '
                    'to resist quantum decryption.',
                    'Confirm the algorithm family is ML-KEM or an ML-KEM hybrid.',
                    'No action required.',
                    {'asset': name, 'asset_ref': ref, 'scanner_rule_id': 'pqc_cbom_algorithm_kex'},
                    {'role': '', 'automation': 'none', 'disruption': 'low'},
                ))
            elif has_bounded_marker(text, CLASSICAL_KEX_MARKERS):
                role, automation, disruption, fix_text = _kex_remediation(comp, os_release)
                findings.append(_cbom_finding(
                    'pqc_cbom_algorithm_kex',
                    'Key-Exchange Algorithm Is Classical Only',
                    'fail', 'high', 'Cryptographic Libraries', ref,
                    'Key-exchange algorithm assets must use ML-KEM or a hybrid '
                    'to resist quantum decryption. Classical-only KEX fails.',
                    'Confirm the algorithm family is ML-KEM or an ML-KEM hybrid.',
                    fix_text,
                    {'asset': name, 'asset_ref': ref, 'scanner_rule_id': 'pqc_cbom_algorithm_kex'},
                    {'role': role, 'automation': automation, 'disruption': disruption},
                ))

        if is_ssh_protocol(comp):
            if algorithm_is_pqc(text):
                findings.append(_cbom_finding(
                    'pqc_cbom_ssh_kex',
                    'SSH Protocol Offers a Post-Quantum Key Exchange',
                    'pass', 'high', 'SSH Configuration', ref,
                    'SSH must offer a post-quantum key exchange such as mlkem768x25519-sha256.',
                    'Run: sshd -T | grep kexalgorithms',
                    'No action required.',
                    {'asset': name, 'asset_ref': ref, 'scanner_rule_id': 'pqc_cbom_ssh_kex'},
                    {'role': '', 'automation': 'none', 'disruption': 'low'},
                ))
            else:
                ssh_role, ssh_fix = ssh_kex_remediation(os_release)
                findings.append(_cbom_finding(
                    'pqc_cbom_ssh_kex',
                    'SSH Protocol Offers No Post-Quantum Key Exchange',
                    'fail', 'high', 'SSH Configuration', ref,
                    'SSH must offer a post-quantum key exchange such as mlkem768x25519-sha256.',
                    'Run: sshd -T | grep kexalgorithms',
                    ssh_fix,
                    {'asset': name, 'asset_ref': ref, 'scanner_rule_id': 'pqc_cbom_ssh_kex'},
                    {'role': ssh_role, 'automation': 'ansible', 'disruption': 'low'},
                ))

        if asset_type == 'certificate':
            if algorithm_is_pqc(text):
                findings.append(_cbom_finding(
                    'pqc_cbom_certificate_signature',
                    'Certificate Uses a Post-Quantum Signature',
                    'pass', 'high', 'Certificates', ref,
                    'Certificates on a RHEL system must use an ML-DSA or '
                    'SLH-DSA signature to resist quantum attacks.',
                    'Inspect the certificate: openssl x509 -in <path> -noout -text',
                    'No action required.',
                    {'asset': name, 'asset_ref': ref, 'scanner_rule_id': 'pqc_cbom_certificate_signature'},
                    {'role': '', 'automation': 'none', 'disruption': 'low'},
                ))
            elif has_bounded_marker(text, CLASSICAL_SIGNATURE_MARKERS):
                findings.append(_cbom_finding(
                    'pqc_cbom_certificate_signature',
                    'Certificate Uses a Classical Signature Algorithm',
                    'fail', 'high', 'Certificates', ref,
                    'Certificates on a RHEL system must use an ML-DSA or '
                    'SLH-DSA signature to resist quantum attacks. Classical signatures fail.',
                    'Inspect the certificate: openssl x509 -in <path> -noout -text',
                    'Re-issue the certificate from a PQC or hybrid CA when one is '
                    'available. No PQC CA ships with this collection; Vault remains a classical CA.',
                    {'asset': name, 'asset_ref': ref, 'scanner_rule_id': 'pqc_cbom_certificate_signature'},
                    {'role': 'reissue_certificate_pqc', 'automation': 'manual', 'disruption': 'high'},
                ))

        if asset_type == 'related-crypto-material':
            key_type = str((cp.get('relatedCryptoMaterialProperties') or {}).get('type', ''))
            if key_type not in ('public-key', 'private-key'):
                continue
            if algorithm_is_pqc(text):
                findings.append(_cbom_finding(
                    'pqc_cbom_key_material',
                    'Key Material Is Post-Quantum',
                    'pass', 'medium', 'Key Material', ref,
                    'Public and private key material must move to ML-DSA or '
                    'SLH-DSA when PQC key generation is available.',
                    'Inspect the key: openssl pkey -in <path> -noout -text or ssh-keygen -l -f <path>',
                    'No action required.',
                    {'asset': name, 'asset_ref': ref, 'scanner_rule_id': 'pqc_cbom_key_material'},
                    {'role': '', 'automation': 'none', 'disruption': 'low'},
                ))
            elif has_bounded_marker(text, CLASSICAL_SIGNATURE_MARKERS):
                findings.append(_cbom_finding(
                    'pqc_cbom_key_material',
                    'Key Material Uses Classical Cryptography',
                    'fail', 'medium', 'Key Material', ref,
                    'Public and private key material must move to ML-DSA or '
                    'SLH-DSA when PQC key generation is available. Classical key material fails.',
                    'Inspect the key: openssl pkey -in <path> -noout -text or ssh-keygen -l -f <path>',
                    'Generate PQC keys when ML-DSA key generation is available in OpenSSH and OpenSSL.',
                    {'asset': name, 'asset_ref': ref, 'scanner_rule_id': 'pqc_cbom_key_material'},
                    {'role': 'generate_pqc_ssh_hostkeys', 'automation': 'manual', 'disruption': 'medium'},
                ))

    rhel9 = any(_RHEL9_RELEASE.search(v) for v in _os_values(cbom))
    rhel10 = any(_RHEL10_RELEASE.search(v) for v in _os_values(cbom))
    pqrpm = any(
        has_any(str(c.get('name', '')).lower(), ('pqrpm', 'dnf-plugin-multisig'))
        for c in components if isinstance(c, dict)
    )
    host_ref = (cbom.get('metadata') or {}).get('component', {}).get('name', '')

    if rhel9:
        ok = pqrpm
        findings.append(_cbom_finding(
            'pqc_cbom_rpm_supply_chain',
            'RPMv6 Signature Verification Is Available on RHEL 9' if ok
            else 'RPMv6 Signature Verification Is Missing on RHEL 9',
            'pass' if ok else 'fail', 'medium', 'Supply Chain', host_ref,
            'On RHEL 9, dnf-plugin-multisig and pqrpm verify RPMv6 '
            'post-quantum signatures.' + ('' if ok else ' Neither was found in the CBOM.'),
            'Run: rpm -q dnf-plugin-multisig pqrpm',
            'No action required.' if ok else
            'Install dnf-plugin-multisig, which also installs pqrpm, and import '
            'the classical and PQC release keys.',
            {'os': 'rhel-9', 'pqrpm': ok, 'asset_ref': host_ref,
             'scanner_rule_id': 'pqc_cbom_rpm_supply_chain'},
            {'role': '' if ok else 'install_pqrpm',
             'automation': 'none' if ok else 'manual', 'disruption': 'low'},
        ))
    elif rhel10:
        findings.append(_cbom_finding(
            'pqc_cbom_rpm_supply_chain',
            'RPMv6 Signature Verification Is Available on RHEL 10',
            'pass', 'medium', 'Supply Chain', host_ref,
            'System RPM 6 on RHEL 10 verifies RPMv6 post-quantum signatures natively.',
            'Run: rpm --version',
            'No action required.',
            {'os': 'rhel-10', 'pqrpm': True, 'asset_ref': host_ref,
             'scanner_rule_id': 'pqc_cbom_rpm_supply_chain'},
            {'role': '', 'automation': 'none', 'disruption': 'low'},
        ))

    policy_finding = _crypto_policy_finding(cbom)
    if policy_finding is not None:
        findings.append(policy_finding)

    return findings


def _bom_property(cbom, name):
    """Return one top-level BOM property value, or None when it is absent."""
    for prop in cbom.get('properties') or []:
        if isinstance(prop, dict) and prop.get('name') == name:
            return prop.get('value')
    return None


def _cbom_policy_backends(cbom):
    """Return back-end posture records stored as CBOM properties."""
    prefix = 'rhel:crypto-policy:backend:'
    backends = []
    for prop in cbom.get('properties') or []:
        if not isinstance(prop, dict):
            continue
        name = str(prop.get('name') or '')
        if not name.startswith(prefix):
            continue
        backends.append({
            'name': name[len(prefix):],
            'posture': str(prop.get('value') or ''),
            'present': True,
        })
    return backends


def _cbom_os_release(cbom):
    """Return an os-release dict from the CBOM properties this collection writes."""
    os_release = {}
    identity = _bom_property(cbom, 'rhel:os-release:id')
    version_id = _bom_property(cbom, 'rhel:os-release:version-id')
    id_like = _bom_property(cbom, 'rhel:os-release:id-like')
    if identity:
        os_release['id'] = str(identity)
        os_release['present'] = True
    if version_id:
        os_release['version_id'] = str(version_id)
    if id_like:
        os_release['id_like'] = str(id_like)
    return os_release


def _crypto_policy_finding(cbom):
    """Score rhel:crypto-policy:profile when the CBOM carries that property."""
    profile = _bom_property(cbom, 'rhel:crypto-policy:profile')
    if profile is None or str(profile).strip() == '':
        return None
    os_release = _cbom_os_release(cbom)
    ready = crypto_policy_ready(str(profile), os_release, _cbom_policy_backends(cbom))
    host_ref = (cbom.get('metadata') or {}).get('component', {}).get('name', '')
    if ready:
        return _cbom_finding(
            'pqc_cbom_crypto_policy',
            'Crypto-Policy Enables Post-Quantum Algorithms',
            'pass', 'low', 'System Configuration', host_ref,
            'The active crypto-policy must enable post-quantum algorithms.',
            'Run: update-crypto-policies --show',
            'No action required.',
            {'asset': str(profile), 'asset_ref': host_ref,
             'scanner_rule_id': 'pqc_cbom_crypto_policy'},
            {'role': '', 'automation': 'none', 'disruption': 'low'},
        )
    return _cbom_finding(
        'pqc_cbom_crypto_policy',
        'Crypto-Policy Does Not Enable Post-Quantum Algorithms',
        'fail', 'low', 'System Configuration', host_ref,
        'The active crypto-policy must enable post-quantum algorithms. '
        'Append the first installed module among PQ and TEST-PQ.',
        'Run: update-crypto-policies --show',
        'Append PQ, or TEST-PQ when that is the installed module, to the active policy. '
        'pqc.ansible.remediate_crypto_policy selects the module that is installed.',
        {'asset': str(profile), 'asset_ref': host_ref,
         'scanner_rule_id': 'pqc_cbom_crypto_policy'},
        {'role': 'remediate_crypto_policy', 'automation': 'ansible', 'disruption': 'medium'},
    )


def build_plan(findings, remediation_map=None):
    """Build a remediation plan from failed findings.

    Groups failed conditions by role and host. Entries with
    automation "ansible" (available: true) can be corrected by the mapped
    collection role; entries with automation "manual" are report-only and
    need vendor action or a PQC CA.

    remediation_map: optional override dict keyed by rule_id, each entry a
    dict with any of role/automation/available/disruption.
    """
    overrides = remediation_map or {}
    plan = []
    index = {}

    for f in findings:
        if f.get('status') != 'fail':
            continue

        rem = f.get('remediation') or {}
        rule_id = f.get('rule_id', '')
        host = f.get('host', 'unknown')

        role = rem.get('role') or ''
        automation = rem.get('automation', 'manual')
        disruption = rem.get('disruption', 'medium')
        available = rem.get('available')
        if available is None:
            available = automation == 'ansible'

        override = overrides.get(rule_id)
        if isinstance(override, dict):
            role = override.get('role', role)
            automation = override.get('automation', automation)
            available = override.get('available', available)
            disruption = override.get('disruption', disruption)

        if not role:
            continue

        key = (role, host)
        entry = index.get(key)
        if entry is None:
            entry = {
                'role': role,
                'available': bool(available),
                'automation': automation,
                'disruption': disruption,
                'hosts': [],
                'rule_ids': [],
            }
            index[key] = entry
            plan.append(entry)

        if host not in entry['hosts']:
            entry['hosts'].append(host)
        if rule_id not in entry['rule_ids']:
            entry['rule_ids'].append(rule_id)

    return plan
