# -*- coding: utf-8 -*-

# GNU General Public License v3.0+

"""Build a review report from a cryptographic posture snapshot.

The report names existing remediation roles the team can run later and lists
assets that stay manual. It does not decide to change a host.
"""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import re

from ansible_collections.pqc.ansible.plugins.module_utils.pqc_eval import (
    crypto_policy_owns_ssh,
    crypto_policy_ready,
)

_READY = ('hybrid', 'pqc_only')
_WEAK = {
    'classical': 0,
    'unknown': 1,
    'pqc_only': 2,
    'hybrid': 3,
}
_FALSE = ('false', 'no', '0')
_TRUE = ('true', 'yes', '1')
_OLD_TLS = re.compile(r'(?i)sslv3|tlsv1(?:\.[012])?\b')

_IPSEC_REASON = (
    'This certificate is in the Libreswan NSS database. Replacing it needs a '
    'PQC CA and an IPsec reload the team schedules. The database was not modified.'
)
_IDM_REASON = (
    'This certificate belongs to IdM or Dogtag. The CA has to issue a '
    'post-quantum certificate before it can be replaced.'
)
_DIR_REASON = (
    'This certificate is in a 389 Directory Server NSS database. Replacing it '
    'is an IdM or directory change the team schedules.'
)
_CERTMONGER_REASON = (
    'certmonger tracks this certificate and will renew it from its current CA. '
    'That renewal stays classical until the CA issues a post-quantum certificate.'
)
_KEYSTORE_LOCKED = (
    'This keystore is locked. The application owner has the store password. '
    'The password was not guessed and the file was not modified.'
)
_KEYSTORE_OPEN = (
    'This keystore holds application certificates. Replacing them needs the '
    'application owner and a PQC CA. The store was not modified.'
)
_DNSSEC_REASON = (
    'Changing this DNSSEC algorithm is a zone rollover with the registrar. '
    'The private key file was not opened.'
)
_SSH_REASON = (
    'This SSH host key stays until OpenSSH can generate an ML-DSA host key. '
    'On operating systems that do not use RHEL crypto-policies, remediate_sshd '
    'changes the key exchange and leaves the host key files in place. On RHEL, '
    'the PQ subpolicy sets the key exchange.'
)
_PRIVATE_READ = (
    'No scanned service configuration names this key. The public half was read. '
    'The private file stays in place until the team chooses a PQC CA.'
)
_PRIVATE_LOCKED = (
    'This key could not be read. It stays on the report so the team can grant '
    'access or confirm the path. The file was not modified.'
)
_FIPS_REASON = (
    'FIPS mode is enabled. remediate_crypto_policy does not append the PQ '
    'subpolicy on a FIPS host. The crypto-policy change is a manual review.'
)
_BACKEND_REASON = (
    'This back-end still scores classical while the active policy already '
    'enables post-quantum algorithms. Review the file before changing it. '
    'remediate_crypto_policy leaves a policy that already enables post-quantum algorithms unchanged.'
)
_POLICY_REASON = (
    'The active crypto-policy does not enable post-quantum algorithms. '
    'remediate_crypto_policy appends the installed PQ module and rewrites every '
    'back-end, including Libreswan, Kerberos, BIND, Sequoia, libssh, and the '
    'OpenSSL config.'
)
_NGINX_REASON = (
    'nginx is installed and still has a classical certificate or a protocol '
    'older than TLS 1.3. remediate_nginx_tls sets protocols and groups that '
    'OpenSSL advertises. Certificate replacement stays off.'
)
_NGINX_CERT_REASON = (
    'This nginx certificate is not bound in a scanned server block. Replacing '
    'it needs a PQC CA. remediate_nginx_tls leaves the certificate in place.'
)
_SSHD_REASON = (
    'The first sshd key exchange is not post-quantum. remediate_sshd prepends a '
    'post-quantum key exchange when ssh advertises one and the operating system '
    'does not use RHEL crypto-policies. Host key files stay on the manual list.'
)
_SSHD_POLICY_REASON = (
    'The first sshd key exchange is not post-quantum. This operating system '
    'takes SSH key exchange from the PQ subpolicy. remediate_sshd does not '
    'write a drop-in here.'
)
_TRUST_NOTE = (
    'System, NSS, and Java trust stores hold public CA certificates. They are '
    'counted here and omitted from the manual list.'
)
_FOLLOW_DEPLOY = 'ansible-playbook playbooks/remediate.yml'
_FOLLOW_MANUAL = (
    'No existing remediation role applies. Manual items wait for a PQC CA, '
    'the service owner, or a scheduled rollover.'
)
_NGINX_SERVICE_REASON = (
    'This certificate is bound to nginx. Replacing it needs a PQC CA. After '
    'review, remediate_nginx_tls can set TLS groups and leaves the certificate '
    'in place.'
)
_SERVICE_REASON = (
    'This certificate is bound to %s. Replacing it needs a PQC CA. '
    'This playbook does not change the service.'
)


def asset_remediation_report(report):
    """Return deploy and manual rows for one host snapshot.

    deploy names roles that already exist. manual lists assets that need a
    PQC CA, an application owner, or a scheduled rollover. changed is always
    false.
    """
    body = report if isinstance(report, dict) else {}
    manual = []
    ready_count = 0
    pieces = (
        _service_rows(body),
        _private_key_rows(body),
        _certificate_rows(
            _list(body, 'ipsec_certificates'),
            'ipsec-certificate',
            _IPSEC_REASON,
        ),
        _certmonger_rows(body),
        _certificate_rows(
            _list(body, 'idm_certificates'),
            'idm-certificate',
            _IDM_REASON,
        ),
        _keystore_rows(body),
        _certificate_rows(
            _list(body, 'directory_certificates'),
            'directory-certificate',
            _DIR_REASON,
        ),
        _dnssec_rows(body),
        _ssh_host_key_rows(body),
        _nginx_only_rows(body),
    )
    for rows, count in pieces:
        manual.extend(rows)
        ready_count += count
    policy_manual, policy_deploy = _policy_decision(body)
    manual.extend(policy_manual)
    deploy = []
    deploy.extend(policy_deploy)
    deploy.extend(_nginx_deploy(body))
    ssh_manual, ssh_deploy = _sshd_decision(body)
    manual.extend(ssh_manual)
    deploy.extend(ssh_deploy)
    return {
        'host': body.get('host') or '',
        'collected_at': body.get('collected_at') or '',
        'changed': False,
        'follow_up': _follow_up(deploy),
        'deploy': deploy,
        'manual': manual,
        'summary': {
            'deploy': len(deploy),
            'manual': len(manual),
            'already_post_quantum': ready_count,
            'trust_stores': _trust_stores(body),
        },
    }


def _list(body, key):
    value = body.get(key)
    if not isinstance(value, list):
        return []
    return [row for row in value if isinstance(row, dict)]


def _posture(record):
    risk = record.get('risk')
    if risk is None or risk == '':
        return 'unknown'
    return str(risk)


def _needs_work(posture):
    return posture not in _READY


def _weaker(left, right):
    left_rank = _WEAK.get(left, 1)
    right_rank = _WEAK.get(right, 1)
    if left_rank <= right_rank:
        return left
    return right


def _unreadable(value):
    if value is False or value == 0:
        return True
    if isinstance(value, str) and value.strip().lower() in _FALSE:
        return True
    return False


def _enabled(value):
    if value is True:
        return True
    if isinstance(value, str) and value.strip().lower() in _TRUE:
        return True
    return False


def _subject(record):
    subject = record.get('subject') or ''
    if subject == 'unknown':
        return ''
    return str(subject)


def _manual(kind, path, algorithm, posture, reason, fields):
    item = {
        'kind': kind,
        'path': path or '',
        'algorithm': algorithm or '',
        'posture': posture or 'unknown',
        'action': 'manual',
        'reason': reason,
    }
    item.update(fields)
    return item


def _deploy(role, tags, reason, evidence):
    return {
        'role': role,
        'playbook': 'playbooks/remediate.yml',
        'tags': tags,
        'action': 'review',
        'reason': reason,
        'evidence': evidence,
    }


def _service_reason(service):
    if service == 'nginx':
        return _NGINX_SERVICE_REASON
    label = service if service else 'the service'
    return _SERVICE_REASON % label


def _identity_view(item):
    certificate = item.get('certificate')
    key = item.get('key')
    cert = certificate if isinstance(certificate, dict) else {}
    key_record = key if isinstance(key, dict) else {}
    cert_posture = _posture(cert) if cert else 'unknown'
    key_posture = _posture(key_record) if key_record else 'unknown'
    key_readable = True
    if key_record and _unreadable(key_record.get('readable', True)):
        key_readable = False
        key_posture = 'unknown'
    posture = _weaker(cert_posture, key_posture)
    algorithm = ''
    if posture == key_posture and key_record.get('algorithm'):
        algorithm = str(key_record.get('algorithm'))
    elif cert.get('public_key_algorithm'):
        algorithm = str(cert.get('public_key_algorithm'))
    elif key_record.get('algorithm'):
        algorithm = str(key_record.get('algorithm'))
    cert_path = item.get('certificate_path') or ''
    key_path = item.get('key_path') or ''
    return {
        'service': item.get('service') or '',
        'path': cert_path or key_path,
        'certificate_path': cert_path,
        'key_path': key_path,
        'algorithm': algorithm,
        'posture': posture,
        'subject': _subject(cert) or _subject(item),
        'key_readable': key_readable,
        'needs_work': (not key_readable) or _needs_work(posture),
    }


def _service_rows(body):
    rows = []
    ready = 0
    for item in _list(body, 'service_identities'):
        view = _identity_view(item)
        if view['needs_work']:
            rows.append(_manual(
                'service-identity',
                view['path'],
                view['algorithm'],
                view['posture'],
                _service_reason(view['service']),
                {
                    'service': view['service'],
                    'certificate_path': view['certificate_path'],
                    'key_path': view['key_path'],
                    'subject': view['subject'],
                    'key_readable': view['key_readable'],
                },
            ))
        else:
            ready += 1
    return rows, ready


def _private_key_rows(body):
    rows = []
    ready = 0
    for item in _list(body, 'private_keys'):
        readable = not _unreadable(item.get('readable', True))
        posture = 'unknown' if not readable else _posture(item)
        if (not readable) or _needs_work(posture):
            reason = _PRIVATE_LOCKED if not readable else _PRIVATE_READ
            rows.append(_manual(
                'private-key',
                item.get('path') or '',
                '' if not readable else (item.get('algorithm') or ''),
                posture,
                reason,
                {'readable': readable},
            ))
        else:
            ready += 1
    return rows, ready


def _certificate_rows(records, kind, reason):
    rows = []
    ready = 0
    for item in records:
        posture = _posture(item)
        if _needs_work(posture):
            rows.append(_manual(
                kind,
                item.get('path') or '',
                item.get('public_key_algorithm') or '',
                posture,
                reason,
                {
                    'subject': _subject(item),
                    'store': item.get('store') or '',
                },
            ))
        else:
            ready += 1
    return rows, ready


def _certmonger_rows(body):
    rows = []
    ready = 0
    for item in _list(body, 'certmonger_requests'):
        view = _identity_view(item)
        if view['needs_work']:
            path = (
                view['certificate_path']
                or item.get('certificate_location')
                or view['key_path']
            )
            rows.append(_manual(
                'certmonger',
                path,
                view['algorithm'],
                view['posture'],
                _CERTMONGER_REASON,
                {
                    'request_id': item.get('request_id') or '',
                    'ca': item.get('ca') or '',
                    'subject': view['subject'] or _subject(item),
                    'certificate_path': view['certificate_path'],
                    'key_path': view['key_path'],
                    'key_readable': view['key_readable'],
                },
            ))
        else:
            ready += 1
    return rows, ready


def _keystore_rows(body):
    rows = []
    ready = 0
    for item in _list(body, 'application_keystores'):
        raw = item.get('certificates')
        certs = [cert for cert in raw if isinstance(cert, dict)] if isinstance(raw, list) else []
        locked = _unreadable(item.get('readable', True))
        postures = [_posture(cert) for cert in certs]
        needs = locked or not certs or any(_needs_work(posture) for posture in postures)
        if not needs:
            ready += 1
            continue
        posture = 'unknown'
        algorithm = ''
        if postures:
            posture = postures[0]
            for candidate in postures[1:]:
                posture = _weaker(posture, candidate)
            for cert in certs:
                if _posture(cert) == posture:
                    algorithm = cert.get('public_key_algorithm') or ''
                    break
        rows.append(_manual(
            'keystore',
            item.get('path') or '',
            algorithm,
            posture,
            _KEYSTORE_LOCKED if locked else _KEYSTORE_OPEN,
            {
                'readable': not locked,
                'certificates': len(certs),
            },
        ))
    return rows, ready


def _dnssec_rows(body):
    rows = []
    ready = 0
    for item in _list(body, 'dnssec_keys'):
        posture = _posture(item)
        if _needs_work(posture):
            rows.append(_manual(
                'dnssec-key',
                item.get('path') or '',
                item.get('algorithm') or '',
                posture,
                _DNSSEC_REASON,
                {'private_path': item.get('private_path') or ''},
            ))
        else:
            ready += 1
    return rows, ready


def _ssh_host_key_rows(body):
    rows = []
    ready = 0
    for item in _list(body, 'ssh_host_keys'):
        posture = _posture(item)
        if not _needs_work(posture):
            ready += 1
            continue
        rows.append(_manual(
            'ssh-host-key',
            item.get('path') or '',
            item.get('algorithm') or '',
            posture,
            _SSH_REASON,
            {'bits': item.get('bits') or 0},
        ))
    return rows, ready


def _nginx_only_rows(body):
    seen = []
    for item in _list(body, 'service_identities'):
        path = item.get('certificate_path') or ''
        if path and path not in seen:
            seen.append(path)
    records = []
    for item in _list(body, 'nginx_certificates'):
        path = item.get('path') or ''
        if path not in seen:
            records.append(item)
    return _certificate_rows(records, 'nginx-certificate', _NGINX_CERT_REASON)


def _classical_backends(policy):
    backends = policy.get('backends')
    if not isinstance(backends, list):
        return []
    classical = []
    for backend in backends:
        if not isinstance(backend, dict):
            continue
        if backend.get('present') and backend.get('posture') == 'classical':
            classical.append(backend)
    return classical


def _policy_decision(body):
    policy = body.get('crypto_policy')
    if not isinstance(policy, dict):
        return [], []
    profile = str(policy.get('profile') or '').strip()
    if not profile:
        return [], []
    os_release = body.get('os_release')
    if not isinstance(os_release, dict):
        os_release = {}
    classical = _classical_backends(policy)
    if crypto_policy_ready(profile, os_release, policy.get('backends') or []):
        rows = []
        for backend in classical:
            rows.append(_manual(
                'crypto-policy-backend',
                backend.get('path') or '',
                backend.get('name') or '',
                'classical',
                _BACKEND_REASON,
                {'name': backend.get('name') or ''},
            ))
        return rows, []
    if _enabled(policy.get('fips_enabled')):
        return [_manual('crypto-policy', profile, profile, 'classical', _FIPS_REASON, {})], []
    names = [str(item.get('name')) for item in classical if item.get('name')]
    evidence = profile
    if names:
        evidence = '%s (%s)' % (profile, ', '.join(names))
    return [], [_deploy(
        'remediate_crypto_policy',
        'remediate_crypto_policy',
        _POLICY_REASON,
        evidence,
    )]


def _protocol_lines(body):
    web = body.get('web_servers')
    if not isinstance(web, dict):
        return []
    nginx = web.get('nginx')
    if not isinstance(nginx, dict):
        return []
    raw = nginx.get('protocol_lines')
    if not isinstance(raw, list):
        return []
    return [str(line) for line in raw if line]


def _tls13_only(line):
    if 'tlsv1.3' not in str(line).lower():
        return False
    stripped = re.sub(r'(?i)tlsv1\.3', '', str(line))
    return _OLD_TLS.search(stripped) is None


def _nginx_gap(body):
    lines = _protocol_lines(body)
    if not lines or any(not _tls13_only(line) for line in lines):
        return True
    for item in _list(body, 'nginx_certificates'):
        if _needs_work(_posture(item)):
            return True
    for item in _list(body, 'service_identities'):
        if (item.get('service') or '') != 'nginx':
            continue
        if _identity_view(item)['needs_work']:
            return True
    return False


def _nginx_evidence(body):
    lines = _protocol_lines(body)
    if lines:
        return '; '.join(lines)
    return 'nginx is installed and no ssl_protocols line was recorded'


def _nginx_deploy(body):
    if not _enabled(body.get('nginx_present')):
        return []
    if not _nginx_gap(body):
        return []
    return [_deploy('remediate_nginx_tls', 'remediate_nginx', _NGINX_REASON, _nginx_evidence(body))]


def _sshd_decision(body):
    """Return manual rows and deploy rows for the first sshd key exchange.

    Red Hat family hosts take that key exchange from the PQ subpolicy, so
    the sshd drop-in is not offered. Other operating systems get remediate_sshd.
    """
    kex = body.get('sshd_first_kex')
    if not isinstance(kex, dict):
        return [], []
    name = str(kex.get('name') or '').strip()
    posture = str(kex.get('posture') or 'unknown')
    if not name or not _needs_work(posture):
        return [], []
    evidence = '%s (%s)' % (name, posture)
    os_release = body.get('os_release')
    if not isinstance(os_release, dict):
        os_release = {}
    if crypto_policy_owns_ssh(os_release):
        return [_manual(
            'sshd-kex',
            '',
            name,
            posture,
            _SSHD_POLICY_REASON,
            {'evidence': evidence},
        )], []
    return [], [_deploy('remediate_sshd', 'remediate_sshd', _SSHD_REASON, evidence)]


def _follow_up(deploy):
    if deploy:
        return _FOLLOW_DEPLOY
    return _FOLLOW_MANUAL


def _trust_stores(body):
    return {
        'system_certificates': len(_list(body, 'system_certificates')),
        'nss_certificates': len(_list(body, 'nss_certificates')),
        'java_certificates': len(_list(body, 'java_certificates')),
        'note': _TRUST_NOTE,
    }
