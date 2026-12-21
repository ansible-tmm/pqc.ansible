# GNU General Public License v3.0+

"""Parse local client output for discovery and advisory observations."""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import re


def tls_handshake(output, rc=0):
    """Parse s_client's normal (non-brief) output across OpenSSL releases."""
    # A rejected -tls1_3 probe can still print Protocol: TLSv1.3 and
    # Verify return code: 0. Neither is evidence of a completed handshake.
    unavailable = {'protocol': 'unknown', 'cipher': 'unknown', 'key_exchange': 'unknown'}
    if rc != 0:
        return unavailable

    def field(label):
        match = re.search(r'^[ \t]*' + label + r'[ \t]*:[ \t]*([\w.-]+)', output, re.MULTILINE)
        return match[1] if match else ''

    # OpenSSL 3.5 can print the suite only on the handshake summary line.
    summary = re.search(
        r'^(?:New|Reused), (TLSv[\d.]+), Cipher is ([\w-]+)[ \t]*$',
        output, re.MULTILINE,
    )
    protocol = summary[1] if summary else field('Protocol')
    cipher = summary[2] if summary else field('Cipher')
    if not protocol.startswith('TLSv') or cipher.upper() in ('', 'UNKNOWN', 'NONE', '0000'):
        return unavailable
    group = field(r'Negotiated TLS1\.3 group')
    if not group:
        # Older clients may also report "ECDH, prime256v1, 256 bits".
        temp = re.search(
            r'^[ \t]*(?:Peer|Server) Temp Key:[ \t]*(?:ECDH,[ \t]*)?([\w.-]+)',
            output, re.MULTILINE,
        )
        if temp:
            group = temp[1]
    return {
        'protocol': protocol or 'unknown',
        'cipher': cipher or 'unknown',
        'key_exchange': group or 'unknown',
    }


def _tls_observation(result):
    row = {'service': 'tls', 'port': int(result['item']), 'status': 'unavailable'}
    handshake = tls_handshake(result.get('stdout', ''), result.get('rc'))
    if handshake['protocol'] != 'unknown':
        row.update(status='negotiated', **handshake)
    return row


def _ssh_observation(port, result):
    row = {'service': 'ssh', 'port': int(port), 'status': 'unavailable'}
    # OpenSSH usually exits 255 after the none authentication request. A KEX
    # selection alone precedes host verification; require completed NEWKEYS.
    log = result.get('stderr', '')
    kex = re.search(r'^debug1: kex: algorithm: ([\w.@+-]+)$', log, re.MULTILINE)
    if kex and re.search(r'^debug1: SSH2_MSG_NEWKEYS received$', log[kex.end():], re.MULTILINE):
        row.update(status='negotiated', key_exchange=kex[1])
    return row


def runtime_evidence(tls_results, ssh_port=0, ssh_result=None):
    """Return whitelisted fields only, never client transcripts or session secrets."""
    rows = [_tls_observation(result) for result in tls_results if not result.get('skipped')]
    if ssh_port:
        rows.append(_ssh_observation(ssh_port, ssh_result or {}))
    return rows


def policy_advisory(profile):
    if profile.strip().split(':', 1)[0].upper() == 'LEGACY':
        return ('LEGACY permits weaker algorithms even when hybrid key exchange is available. '
                'Review compatibility requirements before moving to DEFAULT.')
    return ''
