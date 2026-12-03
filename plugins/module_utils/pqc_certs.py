# -*- coding: utf-8 -*-

# GNU General Public License v3.0+

"""Parse certificate tool output into posture facts."""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import re

from ansible_collections.pqc.ansible.plugins.module_utils.pqc_eval import (
    algorithm_posture,
    strongest_posture,
)

_SUBJECT = re.compile(r'(?m)^subject=(.+)$')
_ISSUER = re.compile(r'(?m)^issuer=(.+)$')
_NOT_AFTER = re.compile(r'(?m)^notAfter=(.+)$')
_SIG = re.compile(r'Signature Algorithm:\s*(.+)')
_PUB = re.compile(r'Public Key Algorithm:\s*(.+)')
_PUB_SIZE = re.compile(r'Public-Key:\s*\((\d+)\s+bit\)')

_ALIAS = re.compile(r'Alias name:\s*(.+)')
_OWNER = re.compile(r'Owner:\s*(.+)')
_JAVA_ISSUER = re.compile(r'Issuer:\s*(.+)')
_UNTIL = re.compile(r'until:\s*(.+)')
_JAVA_SIG = re.compile(r'Signature algorithm name:\s*(.+)')
_JAVA_PUB = re.compile(r'Subject Public Key Algorithm:\s*(?:(\d+)-bit\s+)?(.+)')


def _first(pattern, text):
    match = pattern.search(text)
    if match is None:
        return ''
    return match.group(1).strip()


def _record(path, store, subject, issuer, expires, signature, public_key, public_key_size):
    posture = strongest_posture([
        algorithm_posture(public_key),
        algorithm_posture(signature),
    ])
    return {
        'path': path,
        'store': store,
        'subject': subject or 'unknown',
        'issuer': issuer or 'unknown',
        'expires': expires or 'unknown',
        'signature_algorithm': signature or 'unknown',
        'public_key_algorithm': public_key or 'unknown',
        'public_key_size': public_key_size,
        'risk': posture,
    }


def openssl_certificate_record(text, path, store):
    """Return one certificate fact from openssl x509 -noout -text output.

    Returns an empty dict when the text has no subject line.
    """
    body = '' if text is None else str(text)
    subject = _first(_SUBJECT, body)
    if not subject:
        return {}
    size_text = _first(_PUB_SIZE, body)
    size = int(size_text) if size_text.isdigit() else 0
    return _record(
        path,
        store,
        subject,
        _first(_ISSUER, body),
        _first(_NOT_AFTER, body),
        _first(_SIG, body),
        _first(_PUB, body),
        size,
    )


def keytool_certificate_records(text, store_path):
    """Return certificate facts from keytool -list -v output."""
    body = '' if text is None else str(text)
    records = []
    for block in re.split(r'(?=Alias name:)', body):
        alias = _first(_ALIAS, block)
        if not alias:
            continue
        pub_match = _JAVA_PUB.search(block)
        size = 0
        public_key = 'unknown'
        if pub_match is not None:
            if pub_match.group(1):
                size = int(pub_match.group(1))
            public_key = pub_match.group(2).strip()
            if public_key.lower().endswith(' key'):
                public_key = public_key[:-4].strip()
        records.append(_record(
            'java:%s:%s' % (store_path, alias),
            'java',
            _first(_OWNER, block),
            _first(_JAVA_ISSUER, block),
            _first(_UNTIL, block),
            _first(_JAVA_SIG, block),
            public_key,
            size,
        ))
    return records
