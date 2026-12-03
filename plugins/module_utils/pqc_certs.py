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


_PKEY_ALGO = re.compile(
    r'(?im)^(?:PKCS#?8 Public Key Algorithm|Public Key Algorithm):\s*(.+)$'
)
_PKEY_NAMED = re.compile(
    r'(?im)^(RSA(?:-PSS)?|EC|DSA|ED25519|ED448|X25519|X448)\s+Public-Key'
)
_PKEY_BITS = re.compile(r'Public-Key:\s*\((\d+)\s+bit\)')
_PKEY_CURVE = re.compile(r'(?im)^(?:NIST CURVE|ASN1 OID):\s*(\S+)')
_COMMENT = re.compile(r'^\s*[#;]')
_REQUEST_ID = re.compile(r"^Request ID '([^']+)':\s*$")
_GETCERT_FIELD = re.compile(r'^[\t ]*([A-Za-z][A-Za-z \-]*):\s*(.*)$')
_STORE_TYPE = re.compile(r'type=([A-Za-z0-9]+)')
_STORE_LOCATION = re.compile(r"location='([^']*)'")
_STORE_NICK = re.compile(r"nickname='([^']*)'")
_DNSKEY = re.compile(r'(?i)\bDNSKEY\s+(\d+)\s+(\d+)\s+(\d+)\s+')
_DNSSEC_FILE = re.compile(r'\+\s*0*(\d+)\+')
_NSS_TRUST = re.compile(r'\s{2,}[A-Za-z*,]*$')

_DNSSEC_ALGORITHMS = {
    1: 'RSAMD5',
    5: 'RSASHA1',
    7: 'RSASHA1-NSEC3-SHA1',
    8: 'RSASHA256',
    10: 'RSASHA512',
    13: 'ECDSAP256SHA256',
    14: 'ECDSAP384SHA384',
    15: 'ED25519',
    16: 'ED448',
}


def _blank_request(request_id):
    return {
        'request_id': request_id,
        'status': '',
        'ca': '',
        'subject': '',
        'issuer': '',
        'expires': '',
        'certificate_path': '',
        'key_path': '',
        'certificate_location': '',
        'certificate_nickname': '',
        'key_location': '',
        'key_nickname': '',
    }


def _store_fields(value):
    text = '' if value is None else str(value)
    store_type = _first(_STORE_TYPE, text)
    location = _first(_STORE_LOCATION, text)
    nickname = _first(_STORE_NICK, text)
    path = location if store_type.upper() == 'FILE' else ''
    return path, location, nickname


def _strip_token(value):
    text = '' if value is None else str(value).strip().strip(';').strip().rstrip(',')
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ('"', "'"):
        text = text[1:-1].strip()
    if text.startswith('<'):
        text = text[1:].strip()
    return text


def _rooted(path, root):
    text = _strip_token(path)
    if not text or text.lower() in ('none', 'off'):
        return ''
    if text.startswith('/'):
        return text
    base = '' if root is None else str(root).rstrip('/')
    if not base:
        return text
    return '%s/%s' % (base, text.lstrip('/'))


def _append_pair(pairs, service, certificate_path, key_path):
    if not certificate_path and not key_path:
        return
    pairs.append({
        'service': service,
        'certificate_path': certificate_path,
        'key_path': key_path,
    })


def _httpd_pairs(content, root):
    pairs = []
    pending = ''
    for line in content.splitlines():
        if _COMMENT.match(line):
            continue
        cert = re.search(r'(?i)^\s*SSLCertificateFile\s+(\S+)', line)
        key = re.search(r'(?i)^\s*SSLCertificateKeyFile\s+(\S+)', line)
        if cert is not None:
            pending = _rooted(cert.group(1), root)
        elif key is not None:
            _append_pair(pairs, 'httpd', pending, _rooted(key.group(1), root))
            pending = ''
    if pending:
        _append_pair(pairs, 'httpd', pending, '')
    return pairs


def _nginx_pairs(content, root):
    pairs = []
    pending = ''
    for line in content.splitlines():
        if _COMMENT.match(line):
            continue
        key = re.search(r'(?i)^\s*ssl_certificate_key\s+([^;]+);', line)
        cert = re.search(r'(?i)^\s*ssl_certificate\s+([^;]+);', line)
        if key is not None:
            _append_pair(pairs, 'nginx', pending, _rooted(key.group(1), root))
            pending = ''
        elif cert is not None:
            pending = _rooted(cert.group(1), root)
    if pending:
        _append_pair(pairs, 'nginx', pending, '')
    return pairs


def _postfix_pairs(content, root):
    slots = {}
    for line in content.splitlines():
        if _COMMENT.match(line):
            continue
        match = re.search(
            r'(?i)^\s*(smtpd?_tls_(?:cert|key)_file)\s*=\s*(\S+)',
            line,
        )
        if match is None:
            continue
        slots[match.group(1).lower()] = _rooted(match.group(2), root)
    pairs = []
    for prefix in ('smtpd', 'smtp'):
        _append_pair(
            pairs,
            'postfix',
            slots.get('%s_tls_cert_file' % prefix, ''),
            slots.get('%s_tls_key_file' % prefix, ''),
        )
    return pairs


def _dovecot_pairs(content, root):
    pairs = []
    pending = ''
    for line in content.splitlines():
        if _COMMENT.match(line):
            continue
        key = re.search(r'(?i)^\s*ssl_key\s*=\s*(\S+)', line)
        cert = re.search(r'(?i)^\s*ssl_cert\s*=\s*(\S+)', line)
        if key is not None:
            _append_pair(pairs, 'dovecot', pending, _rooted(key.group(1), root))
            pending = ''
        elif cert is not None:
            pending = _rooted(cert.group(1), root)
    if pending:
        _append_pair(pairs, 'dovecot', pending, '')
    return pairs


def _haproxy_pairs(content, root):
    pairs = []
    for line in content.splitlines():
        if _COMMENT.match(line):
            continue
        for match in re.finditer(r'(?i)(?:^|\s)crt\s+(\S+)', line):
            path = _rooted(match.group(1), root)
            _append_pair(pairs, 'haproxy', path, path)
    return pairs


_SERVICE_PARSERS = {
    'httpd': _httpd_pairs,
    'nginx': _nginx_pairs,
    'postfix': _postfix_pairs,
    'dovecot': _dovecot_pairs,
    'haproxy': _haproxy_pairs,
}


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


def openssl_public_key_record(text, path):
    """Return public metadata from openssl pkey -noout -text_pub output.

    Returns an empty dict when the text has no key. The caller must pass
    public-only output. This function does not accept private key text.
    """
    body = '' if text is None else str(text)
    if not body.strip():
        return {}
    algorithm = _first(_PKEY_ALGO, body) or _first(_PKEY_NAMED, body)
    curve = _first(_PKEY_CURVE, body)
    if curve and algorithm.upper() in ('', 'EC', 'ID-ECPUBLICKEY'):
        algorithm = curve
    elif curve and not algorithm:
        algorithm = curve
    bits_text = _first(_PKEY_BITS, body)
    bits = int(bits_text) if bits_text.isdigit() else 0
    if not algorithm and bits == 0:
        return {}
    return {
        'path': path,
        'algorithm': algorithm or 'unknown',
        'bits': bits,
        'readable': True,
        'risk': algorithm_posture(algorithm),
    }


def nss_nicknames(text):
    """Return certificate nicknames from certutil -L output."""
    names = []
    for line in ('' if text is None else str(text)).splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if 'Certificate Nickname' in stripped or 'SSL,S/MIME,JAR/XPI' in stripped:
            continue
        name = _NSS_TRUST.sub('', line).strip()
        if name:
            names.append(name)
    return names


def tls_identity_pairs(documents):
    """Return certificate and key paths declared by service configuration.

    Each document has service, content, and root. root resolves relative paths.
    """
    pairs = []
    for document in documents or []:
        if not isinstance(document, dict):
            continue
        service = str(document.get('service') or '')
        parser = _SERVICE_PARSERS.get(service)
        if parser is None:
            continue
        content = '' if document.get('content') is None else str(document.get('content'))
        pairs.extend(parser(content, document.get('root') or ''))
    return pairs


def expand_identity_directories(pairs, directories):
    """Replace a directory certificate path with one pair per file inside it."""
    files_by_dir = {}
    for entry in directories or []:
        if not isinstance(entry, dict):
            continue
        files_by_dir[entry.get('path') or ''] = entry.get('files') or []
    expanded = []
    for pair in pairs or []:
        if not isinstance(pair, dict):
            continue
        cert_path = pair.get('certificate_path') or ''
        key_path = pair.get('key_path') or ''
        files = files_by_dir.get(cert_path) or files_by_dir.get(key_path)
        if not files:
            expanded.append(pair)
            continue
        for file_path in files:
            expanded.append({
                'service': pair.get('service') or '',
                'certificate_path': file_path,
                'key_path': file_path,
            })
    return expanded


def merge_key_material(rows, certificates, keys):
    """Attach parsed certificate and key records onto identity rows by path."""
    cert_by_path = {}
    for cert in certificates or []:
        if isinstance(cert, dict) and cert.get('path'):
            cert_by_path[cert['path']] = cert
    key_by_path = {}
    for key in keys or []:
        if isinstance(key, dict) and key.get('path'):
            key_by_path[key['path']] = key
    merged = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        item = dict(row)
        item['certificate'] = cert_by_path.get(row.get('certificate_path') or '', {})
        item['key'] = key_by_path.get(row.get('key_path') or '', {})
        merged.append(item)
    return merged


def getcert_requests(text):
    """Return certmonger requests from getcert list output.

    File locations become certificate_path and key_path. NSS locations keep
    the database path and nickname. The pin file is not copied.
    """
    requests = []
    current = None
    for line in ('' if text is None else str(text)).splitlines():
        request_match = _REQUEST_ID.match(line.strip())
        if request_match is not None:
            if current is not None:
                requests.append(current)
            current = _blank_request(request_match.group(1))
            continue
        if current is None:
            continue
        field_match = _GETCERT_FIELD.match(line)
        if field_match is None:
            continue
        name = field_match.group(1).strip().lower()
        value = field_match.group(2).strip()
        if name == 'status':
            current['status'] = value
        elif name == 'ca':
            current['ca'] = value
        elif name == 'subject':
            current['subject'] = value
        elif name == 'issuer':
            current['issuer'] = value
        elif name == 'expires':
            current['expires'] = value
        elif name == 'certificate':
            path, location, nickname = _store_fields(value)
            current['certificate_path'] = path
            current['certificate_location'] = location
            current['certificate_nickname'] = nickname
        elif name == 'key pair storage':
            path, location, nickname = _store_fields(value)
            current['key_path'] = path
            current['key_location'] = location
            current['key_nickname'] = nickname
    if current is not None:
        requests.append(current)
    return requests


def dirsrv_nss_databases(paths):
    """Return certutil database paths, preferring cert9.db over cert8.db."""
    sql_dirs = []
    dbm_dirs = []
    seen_sql = set()
    seen_dbm = set()
    for path in paths or []:
        text = '' if path is None else str(path)
        if text.endswith('/cert9.db') or text.endswith('cert9.db'):
            directory = text.rsplit('/', 1)[0]
            database = 'sql:%s' % directory
            if database not in seen_sql:
                seen_sql.add(database)
                sql_dirs.append(database)
        elif text.endswith('/cert8.db') or text.endswith('cert8.db'):
            directory = text.rsplit('/', 1)[0]
            if directory not in seen_dbm:
                seen_dbm.add(directory)
                dbm_dirs.append(directory)
    sql_plain = set(item[4:] for item in sql_dirs)
    chosen = list(sql_dirs)
    for directory in dbm_dirs:
        if directory not in sql_plain:
            chosen.append(directory)
    return chosen


def dnssec_public_key(text, path):
    """Return one DNSSEC public key fact. Private key files are not accepted."""
    body = '' if text is None else str(text)
    key_path = '' if path is None else str(path)
    match = _DNSKEY.search(body)
    algorithm_number = 0
    flags = 0
    if match is not None:
        flags = int(match.group(1))
        algorithm_number = int(match.group(3))
    else:
        file_match = _DNSSEC_FILE.search(key_path)
        if file_match is None:
            return {}
        algorithm_number = int(file_match.group(1))
    algorithm = _DNSSEC_ALGORITHMS.get(algorithm_number, 'DNSSEC-%s' % algorithm_number)
    return {
        'path': key_path,
        'private_path': '',
        'algorithm': algorithm,
        'algorithm_number': algorithm_number,
        'flags': flags,
        'risk': algorithm_posture(algorithm),
    }
