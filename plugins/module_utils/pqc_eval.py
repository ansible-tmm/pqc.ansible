# -*- coding: utf-8 -*-

# GNU General Public License v3.0+

"""Shared PQC version and algorithm checks for collection modules."""

import re

_OPENSSL_VERSION = re.compile(r'OpenSSL\s+(\d+)\.(\d+)\.(\d+)')
_RPM_VERSION = re.compile(r'(\d+)\.(\d+)(?:\.(\d+))?')
_MLKEM768 = re.compile(
    r'(?i)(?:x25519|secp256r1|p256|p-256)[^a-z0-9]{0,3}ml-?kem-?768(?![0-9])'
    r'|(?<![a-z0-9])ml-?kem-?768(?![0-9])'
)
_OS_VERSION_DIGITS = re.compile(r'(\d+)')

_PQC_SUBPOLICIES = frozenset(('pqc', 'pq', 'test-pq'))
_NO_PQC_SUBPOLICIES = frozenset(('no-pq', 'no-pqc', 'nopqc'))
_NATIVE_BASE_POLICIES = frozenset(('default', 'legacy', 'future', 'fips'))
_RHEL_FAMILY_IDS = frozenset(('rhel', 'centos', 'rocky', 'almalinux', 'ol', 'redhat'))
# Distributions whose OpenSSH key exchange comes from crypto-policies.
# Fedora and Amazon Linux ship that mechanism and are not in the RHEL
# version check above.
_CRYPTO_POLICY_OS_IDS = _RHEL_FAMILY_IDS | frozenset(('fedora', 'amzn'))
_TLS13 = 'TLSv1.3'
_APACHE_TLS = ('TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3')
_MLKEM768_KEX = 'mlkem768x25519-sha256'

# Marker, then whether the match must end on a non-letter.
# Short names such as "bike" must not match the start of a longer word.
_PQC_MARKERS = (
    (r'm-?l-?k-?e-?m', False),
    (r'k-?y-?b-?e-?r', False),
    (r's-?n-?t-?r-?u-?p', False),
    (r'd-?i-?l-?i-?t-?h-?i-?u-?m', False),
    (r'm-?l-?d-?s-?a', False),
    (r's-?p-?h-?i-?n-?c-?s', False),
    (r's-?l-?h-?d-?s-?a', False),
    (r'f-?a-?l-?c-?o-?n', False),
    (r'f-?r-?o-?d-?o-?k-?e-?m', False),
    (r'm-?c-?e-?l-?i-?e-?c-?e', False),
    (r'b-?i-?k-?e', True),
    (r'h-?q-?c', True),
)


def _marker_pattern(body, bounded):
    """Build a token-boundary pattern for one algorithm marker."""
    tail = r'(?:[^a-z]|$)' if bounded else r''
    return r'(?:^|[^a-z])(?:' + body + r')' + tail


_PQC_ALGORITHM = re.compile(
    '|'.join(_marker_pattern(body, bounded) for body, bounded in _PQC_MARKERS),
    re.IGNORECASE,
)
# Classical public-key names. A token that also matches a PQC marker is hybrid.
_CLASSICAL_NAME = re.compile(
    r'(?i)(?:x25519|x448|curve25519|curve448|secp|ecdsa|ecdh|ecpublic|'
    r'rsa|diffie|ed25519|ed448|p-256|p256|p-384|p384|prime256|'
    r'(?:^|[^a-z])(?:dh|(?<!ml-)dsa|ec)(?:[^a-z]|$))'
)
_ALGO_TOKEN = re.compile(r'[A-Za-z0-9]+(?:[-+][A-Za-z0-9]+)*')
_POSTURE_RANK = {
    'hybrid': 3,
    'pqc_only': 2,
    'classical': 1,
    'unknown': 0,
}


def parse_openssl_version(version_string):
    """Return (major, minor, patch) from an OpenSSL version line, or None."""
    match = _OPENSSL_VERSION.search(version_string)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def openssl_version_at_least(version_string, minimum):
    """Return True when the OpenSSL version tuple is >= minimum."""
    parsed = parse_openssl_version(version_string)
    if parsed is None:
        return False
    return parsed >= minimum


def algorithm_is_pqc(algorithm_string):
    """Return True when a crypto string names a PQC algorithm token.

    Matches mlkem, sntrup, kyber, and the NIST signature names on token
    boundaries. The bare word "pqc" is not an algorithm and does not match,
    so a filesystem path that contains that word is not treated as ready.
    """
    if not algorithm_string:
        return False
    return _PQC_ALGORITHM.search(algorithm_string) is not None


def algorithm_posture(algorithm_string):
    """Return hybrid, pqc_only, classical, or unknown for one algorithm name.

    A name that contains both a post-quantum marker and a classical public-key
    marker is hybrid, for example X25519MLKEM768 or mlkem768x25519-sha256.
    A pure ML-KEM or ML-DSA name is pqc_only. Names longer than a single
    algorithm label are unknown so a PEM blob is not classified by accident.
    """
    if algorithm_string is None:
        return 'unknown'
    text = str(algorithm_string).strip()
    if not text or text.lower() in ('unknown', 'none'):
        return 'unknown'
    if len(text) > 200:
        return 'unknown'
    pqc = _PQC_ALGORITHM.search(text) is not None
    classical = _CLASSICAL_NAME.search(text) is not None
    if pqc and classical:
        return 'hybrid'
    if pqc:
        return 'pqc_only'
    if classical:
        return 'classical'
    return 'unknown'


def strongest_posture(postures):
    """Return the strongest posture in a list.

    hybrid outranks pqc_only, which outranks classical. An empty list is
    unknown. This is how a policy file that offers a hybrid group and also
    lists classical groups is recorded: the hybrid offer is the result.
    """
    if not postures:
        return 'unknown'
    chosen = 'unknown'
    for posture in postures:
        if _POSTURE_RANK.get(posture, 0) > _POSTURE_RANK.get(chosen, 0):
            chosen = posture
    return chosen


def weakest_posture(postures):
    """Return the weakest posture in a list.

    unknown is weaker than classical, which is weaker than pqc_only, which
    is weaker than hybrid. An empty list is unknown. A name outside those
    four postures counts as unknown. A certificate uses this so one
    post-quantum algorithm cannot hide a classical or missing one.
    """
    if not postures:
        return 'unknown'
    chosen = 'hybrid'
    for posture in postures:
        name = posture if posture in _POSTURE_RANK else 'unknown'
        if _POSTURE_RANK[name] < _POSTURE_RANK[chosen]:
            chosen = name
    return chosen


def text_posture(algorithm_text):
    """Classify a config or algorithm list.

    Each token is classified on its own. A hybrid token such as
    X25519MLKEM768 makes the whole text hybrid. A pure ML-KEM token with no
    hybrid token is pqc_only. Classical tokens alone are classical.
    """
    if algorithm_text is None:
        return 'unknown'
    postures = []
    for token in _ALGO_TOKEN.findall(str(algorithm_text)):
        if len(token) > 80:
            continue
        posture = algorithm_posture(token)
        if posture != 'unknown':
            postures.append(posture)
    return strongest_posture(postures)


def policy_components(profile):
    """Return lower-case crypto-policy components split on ':'."""
    if not profile:
        return []
    return [part.strip().lower() for part in str(profile).split(':') if part.strip()]


def profile_disables_pqc(profile):
    """Return True when a component turns post-quantum algorithms off."""
    return any(part in _NO_PQC_SUBPOLICIES for part in policy_components(profile))


def profile_enables_pqc(profile):
    """Return True when a crypto-policy profile enables post-quantum algorithms.

    Components are split on ':'. The shipped names are PQ and TEST-PQ.
    A custom component named PQC also counts, so an already-applied profile
    is left unchanged. NO-PQ does not count. A filesystem path that merely
    contains those letters does not count, because it is not a policy component.
    """
    return any(part in _PQC_SUBPOLICIES for part in policy_components(profile))


def parse_os_version(version_id):
    """Return (major, minor) from an os-release VERSION_ID, or None."""
    text = str(version_id or '').strip().strip('"')
    if not text:
        return None
    pieces = text.split('.')
    major_match = _OS_VERSION_DIGITS.match(pieces[0])
    if major_match is None:
        return None
    minor = 0
    if len(pieces) > 1:
        minor_match = _OS_VERSION_DIGITS.match(pieces[1])
        if minor_match is not None:
            minor = int(minor_match.group(1))
    return (int(major_match.group(1)), minor)


def os_identity_tokens(os_release):
    """Return ID and ID_LIKE tokens from an os-release fact."""
    tokens = []
    primary = str(os_release.get('id', '')).strip().strip('"').lower()
    if primary:
        tokens.append(primary)
    like = str(os_release.get('id_like', '')).strip().strip('"').lower()
    for part in like.split():
        cleaned = part.strip().strip('"').lower()
        if cleaned and cleaned not in tokens:
            tokens.append(cleaned)
    return tokens


def os_is_rhel_family(os_release):
    """Return True when os-release ID or ID_LIKE is a Red Hat family name."""
    if not isinstance(os_release, dict) or not os_release:
        return False
    if os_release.get('present') is False:
        return False
    return any(token in _RHEL_FAMILY_IDS for token in os_identity_tokens(os_release))


def platform_class(os_release):
    """Classify a Red Hat family release for PQC support.

    native: RHEL 10.1 and later, where predefined policies enable PQC.
    transitional: RHEL 10.0 and RHEL 9.7 and later, where PQC is opt-in.
    unsupported: any other parsed Red Hat family release, or a non-family OS.
    unknown: os-release was missing or had no usable version.
    """
    if not isinstance(os_release, dict) or not os_release:
        return 'unknown'
    if os_release.get('present') is False:
        return 'unknown'
    tokens = os_identity_tokens(os_release)
    if not tokens:
        return 'unknown'
    if not os_is_rhel_family(os_release):
        return 'unsupported'
    parsed = parse_os_version(os_release.get('version_id', ''))
    if parsed is None:
        return 'unknown'
    major, minor = parsed
    if major > 10 or (major == 10 and minor >= 1):
        return 'native'
    if major == 10 or (major == 9 and minor >= 7):
        return 'transitional'
    return 'unsupported'


def crypto_policy_owns_ssh(os_release):
    """Return True when the system crypto-policy sets OpenSSH key exchange.

    RHEL, Fedora, and the rebuilds that ship crypto-policies take SSH key
    exchange from the PQ subpolicy. remediate_sshd writes a drop-in only
    when update-crypto-policies is absent.
    """
    if not isinstance(os_release, dict) or not os_release:
        return False
    if os_release.get('present') is False:
        return False
    tokens = os_identity_tokens(os_release)
    return any(token in _CRYPTO_POLICY_OS_IDS for token in tokens)


def openssh_mlkem_policy(os_release):
    """Return how a Red Hat family release gets OpenSSH ML-KEM.

    native: RHEL 10.1 and later predefined policies already include it.
    subpolicy: RHEL 9.8 and later, and RHEL 10.0, after the PQ subpolicy.
    tls_only: RHEL 9.7. The PQ subpolicy enables hybrid TLS groups only.
    unknown: any other release.
    """
    if not os_is_rhel_family(os_release):
        return 'unknown'
    parsed = parse_os_version(os_release.get('version_id', ''))
    if parsed is None:
        return 'unknown'
    major, minor = parsed
    if major > 10 or (major == 10 and minor >= 1):
        return 'native'
    if major == 9 and minor == 7:
        return 'tls_only'
    if (major == 9 and minor >= 8) or major == 10:
        return 'subpolicy'
    return 'unknown'


def ssh_kex_remediation(os_release):
    """Return the role and fix text for a classical SSH key exchange."""
    if not crypto_policy_owns_ssh(os_release):
        return (
            'remediate_sshd',
            'Prepend a supported post-quantum key exchange. remediate_sshd does '
            'this when update-crypto-policies is not installed.',
        )
    kind = openssh_mlkem_policy(os_release)
    if kind == 'native':
        return (
            'remediate_crypto_policy',
            'RHEL 10.1 and later include OpenSSH ML-KEM in the predefined '
            'crypto-policies. remediate_sshd does not write a KexAlgorithms drop-in.',
        )
    if kind == 'tls_only':
        return (
            'remediate_crypto_policy',
            'On RHEL 9.7 the PQ subpolicy enables hybrid TLS groups and does not '
            'add OpenSSH ML-KEM. OpenSSH ML-KEM via the subpolicy starts in RHEL 9.8. '
            'remediate_sshd does not write a KexAlgorithms drop-in.',
        )
    if kind == 'subpolicy':
        return (
            'remediate_crypto_policy',
            'Append the PQ subpolicy. On RHEL 9.8 and later that subpolicy adds '
            'the OpenSSH key exchange mlkem768x25519-sha256. remediate_sshd does '
            'not write a KexAlgorithms drop-in.',
        )
    return (
        'remediate_crypto_policy',
        'This operating system takes SSH key exchange from the system crypto-policy. '
        'remediate_sshd does not write a KexAlgorithms drop-in. '
        'OpenSSH ML-KEM via the PQ subpolicy starts in RHEL 9.8. '
        'RHEL 10.1 and later include it in the predefined policies.',
    )


def backends_enable_pqc(backends):
    """Return True when a crypto-policy back-end posture is hybrid or pqc_only."""
    if not isinstance(backends, (list, tuple)):
        return False
    for backend in backends:
        if not isinstance(backend, dict):
            continue
        if str(backend.get('posture') or '') in ('hybrid', 'pqc_only'):
            return True
    return False


def crypto_policy_ready(profile, os_release, backends):
    """Return True when the active crypto-policy enables post-quantum algorithms.

    An explicit PQ or TEST-PQ subpolicy passes on every release. A custom
    PQC component also passes. NO-PQ fails on every release, including when a
    back-end file still contains a hybrid group. A back-end posture of hybrid
    or pqc_only passes on every release, including a VERSION_ID with no minor.
    On a native platform, DEFAULT, LEGACY, FUTURE, and FIPS already include
    post-quantum algorithms and pass without a subpolicy.
    """
    if not isinstance(backends, (list, tuple)):
        raise TypeError('backends must be a list of crypto-policy back-end records')
    if profile_disables_pqc(profile):
        return False
    if profile_enables_pqc(profile):
        return True
    if backends_enable_pqc(backends):
        return True
    if platform_class(os_release) != 'native':
        return False
    components = policy_components(profile)
    if not components:
        return False
    return components[0] in _NATIVE_BASE_POLICIES


def _policy_without_pqc_markers(profile, drop_enabling):
    """Return policy components, dropping NO-PQ and optionally PQ markers."""
    kept = []
    for part in str(profile or '').split(':'):
        token = part.strip()
        if not token:
            continue
        lowered = token.lower()
        if lowered in _NO_PQC_SUBPOLICIES:
            continue
        if drop_enabling and lowered in _PQC_SUBPOLICIES:
            continue
        kept.append(token)
    return kept


def native_policy_without_nopq(profile, os_release):
    """Return a native base policy with NO-PQ removed, or an empty string.

    RHEL 10.1 and later already enable post-quantum algorithms in DEFAULT,
    LEGACY, FUTURE, and FIPS. Clearing NO-PQ restores that policy and does
    not require PQ.pmod.
    """
    if platform_class(os_release) != 'native':
        return ''
    if not profile_disables_pqc(profile):
        return ''
    kept = _policy_without_pqc_markers(profile, False)
    if not kept or kept[0].lower() not in _NATIVE_BASE_POLICIES:
        return ''
    return ':'.join(kept)


def _installed_modules(available_modules):
    """Return a lower-case map of installed crypto-policy module names."""
    installed = {}
    for name in available_modules or []:
        token = str(name or '').strip()
        if token:
            installed[token.lower()] = token
    return installed


def _first_installed(module_order, installed):
    """Return the first module_order name that is installed."""
    for candidate in module_order:
        token = str(candidate or '').strip()
        if token and token.lower() in installed:
            return installed[token.lower()]
    return ''


def _append_module(profile, chosen):
    """Return profile with NO-PQ removed and chosen appended once."""
    kept = _policy_without_pqc_markers(profile, True)
    if not kept:
        kept.append('DEFAULT')
    return ':'.join(kept + [chosen])


def next_crypto_policy(profile, os_release, available_modules, fips_enabled, module_order, allow_fips):
    """Return the crypto-policy change for this host.

    available_modules lists installed module names such as PQ when PQ.pmod
    exists. The first installed name in module_order is appended. The shipped
    order is PQ, then TEST-PQ. Other subpolicies stay. NO-PQ and NO-PQC are
    removed. On a native release, NO-PQ is removed from DEFAULT, LEGACY,
    FUTURE, or FIPS without requiring PQ.pmod. A policy that already enables
    post-quantum algorithms is left unchanged. FIPS mode is skipped unless
    allow_fips is true, and that opt-in appends PQ only. A module named PQC
    is not selected.
    """
    if not isinstance(module_order, (list, tuple)):
        raise TypeError('module_order must be a list of crypto-policy module names')
    if not isinstance(fips_enabled, bool):
        raise TypeError('fips_enabled must be a bool')
    if not isinstance(allow_fips, bool):
        raise TypeError('allow_fips must be a bool')
    release = os_release if isinstance(os_release, dict) else {}
    current = str(profile or '').strip()
    restored = native_policy_without_nopq(current, release)
    if restored and restored != current:
        return {
            'action': 'apply',
            'target': restored,
            'module': '',
            'skip_reason': '',
        }
    if crypto_policy_ready(current, release, []):
        return {
            'action': 'skip',
            'target': current,
            'module': '',
            'skip_reason': 'The active crypto-policy already enables post-quantum algorithms.',
        }
    if fips_enabled and not allow_fips:
        return {
            'action': 'skip',
            'target': '',
            'module': '',
            'skip_reason': (
                'FIPS mode is enabled. Hybrid groups in FIPS mode are a reviewed '
                'FIPS:PQ change on RHEL 9.7 and later, and applying them is not a '
                'FIPS 140 validation claim.'
            ),
        }
    installed = _installed_modules(available_modules)
    order = ('PQ',) if fips_enabled and allow_fips else module_order
    chosen = _first_installed(order, installed)
    if not chosen:
        if fips_enabled and allow_fips:
            reason = 'FIPS opt-in was set and PQ.pmod is not installed on this host.'
        else:
            reason = 'No PQ or TEST-PQ crypto-policy module is installed on this host.'
        return {
            'action': 'skip',
            'target': '',
            'module': '',
            'skip_reason': reason,
        }
    return {
        'action': 'apply',
        'target': _append_module(current, chosen),
        'module': chosen,
        'skip_reason': '',
    }


def kem_lists_mlkem768(algorithm_text):
    """Return True when a KEM listing contains ML-KEM-768 or an ML-KEM-768 hybrid."""
    if not algorithm_text:
        return False
    return _MLKEM768.search(algorithm_text) is not None


def active_openssl_providers(listing):
    """Return provider ids whose status line says active."""
    active = []
    current = None
    current_active = False
    for raw_line in (listing or '').splitlines():
        if not raw_line.strip() or raw_line.strip() == 'Providers:':
            continue
        if raw_line.startswith('  ') and not raw_line.startswith('   ') and ':' not in raw_line:
            if current is not None and current_active:
                active.append(current)
            current = raw_line.strip()
            current_active = False
            continue
        if current is not None and raw_line.strip().lower().startswith('status:'):
            current_active = 'active' in raw_line.lower()
    if current is not None and current_active:
        active.append(current)
    return active


def modern_provider_loaded(listing):
    """Return True when the default provider or oqsprovider is active."""
    names = [name.lower() for name in active_openssl_providers(listing)]
    return 'default' in names or 'oqsprovider' in names


def directive_tokens(line):
    """Return the comma-separated values of an sshd directive line."""
    if not line:
        return []
    pieces = str(line).strip().split(None, 1)
    if len(pieces) < 2:
        return []
    return [part.strip() for part in pieces[1].split(',') if part.strip()]


def first_matching_line(lines, prefix):
    """Return the first line whose stripped text starts with prefix."""
    for line in lines or []:
        if str(line).strip().startswith(prefix):
            return str(line).strip()
    return ''


def mlkem768_kex_position(algorithms):
    """Return prioritized, listed, or missing for mlkem768x25519-sha256."""
    lowered = [item.lower() for item in algorithms]
    if _MLKEM768_KEX not in lowered:
        return 'missing'
    if lowered[0] == _MLKEM768_KEX:
        return 'prioritized'
    return 'listed'


def nginx_protocols_tls13_only(lines):
    """Return True when every nginx ssl_protocols line allows only TLSv1.3."""
    if not lines:
        return False
    for line in lines:
        body = re.sub(r'(?i)^\s*ssl_protocols\s+', '', str(line).strip())
        names = [tok.lower().strip(';') for tok in body.replace(';', ' ').split() if tok.strip(';')]
        if set(names) != {'tlsv1.3'}:
            return False
    return True


def apache_enabled_protocols(line):
    """Return the TLS versions enabled by one Apache SSLProtocol line."""
    body = re.sub(r'(?i)^SSLProtocol\s+', '', str(line).strip())
    enabled = set()
    for tok in body.split():
        sign = tok[0] if tok[:1] in '+-' else ''
        name = tok[1:] if sign else tok
        key = name.lower()
        if key == 'all':
            enabled = set() if sign == '-' else set(_APACHE_TLS)
            continue
        canonical = {
            'tlsv1': 'TLSv1',
            'tlsv1.1': 'TLSv1.1',
            'tlsv1.2': 'TLSv1.2',
            'tlsv1.3': 'TLSv1.3',
        }.get(key)
        if canonical is None:
            continue
        if sign == '-':
            enabled.discard(canonical)
        else:
            enabled.add(canonical)
    return enabled


def apache_protocols_tls13_only(lines):
    """Return True when every Apache SSLProtocol line enables only TLS 1.3."""
    if not lines:
        return False
    for line in lines:
        if apache_enabled_protocols(line) != {_TLS13}:
            return False
    return True


def rpm_package_installed(lines, name):
    """Return True when rpm -q output shows name as an installed package."""
    missing = 'package ' + name + ' is not installed'
    installed_prefix = name + '-'
    found = False
    for line in lines or []:
        text = str(line).strip()
        if text.startswith(installed_prefix):
            found = True
        elif text.startswith(missing):
            return False
    return found


def fact_is_true(value):
    """Return True for a boolean or an Ansible yes/true string."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ('true', 'yes', '1')
    return False


def rpm_major_at_least(version_string, minimum_major):
    """Return True when an `rpm --version` line has a major component >= minimum_major."""
    if not version_string:
        return False
    match = _RPM_VERSION.search(version_string)
    if match is None:
        return False
    return int(match.group(1)) >= minimum_major
