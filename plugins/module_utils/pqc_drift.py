# -*- coding: utf-8 -*-

# GNU General Public License v3.0+

"""Compare two cryptographic posture reports.

The comparison reads fleet-report dicts and CBOM dicts. It does not open
files and it does not change either input.
"""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

from ansible_collections.pqc.ansible.plugins.module_utils.pqc_eval import (
    algorithm_posture,
)

_PUBLIC_KEY_PRIMITIVES = frozenset(('signature', 'kem', 'key-agree', 'pke'))
_PQ_POSTURES = ('hybrid', 'pqc_only')
_ACTIONS = {
    'verdict': 'Review the denied profile decisions and milestone date.',
    'first_kex': 'Check the effective sshd KexAlgorithms order and crypto-policy backends.',
    'policy': 'Check why the PQ crypto-policy module was dropped.',
    'classical_algorithm': 'Trace the new algorithm to its consuming assets in the current CBOM.',
    'pqc_loss': 'Check scan coverage and the source of the missing PQ evidence.',
    'runtime_kex': 'Compare the client and service settings used for both observations.',
}
_VERDICT_DENIALS = frozenset((
    ('allow', 'deny'),
    ('deprecated', 'deny'),
))


def compare_posture(baseline_report, current_report, baseline_cboms, current_cboms, require_evidence=False):
    """Return drift between a baseline posture and the current posture.

    baseline_cboms and current_cboms map a CBOM filename to a parsed
    CycloneDX document. Filenames are paired as given. The absolute
    cbom_file path inside a fleet report is not used.

    drift holds the original strict checks. regressions selects directional
    changes and includes loss of PQ coverage even without a new algorithm.
    unmatched_hosts and unmatched_cboms record
    a name that exists in only one directory. A verdict of
    not_applicable is ignored. allow moving to deprecated is not drift.
    """
    _require_mapping(baseline_report, 'baseline_report')
    _require_mapping(current_report, 'current_report')
    _require_mapping(baseline_cboms, 'baseline_cboms')
    _require_mapping(current_cboms, 'current_cboms')
    if require_evidence:
        _check_evidence('baseline', baseline_report, baseline_cboms)
        _check_evidence('current', current_report, current_cboms)

    baseline_hosts = _host_records(baseline_report)
    current_hosts = _host_records(current_report)
    baseline_verdicts = _verdicts(baseline_report)
    current_verdicts = _verdicts(current_report)

    drift = []
    runtime_changes = []
    runtime_gaps = []
    unmatched_hosts = []
    host_names = set(baseline_hosts) | set(current_hosts)
    host_names |= set(baseline_verdicts) | set(current_verdicts)
    for name in host_names:
        in_baseline = name in baseline_hosts or name in baseline_verdicts
        in_current = name in current_hosts or name in current_verdicts
        if not in_baseline or not in_current:
            unmatched_hosts.append({
                'host': name,
                'side': 'baseline' if in_baseline else 'current',
            })
            continue
        drift.extend(_host_drift(
            name,
            baseline_hosts.get(name),
            current_hosts.get(name),
            baseline_verdicts.get(name, {}),
            current_verdicts.get(name, {}),
        ))

    for name in sorted(baseline_hosts.keys() & current_hosts.keys()):
        before = _observations(baseline_hosts[name])
        after = _observations(current_hosts[name])
        for service, port in sorted(before):
            previous = before[service, port]
            if algorithm_posture(previous) not in _PQ_POSTURES:
                continue
            current = after.get((service, port))
            endpoint = dict(host=name, service=service, port=port, baseline=previous)
            if algorithm_posture(current) == 'classical':
                runtime_changes.append(dict(endpoint, kind='runtime_kex', current=current))
            elif algorithm_posture(current) == 'unknown':
                runtime_gaps.append(dict(endpoint, current=current or 'unavailable'))

    regressions = [item for item in drift if _host_regression(item)] + runtime_changes
    unmatched_cboms = []
    filenames = set(baseline_cboms) | set(current_cboms)
    for filename in filenames:
        if filename not in baseline_cboms or filename not in current_cboms:
            unmatched_cboms.append({
                'cbom': filename,
                'side': 'baseline' if filename in baseline_cboms else 'current',
            })
            continue
        additions, losses = _algorithm_drift(
            filename,
            baseline_cboms[filename],
            current_cboms[filename],
        )
        drift.extend(additions)
        regressions.extend(additions)
        regressions.extend(losses)

    return {
        'drift': sorted(drift, key=_drift_key),
        'runtime_gaps': runtime_gaps,
        'regressions': [
            dict(item, action=_ACTIONS[item['kind']])
            for item in sorted(regressions, key=_drift_key)
        ],
        'compared_cboms': len(set(baseline_cboms) & set(current_cboms)),
        'unmatched_hosts': sorted(unmatched_hosts, key=_host_key),
        'unmatched_cboms': sorted(unmatched_cboms, key=_cbom_key),
    }


def _observations(host):
    """Only pair unambiguous loopback observations from the same service."""
    result = {}
    for row in _entries(host, 'runtime_evidence'):
        service, port = row.get('service'), row.get('port')
        if service not in ('ssh', 'tls') or not isinstance(port, int) or not 1 <= port <= 65535:
            continue
        key = service, port
        kex = _text(row, 'key_exchange') if row.get('status') == 'negotiated' else ''
        result[key] = kex if result.get(key, kex) == kex else ''
    return result


def _check_evidence(side, report, cboms):
    """Reject missing scan fields rather than treating them as empty observations."""
    for field in ('hosts', 'verdicts'):
        if not isinstance(report.get(field), list):
            raise ValueError('%s report requires a %s list' % (side, field))
    for filename, document in cboms.items():
        _require_mapping(document, filename)
        if document.get('bomFormat') != 'CycloneDX' or not isinstance(document.get('components'), list):
            raise ValueError('%s %s requires CycloneDX components' % (side, filename))


def _require_mapping(value, label):
    """Raise when a compare_posture argument is not a dict."""
    if not isinstance(value, dict):
        raise TypeError('%s must be a dict' % label)


def _entries(report, key):
    """Return one list field from a fleet report."""
    if key not in report or report[key] is None:
        return []
    value = report[key]
    if not isinstance(value, list):
        raise TypeError('%s must be a list' % key)
    return value


def _host_records(report):
    """Map inventory hostname to the host object stored in the report."""
    records = {}
    for entry in _entries(report, 'hosts'):
        if not isinstance(entry, dict):
            raise TypeError('hosts entries must be dicts')
        host = entry.get('host')
        if not isinstance(host, dict):
            raise TypeError('hosts[].host must be a dict')
        name = host.get('name')
        if not isinstance(name, str) or name == '':
            raise TypeError('hosts[].host.name must be a non-empty string')
        records[name] = host
    return records


def _verdicts(report):
    """Map inventory hostname to profile verdicts."""
    by_host = {}
    for entry in _entries(report, 'verdicts'):
        if not isinstance(entry, dict):
            raise TypeError('verdicts entries must be dicts')
        host = entry.get('host')
        profile = entry.get('profile')
        verdict = entry.get('verdict')
        if not isinstance(host, str) or host == '':
            raise TypeError('verdicts[].host must be a non-empty string')
        if not isinstance(profile, str) or profile == '':
            raise TypeError('verdicts[].profile must be a non-empty string')
        if not isinstance(verdict, str) or verdict == '':
            raise TypeError('verdicts[].verdict must be a non-empty string')
        by_host.setdefault(host, {})[profile] = verdict
    return by_host


def _text(host, key):
    """Return one string field from a host object."""
    if not isinstance(host, dict):
        return ''
    value = host.get(key)
    if not isinstance(value, str):
        return ''
    return value


def _kex_name(host):
    """Return the first SSH key exchange name recorded for a host."""
    if not isinstance(host, dict):
        return ''
    first = host.get('first_kex')
    if not isinstance(first, dict):
        return ''
    name = first.get('name')
    if not isinstance(name, str):
        return ''
    return name


def _host_drift(name, baseline_host, current_host, baseline_verdicts, current_verdicts):
    """Return policy, key-exchange, and verdict drift for one host."""
    found = []
    baseline_policy = _text(baseline_host, 'policy')
    current_policy = _text(current_host, 'policy')
    if baseline_policy != current_policy:
        found.append({
            'kind': 'policy',
            'host': name,
            'baseline': baseline_policy,
            'current': current_policy,
        })
    baseline_kex = _kex_name(baseline_host)
    current_kex = _kex_name(current_host)
    if baseline_kex != current_kex:
        found.append({
            'kind': 'first_kex',
            'host': name,
            'baseline': baseline_kex,
            'current': current_kex,
        })
    profiles = set(baseline_verdicts) | set(current_verdicts)
    for profile in profiles:
        if profile not in baseline_verdicts or profile not in current_verdicts:
            continue
        baseline_verdict = baseline_verdicts[profile]
        current_verdict = current_verdicts[profile]
        if baseline_verdict == 'not_applicable' or current_verdict == 'not_applicable':
            continue
        pair = (baseline_verdict, current_verdict)
        if pair not in _VERDICT_DENIALS:
            continue
        found.append({
            'kind': 'verdict',
            'host': name,
            'profile': profile,
            'baseline': baseline_verdict,
            'current': current_verdict,
        })
    return found


def _host_regression(item):
    """Only known downgrades qualify; missing observations are not evidence."""
    before, after = item['baseline'], item['current']
    if item['kind'] == 'first_kex':
        return algorithm_posture(before) in _PQ_POSTURES and algorithm_posture(after) == 'classical'
    if item['kind'] == 'policy':
        return (
            'PQ' in before.upper().split(':')[1:]
            and after.strip().lower() not in ('', 'unknown')
            and 'PQ' not in after.upper().split(':')[1:]
        )
    return item['kind'] == 'verdict'


def _components(cbom, filename):
    """Return the component list from one CBOM."""
    if not isinstance(cbom, dict):
        raise TypeError('CBOM %s must be a dict' % filename)
    if 'components' not in cbom or cbom['components'] is None:
        return []
    components = cbom['components']
    if not isinstance(components, list):
        raise TypeError('CBOM %s components must be a list' % filename)
    return components


def _public_keys(cbom, filename):
    """Collect classical names and PQ evidence by public-key function."""
    found = {}
    pq = {}
    for component in _components(cbom, filename):
        if not isinstance(component, dict):
            raise TypeError('CBOM %s components must be dicts' % filename)
        crypto = component.get('cryptoProperties')
        if not isinstance(crypto, dict):
            continue
        if crypto.get('assetType') != 'algorithm':
            continue
        props = crypto.get('algorithmProperties')
        if not isinstance(props, dict):
            continue
        primitive = props.get('primitive')
        if primitive not in _PUBLIC_KEY_PRIMITIVES:
            continue
        name = component.get('name')
        if not isinstance(name, str) or name == '':
            raise TypeError(
                'CBOM %s public-key algorithm is missing a name' % filename
            )
        posture = algorithm_posture(name)
        if posture == 'classical':
            found.setdefault(name.casefold(), name)
        elif posture in _PQ_POSTURES:
            purpose = 'key_exchange' if primitive in ('kem', 'key-agree') else primitive
            pq.setdefault(purpose, set()).add(name)
    return found, pq


def _algorithm_drift(filename, baseline_cbom, current_cbom):
    """Return added classical names and lost PQ capabilities separately."""
    baseline_names, baseline_pq = _public_keys(baseline_cbom, filename)
    current_names, current_pq = _public_keys(current_cbom, filename)
    found = []
    for folded in current_names:
        if folded in baseline_names:
            continue
        found.append({
            'kind': 'classical_algorithm',
            'cbom': filename,
            'name': current_names[folded],
        })
    losses = [{
        'kind': 'pqc_loss',
        'cbom': filename,
        'purpose': purpose,
        'baseline': sorted(baseline_pq[purpose]),
        'current': [],
    } for purpose in baseline_pq.keys() - current_pq.keys()]
    return found, losses


def _drift_key(item):
    """Sort key for one drift item."""
    return (
        item.get('kind', ''),
        item.get('host', ''),
        item.get('service', ''),
        item.get('port', 0),
        item.get('profile', ''),
        item.get('cbom', ''),
        item.get('name', ''),
        item.get('purpose', ''),
        item.get('baseline', ''),
        item.get('current', ''),
    )


def _host_key(item):
    """Sort key for a host seen in only one report."""
    return (item['host'], item['side'])


def _cbom_key(item):
    """Sort key for a CBOM seen in only one directory."""
    return (item['cbom'], item['side'])
