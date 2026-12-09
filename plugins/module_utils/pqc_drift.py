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
_VERDICT_DENIALS = frozenset((
    ('allow', 'deny'),
    ('deprecated', 'deny'),
))


def compare_posture(baseline_report, current_report, baseline_cboms, current_cboms):
    """Return drift between a baseline posture and the current posture.

    baseline_cboms and current_cboms map a CBOM filename to a parsed
    CycloneDX document. Filenames are paired as given. The absolute
    cbom_file path inside a fleet report is not used.

    drift holds the failures. unmatched_hosts and unmatched_cboms record
    a name that exists in only one directory. A verdict of
    not_applicable is ignored. allow moving to deprecated is not drift.
    """
    _require_mapping(baseline_report, 'baseline_report')
    _require_mapping(current_report, 'current_report')
    _require_mapping(baseline_cboms, 'baseline_cboms')
    _require_mapping(current_cboms, 'current_cboms')

    baseline_hosts = _host_records(baseline_report)
    current_hosts = _host_records(current_report)
    baseline_verdicts = _verdicts(baseline_report)
    current_verdicts = _verdicts(current_report)

    drift = []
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

    unmatched_cboms = []
    filenames = set(baseline_cboms) | set(current_cboms)
    for filename in filenames:
        if filename not in baseline_cboms or filename not in current_cboms:
            unmatched_cboms.append({
                'cbom': filename,
                'side': 'baseline' if filename in baseline_cboms else 'current',
            })
            continue
        drift.extend(_algorithm_drift(
            filename,
            baseline_cboms[filename],
            current_cboms[filename],
        ))

    return {
        'drift': sorted(drift, key=_drift_key),
        'unmatched_hosts': sorted(unmatched_hosts, key=_host_key),
        'unmatched_cboms': sorted(unmatched_cboms, key=_cbom_key),
    }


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


def _classical_names(cbom, filename):
    """Map case-folded names to the spellings of classical public-key algorithms."""
    found = {}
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
        if props.get('primitive') not in _PUBLIC_KEY_PRIMITIVES:
            continue
        name = component.get('name')
        if not isinstance(name, str) or name == '':
            raise TypeError(
                'CBOM %s public-key algorithm is missing a name' % filename
            )
        if algorithm_posture(name) != 'classical':
            continue
        folded = name.casefold()
        if folded not in found:
            found[folded] = name
    return found


def _algorithm_drift(filename, baseline_cbom, current_cbom):
    """Return classical public-key algorithms added since the baseline."""
    baseline_names = _classical_names(baseline_cbom, filename)
    current_names = _classical_names(current_cbom, filename)
    found = []
    for folded in current_names:
        if folded in baseline_names:
            continue
        found.append({
            'kind': 'classical_algorithm',
            'cbom': filename,
            'name': current_names[folded],
        })
    return found


def _drift_key(item):
    """Sort key for one drift item."""
    return (
        item.get('kind', ''),
        item.get('host', ''),
        item.get('profile', ''),
        item.get('cbom', ''),
        item.get('name', ''),
        item.get('baseline', ''),
        item.get('current', ''),
    )


def _host_key(item):
    """Sort key for a host seen in only one report."""
    return (item['host'], item['side'])


def _cbom_key(item):
    """Sort key for a CBOM seen in only one directory."""
    return (item['cbom'], item['side'])
