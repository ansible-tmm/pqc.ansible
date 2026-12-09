# -*- coding: utf-8 -*-

# GNU General Public License v3.0+

"""Qualify a host CBOM against a framework profile.

Profiles are YAML documents under the collection ``profiles/`` directory.
A profile names milestones and controls. Each control selects cryptographic
assets and states what status a gap has on each milestone date. Discovery
output is not rewritten.
"""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import datetime
import os
import re

import yaml

from ansible_collections.pqc.ansible.plugins.module_utils.pqc_eval import (
    algorithm_is_pqc,
)

_STATUS_RANK = {
    'pass': 0,
    'acceptable': 0,
    'deprecated': 1,
    'disallowed': 2,
}
_GAP_STATUSES = ('acceptable', 'deprecated', 'disallowed')
_QUANTIFIERS = ('every', 'any', 'document')
_EVIDENCE = ('cbom', 'cff', 'document')
_PREDICATE_KEYS = frozenset((
    'any_of',
    'all_of',
    'nist_quantum_security_level_gt',
    'nist_quantum_security_level_eq',
    'name_matches',
    'hybrid',
    'pqc_algorithm',
    'protocol_version',
    'cipher_suites_present',
    'cbom_component_count_gt',
    'reviewed_within_days',
    'finding_status',
    'present',
))
_CLASSICAL = re.compile(
    r'(?i)(?:x25519|x448|curve25519|curve448|secp|ecdsa|ecdh|ecpublic|'
    r'rsa|diffie|ed25519|ed448|p-256|p256|p-384|p384|prime256|'
    r'(?:^|[^a-z])dh(?:[^a-z]|$))'
)


class ProfileError(Exception):
    """A profile document or a qualification input is invalid."""


def collection_root():
    """Return the collection root that contains ``profiles/``."""
    return os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))


def resolve_profile_path(profile, root):
    """Return the YAML path for a profile id or an explicit path."""
    if not profile or not str(profile).strip():
        raise ProfileError('profile id is empty')
    text = str(profile).strip()
    if text.endswith('.yml') or text.endswith('.yaml') or os.sep in text:
        return text
    return os.path.join(root, 'profiles', text + '.yml')


def parse_day(value):
    """Return a date from an ISO day or timestamp."""
    if isinstance(value, datetime.datetime):
        return value.date()
    if isinstance(value, datetime.date):
        return value
    text = str(value).strip()
    if len(text) < 10:
        raise ProfileError('invalid date %s' % text)
    try:
        return datetime.date.fromisoformat(text[:10])
    except ValueError as exc:
        raise ProfileError('invalid date %s' % text) from exc


def _profile_stem(label):
    """Return the profile id implied by a profile id or a YAML path.

    Only a trailing .yml or .yaml is a suffix. splitext would treat the
    .0 in cnsa-2.0 as an extension.
    """
    name = os.path.basename(str(label))
    for suffix in ('.yml', '.yaml'):
        if name.endswith(suffix):
            return name[:-len(suffix)]
    return name


def load_profile_document(data, label):
    """Validate a parsed profile and match its id to label."""
    profile = validate_profile(data, label)
    stem = _profile_stem(label)
    if profile['id'] != stem:
        raise ProfileError(
            'profile id %s does not match filename %s' % (profile['id'], stem)
        )
    return profile


def load_profile_text(text, label):
    """Load a profile from YAML text already read on the controller."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ProfileError('could not parse %s: %s' % (label, exc)) from exc
    return load_profile_document(data, label)


def load_profile(path):
    """Load and validate one profile document."""
    if not os.path.isfile(path):
        raise ProfileError('profile not found: %s' % path)
    try:
        with open(path, 'r', encoding='utf-8') as handle:
            data = yaml.safe_load(handle)
    except yaml.YAMLError as exc:
        raise ProfileError('could not parse %s: %s' % (path, exc)) from exc
    return load_profile_document(data, path)


def validate_profile(data, path):
    """Raise ProfileError when the document does not match the profile schema."""
    if not isinstance(data, dict):
        raise ProfileError('%s: profile must be a mapping' % path)
    for key in ('id', 'authority', 'scope', 'milestones', 'controls'):
        if key not in data:
            raise ProfileError('%s: missing %s' % (path, key))
    scope = data['scope']
    if not isinstance(scope, dict) or not scope.get('groups'):
        raise ProfileError('%s: scope.groups is required' % path)
    milestones = _validate_milestones(data['milestones'], path)
    controls = []
    seen = set()
    for control in data['controls']:
        controls.append(_validate_control(control, milestones, path))
        if control['id'] in seen:
            raise ProfileError('%s: duplicate control %s' % (path, control['id']))
        seen.add(control['id'])
    if not controls:
        raise ProfileError('%s: profile has no controls' % path)
    return {
        'id': str(data['id']),
        'authority': str(data['authority']),
        'scope': {'groups': [str(group) for group in scope['groups']]},
        'milestones': milestones,
        'controls': controls,
    }


def _validate_milestones(milestones, path):
    if not isinstance(milestones, list) or not milestones:
        raise ProfileError('%s: milestones must be a non-empty list' % path)
    parsed = []
    seen = set()
    dates = set()
    for item in milestones:
        if not isinstance(item, dict) or 'id' not in item or 'date' not in item:
            raise ProfileError('%s: milestone needs id and date' % path)
        milestone_id = str(item['id'])
        if milestone_id in seen:
            raise ProfileError('%s: duplicate milestone %s' % (path, milestone_id))
        seen.add(milestone_id)
        day = parse_day(item['date'])
        if day in dates:
            raise ProfileError('%s: two milestones share %s' % (path, day.isoformat()))
        dates.add(day)
        parsed.append({'id': milestone_id, 'date': day.isoformat(), '_on': day})
    parsed.sort(key=lambda item: item['_on'])
    return parsed


def _validate_control(control, milestones, path):
    if not isinstance(control, dict):
        raise ProfileError('%s: control must be a mapping' % path)
    for key in ('id', 'source', 'required', 'quantifier', 'match', 'satisfied_when', 'if_unsatisfied'):
        if key not in control:
            raise ProfileError('%s: control missing %s' % (path, key))
    where = '%s control %s' % (path, control['id'])
    if control['quantifier'] not in _QUANTIFIERS:
        raise ProfileError('%s: quantifier must be every, any, or document' % where)
    if not isinstance(control['required'], bool):
        raise ProfileError('%s: required must be a boolean' % where)
    match = control['match']
    if not isinstance(match, dict) or match.get('evidence') not in _EVIDENCE:
        raise ProfileError('%s: match.evidence must be cbom, cff, or document' % where)
    if control['quantifier'] == 'document' and match['evidence'] != 'document':
        raise ProfileError('%s: document quantifier requires evidence document' % where)
    if control['quantifier'] != 'document' and match['evidence'] == 'document':
        raise ProfileError('%s: evidence document requires quantifier document' % where)
    if 'property' in match:
        prop = match['property']
        if not isinstance(prop, dict) or 'name' not in prop or 'value' not in prop:
            raise ProfileError('%s: match.property needs name and value' % where)
    _validate_predicate(control['satisfied_when'], where)
    declared = control['if_unsatisfied']
    if not isinstance(declared, dict) or not declared:
        raise ProfileError('%s: if_unsatisfied is required' % where)
    milestone_ids = [item['id'] for item in milestones]
    if milestones[0]['id'] not in declared:
        raise ProfileError('%s: if_unsatisfied must name milestone %s' % (where, milestones[0]['id']))
    for milestone_id, status in declared.items():
        if milestone_id not in milestone_ids:
            raise ProfileError('%s: unknown milestone %s' % (where, milestone_id))
        if status not in _GAP_STATUSES:
            raise ProfileError('%s: status %s is not acceptable, deprecated, or disallowed' % (where, status))
    return control


def _validate_predicate(spec, where):
    if not isinstance(spec, dict) or not spec:
        raise ProfileError('%s: satisfied_when must be a mapping' % where)
    if 'any_of' in spec or 'all_of' in spec:
        key = 'any_of' if 'any_of' in spec else 'all_of'
        if list(spec.keys()) != [key]:
            raise ProfileError('%s: %s cannot be combined with other tests' % (where, key))
        if not isinstance(spec[key], list) or not spec[key]:
            raise ProfileError('%s: %s must be a non-empty list' % (where, key))
        for item in spec[key]:
            _validate_predicate(item, where)
        return
    unknown = set(spec) - _PREDICATE_KEYS
    if unknown:
        raise ProfileError('%s: unknown test %s' % (where, ', '.join(sorted(unknown))))
    if 'name_matches' in spec:
        try:
            re.compile(spec['name_matches'])
        except re.error as exc:
            raise ProfileError('%s: invalid name_matches' % where) from exc


def profile_applies(profile, groups):
    """Return True when the host groups meet the profile scope."""
    scope = profile['scope']['groups']
    if 'all' in scope:
        return True
    return any(group in scope for group in groups)


def milestone_for(milestones, as_of):
    """Return the latest milestone whose date is on or before as_of."""
    chosen = milestones[0]
    for milestone in milestones:
        if milestone['_on'] <= as_of:
            chosen = milestone
        else:
            break
    return chosen


def status_at(control, milestones, milestone_id):
    """Return the gap status a control declares at one milestone."""
    declared = control['if_unsatisfied']
    found = None
    for milestone in milestones:
        if milestone['id'] in declared:
            found = declared[milestone['id']]
        if milestone['id'] == milestone_id:
            break
    if found is None:
        raise ProfileError('control %s has no status at %s' % (control['id'], milestone_id))
    return found


def qualify(profile, cff, cbom, as_of, groups):
    """Return the profile decision for one host.

    ``as_of`` is a date. ``groups`` is the host's inventory groups.
    ``allow_now`` is true when no control is disallowed. Missing evidence
    stays not_checked. It denies the host only when the milestone status
    for that gap is disallowed. An acceptable or deprecated milestone
    leaves the gap visible and does not deny the host. A deprecated
    control does not clear ``allow_now``.
    """
    if not isinstance(cff, dict) or not isinstance(cbom, dict):
        raise ProfileError('cff and cbom must be mappings')
    if not isinstance(groups, list):
        raise ProfileError('groups must be a list')
    group_names = [str(group) for group in groups]
    decision = {
        'profile': profile['id'],
        'authority': profile['authority'],
        'host': _host_name(cff, cbom),
        'as_of': as_of.isoformat(),
        'groups': group_names,
        'scope': list(profile['scope']['groups']),
        'applicable': profile_applies(profile, group_names),
        'current_milestone': '',
        'milestones': [
            {'id': item['id'], 'date': item['date']} for item in profile['milestones']
        ],
        'verdict': 'not_applicable',
        'allow_now': False,
        'allow_at': {},
        'out_of_compliance': [],
        'deprecated': [],
        'not_checked': [],
        'expiring': [],
        'controls': [],
    }
    if not decision['applicable']:
        decision['reason'] = (
            'host groups %s are outside profile scope %s'
            % (group_names, decision['scope'])
        )
        return decision

    current = milestone_for(profile['milestones'], as_of)
    context = _document_context(cbom, cff, as_of)
    cbom_assets = _cbom_assets(cbom)
    cff_assets = _cff_assets(cff)
    results = []
    for control in profile['controls']:
        results.append(_evaluate_control(
            control, cbom_assets, cff_assets, context, profile['milestones'], current,
        ))
    controls_by_id = dict((control['id'], control) for control in profile['controls'])
    allow_at = {}
    for milestone in profile['milestones']:
        allow_at[milestone['id']] = _milestone_allows(
            results, controls_by_id, profile['milestones'], milestone['id'],
        )
    decision['current_milestone'] = current['id']
    decision['allow_at'] = allow_at
    decision['allow_now'] = allow_at[current['id']]
    decision['controls'] = [
        {
            'id': result['id'],
            'source': result['source'],
            'status': result['status'],
            'reason': result['reason'],
            'matched': result['matched'],
            'gap_count': len(result['gaps']),
        }
        for result in results
    ]
    decision['out_of_compliance'] = _rows(results, 'disallowed')
    decision['deprecated'] = _rows(results, 'deprecated')
    decision['not_checked'] = [
        {'control': result['id'], 'source': result['source'], 'reason': result['reason']}
        for result in results if result['status'] == 'not_checked'
    ]
    decision['expiring'] = _expiring(results, controls_by_id, profile['milestones'], current)
    unchecked_status = _unchecked_gap_status(
        results, controls_by_id, profile['milestones'], current['id'],
    )
    if not decision['allow_now']:
        decision['verdict'] = 'deny'
    elif decision['deprecated'] or unchecked_status == 'deprecated':
        decision['verdict'] = 'deprecated'
    else:
        decision['verdict'] = 'allow'
    return decision


def resolve_as_of(as_of, cbom, cff):
    """Return the qualification date, from as_of or the scan timestamp."""
    if as_of:
        return parse_day(as_of)
    stamp = _scan_timestamp(cbom, cff)
    if not stamp:
        raise ProfileError('as_of is required when the CBOM and CFF have no timestamp')
    return parse_day(stamp)


def _host_name(cff, cbom):
    metadata = cff.get('scan_metadata') or {}
    if metadata.get('host'):
        return str(metadata['host'])
    component = (cbom.get('metadata') or {}).get('component') or {}
    if component.get('name'):
        return str(component['name'])
    return ''


def _scan_timestamp(cbom, cff):
    stamp = (cbom.get('metadata') or {}).get('timestamp') or ''
    if stamp:
        return str(stamp)
    return str((cff.get('scan_metadata') or {}).get('timestamp') or '')


def _document_context(cbom, cff, as_of):
    components = cbom.get('components') or []
    stamp = _scan_timestamp(cbom, cff)
    age_days = None
    if stamp:
        try:
            age_days = (as_of - parse_day(stamp)).days
        except ProfileError:
            age_days = None
    return {
        'component_count': len(components) if isinstance(components, list) else 0,
        'age_days': age_days,
    }


def _cbom_assets(cbom):
    assets = []
    for component in cbom.get('components') or []:
        if not isinstance(component, dict):
            continue
        crypto = component.get('cryptoProperties') or {}
        algorithm = crypto.get('algorithmProperties') or {}
        protocol = crypto.get('protocolProperties') or {}
        assets.append({
            'name': str(component.get('name') or ''),
            'bom_ref': str(component.get('bom-ref') or ''),
            'asset_type': str(crypto.get('assetType') or ''),
            'primitive': str(algorithm.get('primitive') or ''),
            'level': algorithm.get('nistQuantumSecurityLevel'),
            'protocol_type': str(protocol.get('type') or ''),
            'protocol_version': str(protocol.get('version') or ''),
            'cipher_suites': protocol.get('cipherSuites') or [],
            'properties': component.get('properties') or [],
            'evidence': 'cbom',
        })
    return assets


def _cff_assets(cff):
    assets = []
    for finding in cff.get('findings') or []:
        if not isinstance(finding, dict):
            continue
        assets.append({
            'name': str(finding.get('title') or finding.get('rule_id') or ''),
            'bom_ref': str(finding.get('rule_id') or ''),
            'rule_id': str(finding.get('rule_id') or ''),
            'category': str(finding.get('category') or ''),
            'status': str(finding.get('status') or ''),
            'evidence': 'cff',
        })
    return assets


def _evaluate_control(control, cbom_assets, cff_assets, context, milestones, current):
    if control['quantifier'] == 'document':
        return _evaluate_document(control, context, milestones, current)
    assets = _select_assets(control, cbom_assets, cff_assets)
    if not assets:
        if control['required']:
            return _unchecked(control, 'no matching evidence', 0)
        return _passed(control, 0)
    gaps = []
    unknown = 0
    satisfied = 0
    for asset in assets:
        held = _predicate_holds(asset, control['satisfied_when'], context)
        if held is None:
            unknown += 1
        elif held:
            satisfied += 1
        else:
            gaps.append(_gap(asset))
    if control['quantifier'] == 'any' and satisfied:
        return _passed(control, len(assets))
    if not gaps and unknown:
        return _unchecked(control, 'evidence is missing a field the control tests', len(assets))
    if control['quantifier'] == 'any' and not satisfied:
        gaps = [_gap(asset) for asset in assets]
    if not gaps:
        return _passed(control, len(assets))
    return _gapped(control, milestones, current, len(assets), gaps)


def _evaluate_document(control, context, milestones, current):
    held = _predicate_holds({'name': control['id']}, control['satisfied_when'], context)
    if held is None:
        return _unchecked(control, 'scan timestamp is missing', 1)
    if held:
        return _passed(control, 1)
    return _gapped(control, milestones, current, 1, [_gap({'name': control['id'], 'bom_ref': ''})])


def _select_assets(control, cbom_assets, cff_assets):
    match = control['match']
    evidence = match['evidence']
    source = cbom_assets if evidence == 'cbom' else cff_assets
    return [asset for asset in source if _asset_matches(asset, match)]


def _asset_matches(asset, match):
    if match.get('asset_type') and asset.get('asset_type') != match['asset_type']:
        return False
    if match.get('protocol_type') and asset.get('protocol_type') != match['protocol_type']:
        return False
    primitives = match.get('primitive')
    if primitives:
        wanted = primitives if isinstance(primitives, list) else [primitives]
        if asset.get('primitive') not in wanted:
            return False
    if match.get('rule_id') and asset.get('rule_id') != match['rule_id']:
        return False
    prefix = match.get('rule_id_prefix')
    if prefix and not str(asset.get('rule_id') or '').startswith(prefix):
        return False
    if match.get('category') and asset.get('category') != match['category']:
        return False
    prop = match.get('property')
    if prop and not _has_property(asset, prop['name'], prop['value']):
        return False
    return True


def _has_property(asset, name, value):
    for prop in asset.get('properties') or []:
        if isinstance(prop, dict) and prop.get('name') == name and str(prop.get('value')) == str(value):
            return True
    return False


def _predicate_holds(asset, spec, context):
    if 'any_of' in spec:
        return any(_predicate_holds(asset, item, context) for item in spec['any_of'])
    if 'all_of' in spec:
        return all(_predicate_holds(asset, item, context) for item in spec['all_of'])
    checks = []
    if 'nist_quantum_security_level_gt' in spec:
        level = asset.get('level')
        checks.append(isinstance(level, int) and level > spec['nist_quantum_security_level_gt'])
    if 'nist_quantum_security_level_eq' in spec:
        checks.append(asset.get('level') == spec['nist_quantum_security_level_eq'])
    if 'name_matches' in spec:
        checks.append(re.search(spec['name_matches'], asset.get('name') or '') is not None)
    if 'hybrid' in spec:
        checks.append(_is_hybrid(asset.get('name') or '') is spec['hybrid'])
    if 'pqc_algorithm' in spec:
        checks.append(algorithm_is_pqc(asset.get('name') or '') is spec['pqc_algorithm'])
    if 'protocol_version' in spec:
        checks.append(asset.get('protocol_version') == str(spec['protocol_version']))
    if 'cipher_suites_present' in spec:
        checks.append(_cipher_suites_present(asset) is spec['cipher_suites_present'])
    if 'finding_status' in spec:
        checks.append(asset.get('status') == spec['finding_status'])
    if 'present' in spec:
        checks.append(spec['present'] is True)
    if 'cbom_component_count_gt' in spec:
        checks.append(context['component_count'] > spec['cbom_component_count_gt'])
    if 'reviewed_within_days' in spec:
        age = context.get('age_days')
        if age is None:
            return None
        checks.append(age <= spec['reviewed_within_days'])
    if not checks:
        raise ProfileError('satisfied_when produced no tests')
    return all(checks)


def _is_hybrid(name):
    return algorithm_is_pqc(name) and _CLASSICAL.search(name) is not None


def _cipher_suites_present(asset):
    suites = asset.get('cipher_suites') or []
    if not isinstance(suites, list):
        return False
    for suite in suites:
        if isinstance(suite, dict) and suite.get('name'):
            return True
    return False


def _gap(asset):
    return {'name': asset.get('name') or '', 'bom_ref': asset.get('bom_ref') or ''}


def _passed(control, matched):
    return {
        'id': control['id'],
        'source': control['source'],
        'status': 'pass',
        'reason': '',
        'quantifier': control['quantifier'],
        'matched': matched,
        'gaps': [],
    }


def _unchecked(control, reason, matched):
    return {
        'id': control['id'],
        'source': control['source'],
        'status': 'not_checked',
        'reason': reason,
        'quantifier': control['quantifier'],
        'matched': matched,
        'gaps': [],
    }


def _gapped(control, milestones, current, matched, gaps):
    return {
        'id': control['id'],
        'source': control['source'],
        'status': status_at(control, milestones, current['id']),
        'reason': '',
        'quantifier': control['quantifier'],
        'matched': matched,
        'gaps': gaps,
    }


def _status_on(result, control, milestones, milestone_id):
    if result['status'] == 'pass':
        return 'pass'
    if result['status'] == 'not_checked':
        gap = status_at(control, milestones, milestone_id)
        if gap == 'disallowed':
            return 'not_checked'
        return gap
    return status_at(control, milestones, milestone_id)


def _unchecked_gap_status(results, controls_by_id, milestones, milestone_id):
    """Return deprecated when missing evidence is deprecated at this milestone."""
    for result in results:
        if result['status'] != 'not_checked':
            continue
        gap = status_at(controls_by_id[result['id']], milestones, milestone_id)
        if gap == 'deprecated':
            return 'deprecated'
    return ''


def _milestone_allows(results, controls_by_id, milestones, milestone_id):
    for result in results:
        status = _status_on(result, controls_by_id[result['id']], milestones, milestone_id)
        if status in ('disallowed', 'not_checked'):
            return False
    return True


def _rows(results, status):
    rows = []
    for result in results:
        if result['status'] != status:
            continue
        rows.append({
            'control': result['id'],
            'source': result['source'],
            'status': status,
            'assets': list(result['gaps']),
        })
    return rows


def _expiring(results, controls_by_id, milestones, current):
    rows = []
    for result in results:
        if result['status'] in ('pass', 'not_checked'):
            continue
        current_rank = _STATUS_RANK[result['status']]
        control = controls_by_id[result['id']]
        for milestone in milestones:
            if milestone['_on'] <= current['_on']:
                continue
            later = status_at(control, milestones, milestone['id'])
            if _STATUS_RANK[later] <= current_rank:
                continue
            for gap in result['gaps']:
                rows.append({
                    'control': result['id'],
                    'asset': gap['name'],
                    'bom_ref': gap['bom_ref'],
                    'becomes': later,
                    'date': milestone['date'],
                })
            break
    return rows
