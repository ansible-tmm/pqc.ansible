#!/usr/bin/python
# -*- coding: utf-8 -*-

# GNU General Public License v3.0+

from __future__ import (absolute_import, division, print_function)
__metaclass__ = type

DOCUMENTATION = r'''
---
module: qualify_profile
short_description: Qualify a CBOM against a PQC framework profile
description:
  - Loads a framework profile from the collection profiles directory.
  - Compares one host CBOM, and the CFF findings when they are supplied,
    with that profile's controls and milestone dates.
  - Returns allow_now, allow_at, the controls that are disallowed,
    deprecated, or not checked, and the assets whose status changes
    on a later milestone.
  - Does not modify the host. The same CBOM can be qualified against
    more than one profile.
version_added: "1.0.0"
options:
  profile:
    description:
      - Profile id, or a path to a profile YAML file.
      - Ids are the filenames in the collection profiles directory without the suffix.
    type: str
    required: true
  cbom:
    description: CycloneDX CBOM document.
    type: dict
    required: false
  cbom_file:
    description: Path to a CycloneDX CBOM JSON file. Used when I(cbom) is not passed.
    type: str
    required: false
  cff:
    description: CFF v1.0.0 findings document.
    type: dict
    required: false
  cff_file:
    description: Path to a CFF JSON file. Used when I(cff) is not passed.
    type: str
    required: false
  as_of:
    description:
      - ISO date the milestones are judged on.
      - When omitted, the CBOM or CFF timestamp is used.
    type: str
    required: false
  groups:
    description:
      - Inventory groups for the host.
      - A profile scoped to C(all) applies to every host.
      - Other profiles apply only when one of these groups is listed in the profile scope.
    type: list
    elements: str
    required: false
    default: []
  output_file:
    description: Path to write the decision JSON.
    type: str
    required: false
  profile_yaml:
    description:
      - YAML text of the profile.
      - The action plugin reads this from the collection on the controller.
        The module payload does not include the profiles directory.
    type: str
    required: false
author:
  - Nuno Martins (@nunom11)
'''

EXAMPLES = r'''
- name: Qualify a host against NIST IR 8547
  pqc.ansible.qualify_profile:
    profile: nist-ir-8547
    cbom_file: /tmp/pqc-reports/host1.cbom.json
    cff_file: /tmp/pqc-reports/host1.cff.json
    as_of: "2026-12-02"
    groups:
      - all
  register: nist

- name: Qualify a high-value asset
  pqc.ansible.qualify_profile:
    profile: nist-ir-8547-high-impact
    cbom: "{{ hostvars['payments'].pqc_cbom }}"
    as_of: "2026-12-02"
    groups:
      - hva
'''

RETURN = r'''
decision:
  description:
    - Profile decision for the host.
    - verdict is allow, deprecated, deny, or not_applicable.
    - allow_now is true when no control is disallowed or not checked.
  returned: always
  type: dict
output_file:
  description: Path written when output_file was set.
  returned: when output_file is set
  type: str
'''

import json
import os

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.pqc.ansible.plugins.module_utils.pqc_profiles import (
    ProfileError,
    collection_root,
    load_profile,
    load_profile_text,
    qualify,
    resolve_as_of,
    resolve_profile_path,
)


def _read_json(path, label):
    if not path:
        return {}
    if not os.path.isfile(path):
        raise ProfileError('%s not found: %s' % (label, path))
    with open(path, 'r', encoding='utf-8') as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ProfileError('%s must be a JSON object: %s' % (label, path))
    return data


def main():
    module = AnsibleModule(
        argument_spec=dict(
            profile=dict(type='str', required=True),
            cbom=dict(type='dict', required=False),
            cbom_file=dict(type='str', required=False),
            cff=dict(type='dict', required=False),
            cff_file=dict(type='str', required=False),
            as_of=dict(type='str', required=False),
            groups=dict(type='list', elements='str', required=False, default=[]),
            output_file=dict(type='str', required=False),
            profile_yaml=dict(type='str', required=False),
        ),
        supports_check_mode=True,
    )
    params = module.params
    try:
        if params['profile_yaml']:
            profile = load_profile_text(params['profile_yaml'], params['profile'])
        else:
            path = resolve_profile_path(params['profile'], collection_root())
            profile = load_profile(path)
        cbom = params['cbom'] if params['cbom'] is not None else _read_json(params['cbom_file'], 'cbom')
        cff = params['cff'] if params['cff'] is not None else _read_json(params['cff_file'], 'cff')
        if not cbom and not cff:
            raise ProfileError('pass a cbom or a cff document')
        as_of = resolve_as_of(params['as_of'] or '', cbom, cff)
        decision = qualify(profile, cff, cbom, as_of, params['groups'])
    except ProfileError as exc:
        module.fail_json(msg=str(exc))
    except (OSError, ValueError) as exc:
        module.fail_json(msg='could not read qualification input: %s' % exc)

    output_file = params['output_file']
    if output_file and not module.check_mode:
        output_dir = os.path.dirname(output_file)
        if output_dir and not os.path.exists(output_dir):
            os.makedirs(output_dir)
        with open(output_file, 'w', encoding='utf-8') as handle:
            json.dump(decision, handle, indent=2)
            handle.write('\n')

    module.exit_json(changed=False, decision=decision, output_file=output_file or '')


if __name__ == '__main__':
    main()
