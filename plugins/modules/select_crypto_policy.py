#!/usr/bin/python
# -*- coding: utf-8 -*-

# GNU General Public License v3.0+

DOCUMENTATION = r'''
---
module: select_crypto_policy
short_description: Choose an installed PQ crypto-policy module
description:
  - Selects the crypto-policy string to apply on one host.
  - Appends the first installed module in module_order. The shipped order is PQ, then TEST-PQ.
  - Keeps existing subpolicies other than NO-PQ, NO-PQC, and a post-quantum module that is being replaced.
  - On RHEL 10.1 and later, removes NO-PQ from DEFAULT, LEGACY, FUTURE, or FIPS without requiring PQ.pmod.
  - Skips when FIPS is enabled unless allow_fips is true. The FIPS opt-in appends PQ and is not a FIPS 140 validation claim.
  - Skips when no PQ or TEST-PQ module is installed, or the active policy already enables post-quantum algorithms.
version_added: "1.0.0"
options:
  profile:
    description: Output of C(update-crypto-policies --show).
    type: str
    required: true
  os_release:
    description: Parsed os-release fact with id, version_id, and id_like.
    type: dict
    required: true
  available_modules:
    description: Installed crypto-policy module names, without the C(.pmod) suffix.
    type: list
    elements: str
    required: true
  module_order:
    description: Module names to consider, first match wins. The shipped order is PQ, then TEST-PQ.
    type: list
    elements: str
    required: true
  fips_enabled:
    description: Whether FIPS mode is enabled on the host.
    type: bool
    required: true
  allow_fips:
    description:
      - Apply FIPS:PQ when PQ.pmod is installed.
      - Leave this false unless the change has been reviewed. It is not a FIPS 140 validation claim.
    type: bool
    required: true
author:
  - Nuno Martins (@nunom11)
'''

EXAMPLES = r'''
- name: Choose the crypto-policy for this host
  select_crypto_policy:
    profile: DEFAULT:OSPP
    os_release:
      id: rhel
      version_id: "9.7"
      id_like: fedora
    available_modules:
      - PQ
    module_order:
      - PQ
      - TEST-PQ
    fips_enabled: false
    allow_fips: false
  register: pqc_policy_choice
'''

RETURN = r'''
action:
  description: apply when the policy should change, skip otherwise.
  returned: always
  type: str
target:
  description: Policy string to pass to update-crypto-policies --set.
  returned: always
  type: str
module:
  description: Installed module that was selected.
  returned: always
  type: str
skip_reason:
  description: Why the policy was left unchanged. Empty when action is apply.
  returned: always
  type: str
'''

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.pqc.ansible.plugins.module_utils.pqc_eval import (
    next_crypto_policy,
)


def main():
    module = AnsibleModule(
        argument_spec=dict(
            profile=dict(type='str', required=True),
            os_release=dict(type='dict', required=True),
            available_modules=dict(type='list', elements='str', required=True),
            module_order=dict(type='list', elements='str', required=True),
            fips_enabled=dict(type='bool', required=True),
            allow_fips=dict(type='bool', required=True),
        ),
        supports_check_mode=True,
    )
    choice = next_crypto_policy(
        module.params['profile'],
        module.params['os_release'],
        module.params['available_modules'],
        module.params['fips_enabled'],
        module.params['module_order'],
        module.params['allow_fips'],
    )
    module.exit_json(changed=False, **choice)


if __name__ == '__main__':
    main()
