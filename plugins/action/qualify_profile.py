# -*- coding: utf-8 -*-

# GNU General Public License v3.0+

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import os

from ansible.plugins.action import ActionBase

from ansible_collections.pqc.ansible.plugins.module_utils.pqc_profiles import (
    ProfileError,
    collection_root,
    resolve_profile_path,
)


class ActionModule(ActionBase):
    """Read the profile on the controller, then run the module.

    Ansible ships the module in a payload that does not include profiles/.
    """

    def run(self, tmp=None, task_vars=None):
        if task_vars is None:
            task_vars = {}
        result = super(ActionModule, self).run(tmp, task_vars)
        args = {}
        for key, value in self._task.args.items():
            args[key] = value
        profile = args.get('profile', '')
        text = str(profile).strip() if profile is not None else ''
        explicit = (
            text.endswith('.yml')
            or text.endswith('.yaml')
            or os.sep in text
        )
        if explicit:
            path = text
        else:
            try:
                path = resolve_profile_path(text, collection_root())
            except ProfileError as exc:
                result['failed'] = True
                result['msg'] = str(exc)
                return result
        if not os.path.isfile(path):
            result['failed'] = True
            result['msg'] = 'profile not found: %s' % path
            return result
        with open(path, 'r', encoding='utf-8') as handle:
            args['profile_yaml'] = handle.read()
        module_result = self._execute_module(
            module_name='pqc.ansible.qualify_profile',
            module_args=args,
            task_vars=task_vars,
            tmp=tmp,
        )
        result.update(module_result)
        return result
