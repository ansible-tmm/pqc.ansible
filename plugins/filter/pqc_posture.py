# -*- coding: utf-8 -*-

# GNU General Public License v3.0+

"""Filters that classify algorithms and parse certificate listings."""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

from ansible_collections.pqc.ansible.plugins.module_utils.pqc_certs import (
    keytool_certificate_records,
    openssl_certificate_record,
)
from ansible_collections.pqc.ansible.plugins.module_utils.pqc_eval import (
    algorithm_posture,
    strongest_posture,
    text_posture,
)


class FilterModule(object):
    """Ansible filter interface for PQC posture classification."""

    def filters(self):
        return {
            'algorithm_posture': algorithm_posture,
            'text_posture': text_posture,
            'strongest_posture': strongest_posture,
            'openssl_certificate_record': openssl_certificate_record,
            'keytool_certificate_records': keytool_certificate_records,
        }
