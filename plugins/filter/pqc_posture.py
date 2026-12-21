# -*- coding: utf-8 -*-

# GNU General Public License v3.0+

"""Filters that classify algorithms and parse certificate listings."""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

from ansible_collections.pqc.ansible.plugins.module_utils.pqc_asset_report import (
    asset_remediation_report,
)
from ansible_collections.pqc.ansible.plugins.module_utils.pqc_certs import (
    dirsrv_nss_databases,
    dnssec_public_key,
    expand_identity_directories,
    getcert_requests,
    keytool_certificate_records,
    merge_key_material,
    nss_nicknames,
    openssl_certificate_record,
    openssl_public_key_record,
    tls_identity_pairs,
)
from ansible_collections.pqc.ansible.plugins.module_utils.pqc_drift import (
    compare_posture,
)
from ansible_collections.pqc.ansible.plugins.module_utils.pqc_eval import (
    algorithm_posture,
    strongest_posture,
    text_posture,
)
from ansible_collections.pqc.ansible.plugins.module_utils.pqc_runtime import (
    policy_advisory,
    runtime_evidence,
    tls_handshake,
)


class FilterModule(object):
    """Ansible filter interface for PQC posture classification."""

    def filters(self):
        return {
            'algorithm_posture': algorithm_posture,
            'runtime_evidence': runtime_evidence,
            'tls_handshake': tls_handshake,
            'policy_advisory': policy_advisory,
            'text_posture': text_posture,
            'strongest_posture': strongest_posture,
            'openssl_certificate_record': openssl_certificate_record,
            'openssl_public_key_record': openssl_public_key_record,
            'keytool_certificate_records': keytool_certificate_records,
            'nss_nicknames': nss_nicknames,
            'tls_identity_pairs': tls_identity_pairs,
            'expand_identity_directories': expand_identity_directories,
            'merge_key_material': merge_key_material,
            'getcert_requests': getcert_requests,
            'dirsrv_nss_databases': dirsrv_nss_databases,
            'dnssec_public_key': dnssec_public_key,
            'asset_remediation_report': asset_remediation_report,
            'compare_posture': compare_posture,
        }
