# GNU General Public License v3.0+

"""Smoke test for generate_cbom."""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import json
import os

import pytest
from unittest.mock import patch

from ansible.module_utils import basic
from ansible.module_utils.common.text.converters import to_bytes


def set_module_args(args):
    """Prepare module args for AnsibleModule instantiation."""
    args = json.dumps({'ANSIBLE_MODULE_ARGS': args})
    basic._ANSIBLE_ARGS = to_bytes(args)
    if hasattr(basic, '_ANSIBLE_PROFILE'):
        # Ansible 2.19+ rejects the historical 'json' profile name.
        basic._ANSIBLE_PROFILE = 'legacy'


class AnsibleExitJson(Exception):
    pass


def exit_json(*args, **kwargs):
    if 'changed' not in kwargs:
        kwargs['changed'] = False
    raise AnsibleExitJson(kwargs)


def fail_json(*args, **kwargs):
    kwargs['failed'] = True
    raise AnsibleExitJson(kwargs)


@pytest.fixture(autouse=True)
def patch_module():
    with patch.object(basic.AnsibleModule, 'exit_json', exit_json):
        with patch.object(basic.AnsibleModule, 'fail_json', fail_json):
            yield


def _run_module(crypto_report):
    import importlib
    module_path = os.path.join(
        os.path.dirname(__file__), '..', '..', '..', '..',
        'plugins', 'modules', 'generate_cbom.py',
    )
    spec = importlib.util.spec_from_file_location('generate_cbom', module_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    set_module_args({'crypto_report': crypto_report})
    with pytest.raises(AnsibleExitJson) as exc_info:
        mod.main()
    return exc_info.value.args[0]


def test_cbom_document_includes_crypto_properties():
    result = _run_module({
        'host': 'cbom-host',
        'collected_at': '2026-06-01T12:00:00Z',
        'openssl_version': 'OpenSSL 3.5.0 8 Apr 2025',
        'openssl_tls1_3_groups': 'X25519MLKEM768',
        'system_certificates': [{
            'path': '/etc/pki/tls/certs/server.pem',
            'signature_algorithm': 'sha256WithRSAEncryption',
            'public_key_algorithm': 'rsaEncryption',
            'public_key_size': 2048,
            'subject': 'CN=cbom-host',
            'issuer': 'CN=CA',
            'expires': 'Dec 2027',
        }],
    })
    cbom = result['cbom']
    assert cbom['bomFormat'] == 'CycloneDX'
    assert cbom['specVersion'] == '1.6'
    with_crypto = [item for item in cbom['components'] if 'cryptoProperties' in item]
    assert len(with_crypto) > 0
    mlkem = [item for item in with_crypto if item.get('name') == 'X25519MLKEM768']
    assert len(mlkem) == 1
    assert mlkem[0]['properties'][0]['value'] == 'pqc'


OPENSHIFT_CLUSTER_REPORT = {
    'host': 'openshift-api.example.com',
    'collected_at': '2026-12-22T14:07:30Z',
    'platform': 'openshift',
    'openshift_secret_certificates': [{
        'path': 'demo-ns/demo-tls',
        'subject': 'CN=demo.apps.example.com',
        'issuer': 'CN=issuer',
        'expires': 'Dec  1 12:00:00 2027 GMT',
        'signature_algorithm': 'sha256WithRSAEncryption',
        'public_key_algorithm': 'rsaEncryption',
        'public_key_size': 2048,
        'namespace': 'demo-ns',
        'secret': 'demo-tls',
    }],
    'openshift_ingress_api_certs': [],
    'openshift_routes': [],
    'openshift_private_keys': [{
        'path': 'demo-ns/service-account-key',
        'namespace': 'demo-ns',
        'secret': 'service-account-key',
        'field': 'service-account.key',
        'format': 'pkcs8',
        'encrypted': False,
        'algorithm': 'rsa',
        'curve': '',
        'size': 2048,
        'source': 'openshift-secret-key',
    }],
    'openshift_api_tls_profiles': [
        {'component': 'apiserver', 'profile_type': 'default',
         'min_tls_version': 'VersionTLS12', 'ciphers': []},
        {'component': 'ingress/default', 'profile_type': 'Old',
         'min_tls_version': 'VersionTLS10',
         'ciphers': ['TLS_AES_128_GCM_SHA256']},
    ],
    'openshift_api_endpoint_probes': [{
        'endpoint': 'api.example.com:6443',
        'protocol': 'TLSv1.3',
        'cipher': 'TLS_AES_128_GCM_SHA256',
        'key_exchange': 'X25519',
        'key_exchange_risk': 'classical',
        'peer_signature': 'rsa_pss_rsae_sha256',
        'server_signature': 'rsa_pss_rsae_sha256',
    }],
    'openshift_etcd_encryption': {'type': 'aesgcm', 'enabled': True},
}


def _cbom_components(cbom, asset_type):
    """Return the CBOM components carrying one cryptoProperties assetType."""
    return [
        item for item in cbom['components']
        if item.get('cryptoProperties', {}).get('assetType') == asset_type
    ]


def test_openshift_emitters_create_cluster_components():
    """The openshift_* keys must all become CBOM evidence."""
    result = _run_module(OPENSHIFT_CLUSTER_REPORT)
    cbom = result['cbom']

    algorithms = {item['name'] for item in _cbom_components(cbom, 'algorithm')}
    # Endpoint probe: negotiated KEX, cipher, and signature algorithms.
    assert 'X25519' in algorithms
    assert 'TLS_AES_128_GCM_SHA256' in algorithms
    assert 'rsa_pss_rsae_sha256' in algorithms
    # Secret certificate: signature and public-key algorithms.
    assert 'sha256WithRSAEncryption' in algorithms
    assert 'rsaEncryption' in algorithms

    endpoints = [
        item for item in _cbom_components(cbom, 'protocol')
        if item['name'].startswith('Endpoint ')
    ]
    assert [item['name'] for item in endpoints] == ['Endpoint api.example.com:6443']
    probe_props = {p['name']: p['value'] for p in endpoints[0]['properties']}
    assert probe_props['pqc:key-exchange'] == 'X25519'

    profiles = {
        item['name'] for item in _cbom_components(cbom, 'protocol')
        if item['name'].startswith('TLS profile ')
    }
    assert profiles == {'TLS profile apiserver', 'TLS profile ingress/default'}

    certs = {item['name'] for item in _cbom_components(cbom, 'certificate')}
    assert 'demo-tls' in certs

    keys = [
        item for item in _cbom_components(cbom, 'related-crypto-material')
        if item['name'].startswith('Secret key')
    ]
    assert [item['name'] for item in keys] == ['Secret key: rsa']
    material = keys[0]['cryptoProperties']['relatedCryptoMaterialProperties']
    assert material['type'] == 'private-key'
    assert material['size'] == 2048


def test_openshift_absent_keys_are_noops():
    """A RHEL-shaped report still produces no openshift_* components."""
    result = _run_module({'host': 'plain-host', 'collected_at': '2026-12-22T00:00:00Z'})
    cbom = result['cbom']
    names = [item['name'] for item in cbom['components']]
    assert not [name for name in names if name.startswith(('Endpoint ', 'TLS profile ', 'Secret key'))]
