# GNU General Public License v3.0+

"""The fleet profile report template must render every source shape.

The cluster surface registers crypto-policy-shaped back-ends nowhere;
its backends slot carries OpenShift API TLS profiles with component,
profile_type, min_tls_version, and ciphers keys. The RHCOS node and SSH
sources carry crypto-policy backends with name, posture, and path keys.
Rendering the template with strict undefined catches any access to a
key a shape does not carry.
"""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import json
import os

import jinja2

_REPO_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), '..', '..', '..')
)
_TEMPLATE_DIR = os.path.join(_REPO_ROOT, 'playbooks', 'templates')

_STRICT = jinja2.Environment(undefined=jinja2.StrictUndefined)


def _fleet_report():
    """A report shaped like profile_report_data.json.j2 output."""
    return {
        'generated_at': '2026-12-22T00:00:00Z',
        'as_of': '',
        'report_dir': '/tmp/pqc-reports',
        'profiles': ['default'],
        'counts': {
            'hosts': 2, 'allow': 1, 'deprecated': 0,
            'deny': 0, 'not_applicable': 1,
        },
        'verdicts': [],
        'hosts': [
            {
                # Cluster source: API TLS profile shape, empty first_kex.
                'host': {
                    'name': 'api.cluster.example.com',
                    'stem': 'api-cluster-example-com',
                    'groups': ['pqc-openshift-cluster'],
                    'summary': {
                        'compliance_score': 100, 'pass': 0, 'fail': 0, 'total': 0,
                    },
                    'policy': 'openshift-4.19.0',
                    'fips_enabled': False,
                    'first_kex': {},
                    'backends': [
                        {
                            'component': 'apiserver',
                            'profile_type': 'Intermediate',
                            'min_tls_version': 'VersionTLS12',
                            'ciphers': ['TLS_AES_128_GCM_SHA256'],
                        },
                        {
                            'component': 'ingress/default',
                            'profile_type': 'Modern',
                            'min_tls_version': 'VersionTLS13',
                            'ciphers': [],
                        },
                    ],
                    'cbom_file': '/tmp/pqc-reports/api-cluster-example-com.cbom.json',
                },
                'decisions': [
                    {
                        'profile': 'default', 'verdict': 'not_applicable',
                        'as_of': '', 'allow_now': True, 'current_milestone': '',
                        'milestones': [], 'controls': [], 'expiring': [],
                        'allow_at': {}, 'reason': 'No controls apply to the cluster surface yet.',
                    },
                ],
            },
            {
                # SSH source: crypto-policy backend shape, real first_kex.
                'host': {
                    'name': 'rhel-host-1',
                    'stem': 'rhel-host-1',
                    'groups': ['pqc_rhel9'],
                    'summary': {
                        'compliance_score': 80, 'pass': 4, 'fail': 1, 'total': 5,
                    },
                    'policy': 'DEFAULT',
                    'fips_enabled': True,
                    'first_kex': {
                        'name': 'mlkem768x25519-sha256', 'posture': 'pqc_only',
                    },
                    'backends': [
                        {
                            'name': 'openssl',
                            'posture': 'pqc_only',
                            'path': '/usr/lib64/libcrypto.so.3',
                        },
                    ],
                    'cbom_file': '/tmp/pqc-reports/rhel-host-1.cbom.json',
                },
                'decisions': [
                    {
                        'profile': 'default', 'verdict': 'allow',
                        'as_of': '', 'allow_now': True,
                        'current_milestone': 'alpha',
                        'milestones': [{'id': 'alpha', 'date': '2030-01-01'}],
                        'controls': [
                            {
                                'id': 'tls-kex', 'status': 'pass',
                                'matched': 1, 'gap_count': 0, 'reason': '',
                            },
                        ],
                        'expiring': [], 'allow_at': {'alpha': True}, 'reason': '',
                    },
                ],
            },
        ],
    }


def _render(name, report):
    with open(os.path.join(_TEMPLATE_DIR, name), encoding='utf-8') as handle:
        template = _STRICT.from_string(handle.read())
    return template.render(pqc_profile_report=report)


def test_profile_report_html_renders_both_backend_shapes():
    report = _fleet_report()
    html = _render('profile_report.html.j2', report)

    # Both surfaces render in full.
    assert 'api.cluster.example.com' in html
    assert 'rhel-host-1' in html
    # The cluster TLS profile table renders component data.
    assert 'apiserver' in html
    assert 'ingress/default' in html
    assert 'TLS profile type' in html
    assert 'VersionTLS12' in html
    # The crypto-policy backend table still renders.
    assert 'openssl' in html
    assert '/usr/lib64/libcrypto.so.3' in html
    # The node's first KEX surfaces through its default-guarded access.
    assert 'mlkem768x25519-sha256' in html


def test_profile_report_json_renders_both_backend_shapes():
    report = _fleet_report()

    # profile_report.json.j2 dumps the fact through ansible's filter;
    # stand in an equivalent so strict rendering covers the shape too.
    _STRICT.filters['to_nice_json'] = lambda value: json.dumps(
        value, indent=4, sort_keys=True
    )
    rendered = json.loads(_render('profile_report.json.j2', report))

    assert rendered['counts']['hosts'] == 2
    assert rendered['hosts'][0]['host']['backends'][0]['component'] == 'apiserver'
    assert rendered['hosts'][1]['host']['backends'][0]['name'] == 'openssl'
