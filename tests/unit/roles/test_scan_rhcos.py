# GNU General Public License v3.0+

"""Tests for the OpenShift role's RHCOS debug-pod scanner and its report contract."""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import importlib.util
import json
import os

import yaml

_REPO_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), '..', '..', '..')
)
_ROLE_DIR = os.path.join(_REPO_ROOT, 'roles', 'crypto_posture_snapshot_openshift')

# Throwaway PEM fixture. Its body must never appear in collected evidence;
# the scanner passes key files to openssl and records metadata only.
_KEY_PEM = """-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIIaFakZLZcXlGEMzO1mJHcqeq5uDcXN0cm9rZSB0aHJvdQ==
-----END PRIVATE KEY-----"""


def _load_script():
    path = os.path.join(_ROLE_DIR, 'files', 'scan_rhcos.py')
    spec = importlib.util.spec_from_file_location('scan_rhcos', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeRunner(_load_script().Runner):
    """Real file access, canned command results."""

    def __init__(self, host_root, timeout, canned):
        super().__init__(host_root, timeout)
        self.canned = canned
        self.commands = []

    def run(self, argv, stdin_data=None, timeout=None):
        self.commands.append(list(argv))
        joined = ' '.join(argv)
        for needle, result in self.canned:
            if needle in joined:
                return dict(result)
        return {'rc': 127, 'stdout': ''}


def _canned_outputs():
    return [
        ('version', {'rc': 0, 'stdout': 'OpenSSL 3.0.7 1 Nov 2022\n'}),
        ('tls-groups', {'rc': 0, 'stdout': 'X25519MLKEM768\n'}),
        ('kem-algorithms', {'rc': 0, 'stdout': 'ML-KEM-768 @ security\n'}),
        ('providers', {'rc': 0, 'stdout': 'Providers: default\n'}),
        ('x509', {
            'rc': 0,
            'stdout': (
                'subject=CN = server.test\n'
                'issuer=CN = test-ca\n'
                'notAfter=Jan  1 00:00:00 2030 GMT\n'
                'Signature Algorithm: sha256WithRSAEncryption\n'
                'Public Key Algorithm: rsaEncryption\n'
                'Public-Key: (2048 bit)\n'
            ),
        }),
        ('ssh-keygen', {'rc': 0, 'stdout': '256 SHA256:abcdef test (ED25519)\n'}),
        ('sshd', {'rc': 0, 'stdout': 'kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n'}),
        ('s_client', {
            'rc': 0,
            'stdout': (
                'Protocol  : TLSv1.3\n'
                'Cipher    : TLS_AES_256_GCM_SHA384\n'
                'Server Temp Key: X25519, 253 bits\n'
            ),
        }),
        ('ss ', {'rc': 0, 'stdout': 'LISTEN 0 128 0.0.0.0:443 0.0.0.0:*\n'}),
        ('--show', {'rc': 0, 'stdout': 'DEFAULT\n'}),
        ('fips-mode-setup', {'rc': 0, 'stdout': 'FIPS mode is disabled\n'}),
        ('-qa', {
            'rc': 0,
            'stdout': (
                'openssl\t3.0.7\t6.el9\n'
                'openssl-libs\t3.0.7\t6.el9\n'
                'kernel\t5.14.0\t100.el9\n'
            ),
        }),
        ('rpm ', {'rc': 0, 'stdout': 'rpm 4.14.3\n'}),
        ('pkey', {'rc': 0, 'stdout': 'Public-Key: (256 bit)\nASN1 OID: ED25519\n'}),
    ]


def _config(tmp_path, collectors=None):
    all_on = {
        'os_release': True,
        'packages': True,
        'openssl': True,
        'crypto_policy': True,
        'sshd': True,
        'ssh_host_keys': True,
        'system_certs': True,
        'service_identities': True,
        'tls_services': True,
    }
    return {
        'node_name': 'master-0',
        'host_root': str(tmp_path),
        'bind_mounts': False,
        'command_timeout': 30,
        'collectors': all_on if collectors is None else collectors,
        'crypto_policy_backends': [
            {'name': 'openssl', 'path': '/etc/crypto-policies/back-ends/openssl.config'}
        ],
        'certificate_scan_paths': ['/etc/pki/tls/certs'],
        'certificate_scan_extensions': ['*.crt'],
        'private_key_paths': ['/etc/pki/tls/private'],
        'private_key_patterns': ['*.key'],
        'tls_probe_ports': [443, 8443],
        'tls_probe_timeout': 5,
    }


def _build_host_tree(tmp_path):
    files = {
        'etc/os-release': 'ID="rhcos"\nNAME="Red Hat Enterprise Linux CoreOS"\nVERSION_ID="9.6"\n',
        'etc/ssh/sshd_config': '#KexAlgorithms curve25519-sha256\nKexAlgorithms mlkem768x25519-sha256\n',
        'etc/ssh/ssh_host_ed25519_key.pub': 'ssh-ed25519 AAAA test\n',
        'etc/pki/tls/certs/server.crt': 'not a real certificate\n',
        'etc/pki/tls/private/server.key': _KEY_PEM,
        # The node binaries run_first looks for before executing.
        'usr/bin/rpm': 'binary',
        'usr/bin/openssl': 'binary',
        'usr/bin/ssh-keygen': 'binary',
        'usr/sbin/sshd': 'binary',
        'usr/sbin/ss': 'binary',
        'usr/bin/update-crypto-policies': 'binary',
        'usr/bin/fips-mode-setup': 'binary',
    }
    for rel, content in files.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)


def test_collected_evidence_shape(tmp_path):
    scan = _load_script()
    _build_host_tree(tmp_path)
    runner = FakeRunner(str(tmp_path), 30, _canned_outputs())

    evidence = scan.collect(_config(tmp_path), runner)

    assert set(evidence) == {
        'os_release', 'packages', 'openssl', 'crypto_policy',
        'sshd', 'ssh_host_keys', 'system_certificates', 'private_keys', 'tls',
    }
    assert evidence['os_release']['present'] is True
    assert 'ID="rhcos"' in evidence['os_release']['content']
    assert evidence['packages']['pqrpm_rpmkeys'] is False
    assert 'kernel\t5.14.0\t100.el9' in evidence['packages']['rpm_qa']['stdout']
    assert evidence['openssl']['version']['rc'] == 0
    assert evidence['crypto_policy']['show']['stdout'].strip() == 'DEFAULT'
    assert evidence['crypto_policy']['backends'][0]['present'] is False
    assert evidence['sshd']['effective']['rc'] == 0
    assert evidence['ssh_host_keys'][0]['path'] == '/etc/ssh/ssh_host_ed25519_key.pub'
    assert evidence['system_certificates'][0]['path'] == '/etc/pki/tls/certs/server.crt'
    assert evidence['private_keys'][0]['path'] == '/etc/pki/tls/private/server.key'
    # Port 8443 has no listener in the canned ss output, so only 443 is probed.
    assert [row['port'] for row in evidence['tls']['probes']] == [443]
    assert [row['port'] for row in evidence['tls']['tls13_probes']] == [443]


def test_private_keys_never_reach_the_evidence(tmp_path):
    scan = _load_script()
    _build_host_tree(tmp_path)
    runner = FakeRunner(str(tmp_path), 30, _canned_outputs())

    evidence = scan.collect(_config(tmp_path), runner)
    dumped = json.dumps(evidence)

    assert 'PRIVATE KEY' not in dumped
    assert _KEY_PEM.splitlines()[1] not in dumped

    pkey_commands = [cmd for cmd in runner.commands if 'pkey' in cmd]
    assert pkey_commands
    for command in pkey_commands:
        assert '-text_pub' in command
        assert '-text' not in command
        assert '-passin' in command


def test_disabled_collectors_produce_no_evidence(tmp_path):
    scan = _load_script()
    _build_host_tree(tmp_path)
    runner = FakeRunner(str(tmp_path), 30, _canned_outputs())

    off = {name: False for name in (
        'os_release', 'packages', 'openssl', 'crypto_policy', 'sshd',
        'ssh_host_keys', 'system_certs', 'service_identities', 'tls_services',
    )}
    evidence = scan.collect(_config(tmp_path, collectors=off), runner)

    assert evidence == {}


def test_list_files_matches_find_semantics(tmp_path):
    scan = _load_script()
    _build_host_tree(tmp_path)
    runner = scan.Runner(str(tmp_path), 30)

    keys = runner.list_files('/etc/pki/tls/private', ['*.key', '*.pem'])
    assert keys == ['/etc/pki/tls/private/server.key']

    pubs = runner.list_files('/etc/ssh', ['ssh_host_*_key.pub'], recursive=False)
    assert pubs == ['/etc/ssh/ssh_host_ed25519_key.pub']

    assert runner.list_files('/nonexistent', ['*']) == []
    assert runner.read_file('/etc/os-release').startswith('ID=')
    assert runner.read_file('/etc/missing') is None


def _report_keys(path):
    with open(path, encoding='utf-8') as handle:
        document = yaml.safe_load(handle)
    for task in document:
        set_fact = (task.get('ansible.builtin.set_fact')
                    or task.get('set_fact') or {})
        if 'pqc_crypto_report' in set_fact:
            return set(set_fact['pqc_crypto_report'])
    raise AssertionError('no pqc_crypto_report set_fact in %s' % path)


def test_scanner_node_name_precedence():
    """The shared ConfigMap carries no node name; argv[2] wins."""
    scanner = _load_script()
    config = {'node_name': 'from-config'}
    assert scanner.resolve_node_name(
        ['scan_rhcos.py', 'config.json', 'node-1'], config
    ) == 'node-1'
    assert scanner.resolve_node_name(['scan_rhcos.py', 'config.json'], config) == 'from-config'
    assert scanner.resolve_node_name(['scan_rhcos.py'], {}) == 'localhost'


def test_report_schema_matches_the_ssh_role():
    ssh_keys = _report_keys(
        os.path.join(_REPO_ROOT, 'roles', 'crypto_posture_snapshot', 'tasks', 'report.yml')
    )
    rhcos_keys = _report_keys(os.path.join(_ROLE_DIR, 'tasks', 'rhcos', 'report.yml'))
    assert rhcos_keys == ssh_keys


def test_role_wires_every_collector_toggle():
    rhcos_dir = os.path.join(_ROLE_DIR, 'tasks', 'rhcos')
    texts = []
    for name in sorted(os.listdir(rhcos_dir)):
        path = os.path.join(rhcos_dir, name)
        if os.path.isfile(path) and name.endswith('.yml'):
            with open(path, encoding='utf-8') as handle:
                texts.append(handle.read())
    main_text = '\n'.join(texts)
    for toggle in (
        'pqc_collect_os_release', 'pqc_collect_packages', 'pqc_collect_openssl',
        'pqc_collect_crypto_policy', 'pqc_collect_sshd', 'pqc_collect_ssh_host_keys',
        'pqc_collect_system_certs', 'pqc_collect_service_identities',
        'pqc_collect_tls_services',
    ):
        assert toggle in main_text, toggle


def _module_keys(node):
    """Every module key in a tasks file, blocks and rescues included."""
    meta = (
        'name', 'when', 'vars', 'register', 'loop', 'loop_control',
        'failed_when', 'changed_when', 'tags', 'environment', 'become',
        'delegate_to', 'block', 'rescue', 'always',
    )
    keys = []
    for task in node:
        if not isinstance(task, dict):
            continue
        for key in ('block', 'rescue', 'always'):
            if key in task:
                keys.extend(_module_keys(task[key]))
        keys.extend(key for key in task if key not in meta)
    return keys


def test_role_bootstraps_prerequisites():
    with open(os.path.join(_ROLE_DIR, 'tasks', 'rhcos', 'prereqs.yml'), encoding='utf-8') as handle:
        prereqs = yaml.safe_load(handle)
    modules = _module_keys(prereqs)
    # The grant is declarative RBAC; the built-in SCC is never read or patched.
    assert 'kubernetes.core.k8s' in modules, modules
    assert 'kubernetes.core.k8s_json_patch' not in modules
    assert 'kubernetes.core.k8s_info' not in modules

    by_kind = {}
    for task in prereqs:
        if isinstance(task, dict) and 'kubernetes.core.k8s' in task:
            definition = task['kubernetes.core.k8s']['definition']
            by_kind.setdefault(definition['kind'], []).append(definition)
    assert sorted(by_kind) == ['ClusterRole', 'Namespace', 'RoleBinding', 'ServiceAccount']

    rule = by_kind['ClusterRole'][0]['rules'][0]
    assert rule['apiGroups'] == ['security.openshift.io']
    assert rule['resources'] == ['securitycontextconstraints']
    assert rule['resourceNames'] == ['privileged']
    assert rule['verbs'] == ['use']

    binding = by_kind['RoleBinding'][0]
    assert binding['roleRef'] == {
        'apiGroup': 'rbac.authorization.k8s.io',
        'kind': 'ClusterRole',
        'name': '{{ pqc_openshift_scan_scc_role }}',
    }
    assert binding['subjects'] == [{
        'kind': 'ServiceAccount',
        'name': '{{ pqc_openshift_scan_service_account }}',
        'namespace': '{{ pqc_openshift_scan_namespace }}',
    }]

    with open(os.path.join(_ROLE_DIR, 'tasks', 'rhcos', 'prereqs.yml'), encoding='utf-8') as handle:
        text = handle.read()
    assert 'SecurityContextConstraints' not in text
    for flag in (
        'pqc_openshift_scan_manage_namespace', 'pqc_openshift_scan_manage_service_account',
        'pqc_openshift_scan_grant_scc', 'pqc_openshift_scan_scc_role',
    ):
        assert flag in text, flag

    with open(os.path.join(_ROLE_DIR, 'tasks', 'rhcos', 'main.yml'), encoding='utf-8') as handle:
        assert 'prereqs.yml' in handle.read()

    with open(os.path.join(_ROLE_DIR, 'defaults', 'main.yml'), encoding='utf-8') as handle:
        defaults = yaml.safe_load(handle)
    for flag in (
        'pqc_openshift_scan_manage_namespace', 'pqc_openshift_scan_manage_service_account',
        'pqc_openshift_scan_grant_scc',
    ):
        assert defaults[flag] is True, flag
    assert defaults['pqc_openshift_scan_scc_role'] == 'pqc-scan-privileged-scc'

    with open(os.path.join(_ROLE_DIR, 'meta', 'argument_specs.yml'), encoding='utf-8') as handle:
        spec = yaml.safe_load(handle)
    options = spec['argument_specs']['main']['options']
    for flag in (
        'pqc_openshift_scan_manage_namespace', 'pqc_openshift_scan_manage_service_account',
        'pqc_openshift_scan_grant_scc',
    ):
        assert options[flag]['default'] is True, flag
    assert options['pqc_openshift_scan_scc_role']['default'] == 'pqc-scan-privileged-scc'


def _tasks(node):
    """Yield every task dict in a tasks file, blocks and rescues included."""
    for task in node:
        if not isinstance(task, dict):
            continue
        for key in ('block', 'rescue', 'always'):
            if key in task:
                yield from _tasks(task[key])
        yield task


def test_scanner_configmap_is_shared_per_run():
    """The scanner ConfigMap is installed once per run, not once per node."""
    with open(os.path.join(_ROLE_DIR, 'tasks', 'rhcos', 'scan_node.yml'), encoding='utf-8') as handle:
        scan_node_text = handle.read()
    tasks = list(_tasks(yaml.safe_load(scan_node_text)))

    # The per-node file only creates and removes the node-pinned pod; the
    # node name rides on the scanner exec command string. kubernetes.core's
    # k8s_exec takes command as one string (type str) and shlex-splits it;
    # a list is coerced to a useless string repr.
    assert 'kubernetes.core.k8s_exec' in _module_keys(tasks)
    exec_task = next(t for t in tasks if 'kubernetes.core.k8s_exec' in t)
    command = exec_task['kubernetes.core.k8s_exec']['command']
    assert command == (
        'python3 /opt/pqc/scan_rhcos.py'
        ' /opt/pqc/config.json {{ pqc_rhcos_node.name }}'
    )
    assert not [
        t for t in tasks
        if isinstance(t.get('kubernetes.core.k8s'), dict)
        and isinstance(t['kubernetes.core.k8s'].get('definition'), dict)
        and t['kubernetes.core.k8s']['definition'].get('kind') == 'ConfigMap'
    ]
    assert '_pqc_scan_configmap' not in scan_node_text

    # rhcos/main.yml installs the shared map before the loop and removes it
    # once in the block's always, and its config names no node.
    with open(os.path.join(_ROLE_DIR, 'tasks', 'rhcos', 'main.yml'), encoding='utf-8') as handle:
        main_text = handle.read()
    main_tasks = list(_tasks(yaml.safe_load(main_text)))
    k8s_tasks = [
        t['kubernetes.core.k8s'] for t in main_tasks
        if isinstance(t.get('kubernetes.core.k8s'), dict)
        and isinstance(t['kubernetes.core.k8s'].get('definition'), dict)
        and t['kubernetes.core.k8s']['definition'].get('kind') == 'ConfigMap'
    ]
    assert len(k8s_tasks) == 2
    assert k8s_tasks[0]['definition']['metadata']['name'] == '{{ _pqc_scan_configmap }}'
    assert k8s_tasks[1]['definition']['metadata']['name'] == '{{ _pqc_scan_configmap }}'
    assert k8s_tasks[1].get('state') == 'absent'
    assert 'node_name:' not in main_text

    block_task = next(t for t in yaml.safe_load(main_text) if isinstance(t, dict) and 'block' in t)
    assert any(
        'include_tasks' in ' '.join(t.keys()) for t in _tasks(block_task['block'])
    )
    assert any(
        t.get('kubernetes.core.k8s', {}).get('state') == 'absent'
        for t in block_task['always']
    )


def _render_scan_pod(pull_secrets):
    """Render the scan pod template with plain Jinja2 and parse the YAML.

    The template uses no Ansible-only lookups, so a bare Jinja2
    environment with a stub to_json filter renders it faithfully.
    """
    import jinja2

    environment = jinja2.Environment()
    environment.filters['to_json'] = json.dumps
    with open(
        os.path.join(_ROLE_DIR, 'templates', 'rhcos-scan-pod.yml.j2'),
        encoding='utf-8',
    ) as handle:
        template = environment.from_string(handle.read())
    rendered = template.render(
        _pqc_scan_pod='pqc-scan-node-1',
        _pqc_scan_configmap='pqc-scan-cm',
        pqc_openshift_scan_namespace='crypto-posture-scan',
        pqc_openshift_scan_active_deadline=900,
        pqc_openshift_scan_service_account='pqc-scan',
        pqc_openshift_scan_tolerations=[
            {
                'key': 'node-role.kubernetes.io/master',
                'operator': 'Exists',
                'effect': 'NoSchedule',
            },
        ],
        pqc_openshift_scan_image='registry.redhat.io/rhel9/support-tools:latest',
        pqc_openshift_scan_image_pull_secrets=pull_secrets,
        pqc_rhcos_node={'name': 'node-1'},
    )
    return yaml.safe_load(rendered)


def test_scan_pod_omits_image_pull_secrets_by_default():
    """An empty pull-secret list keeps the field off the pod entirely."""
    pod = _render_scan_pod([])
    assert 'imagePullSecrets' not in pod['spec']


def test_scan_pod_sets_image_pull_secrets_when_configured():
    pod = _render_scan_pod(['mirror-secret'])
    assert pod['spec']['imagePullSecrets'] == [{'name': 'mirror-secret'}]
    two = _render_scan_pod(['mirror-secret', 'registry-quay'])
    assert two['spec']['imagePullSecrets'] == [
        {'name': 'mirror-secret'},
        {'name': 'registry-quay'},
    ]


def test_playbook_omits_the_node_scan_via_pqc_openshift_snapshot_rhcos():
    with open(
        os.path.join(_REPO_ROOT, 'playbooks', 'discover_and_qualify_openshift.yml'),
        encoding='utf-8',
    ) as handle:
        playbook = handle.read()
    assert 'pqc_openshift_snapshot_rhcos' in playbook
    assert 'pqc_ocp_node_transport' not in playbook

    # The removed transport flag must not survive anywhere else either.
    for base in ('playbooks', 'roles'):
        for root, _dirs, names in os.walk(os.path.join(_REPO_ROOT, base)):
            for name in names:
                if not name.endswith(('.yml', '.yaml', '.md')):
                    continue
                with open(os.path.join(root, name), encoding='utf-8') as handle:
                    assert 'pqc_ocp_node_transport' not in handle.read(), (
                        os.path.join(root, name)
                    )


def test_role_gates_the_rhcos_surface_on_the_flag():
    with open(os.path.join(_ROLE_DIR, 'tasks', 'main.yml'), encoding='utf-8') as handle:
        main_text = handle.read()
    assert 'rhcos/main.yml' in main_text
    assert 'pqc_openshift_snapshot_rhcos' in main_text

    with open(os.path.join(_ROLE_DIR, 'tasks', 'rhcos', 'main.yml'), encoding='utf-8') as handle:
        rhcos_main = handle.read()
    assert 'pqc_openshift_nodes' in rhcos_main
    assert 'scan_node.yml' in rhcos_main

    with open(os.path.join(_ROLE_DIR, 'tasks', 'rhcos', 'scan_node.yml'), encoding='utf-8') as handle:
        scan_node = handle.read()
    assert 'pqc_profile_sources' in scan_node

    with open(
        os.path.join(_REPO_ROOT, 'playbooks', 'discover_and_qualify_openshift.yml'),
        encoding='utf-8',
    ) as handle:
        playbook = handle.read()
    assert 'pqc_profile_sources' in playbook
    assert 'add_host' not in playbook


def test_roles_carry_central_connection_defaults():
    for role in ('crypto_posture_snapshot_openshift', 'remediate_rhcos_policy'):
        path = os.path.join(_REPO_ROOT, 'roles', role, 'tasks', 'main.yml')
        with open(path, encoding='utf-8') as handle:
            tasks = yaml.safe_load(handle)
        defaults = tasks[0]['module_defaults']['group/kubernetes.core.k8s']
        for param in ('kubeconfig', 'context', 'host', 'api_key', 'validate_certs', 'ca_cert'):
            assert param in defaults, (role, param)
        # Unset pqc_openshift_validate_certs must render omit, so the
        # module verifies by default and honors K8S_AUTH_VERIFY_SSL.
        assert 'omit' in defaults['validate_certs'], role

    for role in ('crypto_posture_snapshot_openshift', 'remediate_rhcos_policy'):
        with open(os.path.join(_REPO_ROOT, 'roles', role, 'defaults', 'main.yml'), encoding='utf-8') as handle:
            role_defaults = yaml.safe_load(handle)
        # validate_certs is override-only: no role default, so the module
        # default or K8S_AUTH_VERIFY_SSL applies when unset.
        assert 'pqc_openshift_validate_certs' not in role_defaults, role
        assert role_defaults['pqc_openshift_ca_cert'] == '', role

    for role in ('crypto_posture_snapshot_openshift', 'remediate_rhcos_policy'):
        with open(os.path.join(_REPO_ROOT, 'roles', role, 'meta', 'argument_specs.yml'), encoding='utf-8') as handle:
            spec = yaml.safe_load(handle)
        options = spec['argument_specs']['main']['options']
        assert 'default' not in options['pqc_openshift_validate_certs'], role
        assert options['pqc_openshift_ca_cert']['default'] == '', role

    for role in ('crypto_posture_snapshot_openshift', 'remediate_rhcos_policy'):
        for root, _dirs, names in os.walk(os.path.join(_REPO_ROOT, 'roles', role, 'tasks')):
            for name in names:
                if not name.endswith('.yml'):
                    continue
                with open(os.path.join(root, name), encoding='utf-8') as handle:
                    text = handle.read()
                # The role's top-level main.yml states the shared defaults
                # once; no task file carries per-task boilerplate.
                top_level_main = os.path.join(root, name) == os.path.join(
                    _REPO_ROOT, 'roles', role, 'tasks', 'main.yml')
                limit = 1 if top_level_main else 0
                assert text.count('kubeconfig: "{{ omit if') == limit, os.path.join(root, name)
