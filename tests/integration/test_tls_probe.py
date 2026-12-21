# GNU General Public License v3.0+

"""Exercise both discovery probes against one TLS 1.2-only loopback service."""

import http.server
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import threading

import pytest


def test_rejected_tls13_probe(tmp_path):
    for tool in ('openssl', 'ss', 'ansible-playbook', 'timeout'):
        if not shutil.which(tool):
            pytest.skip('Requires ' + tool)
    root = Path(__file__).resolve().parents[2]
    collection = tmp_path / 'ansible_collections/pqc/ansible'
    collection.parent.mkdir(parents=True)
    collection.symlink_to(root, target_is_directory=True)
    subprocess.run([
        'openssl', 'req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-days', '1',
        '-subj', '/CN=localhost', '-keyout', 'key.pem', '-out', 'cert.pem',
    ], cwd=tmp_path, check=True, stderr=subprocess.PIPE)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(tmp_path / 'cert.pem', tmp_path / 'key.pem')
    play = tmp_path / 'probe.yml'
    play.write_text("""
- hosts: localhost
  gather_facts: false
  vars:
    pqc_collect_tls_services: true
    pqc_tls_probe_timeout: 5
  tasks:
    - ansible.builtin.include_role:
        name: pqc.ansible.crypto_posture_snapshot
        tasks_from: tls_probe
    - ansible.builtin.assert:
        that:
          - pqc_tls_services | length == 1
          - pqc_tls_services[0].protocol == 'TLSv1.2'
          - pqc_tls13_probes | length == 1
          - not (pqc_tls13_probes[0].handshake_ok | bool)
""")
    with http.server.HTTPServer(('127.0.0.1', 0), http.server.BaseHTTPRequestHandler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = subprocess.run(
                ['ansible-playbook', '-i', 'localhost,', '-c', 'local', str(play),
                 '-e', '{"pqc_tls_probe_ports":[%d]}' % server.server_port],
                env=dict(os.environ, ANSIBLE_COLLECTIONS_PATH=str(tmp_path)),
                capture_output=True, text=True, timeout=60,
            )
            assert result.returncode == 0, result.stdout + result.stderr
        finally:
            server.shutdown()
            thread.join()
