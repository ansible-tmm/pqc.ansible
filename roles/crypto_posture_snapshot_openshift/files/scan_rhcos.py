#!/usr/bin/env python3
# GNU General Public License v3.0+ (see LICENSES/GPL-3.0-or-later.txt or
# https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

"""Collect raw cryptographic evidence from an RHCOS node.

The controller runs this script inside one privileged pod pinned to the
node. The pod mounts the node root read-only at /host. The script
bind-mounts /proc, /sys, and /dev into /host inside the pod's own mount
namespace so the node's binaries see a normal root, then runs the node's
own rpm, openssl, sshd, ssh-keygen, ss, and crypto-policies tools through
chroot /host.

stdout carries exactly one JSON document of raw evidence; every command
result is {rc, stdout} with stdout and stderr merged, because the
controller-side parsers expect the combined openssl and s_client output.
Diagnostics go to stderr. The script writes nothing under /host: the
read-only mount makes that structurally impossible, the bind mounts live
in the pod's private mount namespace, and every command runs with
captured output and a timeout, mirroring the failed_when: false
discipline of the SSH-based crypto_posture_snapshot role.
"""

import fnmatch
import json
import os
import re
import subprocess
import sys


class Runner:
    """Run node commands through chroot and read node files."""

    def __init__(self, host_root, timeout):
        self.host_root = host_root
        try:
            self.timeout = float(timeout)
        except (TypeError, ValueError):
            self.timeout = 120.0

    def run(self, argv, stdin_data=None, timeout=None):
        """Run one command inside the node root. Returns {rc, stdout}."""
        cmd = ["chroot", self.host_root] + list(argv)
        try:
            proc = subprocess.run(
                cmd,
                input=stdin_data,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout or self.timeout,
                check=False,
            )
            return {
                "rc": proc.returncode,
                "stdout": proc.stdout.decode("utf-8", "replace"),
            }
        except FileNotFoundError:
            return {"rc": 127, "stdout": ""}
        except subprocess.TimeoutExpired:
            return {"rc": 124, "stdout": ""}

    def run_first(self, candidates, argv, stdin_data=None, timeout=None):
        """Run the first candidate binary that exists on the node."""
        for cand in candidates:
            if self.read_file(cand[0], binary=True) is not None:
                return self.run(cand + argv, stdin_data=stdin_data, timeout=timeout)
        return {"rc": 127, "stdout": ""}

    def read_file(self, path, binary=False):
        """Read one file under the node root. Returns text, bytes, or None."""
        full = os.path.join(self.host_root, path.lstrip("/"))
        try:
            with open(full, "rb") as handle:
                data = handle.read()
        except OSError:
            return None
        return data if binary else data.decode("utf-8", "replace")

    def list_files(self, path, patterns, recursive=True):
        """List files under one node directory matching shell patterns.

        Returns in-host absolute paths, matching the ansible.builtin.find
        behaviour the SSH-based role relies on.
        """
        base = os.path.join(self.host_root, path.lstrip("/"))
        found = []
        if recursive:
            for root, _dirs, names in os.walk(base):
                for name in names:
                    if any(fnmatch.fnmatch(name, pat) for pat in patterns):
                        found.append(os.path.join(root, name))
        else:
            if not os.path.isdir(base):
                return found
            for name in sorted(os.listdir(base)):
                full = os.path.join(base, name)
                if (
                    os.path.isfile(full)
                    and any(fnmatch.fnmatch(name, pat) for pat in patterns)
                ):
                    found.append(full)
        return sorted(
            "/" + os.path.relpath(one, self.host_root) for one in found
        )


def mount_host_tree(host_root):
    """Bind /proc, /sys, and /dev into the node root view.

    The mounts happen inside the pod's own mount namespace. The hostPath
    volume propagates nothing back, so the node sees none of this. The
    pod tears the mounts down again in unmount_host_tree.
    """
    mounted = []
    for name in ("proc", "sys", "dev"):
        target = os.path.join(host_root, name)
        if not os.path.isdir(target):
            continue
        try:
            proc = subprocess.run(
                ["mount", "--bind", "/" + name, target],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if proc.returncode == 0:
            mounted.append(target)
    return mounted


def unmount_host_tree(mounted):
    for target in reversed(mounted):
        try:
            subprocess.run(
                ["umount", target],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass


def _enabled(config, name):
    """Collector toggle, tolerant of string booleans from templating."""
    value = config.get("collectors", {}).get(name, True)
    if isinstance(value, str):
        return value.strip().lower() not in ("", "0", "false", "no", "off")
    return bool(value)


def collect_os_release(runner):
    text = runner.read_file("/etc/os-release")
    return {"present": text is not None, "content": text or ""}


def collect_packages(runner):
    return {
        "rpm_version": runner.run_first(
            [["/usr/bin/rpm"], ["/bin/rpm"], ["rpm"]], ["--version"]
        ),
        "rpm_pq_query": runner.run_first(
            [["/usr/bin/rpm"], ["/bin/rpm"], ["rpm"]],
            ["-q", "dnf-plugin-multisig", "python3-dnf-plugin-multisig", "pqrpm"],
        ),
        "rpm_qa": runner.run_first(
            [["/usr/bin/rpm"], ["/bin/rpm"], ["rpm"]],
            ["-qa", "--qf", "%{NAME}\\t%{VERSION}\\t%{RELEASE}\\n"],
        ),
        "pqrpm_rpmkeys": (
            runner.read_file("/usr/lib/pqrpm/bin/rpmkeys", binary=True)
            is not None
        ),
    }


def collect_openssl(runner):
    return {
        "version": runner.run_first(
            [["/usr/bin/openssl"], ["openssl"]], ["version"]
        ),
        "tls_groups": runner.run_first(
            [["/usr/bin/openssl"], ["openssl"]],
            ["list", "-tls-groups", "-tls1_3"],
        ),
        "kem": runner.run_first(
            [["/usr/bin/openssl"], ["openssl"]], ["list", "-kem-algorithms"]
        ),
        "providers": runner.run_first(
            [["/usr/bin/openssl"], ["openssl"]], ["list", "-providers"]
        ),
    }


def collect_crypto_policy(runner, config):
    backends = []
    for backend in config.get("crypto_policy_backends", []):
        content = runner.read_file(backend["path"])
        backends.append(
            {
                "name": backend["name"],
                "path": backend["path"],
                "present": content is not None,
                "content": content or "",
            }
        )
    server = runner.read_file("/etc/crypto-policies/back-ends/opensshserver.config")
    return {
        "show": runner.run_first(
            [["/usr/bin/update-crypto-policies"], ["update-crypto-policies"]],
            ["--show"],
        ),
        "fips": runner.run_first(
            [["/usr/bin/fips-mode-setup"], ["fips-mode-setup"]],
            ["--check"],
        ),
        "local_overrides": runner.list_files(
            "/etc/crypto-policies/local.d", ["*"], recursive=False
        ),
        "backends": backends,
        "openssh_server": {
            "present": server is not None,
            "content": server or "",
        },
    }


def collect_sshd(runner):
    config_text = runner.read_file("/etc/ssh/sshd_config")
    return {
        "effective": runner.run_first(
            [["/usr/sbin/sshd"], ["sshd"]], ["-T"]
        ),
        "config": {
            "present": config_text is not None,
            "content": config_text or "",
        },
    }


def collect_ssh_host_keys(runner):
    rows = []
    for path in runner.list_files("/etc/ssh", ["ssh_host_*_key.pub"], recursive=False):
        result = runner.run(["ssh-keygen", "-l", "-f", path])
        rows.append({"path": path, "rc": result["rc"], "stdout": result["stdout"]})
    return rows


def collect_system_certificates(runner, config):
    rows = []
    for base in config.get("certificate_scan_paths", []):
        for path in runner.list_files(base, config.get("certificate_scan_extensions", [])):
            result = runner.run(
                [
                    "openssl",
                    "x509",
                    "-in",
                    path,
                    "-noout",
                    "-subject",
                    "-issuer",
                    "-dates",
                    "-text",
                ]
            )
            rows.append({"path": path, "rc": result["rc"], "stdout": result["stdout"]})
    return rows


def collect_private_keys(runner, config):
    """Inspect standalone private keys as metadata only.

    RHCOS carries no httpd, nginx, postfix, dovecot, or haproxy service
    configuration, so the service-configuration identity extraction of the
    SSH-based role has nothing to read. This collects the unreferenced key
    scan only: openssl pkey -text_pub never prints private key material and
    pass:invalid makes encrypted keys fail cleanly instead of hanging.
    """
    rows = []
    seen = set()
    for base in config.get("private_key_paths", []):
        for path in runner.list_files(base, config.get("private_key_patterns", [])):
            if path in seen:
                continue
            seen.add(path)
            result = runner.run(
                [
                    "openssl",
                    "pkey",
                    "-in",
                    path,
                    "-noout",
                    "-text_pub",
                    "-passin",
                    "pass:invalid",
                ]
            )
            rows.append({"path": path, "rc": result["rc"], "stdout": result["stdout"]})
    return rows


def _listening_ports(text):
    """Port numbers with a listener, mirroring the SSH role's ss parsing."""
    ports = set()
    for line in (text or "").splitlines():
        match = re.search(r":(\d+)\s", line)
        if match:
            ports.add(int(match.group(1)))
    return ports


def collect_tls(runner, config, node_name):
    ss_result = runner.run_first(
        [["/usr/sbin/ss"], ["/usr/bin/ss"], ["ss"]], ["-tlnp"]
    )
    listening = _listening_ports(ss_result["stdout"])
    try:
        probe_timeout = float(config.get("tls_probe_timeout", 5))
    except (TypeError, ValueError):
        probe_timeout = 5.0
    active = [
        int(port) for port in config.get("tls_probe_ports", []) if int(port) in listening
    ]
    probes = []
    tls13_probes = []
    for port in active:
        for target, argv in (
            (probes, ["openssl", "s_client", "-connect",
                      "127.0.0.1:%d" % port, "-servername", node_name]),
            (tls13_probes, ["openssl", "s_client", "-connect",
                            "127.0.0.1:%d" % port, "-servername", node_name,
                            "-tls1_3"]),
        ):
            result = runner.run(
                argv,
                stdin_data=b"\n",
                timeout=probe_timeout,
            )
            target.append(
                {"port": port, "rc": result["rc"], "stdout": result["stdout"]}
            )
    return {"ss": ss_result, "probes": probes, "tls13_probes": tls13_probes}


def collect(config, runner):
    evidence = {}
    if _enabled(config, "os_release"):
        evidence["os_release"] = collect_os_release(runner)
    if _enabled(config, "packages"):
        evidence["packages"] = collect_packages(runner)
    if _enabled(config, "openssl"):
        evidence["openssl"] = collect_openssl(runner)
    if _enabled(config, "crypto_policy"):
        evidence["crypto_policy"] = collect_crypto_policy(runner, config)
    if _enabled(config, "sshd"):
        evidence["sshd"] = collect_sshd(runner)
    if _enabled(config, "ssh_host_keys"):
        evidence["ssh_host_keys"] = collect_ssh_host_keys(runner)
    if _enabled(config, "system_certs"):
        evidence["system_certificates"] = collect_system_certificates(runner, config)
    if _enabled(config, "service_identities"):
        evidence["private_keys"] = collect_private_keys(runner, config)
    if _enabled(config, "tls_services"):
        evidence["tls"] = collect_tls(
            runner, config, config.get("node_name", "localhost")
        )
    return evidence


def resolve_node_name(argv, config):
    """Return the name of the node being scanned.

    The scanner ConfigMap is installed once per run and shared by every
    node pod, so its config carries no node name: the scanned node arrives
    as argv[2] and wins. A config with node_name still works standalone.
    """
    if len(argv) > 2:
        return str(argv[2])
    return config.get("node_name", "localhost")


def main():
    config_path = sys.argv[1] if len(sys.argv) > 1 else "/opt/pqc/config.json"
    with open(config_path, encoding="utf-8") as handle:
        config = json.load(handle)
    config["node_name"] = resolve_node_name(sys.argv, config)

    host_root = config.get("host_root", "/host")
    runner = Runner(host_root, config.get("command_timeout", 120))

    mounted = []
    if host_root and config.get("bind_mounts", True):
        try:
            if os.geteuid() == 0:
                mounted = mount_host_tree(host_root)
        except OSError:
            mounted = []
    try:
        evidence = collect(config, runner)
    finally:
        unmount_host_tree(mounted)

    json.dump(evidence, sys.stdout)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
