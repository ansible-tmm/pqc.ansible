# pqc.ansible

> **Demo / unsupported.** This repository is a demonstration and proof-of-concept for Post-Quantum Cryptography (PQC) readiness with Ansible. It is **not** an officially supported Red Hat product, is not covered by Red Hat Support, and has no SLA or guaranteed maintenance. Use at your own risk; do not treat it as production-ready guidance without your own validation.

Post-Quantum Cryptography (PQC) readiness assessment and remediation for RHEL 8/9, delivered as an Ansible collection.

Evaluates cryptographic posture with native OS tools, produces standards-aligned output (CFF v1.0.0 + CycloneDX v1.6 CBOM), and provides automated remediation through HashiCorp Vault as a Certificate Authority.

| Property | Value |
|----------|-------|
| **Namespace** | `pqc` |
| **Collection** | `ansible` |
| **Version** | 1.0.0 |
| **Platforms** | RHEL 8, RHEL 9, RHEL 10 |
| **License** | GPL-3.0-or-later |
| **Requires Ansible** | >= 2.16.0 |

## Installation

This collection is not on Automation Hub. Clone `main`:

```bash
git clone -b main https://github.com/ansible-tmm/pqc.ansible.git
cd pqc.ansible
```

`ee/requirements.yml` installs this collection from `https://github.com/ansible-tmm/pqc.ansible.git` at `version: main`, plus certified `ansible.posix`. Build the execution environment from that checkout:

```bash
ansible-builder build -f ee/execution-environment.yml -t pqc-ansible-ee:latest -v3
```

Push the image to a registry the controller already pulls, then add it as an execution environment. A project sync does not install the collection into the default execution environment.

A local tarball install does not pull any other collection:

```bash
ansible-galaxy collection build .
ansible-galaxy collection install pqc-ansible-1.0.0.tar.gz
```

## Dependencies

`galaxy.yml` declares none. Installing this collection does not install another collection. `playbooks/discover_and_qualify.yml` and `playbooks/remediate_framework.yml` use `ansible.builtin` and this collection. `pqc_collect_nginx_certs` defaults to `false` so discovery does not call `community.crypto`.

`ee/requirements.yml` is the execution environment for that path:

| Collection | Minimum version | Support | Used for |
|------------|-----------------|---------|----------|
| `pqc.ansible` | this repository | Unsupported demonstration | Discovery, CBOM, verdict, crypto-policy change |
| `ansible.posix` | >= 1.5.0 | Certified | `ansible.posix.firewalld` on the report host. Omit it when `pqc_report_host` is unset |

`ee/requirements-optional.yml` is a catalog. Copy one row into `ee/requirements.yml` for the feature you are turning on. Copying the whole file installs all of them. There is no certified replacement for the `community.*` rows.

| Collection | Minimum version | Support | Used for |
|------------|-----------------|---------|----------|
| `ansible.windows` | >= 2.0.0 | Certified | `crypto_posture_snapshot_windows` only. Also install `pywinrm`. The discovery playbook does not call this role |
| `community.crypto` | >= 2.0.0 | Community | nginx certificate inspection when `pqc_collect_nginx_certs` is `true`, and certificate issuance |
| `community.hashi_vault` | >= 6.0.0 | Community | Vault issue and PKI roles. Also install `hvac` (`requirements.txt`) |
| `community.general` | >= 5.0.0 | Community | `vault_deploy` only |

## What It Does

### Discovery (read-only)

The `crypto_posture_snapshot` role scans targets without making changes:

| Category | What it inspects |
|----------|-----------------|
| OS release | `/etc/os-release` for RHEL 10.1+ (native) or RHEL 10.0 and RHEL 9.7+ (transitional) |
| OpenSSL runtime | Version, TLS 1.3 groups, `openssl list -kem-algorithms`, `openssl list -providers` |
| System certificates | Public key algorithm, size, and expiry under `/etc/pki/tls/certs`, `/etc/pki/ca-trust/source/anchors`, and `/etc/ssl/certs` |
| NSS trust store | `certutil -L -d sql:/etc/pki/nssdb` (override with `pqc_nss_db`) |
| Java trust store | `keytool -list` on the first store that exists: `/etc/pki/java/cacerts`, then `/etc/ssl/certs/java/cacerts`. The default store password is `changeit` and the task output is not logged |
| nginx certificates | Off unless `pqc_collect_nginx_certs` is `true`. That setting needs `community.crypto` |
| Web TLS protocols | nginx `ssl_protocols` and Apache `SSLProtocol` must be TLS 1.3 only |
| TLS services | Listeners on 443, 8443, 636, 993, and 995. Records the negotiated group, cipher, and a forced TLS 1.3 handshake |
| SSH host keys | Key algorithms on disk and effective `HostKeyAlgorithms` |
| sshd configuration | Effective KEX, ciphers, and MACs. Records whether `mlkem768x25519-sha256` is first, and the posture of the first KEX |
| RHEL crypto-policy | Active policy name, FIPS mode, and the OpenSSL, OpenSSH, GnuTLS, NSS, and Java files in `/etc/crypto-policies/back-ends/`. A missing `openssh.config` falls back to `opensshserver.config` |
| Packages | OpenSSL versions, `dnf-plugin-multisig`, `pqrpm`, and RPMv6 signature support |

Each algorithm is labeled `hybrid` (for example `X25519MLKEM768`), `pqc_only` (for example `ML-KEM-768`), or `classical`. A back-end posture of `hybrid` or `pqc_only` passes even when `VERSION_ID` has no minor. `NO-PQ` fails on every release. A non-Red Hat operating system is `not_checked` for the RHEL 9.7 and 10.1 classes; its SSH and TLS evidence are still scored. Set `pqc_collect_nss_certs` or `pqc_collect_java_certs` to `false` to skip a trust store.

The `crypto_posture_snapshot_windows` role scans Windows hosts over WinRM,
without making changes:

| Category | What it inspects |
|----------|-----------------|
| Schannel TLS groups | `Get-TlsEccCurve` for ML-KEM hybrid groups (e.g. `x25519_mlkem768`) |
| OpenSSH for Windows | Install state, service status, version vs. the first PQC-KEX-capable build |
| Certificate store | Public key algorithms in `Cert:\LocalMachine\My` |

It produces a `pqc_crypto_report` fact with Windows-specific keys
(`windows_tls_groups`, `windows_openssh`, `windows_certificates`) designed
to plug into the same `normalize_pqc`/`generate_cbom` modules used for
Linux hosts, with no changes required to the Linux-oriented evaluators.
That normalization and a matching `remediate_schannel_tls` role are not
included yet.

### Output Formats

- **Common Findings Format (CFF) v1.0.0** — structured JSON from `normalize_pqc`
- **CycloneDX v1.6 CBOM** — cryptographic asset inventory from `generate_cbom`
- **Profile decision JSON** — `qualify_profile` result for one host and one framework profile

### CBOM Ingestion

`pqc.ansible.ingest_cbom` reads a CycloneDX CBOM (specVersion 1.6 or 1.7, from any scanner) — or the collection's own CFF findings — and judges it against the PQC readiness profile with an OPA Rego policy (`policies/cbom_pqc.rego`), with a built-in Python equivalent as fallback. Every evaluated condition gets a pass/fail finding and a remediation mapping:

| Finding automation | Meaning |
|--------------------|---------|
| `ansible` | The mapped `pqc.ansible` role can correct it (`remediate_sshd`, `remediate_nginx_tls`, `remediate_crypto_policy`) |
| `manual` | Needs vendor action or a PQC CA (`upgrade_openssl`, `reissue_certificate_pqc`, `install_pqrpm`, `generate_pqc_ssh_hostkeys`, `configure_tls13`) — report-only |

The condition-to-role mapping is overridable with the `remediation_map` option, so any condition class can point at your own role. `pqc.ansible.remediate_from_plan` applies the automatable portion of the plan and reports the manual portion.

Host-probe conditions (os-release, `sshd -T`, `update-crypto-policies`, TLS handshake probes) are not evaluated from a CBOM — a CBOM cannot express them; they stay in the discovery path.

### Framework profiles

A file in `profiles/` is a rulebook. `playbooks/discover_and_qualify.yml` compares a host's cryptographic inventory with those rules. The scan does not change the host.

1. `crypto_posture_snapshot` reads each host except localhost. When `pqc_report_host` is set, that host is skipped too.
2. `normalize_pqc` scores the scan and `generate_cbom` writes one CycloneDX 1.6 CBOM per scanned host on the controller. A certificate passes only when both its public key and its signature are `hybrid` or `pqc_only`.
3. On localhost, `qualify_profile` reads each profile on the controller and compares it with every CBOM. Inventory groups decide whether a scoped profile applies. Pass `pqc_profiles` to judge a subset.
4. The play writes the fleet report. When `pqc_report_host` is an inventory hostname, the last play copies the whole directory onto that host and nginx serves it. A job that fails during qualification does not reach this copy.

#### Where a run leaves the files

During the job the controller writes `pqc_report_dir` (default `/tmp/pqc-reports`). On Automation Controller that directory is on the execution node and is removed when the job ends. The copy that remains is on the report host, at `/var/www/pqc-reports`, served on port 8080. Directory listing is on. `profile-report.html` is the index. `/health` returns ok.

The filename stem is `inventory_hostname` with every character outside `A-Za-z0-9._-` replaced by `_`. Dots stay, so `rhel01.neuromancer.io` stays `rhel01.neuromancer.io`. The report host is not scanned, so it has no CBOM of its own. `pqc_report_host` must match the inventory hostname exactly, and that host must stay in the job.

| File | Path under the report directory | Published URL |
|------|----------------------------------|---------------|
| One CBOM per scanned host | `<hostname>.cbom.json` | `http://<pqc_report_host>:8080/<hostname>.cbom.json` |
| Fleet HTML | `profile-report.html` | `http://<pqc_report_host>:8080/` |
| Fleet JSON | `profile-report.json` | `http://<pqc_report_host>:8080/profile-report.json` |
| One decision per host and profile | `profiles/<profile>/<hostname>.json` | `http://<pqc_report_host>:8080/profiles/<profile>/<hostname>.json` |

```bash
ansible-playbook playbooks/discover_and_qualify.yml -i inventory.yml
ansible-playbook playbooks/discover_and_qualify.yml -i inventory.yml \
  -e pqc_report_host=rhel02.neuromancer.io
```

With that extra var the CBOMs are at `http://rhel02.neuromancer.io:8080/rhel01.neuromancer.io.cbom.json` and the same pattern for each other scanned host. Open `http://rhel02.neuromancer.io:8080/` for the directory listing and the HTML report.

#### How a profile judges a CBOM

Each profile has a scope, milestones, and controls. Scope uses inventory groups. A host outside the scope gets `not_applicable`. A control uses `every` (all matching components), `any` (one is enough), or `document` (the CBOM itself). Omit `pqc_as_of` to judge each host on the timestamp in its CBOM. Pass `-e pqc_as_of=2036-01-01` to see a later milestone.

| Profile | Applies when the host is in | What it checks |
|---------|------------------------------|----------------|
| `nist-ir-8547` | every host | Every public-key algorithm is ML-KEM, ML-DSA, or SLH-DSA, including hybrids such as `X25519MLKEM768`. `sntrup` does not pass. A miss is `acceptable` until 2031 and disallowed from 2036 |
| `nist-ir-8547-high-impact` | `high-impact` or `hva` | The same public-key rule, plus TLS 1.3 |
| `bsi-tr-02102-1` | every host | Key agreement is hybrid. A pure post-quantum key agreement fails. Signatures pass for a hybrid or pure post-quantum name. Classical signatures are disallowed from 2036 |
| `eu-pqc-high-risk` | `finance` or `critical-infrastructure` | Key agreement and signatures pass for a hybrid or pure post-quantum name. A classical-only name is the gap. Firmware-update evidence is also required |
| `cnsa-2.0` | every host | ML-KEM-1024 for key establishment, ML-DSA-87 or LMS or XMSS signatures, AES-256, SHA-384 or SHA-512, plus firmware-signing and FIPS 140 evidence. ML-KEM-768 fails. A miss, including missing evidence, follows the milestone: acceptable now, and disallowed when that milestone says so |
| `pci-dss-12.3.3` | `cardholder` or `pci` | The CBOM exists, TLS cipher suites are recorded, and the CBOM is under 365 days old. Algorithms are out of scope |

The host `verdict` is `allow`, `deprecated`, `deny`, or `not_applicable`. `allow` means nothing is disallowed. A control can still be `acceptable`: that is a gap the current milestone permits, and its HTML badge is blue. Missing evidence stays visible as `not_checked`. It denies the host when the current milestone disallows that gap, and it leaves the verdict at `allow` while the milestone calls the gap acceptable. `deny` is a disallowed control. `deprecated` is the middle state. The report shows the verdict beside the current milestone id.

`playbooks/qualify_profile.yml` compares an existing CBOM with one profile. Use it when the scan already wrote `*.cbom.json` files. Scoped profiles use the host's inventory groups. `qualify_profile.yml` reads those groups from `pqc_profile_groups`.

```bash
ansible-playbook playbooks/qualify_profile.yml \
  -e pqc_profile=nist-ir-8547 \
  -e pqc_cbom_file=/tmp/pqc-reports/host1.cbom.json \
  -e pqc_as_of=2026-12-03
```

A directory of `*.cbom.json` files works with `-e pqc_report_dir=/tmp/pqc-reports`. Omit `pqc_as_of` to use the timestamp inside the CBOM. The decision file is written under `/tmp/pqc-reports/profiles/<profile>/`.

### Remediation

PQC remediation changes three controls. It does not issue post-quantum certificates. HashiCorp Vault remains a classical CA: a Vault reissue still fails the certificate checks until a PQC CA exists.

**Vault certificate rotation is pending** HashiCorp Vault PQC certificate functionality. Until Vault can issue post-quantum certificates, this collection will not rotate certificates to PQC keys; classical Vault issuance stays report-only for the PQC score.

| Role | Action | Vault Required |
|------|--------|---------------|
| `remediate_crypto_policy` | Appends the `PQ` subpolicy when `PQ.pmod` is installed. On RHEL 10.1 and later, removes `NO-PQ` from `DEFAULT`, `LEGACY`, `FUTURE`, or `FIPS` without that module. FIPS hosts are skipped unless `remediate_crypto_allow_fips` is true. Restarts `sshd` only. Other long-running services still need a restart | No |
| `remediate_nginx_tls` | Writes nothing when `update-crypto-policies` is installed. Otherwise writes a curve list only when OpenSSL advertises a hybrid group. `ssl_protocols` is written only when `remediate_nginx_force_tls13` is true | No |
| `remediate_sshd` | Writes `/etc/ssh/sshd_config.d/10-pqc-kex.conf` only when `update-crypto-policies` is absent. On RHEL 9.7 the `PQ` subpolicy does not add OpenSSH ML-KEM. That starts in RHEL 9.8. RHEL 10.1 already includes it | No |

`remediate_certificates` and `vault_issue_cert` issue classical certificates to explicit paths. They are not part of `playbooks/remediate.yml` and do not change the PQC score.

`playbooks/remediate_framework.yml` runs one safe role for a profile. NIST profiles append the `PQ` subpolicy and restart `sshd`. On RHEL 9.7 that subpolicy enables hybrid TLS and does not add OpenSSH ML-KEM; RHEL 9.8 is where the subpolicy adds `mlkem768x25519-sha256`, and RHEL 10.1 already includes it. `remediate_sshd` writes a key-exchange drop-in only when `update-crypto-policies` is absent. nginx is left to the crypto-policy on those hosts. Elsewhere, nginx groups are written only when a hybrid group is advertised, and only the high-impact role also sets TLS 1.3. Classical algorithms stay. `cnsa-2.0` and `pci-dss-12.3.3` do not change the host. A policy change does not reboot the host.

| Profile | Role | What it changes |
|---------|------|-----------------|
| `nist-ir-8547` | `remediate_nist_ir_8547` | `:PQ` subpolicy and an `sshd` restart. Drop-in and nginx groups only when crypto-policies are absent |
| `nist-ir-8547-high-impact` | `remediate_nist_ir_8547_high_impact` | Same, and nginx is held to TLS 1.3 only on hosts without crypto-policies |
| `bsi-tr-02102-1` | `remediate_bsi_tr_02102_1` | sshd drop-in and nginx groups only when crypto-policies are absent |
| `eu-pqc-high-risk` | `remediate_eu_pqc_high_risk` | sshd drop-in and nginx groups only when crypto-policies are absent |
| `cnsa-2.0` | `remediate_cnsa_2_0` | Nothing. The gap stays manual |
| `pci-dss-12.3.3` | `remediate_pci_dss_12_3_3` | Nothing. The discover scan is the inventory |

```bash
ansible-playbook playbooks/remediate_framework.yml -i inventory.yml \
  -e pqc_remediate_profile=nist-ir-8547 \
  -e pqc_safe_dry_run=true
```

These roles do not rewrite the CBOM. Run `discover_and_qualify` again and read the new `*.cbom.json` on the report host. Classical certificates and signatures remain in that CBOM, so the next verdict still reports them. CNSA 2.0 rejects the ML-KEM-768 hybrid that the SSH and nginx changes advertise. PCI DSS 12.3.3 is the discover scan itself: a fresh CBOM is the inventory.

All PQC remediation roles support dry-run mode. SSH and nginx changes are validated before they are kept. A failed `sshd -t` or `nginx -t` removes the drop-in.

`playbooks/report_scanned_assets.yml` scans the host and writes `/tmp/pqc-reports/remediation/<hostname>.json`. It does not change the host. `deploy` names `remediate_crypto_policy`, `remediate_nginx_tls`, and `remediate_sshd` when the scan shows they apply. `manual` lists service certificates, private keys, keystores, IdM, certmonger, directory certificates, and DNSSEC keys for the team to schedule. Private key files are not opened.

```bash
ansible-playbook playbooks/report_scanned_assets.yml -i inventory.yml
```

After review, run the roles named in that report:

```bash
ansible-playbook playbooks/remediate.yml -i inventory.yml
```

## Quick Start

### 1. Discovery scan

```yaml
- name: PQC cryptographic posture discovery
  hosts: all
  become: true
  gather_facts: true
  roles:
    - pqc.ansible.crypto_posture_snapshot
  tasks:
    - ansible.builtin.debug:
        msg:
          backends: "{{ pqc_crypto_policy.backends | default([]) }}"
          first_kex: "{{ pqc_sshd_first_kex | default({}) }}"
          nss: "{{ pqc_nss_certificates | default([]) | length }}"
          java: "{{ pqc_java_certificates | default([]) | length }}"
          service_identities: "{{ pqc_service_identities | default([]) | length }}"
          ipsec: "{{ pqc_ipsec_certificates | default([]) | length }}"
          certmonger: "{{ pqc_certmonger_requests | default([]) | length }}"
          idm: "{{ pqc_idm_certificates | default([]) | length }}"
          keystores: "{{ pqc_application_keystores | default([]) | length }}"
          directory: "{{ pqc_directory_certificates | default([]) | length }}"
          dnssec: "{{ pqc_dnssec_keys | default([]) | length }}"
```

```bash
ansible-playbook my_playbook.yml -i inventory.yml
```

This play only reads the host. `pqc_crypto_report` on each host holds the full scan. Back-end posture is `pqc_crypto_policy.backends`, including Libreswan, Kerberos, BIND, Sequoia, libssh, and the OpenSSL config. The first SSH key exchange is `pqc_sshd_first_kex`. Trust-store certificates are `pqc_nss_certificates` and `pqc_java_certificates`. Service certificate and key paths are `pqc_service_identities`. Private keys that no service names are `pqc_private_keys`. IPsec certificates are `pqc_ipsec_certificates`. certmonger requests are `pqc_certmonger_requests`. IdM and Dogtag certificates are `pqc_idm_certificates`. Application keystores are `pqc_application_keystores`. 389 Directory Server certificates are `pqc_directory_certificates`. BIND DNSSEC public keys are `pqc_dnssec_keys`.

### 2. Write a CBOM from the discovery fact

Run this after `crypto_posture_snapshot` in the same play. Name the file `*.cbom.json` so `qualify_profile` can read a directory of them.

```yaml
- name: Write the CBOM on the controller
  hosts: all
  tasks:
    - pqc.ansible.generate_cbom:
        crypto_report: "{{ pqc_crypto_report }}"
        output_file: "/tmp/pqc-reports/{{ inventory_hostname }}.cbom.json"
      delegate_to: localhost
```

### 3. Normalize to CFF

```yaml
- name: Normalize findings
  hosts: localhost
  tasks:
    - pqc.ansible.normalize_pqc:
        crypto_report: "{{ hostvars[item].pqc_crypto_report }}"
      loop: "{{ groups['all'] | difference(['localhost']) }}"
```

### 4. CBOM ingestion and remediation (no Vault needed)

```yaml
- name: CBOM-driven remediation
  hosts: all
  become: true
  tasks:
    - ansible.builtin.include_role:
        name: pqc.ansible.remediate_from_plan
```

```bash
ansible-playbook pqc.ansible.remediate_from_cbom \
  -e pqc_cbom_file=/tmp/cbom-fleet.json \
  -e remediate_sshd_dry_run=true \
  -e remediate_nginx_dry_run=true
```

Evaluates the CBOM with OPA when the `opa` binary (or an OPA server) is available, falls back to the built-in rules otherwise, and applies the automatable portion of the plan.

### 5. Remediate SSH where crypto-policies are absent (no Vault needed)

`remediate_sshd` writes `/etc/ssh/sshd_config.d/10-pqc-kex.conf` when `update-crypto-policies` is not installed. When that tool is installed, including SUSE and Amazon Linux, the role writes nothing. On RHEL 9.7, `remediate_crypto_policy` enables hybrid TLS and does not add OpenSSH ML-KEM. That SSH key exchange starts with the `PQ` subpolicy in RHEL 9.8. RHEL 10.1 already includes it. Set `remediate_crypto_allow_fips=true` only after a reviewed `FIPS:PQ` change. That opt-in is not a FIPS 140 validation claim.

```yaml
- name: SSH post-quantum hardening
  hosts: all
  become: true
  roles:
    - pqc.ansible.remediate_sshd
```

### 6. PQC remediation

```bash
ansible-playbook pqc.ansible.remediate \
  -e remediate_crypto_dry_run=true \
  -e remediate_nginx_dry_run=true \
  -e remediate_sshd_dry_run=true
```

Drop the dry-run variables to apply the `PQ` subpolicy and restart `sshd`. nginx groups and the SSH drop-in are written only when `update-crypto-policies` is absent.

### 7. Classical certificate from Vault

```bash
ansible-playbook pqc.ansible.issue_certificate \
  -e vault_addr=https://vault:8200 \
  -e vault_token=<token> \
  -e vault_cert_common_name=host.example.com
```

This writes the certificate and key to the `vault_cert_dest_*` paths. It does not mark certificate findings as pass.

### 8. OpenShift cluster and RHCOS nodes (no SSH)

```bash
ansible-playbook pqc.ansible.discover_and_qualify_openshift \
  -e pqc_openshift_kubeconfig=/home/user/cluster-kubeconfig
```

The role reads the API only: TLS secrets, routes, ingress certificates, API server TLS profiles, etcd encryption, and node inventory. It then scans every RHCOS node through a privileged debug pod pinned to that node with the node root mounted read-only — no SSH keys, no bastion, no node inventory. The node loop runs inside the same play, and nodes land in the same fleet report as the cluster CBOM. Set `pqc_openshift_snapshot_rhcos=false` for a cluster-only assessment.

The role bootstraps its own prerequisites on first use: it creates the
`crypto-posture-scan` namespace and the `pqc-scan` ServiceAccount, and
grants the privileged SCC through a dedicated ClusterRole and RoleBinding —
the cluster's SCC objects are never modified. Every step is idempotent.
The ClusterRole is the one cluster-admin-scoped step — run once with a
cluster-admin kubeconfig, then scan with ordinary credentials. Platform
teams that pre-create the objects opt out with
`pqc_openshift_scan_manage_namespace`, `pqc_openshift_scan_manage_service_account`,
and `pqc_openshift_scan_grant_scc`, binding the ServiceAccount manually:

```bash
oc create rolebinding pqc-scan-privileged-scc -n crypto-posture-scan \
  --clusterrole=system:openshift:scc:privileged \
  --serviceaccount=crypto-posture-scan:pqc-scan
```

No pull secret is needed: CRI-O falls back to the node's global pull secret for `registry.redhat.io`. The scan writes nothing to the nodes; RHCOS remediation goes through MachineConfigs with `remediate_rhcos_policy`.

## Included Content

### Modules

| Module | Description |
|--------|-------------|
| `normalize_pqc` | Transforms crypto posture data to CFF v1.0.0 JSON |
| `generate_cbom` | Produces CycloneDX v1.6 CBOM from discovery data |
| `ingest_cbom` | Evaluates a CycloneDX 1.6/1.7 CBOM with an OPA Rego policy (built-in fallback) and maps failed conditions to remediation roles |
| `qualify_profile` | Compares one CBOM with a framework profile and returns `allow`, `deprecated`, `deny`, or `not_applicable` |

### Roles

| Role | Description |
|------|-------------|
| `crypto_posture_snapshot` | Read-only discovery across all crypto categories |
| `crypto_posture_snapshot_windows` | Read-only Windows discovery (Schannel, OpenSSH, certificate store) |
| `crypto_posture_snapshot_openshift` | Read-only OpenShift discovery over the Kubernetes API (TLS secrets, routes, ingress, API TLS profiles, etcd encryption, node inventory) plus per-node RHCOS scans through privileged debug pods. `pqc_openshift_snapshot_rhcos=false` for cluster-only |
| `vault_deploy` | Install and configure HashiCorp Vault |
| `vault_pki_setup` | Root + Intermediate CA hierarchy on Vault |
| `vault_issue_cert` | Issue certificates from Vault PKI |
| `remediate_certificates` | Report classical certificates; replace only an explicit target list |
| `remediate_crypto_policy` | Append the `PQ` subpolicy, or remove `NO-PQ` on RHEL 10.1 and later. Restarts `sshd` only |
| `remediate_rhcos_policy` | PQC crypto-policy and SSH KEX on RHCOS nodes through a MachineConfig. The MCO rolls the pool and reboots each node |
| `remediate_nginx_tls` | nginx hybrid groups only when crypto-policies are absent and OpenSSL advertises one |
| `remediate_sshd` | Prepend a post-quantum key exchange only when `update-crypto-policies` is absent |
| `remediate_from_plan` | Apply the CBOM remediation plan from `ingest_cbom`; automatable entries run, manual entries are reported |
| `remediate_nist_ir_8547` | Additive NIST IR 8547 remediation. Classical algorithms and certificates stay |
| `remediate_nist_ir_8547_high_impact` | Additive high-impact remediation. nginx is held to TLS 1.3 only on hosts without crypto-policies |
| `remediate_bsi_tr_02102_1` | sshd drop-in and nginx groups only when crypto-policies are absent. No post-quantum-only policy |
| `remediate_eu_pqc_high_risk` | sshd drop-in and nginx groups only when crypto-policies are absent. Firmware and signatures stay manual |
| `remediate_cnsa_2_0` | Records the CNSA 2.0 gap. Does not change the host |
| `remediate_pci_dss_12_3_3` | Records that the discover scan is the PCI inventory. Does not change the host |
| `report_scanned_assets` | Write a per-host JSON review of scanned assets. Does not change the host |
| `report_server` | Copy the controller report directory onto a host and serve it with nginx on port 8080 |

### Playbooks

| Playbook | Description |
|----------|-------------|
| `discover_and_qualify` | Read-only scan, one CBOM per host, and an HTML/JSON report against the framework profiles. `pqc_report_host` publishes that report over HTTP |
| `discover_and_qualify_openshift` | Read-only OpenShift cluster scan plus per-node RHCOS scans through debug pods, then the same fleet report. `pqc_openshift_snapshot_rhcos=false` for cluster-only |
| `report_scanned_assets` | Read-only scan and a per-host JSON list of roles to review and assets that stay manual |
| `remediate` | Discovery, then crypto-policy, nginx TLS groups, and SSH KEX. Later plays change the host |
| `remediate_framework` | One safe framework role. `cnsa-2.0` and `pci-dss-12.3.3` do not change the host |
| `qualify_profile` | Score a CBOM or a directory of `*.cbom.json` files against one framework profile |
| `compare_posture` | Compare two report directories and fail when verdict, policy, first SSH key exchange, or a new classical public-key algorithm drifted |
| `remediate_from_cbom` | Evaluate a CBOM, apply the automatable plan, report manual interventions |
| `issue_certificate` | Classical Vault certificate to explicit paths |
| `vault_deploy` | Deploy Vault server |
| `vault_pki_setup` | Configure PKI CA hierarchy |

## Crypto-agility demo

`examples/crypto-agility/` is a lab walkthrough and is not installed with the collection. It is on `main`. Copy `inventory.yml.example` to `inventory.yml` and edit the hosts when you run the playbooks from a checkout. The four entry points are:

1. Discovery and inventory — `examples/crypto-agility/01-discovery-inventory.yml`
2. Crypto policy as code — `examples/crypto-agility/02-policy-as-code.yml`
3. Cert and key lifecycle — `examples/crypto-agility/03-cert-key-lifecycle.yml`
4. Continuous compliance and drift — `examples/crypto-agility/04-compliance-drift.yml`

Commands, the milestone check, and the limits of each step are in [examples/crypto-agility/README.md](examples/crypto-agility/README.md).

### Automation Controller

Run the jobs from the controller that can reach the RHEL inventory. Add a project named `PQC discovery content` with source `https://github.com/ansible-tmm/pqc.ansible`, branch `main`, and update on launch. Point the job templates at the `pqc-ansible-ee` image built above. Use a machine credential that can escalate on the scan targets.

Run discovery first. Limit the job to the hosts you intend to scan. Leave out any host that also runs another demo. Do not apply a crypto-policy change to that host. An apply restarts `sshd`.

| Field | Discovery | Policy dry-run |
|-------|-----------|----------------|
| Playbook | `examples/crypto-agility/01-discovery-inventory.yml` | `examples/crypto-agility/02-policy-as-code.yml` |
| Limit | The scan hosts | The same scan hosts |
| Execution environment | `pqc-ansible-ee` | `pqc-ansible-ee` |

Discovery extra variables:

```yaml
pqc_profiles:
  - pci-dss-12.3.3
  - nist-ir-8547
pqc_report_dir: /tmp/pqc-reports
pqc_write_asset_report: true
pqc_report_host: ""
pqc_collect_nginx_certs: false
```

`nist-ir-8547` applies to the scanned host. `pci-dss-12.3.3` stays `not_applicable` until that host is also in the inventory group `pci` or `cardholder`. Leave `pqc_report_host` empty. Setting it installs nginx on that host and opens port 8080. `/tmp/pqc-reports` is on the execution node and is removed when the job ends.

Policy dry-run extra variables:

```yaml
pqc_remediate_profile: nist-ir-8547
pqc_safe_dry_run: true
```

Read the dry-run before you set `pqc_safe_dry_run: false`. An apply on RHEL 9.7+ or 10.1 sets the `:PQ` subpolicy and restarts `sshd` on the limited hosts only. Run discovery again after the apply.

Skip `03-cert-key-lifecycle.yml` on this execution environment. It needs Vault, and `community.hashi_vault` is not in the image. Skip `04-compliance-drift.yml` across two job templates. Each job deletes `/tmp/pqc-reports` when it ends, so the baseline and the current report are not both there for the comparison.

## Testing

```bash
# Unit tests
pytest tests/unit/ -v

# OPA policy tests
opa test policies/ -v

# Sanity (requires ansible-test)
ansible-test sanity --docker --python 3.11 plugins/

# Lint
ansible-lint --profile production
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Ensure `ansible-lint --profile production` and `pytest tests/unit/ -v` pass
4. Submit a pull request

## License

GPL-3.0-or-later — see [LICENSE](LICENSE).

## Authors

- Nuno Martins ([@nunom11](https://github.com/nunom11))
