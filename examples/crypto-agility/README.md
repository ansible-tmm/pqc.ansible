# Crypto-agility demo

Lab wrappers around the collection playbooks. This directory is not installed with the collection. The Automation Controller job templates for the wave hosts are in the repository [README](../../README.md#automation-controller).

Copy the inventory and edit the hostnames:

```bash
cp examples/crypto-agility/inventory.yml.example \
  examples/crypto-agility/inventory.yml
```

`group_vars/all.yml` sets the demo defaults: profiles `pci-dss-12.3.3` and `nist-ir-8547`, the report directory `/tmp/pqc-reports`, the asset report, and a dry-run of `nist-ir-8547`. It does not contain a Vault token.

`report.example.com` is in the inventory, so discovery scans it until you set `pqc_report_host` to that hostname.

## 1. Discovery and inventory

```bash
ansible-playbook examples/crypto-agility/01-discovery-inventory.yml \
  -i examples/crypto-agility/inventory.yml
```

This imports `playbooks/discover_and_qualify.yml`. PCI DSS 12.3.3 checks that the CBOM exists, TLS cipher suites are recorded, and the CBOM is under 365 days old. NIST IR 8547 judges the algorithms. The same scan writes:

| File | Path |
|------|------|
| CBOM | `/tmp/pqc-reports/<hostname>.cbom.json` |
| Fleet report | `/tmp/pqc-reports/profile-report.json` |
| Asset report | `/tmp/pqc-reports/remediation/<hostname>.json` |

`deploy` in the asset report names roles to review. `manual` lists certificates, keys, keystores, IdM, certmonger, directory certificates, and DNSSEC keys.

## 2. Crypto policy as code

`profiles/nist-ir-8547.yml` is the rulebook. The example imports `playbooks/remediate_framework.yml`. The inventory default is a dry-run:

```bash
ansible-playbook examples/crypto-agility/02-policy-as-code.yml \
  -i examples/crypto-agility/inventory.yml
```

Apply the `PQ` subpolicy, then scan again:

```bash
ansible-playbook examples/crypto-agility/02-policy-as-code.yml \
  -i examples/crypto-agility/inventory.yml \
  -e pqc_safe_dry_run=false
ansible-playbook examples/crypto-agility/01-discovery-inventory.yml \
  -i examples/crypto-agility/inventory.yml
```

On RHEL 9.7+ or 10.1 the change is the `:PQ` subpolicy and an `sshd` restart. nginx groups and the SSH drop-in are written only when `update-crypto-policies` is absent. Classical certificates stay in the CBOM, so the verdict can remain `deny` or `deprecated` after `:PQ` is applied. `cnsa-2.0` and `pci-dss-12.3.3` do not change the host.

## 3. Cert and key lifecycle

The asset report `manual` list is the rotation backlog. This example imports `playbooks/issue_certificate.yml` and issues one classical certificate:

```bash
ansible-playbook examples/crypto-agility/03-cert-key-lifecycle.yml \
  -i examples/crypto-agility/inventory.yml \
  -e vault_addr=https://vault.example.com:8200 \
  -e vault_token=<token> \
  -e vault_cert_common_name=host.example.com
```

Run discovery again after issuance. The new certificate is in the CBOM. The PQC certificate result does not clear. Vault remains a classical CA.

## 4. Continuous compliance and drift

Milestone check, on one saved CBOM. These two runs do not fail the job. The second date is the NIST IR 8547 disallow milestone:

```bash
ansible-playbook playbooks/qualify_profile.yml \
  -e pqc_profile=nist-ir-8547 \
  -e pqc_cbom_file=/tmp/pqc-reports/<host>.cbom.json
ansible-playbook playbooks/qualify_profile.yml \
  -e pqc_profile=nist-ir-8547 \
  -e pqc_cbom_file=/tmp/pqc-reports/<host>.cbom.json \
  -e pqc_as_of=2036-01-01
```

Configuration drift. Copy the report directory before the second scan, then compare the two directories:

```bash
cp -a /tmp/pqc-reports /tmp/pqc-reports-baseline
ansible-playbook examples/crypto-agility/01-discovery-inventory.yml \
  -i examples/crypto-agility/inventory.yml
ansible-playbook examples/crypto-agility/04-compliance-drift.yml \
  -e pqc_baseline_dir=/tmp/pqc-reports-baseline \
  -e pqc_current_dir=/tmp/pqc-reports
```

`playbooks/compare_posture.yml` reads `profile-report.json` and `*.cbom.json` inside each directory. It ignores the absolute `cbom_file` path stored in the report, because a copied baseline still contains the original path. It writes `/tmp/pqc-reports/drift.json` and fails when posture drifted:

- a verdict moves from `allow` to `deny`, or from `deprecated` to `deny`
- the crypto-policy name changes
- the first SSH key exchange name changes
- the current CBOM has a classical public-key algorithm that the baseline CBOM did not

A host or CBOM that exists in only one directory is recorded in `drift.json` and does not fail the job. `not_applicable` is ignored.

For scheduled or post-LEAPP comparisons see [Continuous assurance](continuous-assurance.md).
