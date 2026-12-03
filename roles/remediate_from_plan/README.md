# remediate_from_plan

Apply CBOM-driven PQC remediation from a remediation plan produced by
`pqc.ansible.ingest_cbom`.

## What it does

For every failed condition in the plan:

- **`automation: ansible`** (available: true) — runs the mapped
  `pqc.ansible` remediation role (`remediate_sshd`, `remediate_nginx_tls`,
  `remediate_crypto_policy`, or a role named with a full FQCN from a
  `remediation_map` override) on the hosts listed in the entry.
- **`automation: manual`** (available: false) — report-only. Vendor action
  or a PQC CA is needed (`upgrade_openssl`, `reissue_certificate_pqc`,
  `install_pqrpm`, `generate_pqc_ssh_hostkeys`, `configure_tls13`); these are
  surfaced at the end of the run, never executed.

Dry-run is controlled by the mapped roles' own variables
(`remediate_sshd_dry_run`, `remediate_nginx_dry_run`,
`remediate_crypto_dry_run`) — set them on the play or with `-e`.

## Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `remediate_from_plan_plan` | `[]` | Plan entries from `ingest_cbom` (`role`, `available`, `automation`, `disruption`, `hosts`, `rule_ids`) |

## Example

See `playbooks/remediate_from_cbom.yml`.
Role description and usage details
