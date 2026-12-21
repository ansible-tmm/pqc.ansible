# Continuous assurance from saved scans

Choose an approved historical scan and a later scan from `discover_and_qualify`.
Keep each in a fresh directory with its `profile-report.json` and `*.cbom.json`
files. Reusing a directory can leave stale hosts in the comparison. Run from
the collection root with the collection available to Ansible:

```sh
ansible-playbook -i localhost, playbooks/compare_posture.yml \
  -e pqc_baseline_dir=/reports/approved/2026-09-01 \
  -e pqc_current_dir=/reports/runs/2026-10-01 \
  -e pqc_drift_gate=report
```

This reads local files and writes `drift.json` in the current directory.
Pairing uses inventory names and CBOM filenames, ignoring embedded paths.
Compare the same inventory, scan scope and profiles. Pin `pqc_as_of` for both
scans to isolate configuration changes from milestone changes.

| `pqc_drift_gate` | Job fails on |
| --- | --- |
| `drift` (default) | Original `drift` checks, including **any** policy or first KEX change, even an upgrade |
| `regressions` | One or more entries in `regressions` |
| `report` | Input or execution errors only |

Both new modes require distinct directories and at least one matched CBOM.
Review `unmatched_hosts` and `unmatched_cboms` for gaps before promoting a
baseline. Partial matches do not block the gate. A clean comparison does not
mean that an existing denial was resolved.

Each regression has a `kind`, a host or CBOM, evidence and an `action`:

- `verdict`: the same host/profile moved from allow or deprecated to deny.
- `policy`: a named policy lost its `:PQ` module.
- `first_kex`: the first SSH exchange changed from hybrid or PQ-only to classical.
- `runtime_kex`: when fleet reports include `host.runtime_evidence`, the same
  host, service and port negotiated hybrid or PQ-only before and classical
  now. Other ports can still use hybrid exchange. Compare like clients:
  a different selection does not prove that the server lost support.
  Missing, ambiguous or unclassified follow-up evidence for a previously
  PQ endpoint on a matched host goes into `runtime_gaps`, not this finding.
  Older reports without baseline observations cannot establish a transition.
- `classical_algorithm`: a new classical public-key algorithm name appeared
  (case-insensitive, once per CBOM).
- `pqc_loss`: the last recognized hybrid or PQ-only algorithm for key
  exchange (KEM or key agreement), signature or public-key encryption
  disappeared from a matched CBOM. This catches a lost hybrid offer even if
  the classical fallback was already present. Check scan completeness first:
  CBOM presence alone does not prove negotiation or service use.

## Scheduled AAP workflow

1. Schedule a scan with `pqc_report_dir` set to a unique persistent directory.
   Mount the approved baseline read-only and the new scan read-write in the
   comparison execution environment. Use shared storage across execution nodes
   or restore both snapshots before comparing. Job-local `/tmp` disappears.
2. Run `compare_posture.yml` on localhost with the two absolute paths and
   `pqc_drift_gate: report` for a notification workflow. Global, non-aggregated
   `set_stats` publishes `pqc_assurance` before the gate. It contains `gate`,
   `report` (a path, not file contents), `compared_cboms`, `unmatched_hosts`,
    `unmatched_cboms`, `runtime_gaps` (counts), `drift_count`, `regression_count` and sorted
   `regression_kinds`. Retain `drift.json` with the scan.
3. A downstream success node can consume the artifact as an extra variable.
   To block rollout directly, select `regressions` instead and route failure
   to review. Check job errors as well as findings. Only promote a reviewed
   snapshot; keep the previous baseline for repeat comparisons.

## Optional EDA notification

`set_stats` does not send an event. This example downstream task forwards
only counts and kinds to a configured webhook (`pqc_eda_url`):

```yaml
- name: Notify the assurance rulebook
  ansible.builtin.uri:
    url: "{{ pqc_eda_url }}"
    method: POST
    body_format: json
    body: >-
      {{ {'type': 'pqc.assurance',
          'regression_count': pqc_assurance.regression_count | int,
          'regression_kinds': pqc_assurance.regression_kinds} | to_json }}
    status_code: [200, 202, 204]
  when: pqc_assurance.regression_count | int > 0
```

The [example rulebook](notify-regression.yml) uses `ansible.eda.webhook`
on loopback port 5000 and logs a notification for positive counts. For a
local demonstration with `ansible-rulebook` and `ansible.eda` installed:

```sh
ansible-rulebook -r examples/crypto-agility/notify-regression.yml -i examples/crypto-agility/inventory.yml
# In a second terminal on the same machine:
curl -H 'Content-Type: application/json' http://127.0.0.1:5000/ \
  -d '{"type":"pqc.assurance","regression_count":1,"regression_kinds":["pqc_loss"]}'
```

For separate AAP jobs use a reachable authenticated event endpoint; loopback
is local to the listener. The example does not launch remediation.

## Post-LEAPP checkpoint

Save the pre-upgrade scan before LEAPP. After reboot and service recovery,
rescan the same inventory names into a new directory. Compare against the
pre-upgrade snapshot with `regressions` before releasing the next wave.
Inspect policy modules, effective SSH order, missing PQ evidence and unmatched
hosts. Re-scan after any correction against the **same** pre-upgrade baseline.
