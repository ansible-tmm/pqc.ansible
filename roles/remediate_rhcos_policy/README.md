# remediate_rhcos_policy

PQC remediation for RHCOS nodes through a MachineConfig applied over the
Kubernetes API. The role never writes to a node directly — no SSH, no
bastion. The Machine Config Operator (MCO) rolls the target machine
config pool one node at a time and reboots each node into the new
configuration. The RHEL roles (`remediate_crypto_policy`,
`remediate_sshd`) refuse RHCOS targets for exactly that reason; this
role is the RHCOS path and pairs with `crypto_posture_snapshot_openshift`,
which scans the nodes in the first place.

## What it applies

One MachineConfig, `99-pqc-crypto-policy` by default, labeled for the
chosen machine config pool:

- **SSH KEX drop-in** — an ignition file at
  `/etc/ssh/sshd_config.d/10-pqc-kex.conf` setting
  `KexAlgorithms mlkem768x25519-sha256`, the same drop-in
  `remediate_sshd` writes on RHEL hosts. On RHCOS releases whose
  crypto-policies do not add OpenSSH ML-KEM, this is what puts a
  post-quantum key exchange on sshd.
- **Crypto-policy unit** — a oneshot systemd unit,
  `pqc-crypto-policy.service`, that runs
  `update-crypto-policies --set DEFAULT:PQ` at each boot. `DEFAULT:PQ`
  appends the PQ subpolicy to the DEFAULT base. An empty
  `remediate_rhcos_crypto_policy` leaves the base policy alone and
  writes the SSH drop-in only.

The role fails when both are switched off: the rendered MachineConfig
would change nothing.

## Flow

1. Read the MachineConfig of that name to learn whether it already
   exists — the rollback path needs that.
2. Render the MachineConfig from `templates/machineconfig-pqc.yml.j2`.
   With `remediate_rhcos_dry_run: true` the rendered object is printed
   and nothing is applied.
3. `remediate_rhcos_state: present` (the default) applies it with
   `kubernetes.core.k8s` and waits for the machine config pool to report
   `Updated` — up to `remediate_rhcos_wait_timeout` seconds, 3600 by
   default. The MCO rolls the pool one node at a time and reboots every
   node.
4. `remediate_rhcos_state: absent` deletes the MachineConfig — only when
   it exists — and waits for the pool to roll back to the configuration
   that preceded it. Deleting the object is the MCO rollback path.
5. Record the `pqc_remediation_rhcos` fact: `state` (`applied`,
   `rolled_back`, or `dry_run`), `machineconfig`, `pool`,
   `crypto_policy`, `sshd_dropin`, and a `note` describing the outcome.

The MachineConfig name is deterministic: a re-run replaces the object
instead of stacking copies.

## Requirements

- `kubernetes.core` >= 2.4.0 on the controller. The role runs on the
  controller and talks only to the API.
- A kubeconfig on the controller, or `pqc_openshift_host` plus
  `pqc_openshift_api_key`.
- An identity allowed to create, patch, and delete MachineConfigs and to
  read MachineConfigPools — cluster-admin, or a custom role with
  equivalent grants on the machineconfiguration.openshift.io group.
- A maintenance window: the pool roll reboots every node in the pool.
- Run the OpenShift discovery again after the roll
  (`playbooks/discover_and_qualify_openshift.yml`) to read the new node
  CBOMs.

## Variables

Every option is documented with its default in
`meta/argument_specs.yml`.

| Variable | Default | Description |
|----------|---------|-------------|
| `remediate_rhcos_machineconfig_name` | `99-pqc-crypto-policy` | Name of the applied MachineConfig |
| `remediate_rhcos_pool` | `worker` | Machine config pool the MachineConfig targets and the role waits on |
| `remediate_rhcos_crypto_policy` | `DEFAULT:PQ` | Policy passed to `update-crypto-policies`. Empty leaves the base policy alone |
| `remediate_rhcos_sshd_dropin` | `true` | Write the SSH KEX drop-in as an ignition file |
| `remediate_rhcos_sshd_kex_path` | `/etc/ssh/sshd_config.d/10-pqc-kex.conf` | Drop-in path written by the MachineConfig |
| `remediate_rhcos_sshd_kex` | `mlkem768x25519-sha256` | Key exchange written into the drop-in. Replaces the KEX list |
| `remediate_rhcos_wait_timeout` | `3600` | Seconds to wait for the pool to report `Updated` |
| `remediate_rhcos_state` | `present` | `present` applies the MachineConfig, `absent` removes it and rolls the pool back |
| `remediate_rhcos_dry_run` | `false` | Render the MachineConfig and stop before applying it |

Connection: `pqc_openshift_kubeconfig`, `pqc_openshift_context`,
`pqc_openshift_host`, `pqc_openshift_api_key`,
`pqc_openshift_validate_certs`, `pqc_openshift_ca_cert`. These are
shared with `crypto_posture_snapshot_openshift`, so one set of extra
vars drives discovery and remediation. Empty values use the
controller's kubeconfig resolution; omitted parameters also fall back
to the collection's `K8S_AUTH_*` environment variables
(`K8S_AUTH_KUBECONFIG`, `K8S_AUTH_CONTEXT`, `K8S_AUTH_HOST`,
`K8S_AUTH_API_KEY`, `K8S_AUTH_VERIFY_SSL`, `K8S_AUTH_SSL_CA_CERT`), and
an explicitly set variable overrides the environment.

## Example

```yaml
- name: PQC-ready RHCOS nodes
  hosts: localhost
  connection: local
  gather_facts: false
  roles:
    - pqc.ansible.remediate_rhcos_policy
```

```bash
ansible-playbook remediate-rhcos.yml \
  -e pqc_openshift_kubeconfig=/path/to/kubeconfig
```
