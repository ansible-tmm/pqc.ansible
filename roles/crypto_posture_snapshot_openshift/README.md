# crypto_posture_snapshot_openshift

Read-only PQC cryptographic posture discovery for OpenShift. One role run
produces a cluster CBOM from the API surface and one CBOM per RHCOS node
from privileged debug pods, and registers every surface as a fleet-report
source.

## Surfaces

- **Cluster** (`tasks/cluster/`): kubernetes.io/tls secrets, routes,
  ingress controller and API server certificates, etcd encryption,
  APIServer/IngressController TLS security profiles, live endpoint probes,
  and node inventory. API reads only; certificates are parsed with openssl
  on the controller.
- **RHCOS nodes** (`tasks/rhcos/`): os-release, OpenSSL packages and
  queries, crypto-policies, sshd, SSH host keys, system certificates,
  standalone private keys (metadata only), and node-local TLS listeners —
  collected by a scanner script inside a privileged debug pod that mounts
  the node root read-only at `/host`. Gated by
  `pqc_openshift_snapshot_rhcos` (default true; set false for
  cluster-only).

## Requirements

- `kubernetes.core` >= 2.4.0 on the controller.
- A kubeconfig on the controller, or `pqc_openshift_host` plus
  `pqc_openshift_api_key`.
- Controller `openssl` for certificate parsing.
- Nothing is written to the cluster or the nodes. Remediation is separate:
  `remediate_rhcos_policy` for RHCOS, the `remediate_*` roles for RHEL.

## Self-bootstrap

On first use the role creates the `crypto-posture-scan` namespace and the
`pqc-scan` ServiceAccount and grants the privileged SCC through a
dedicated ClusterRole (`pqc_openshift_scan_scc_role`, the use verb on the
privileged SCC only) and a RoleBinding in the scan namespace. The
cluster's own SCC objects are never modified; the grant re-applies
declaratively on every run, and deleting the two objects revokes it. The
ClusterRole is the one cluster-admin-scoped step. Opt out per flag when a
platform team pre-creates the objects, and bind the ServiceAccount to the
built-in equivalent manually:

```bash
oc create rolebinding pqc-scan-privileged-scc -n crypto-posture-scan \
  --clusterrole=system:openshift:scc:privileged \
  --serviceaccount=crypto-posture-scan:pqc-scan
```

Scan pod images from `registry.redhat.io` need no namespace pull secret:
CRI-O falls back to the node's global pull secret. Override
`pqc_openshift_scan_image` for mirrors that lack the image. When the
image needs a credential the global pull secret does not carry, create a
docker-registry Secret in the scan namespace and list its name in
`pqc_openshift_scan_image_pull_secrets`; the pod then references it as an
`imagePullSecret`.

## Flow

1. `cluster_auth.yml` verifies the API is OpenShift and records identity.
2. The cluster collectors read API objects; parsing is controller-side.
3. `nodes.yml` enumerates nodes from the API — never static inventory.
4. `rhcos/main.yml` bootstraps prerequisites and installs one shared
   scanner ConfigMap (script plus node-independent config), then loops
   `scan_node.yml` over every node: pod, exec (the node name rides as an
   exec argument), parse, report, CBOM, fleet-source registration. The
   ConfigMap is removed once after the loop; each node pod is removed
   right after its exec.
5. `cluster/report.yml` assembles the cluster report last, writes the
   cluster CBOM, and registers the cluster source.

Every CBOM lands in `pqc_report_dir`; every surface registers itself in
`pqc_profile_sources`, which `playbooks/discover_and_qualify_openshift.yml`
feeds to the profile qualification and fleet report.

## Variables

Every option is documented with its default in
`meta/argument_specs.yml`. Connection: `pqc_openshift_kubeconfig`,
`pqc_openshift_context`, `pqc_openshift_host`, `pqc_openshift_api_key`,
`pqc_openshift_validate_certs`, `pqc_openshift_ca_cert` —
these apply to every API call in the role through the `module_defaults`
on the main task block. Omitted parameters fall back to the collection's
`K8S_AUTH_*` environment variables (`K8S_AUTH_KUBECONFIG`,
`K8S_AUTH_CONTEXT`, `K8S_AUTH_HOST`, `K8S_AUTH_API_KEY`,
`K8S_AUTH_VERIFY_SSL`, `K8S_AUTH_SSL_CA_CERT`); an explicitly set
variable overrides the environment.
Scope: `pqc_openshift_namespaces`, `pqc_openshift_probe_endpoints`.
By default the secret and route collectors issue one cluster-scoped API
call per resource type, which needs cluster-scope `list` on Secrets and
Routes (any identity that can list namespaces has it). Set
`pqc_openshift_namespaces` to walk those namespaces instead — for scan
identities whose RBAC is bound per namespace. The scan scope and, when
restricted, the namespace list are recorded in the cluster crypto report
as `openshift_scan_scope` and `openshift_scan_namespaces`.
Node scan: `pqc_openshift_snapshot_rhcos`, `pqc_openshift_scan_*`, and the
`pqc_collect_*` collector toggles.
