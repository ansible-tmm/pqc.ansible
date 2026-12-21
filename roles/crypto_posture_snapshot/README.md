# Local negotiation evidence

Set these host or group variables for `playbooks/discover_and_qualify.yml`:

```yaml
pqc_collect_runtime_evidence: true  # default: false
pqc_tls_probe_ports: [443, 8443]    # replace the existing listener list
pqc_runtime_ssh_port: 22           # default: 0 (disabled)
```

TLS evidence reuses the existing default `openssl s_client` connection to
`127.0.0.1` on each listed listening port. The inventory name supplies SNI,
not the destination. The separate forced TLS 1.3 probe tests capability.
Set `pqc_collect_tls_services: false` to disable both TLS probes. Enabling
evidence does not add TLS traffic. A successful negotiation does not verify
the certificate or predict what other clients will choose.

SSH requires a nonzero port and an independently verified entry for
`127.0.0.1` (or `[127.0.0.1]:2222` for port 2222) in the managed host's
`/etc/ssh/ssh_known_hosts`. Without a matching entry the role skips the
connection. The local OpenSSH client ignores client configuration, requires
strict host verification and requests no session. Its `none` authentication
request for `pqc-probe` sends no credentials but may appear in sshd logs.
The role records the KEX only after NEWKEYS, even if authentication fails.

`pqc_crypto_report.runtime_evidence` and the fleet JSON/HTML show
`negotiated` or `unavailable` per attempted service. Missing trust, failed
connections and incomplete handshakes are not evidence of classical KEX.
`sshd_first_kex` is the configured preference. A `LEGACY` base policy,
including `LEGACY:PQ`, also produces `policy_advisory` independently of probes.
CycloneDX properties use `pqc:runtime:<service>:<port>:<field>` (for example
`pqc:runtime:tls:443:key-exchange`) and `rhel:crypto-policy:advisory`.
These fields add no readiness checks or profile assets.
