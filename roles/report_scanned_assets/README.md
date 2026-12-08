# report_scanned_assets

Write a per-host JSON report of scanned cryptographic assets. The role does not change the host.

`crypto_posture_snapshot` must run first so `pqc_crypto_report` exists. `playbooks/report_scanned_assets.yml` does both and writes `<pqc_report_dir>/remediation/<hostname>.json` on the controller.

`deploy` names existing roles the team can run after review. `manual` lists service certificates, private keys, keystores, IdM and certmonger material, directory certificates, and DNSSEC keys. Private key files are not opened beyond the public half already recorded by the snapshot.
