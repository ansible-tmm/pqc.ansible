# PQC readiness policy for RHEL systems, evaluated against a CycloneDX CBOM.
#
# Enforces pass/fail on the CBOM-expressible cryptographic conditions:
# algorithms, protocols, certificates, key material, and the OpenSSL and
# pqrpm libraries present on a RHEL system. Host-probe conditions (os-release,
# sshd -T, update-crypto-policies, TLS handshake probes) are NOT evaluated
# here — a CBOM cannot express them; they stay in the discovery path
# (pqc.ansible.crypto_posture_snapshot + normalize_pqc).
#
# Package:  pqc.cbom
# Queries:  data.pqc.cbom.findings    — every evaluated condition with status pass/fail
#           data.pqc.cbom.summary     — total/pass/fail counts
#           data.pqc.cbom.compliant   — true when no finding fails
#
# Input: a CycloneDX CBOM document (specVersion 1.6 or 1.7). Both versions are
# accepted; 1.7 fields (algorithmFamily, relatedCryptoAssets) are preferred
# when present and 1.6 fields (oid, algorithmRef) are used otherwise.
#
# Local run:
#   opa eval --data policies/cbom_pqc.rego --input cbom.json \
#     --format pretty 'data.pqc.cbom.findings'
#
# Each finding carries a remediation block:
#   automation: "ansible" — the mapped pqc.ansible role can correct this
#   automation: "manual"  — needs vendor action or a PQC CA; report-only
#
# Works on OPA >= 0.68 (import rego.v1) and OPA 1.x.

package pqc.cbom

import rego.v1

# ---------------------------------------------------------------- classification

# Post-quantum algorithm markers. Checked BEFORE classical markers, so hybrid
# names such as x25519mlkem768 classify as PQC, not classical.
pqc_markers := {
	"ml-kem", "mlkem", "kyber", "sntrup",
	"ml-dsa", "mldsa", "dilithium",
	"slh-dsa", "sphincs", "falcon",
}

# Classical key-exchange markers (fail for KEM / key-agree assets).
classical_kex_markers := {
	"x25519", "x448", "ecdh", "ecdhe", "diffie-hellman",
	"ffdhe", "secp", "curve25519", "curve448", "dh",
}

# Classical signature / key markers (fail for certificates and key material).
classical_signature_markers := {
	"rsa", "ecdsa", "dsa", "md5", "sha1",
}

# ---------------------------------------------------------------- component text

# Lowercased text blob for one component: name, bom-ref, cryptoProperties
# fields, and component properties. Both 1.6 (oid, algorithmRef) and 1.7
# (algorithmFamily, relatedCryptoAssets) fields are collected.
asset_text(comp) := concat(" ", texts) if {
	cp := object.get(comp, "cryptoProperties", {})
	ap := object.get(cp, "algorithmProperties", {})
	rmp := object.get(cp, "relatedCryptoMaterialProperties", {})
	texts := array.concat(
		[
			lower(object.get(comp, "name", "")),
			lower(object.get(comp, "bom-ref", "")),
			lower(object.get(cp, "type", "")),
			lower(object.get(cp, "assetType", "")),
			lower(object.get(object.get(cp, "protocolProperties", {}), "type", "")),
			lower(object.get(cp, "oid", "")),
			lower(object.get(ap, "parameterSetIdentifier", "")),
			lower(object.get(ap, "algorithmFamily", "")),
			lower(object.get(ap, "oid", "")),
			lower(object.get(rmp, "id", "")),
			lower(object.get(rmp, "algorithmRef", "")),
		],
		array.concat(
			array.concat(
				[lower(x) |
					some item in object.get(rmp, "relatedCryptoAssets", [])
					is_string(item.ref)
					x := item.ref
				],
				[lower(suite.name) |
					some suite in object.get(object.get(cp, "protocolProperties", {}), "cipherSuites", [])
					is_string(suite.name)
				],
			),
			[lower(v) |
				some p in object.get(comp, "properties", [])
				is_string(p.value)
				v := p.value
			],
		),
	)
}

has_any(text, markers) if {
	some marker in markers
	contains(text, marker)
}

# A marker matches a whole token. "dh" does not match inside another word.
has_bounded(text, markers) if {
	some marker in markers
	regex.match(sprintf(`(^|[^A-Za-z0-9])%s([^A-Za-z0-9]|$)`, [marker]), text)
}

# ---------------------------------------------------------------- context

protocol_type(comp) := lower(object.get(object.get(object.get(comp, "cryptoProperties", {}), "protocolProperties", {}), "type", ""))

property_value(comp, property_name) := value if {
	some prop in object.get(comp, "properties", [])
	prop.name == property_name
	is_string(prop.value)
	value := lower(prop.value)
}

service_name(comp) := "ssh" if {
	protocol_type(comp) == "ssh"
} else := "ssh" if {
	property_value(comp, "pqc:service") == "ssh"
} else := "nginx" if {
	protocol_type(comp) == "nginx"
} else := "nginx" if {
	property_value(comp, "pqc:service") == "nginx"
} else := "nginx" if {
	some prop in object.get(comp, "properties", [])
	is_string(prop.value)
	lower(prop.value) == "nginx"
} else := ""

is_tls_protocol(comp) if {
	object.get(object.get(comp, "cryptoProperties", {}), "assetType", "") == "protocol"
	protocol_type(comp) == "tls"
}

# OpenSSL library component with a parseable major.minor.patch version.
openssl_version_parts(comp) := parts if {
	object.get(comp, "type", "") == "library"
	contains(lower(object.get(comp, "name", "")), "openssl")
	parts := regex.find_all_string_submatch_n(`^(\d+)\.(\d+)\.(\d+)`, object.get(comp, "version", ""), 1)
	count(parts) == 1
}

# ---------------------------------------------------------------- remediation helpers

# Where a listener/protocol condition gets corrected.
listener_role(comp) := ssh_kex_role if {
	service_name(comp) == "ssh"
} else := "remediate_nginx_tls" if {
	service_name(comp) == "nginx"
} else := "configure_tls13"

listener_automation(comp) := "ansible" if {
	service_name(comp) == "ssh"
} else := "ansible" if {
	service_name(comp) == "nginx"
} else := "manual"

listener_disruption(comp) := "low" if {
	service_name(comp) == "ssh"
} else := "medium"

# Operating systems that take OpenSSH key exchange from crypto-policies.
crypto_policy_owns_ssh if {
	some token in os_tokens
	token in {"rhel", "centos", "rocky", "almalinux", "ol", "redhat", "fedora", "amzn"}
}

ssh_kex_role := "remediate_crypto_policy" if {
	crypto_policy_owns_ssh
} else := "remediate_sshd"

ssh_kex_fix := "Append the PQ subpolicy. This operating system takes SSH key exchange from the system crypto-policy. remediate_sshd does not write a KexAlgorithms drop-in here." if {
	crypto_policy_owns_ssh
} else := "Prepend a supported post-quantum key exchange. remediate_sshd does this when the operating system does not use RHEL crypto-policies."

# Where a key-exchange algorithm condition gets corrected.
kex_role(comp) := ssh_kex_role if {
	service_name(comp) == "ssh"
} else := "remediate_nginx_tls" if {
	service_name(comp) == "nginx"
} else := ""

kex_automation(comp) := "ansible" if {
	service_name(comp) == "ssh"
} else := "ansible" if {
	service_name(comp) == "nginx"
} else := "manual"

kex_fix(comp) := ssh_kex_fix if {
	service_name(comp) == "ssh"
} else := "Enable an ML-KEM hybrid for nginx. pqc.ansible.remediate_nginx_tls sets the groups OpenSSL advertises." if {
	service_name(comp) == "nginx"
} else := "Enable an ML-KEM hybrid key exchange for the owning service."

kex_disruption(comp) := "low" if {
	service_name(comp) == "ssh"
} else := "medium"

# ---------------------------------------------------------------- OS detection

metadata_component := object.get(object.get(input, "metadata", {}), "component", {})

# OS indication from metadata.component (e.g. name or property value "rhel-9.7").
os_values := [lower(v) |
	some raw in array.concat(
		[object.get(metadata_component, "name", "")],
		[object.get(p, "value", "") |
			some p in object.get(metadata_component, "properties", [])
			is_string(p.value)
		]
	)
	is_string(raw)
	v := raw
]

rhel9_detected if {
	some v in os_values
	regex.match(`rhel[-_ ]?9`, v)
}

rhel10_detected if {
	some v in os_values
	regex.match(`rhel[-_ ]?10`, v)
}

pqrpm_present if {
	some comp in object.get(input, "components", [])
	has_any(lower(object.get(comp, "name", "")), {"pqrpm", "dnf-plugin-multisig"})
}

# ---------------------------------------------------------------- findings

findings contains finding if {
	some comp in object.get(input, "components", [])
	comp.cryptoProperties
	is_tls_protocol(comp)
	not has_any(asset_text(comp), pqc_markers)

	finding := {
		"rule_id": "pqc_cbom_protocol_mlkem",
		"title": "TLS Protocol Offers No ML-KEM Key Exchange",
		"status": "fail",
		"severity": "high",
		"category": "TLS Services",
		"asset_ref": object.get(comp, "bom-ref", object.get(comp, "name", "")),
		"description": "TLS protocol assets on a RHEL system must negotiate an ML-KEM hybrid key exchange to resist harvest-now-decrypt-later attacks.",
		"check_text": "Confirm the offered TLS 1.3 groups include an ML-KEM hybrid (e.g. X25519MLKEM768).",
		"fix_text": "Enable ML-KEM hybrid groups for the TLS listener. nginx is handled by pqc.ansible.remediate_nginx_tls.",
		"evidence": {"asset": object.get(comp, "name", "")},
		"remediation": {
			"role": listener_role(comp),
			"automation": listener_automation(comp),
			"disruption": listener_disruption(comp),
		},
	}
}

findings contains finding if {
	some comp in object.get(input, "components", [])
	comp.cryptoProperties
	is_tls_protocol(comp)
	has_any(asset_text(comp), pqc_markers)

	finding := {
		"rule_id": "pqc_cbom_protocol_mlkem",
		"title": "TLS Protocol Offers an ML-KEM Key Exchange",
		"status": "pass",
		"severity": "high",
		"category": "TLS Services",
		"asset_ref": object.get(comp, "bom-ref", object.get(comp, "name", "")),
		"description": "TLS protocol assets on a RHEL system must negotiate an ML-KEM hybrid key exchange to resist harvest-now-decrypt-later attacks.",
		"check_text": "Confirm the offered TLS 1.3 groups include an ML-KEM hybrid (e.g. X25519MLKEM768).",
		"fix_text": "No action required.",
		"evidence": {"asset": object.get(comp, "name", "")},
		"remediation": {"role": "", "automation": "none", "disruption": "low"},
	}
}

findings contains finding if {
	some comp in object.get(input, "components", [])
	comp.cryptoProperties
	is_tls_protocol(comp)
	versions := regex.find_all_string_submatch_n(`1\.[0-3]`, concat(" ", [
		object.get(comp, "version", ""),
		object.get(comp, "name", ""),
	]), -1)
	count(versions) > 0
	version := versions[count(versions) - 1][0]
	version != "1.3"

	finding := {
		"rule_id": "pqc_cbom_protocol_tls13",
		"title": "TLS Protocol Version Is Below 1.3",
		"status": "fail",
		"severity": "medium",
		"category": "TLS Services",
		"asset_ref": object.get(comp, "bom-ref", object.get(comp, "name", "")),
		"description": "TLS 1.2 cannot negotiate ML-KEM. Every TLS protocol asset on a RHEL system must be TLS 1.3.",
		"check_text": "Confirm the listener allows only TLSv1.3.",
		"fix_text": "Set ssl_protocols TLSv1.3; (nginx) or SSLProtocol -all +TLSv1.3 (Apache).",
		"evidence": {"asset": object.get(comp, "name", ""), "version": version},
		"remediation": {
			"role": listener_role(comp),
			"automation": listener_automation(comp),
			"disruption": listener_disruption(comp),
		},
	}
}

findings contains finding if {
	some comp in object.get(input, "components", [])
	comp.cryptoProperties
	object.get(comp.cryptoProperties, "assetType", "") == "algorithm"
	object.get(comp.cryptoProperties.algorithmProperties, "primitive", "") in {"kem", "key-agree"}
	has_any(asset_text(comp), pqc_markers)

	finding := {
		"rule_id": "pqc_cbom_algorithm_kex",
		"title": "Key-Exchange Algorithm Is Post-Quantum",
		"status": "pass",
		"severity": "high",
		"category": "Cryptographic Libraries",
		"asset_ref": object.get(comp, "bom-ref", object.get(comp, "name", "")),
		"description": "Key-exchange algorithm assets must use ML-KEM or a hybrid to resist quantum decryption.",
		"check_text": "Confirm the algorithm family is ML-KEM or an ML-KEM hybrid.",
		"fix_text": "No action required.",
		"evidence": {"asset": object.get(comp, "name", "")},
		"remediation": {"role": "", "automation": "none", "disruption": "low"},
	}
}

findings contains finding if {
	some comp in object.get(input, "components", [])
	comp.cryptoProperties
	object.get(comp.cryptoProperties, "assetType", "") == "algorithm"
	object.get(comp.cryptoProperties.algorithmProperties, "primitive", "") in {"kem", "key-agree"}
	not has_any(asset_text(comp), pqc_markers)
	has_bounded(asset_text(comp), classical_kex_markers)

	finding := {
		"rule_id": "pqc_cbom_algorithm_kex",
		"title": "Key-Exchange Algorithm Is Classical Only",
		"status": "fail",
		"severity": "high",
		"category": "Cryptographic Libraries",
		"asset_ref": object.get(comp, "bom-ref", object.get(comp, "name", "")),
		"description": "Key-exchange algorithm assets must use ML-KEM or a hybrid to resist quantum decryption. Classical-only KEX fails.",
		"check_text": "Confirm the algorithm family is ML-KEM or an ML-KEM hybrid.",
		"fix_text": kex_fix(comp),
		"evidence": {"asset": object.get(comp, "name", "")},
		"remediation": {
			"role": kex_role(comp),
			"automation": kex_automation(comp),
			"disruption": kex_disruption(comp),
		},
	}
}

findings contains finding if {
	some comp in input.components
	parts := openssl_version_parts(comp)
	major := to_number(parts[0][1])
	minor := to_number(parts[0][2])
	patch := to_number(parts[0][3])
	major * 10000 + minor * 100 + patch < 30500

	finding := {
		"rule_id": "pqc_cbom_openssl_version",
		"title": "OpenSSL Version Does Not Support PQC",
		"status": "fail",
		"severity": "medium",
		"category": "Cryptographic Libraries",
		"asset_ref": object.get(comp, "bom-ref", object.get(comp, "name", "")),
		"description": "OpenSSL 3.5+ is required on a RHEL system for native ML-KEM and ML-DSA support. Older versions fail.",
		"check_text": "Run: openssl version",
		"fix_text": "Upgrade to OpenSSL 3.5 or later (RHEL 9.7+ and RHEL 10 provide this).",
		"evidence": {"asset": object.get(comp, "name", ""), "version": object.get(comp, "version", "")},
		"remediation": {
			"role": "upgrade_openssl",
			"automation": "manual",
			"disruption": "high",
		},
	}
}

findings contains finding if {
	some comp in input.components
	parts := openssl_version_parts(comp)
	major := to_number(parts[0][1])
	minor := to_number(parts[0][2])
	patch := to_number(parts[0][3])
	major * 10000 + minor * 100 + patch >= 30500

	finding := {
		"rule_id": "pqc_cbom_openssl_version",
		"title": "OpenSSL Version Supports PQC",
		"status": "pass",
		"severity": "medium",
		"category": "Cryptographic Libraries",
		"asset_ref": object.get(comp, "bom-ref", object.get(comp, "name", "")),
		"description": "OpenSSL 3.5+ is required on a RHEL system for native ML-KEM and ML-DSA support.",
		"check_text": "Run: openssl version",
		"fix_text": "No action required.",
		"evidence": {"asset": object.get(comp, "name", ""), "version": object.get(comp, "version", "")},
		"remediation": {"role": "", "automation": "none", "disruption": "low"},
	}
}

findings contains finding if {
	some comp in object.get(input, "components", [])
	comp.cryptoProperties
	object.get(comp.cryptoProperties, "assetType", "") == "protocol"
	service_name(comp) == "ssh"
	not has_any(asset_text(comp), pqc_markers)

	finding := {
		"rule_id": "pqc_cbom_ssh_kex",
		"title": "SSH Protocol Offers No Post-Quantum Key Exchange",
		"status": "fail",
		"severity": "high",
		"category": "SSH Configuration",
		"asset_ref": object.get(comp, "bom-ref", object.get(comp, "name", "")),
		"description": "SSH must offer a post-quantum key exchange such as mlkem768x25519-sha256.",
		"check_text": "Run: sshd -T | grep kexalgorithms",
		"fix_text": ssh_kex_fix,
		"evidence": {"asset": object.get(comp, "name", "")},
		"remediation": {"role": ssh_kex_role, "automation": "ansible", "disruption": "low"},
	}
}

findings contains finding if {
	some comp in object.get(input, "components", [])
	comp.cryptoProperties
	object.get(comp.cryptoProperties, "assetType", "") == "protocol"
	service_name(comp) == "ssh"
	has_any(asset_text(comp), pqc_markers)

	finding := {
		"rule_id": "pqc_cbom_ssh_kex",
		"title": "SSH Protocol Offers a Post-Quantum Key Exchange",
		"status": "pass",
		"severity": "high",
		"category": "SSH Configuration",
		"asset_ref": object.get(comp, "bom-ref", object.get(comp, "name", "")),
		"description": "SSH must offer a post-quantum key exchange such as mlkem768x25519-sha256.",
		"check_text": "Run: sshd -T | grep kexalgorithms",
		"fix_text": "No action required.",
		"evidence": {"asset": object.get(comp, "name", "")},
		"remediation": {"role": "", "automation": "none", "disruption": "low"},
	}
}

findings contains finding if {
	some comp in object.get(input, "components", [])
	comp.cryptoProperties
	object.get(comp.cryptoProperties, "assetType", "") == "certificate"
	not has_any(asset_text(comp), pqc_markers)
	has_bounded(asset_text(comp), classical_signature_markers)

	finding := {
		"rule_id": "pqc_cbom_certificate_signature",
		"title": "Certificate Uses a Classical Signature Algorithm",
		"status": "fail",
		"severity": "high",
		"category": "Certificates",
		"asset_ref": object.get(comp, "bom-ref", object.get(comp, "name", "")),
		"description": "Certificates on a RHEL system must use an ML-DSA or SLH-DSA signature to resist quantum attacks. Classical signatures fail.",
		"check_text": "Inspect the certificate: openssl x509 -in <path> -noout -text",
		"fix_text": "Re-issue the certificate from a PQC or hybrid CA when one is available. No PQC CA ships with this collection; Vault remains a classical CA.",
		"evidence": {"asset": object.get(comp, "name", "")},
		"remediation": {
			"role": "reissue_certificate_pqc",
			"automation": "manual",
			"disruption": "high",
		},
	}
}

findings contains finding if {
	some comp in object.get(input, "components", [])
	comp.cryptoProperties
	object.get(comp.cryptoProperties, "assetType", "") == "certificate"
	has_any(asset_text(comp), pqc_markers)

	finding := {
		"rule_id": "pqc_cbom_certificate_signature",
		"title": "Certificate Uses a Post-Quantum Signature",
		"status": "pass",
		"severity": "high",
		"category": "Certificates",
		"asset_ref": object.get(comp, "bom-ref", object.get(comp, "name", "")),
		"description": "Certificates on a RHEL system must use an ML-DSA or SLH-DSA signature to resist quantum attacks.",
		"check_text": "Inspect the certificate: openssl x509 -in <path> -noout -text",
		"fix_text": "No action required.",
		"evidence": {"asset": object.get(comp, "name", "")},
		"remediation": {"role": "", "automation": "none", "disruption": "low"},
	}
}

findings contains finding if {
	some comp in object.get(input, "components", [])
	comp.cryptoProperties
	object.get(comp.cryptoProperties, "assetType", "") == "related-crypto-material"
	object.get(comp.cryptoProperties.relatedCryptoMaterialProperties, "type", "") in {"public-key", "private-key"}
	not has_any(asset_text(comp), pqc_markers)
	has_bounded(asset_text(comp), classical_signature_markers)

	finding := {
		"rule_id": "pqc_cbom_key_material",
		"title": "Key Material Uses Classical Cryptography",
		"status": "fail",
		"severity": "medium",
		"category": "Key Material",
		"asset_ref": object.get(comp, "bom-ref", object.get(comp, "name", "")),
		"description": "Public and private key material must move to ML-DSA or SLH-DSA when PQC key generation is available. Classical key material fails.",
		"check_text": "Inspect the key: openssl pkey -in <path> -noout -text or ssh-keygen -l -f <path>",
		"fix_text": "Generate PQC keys when ML-DSA key generation is available in OpenSSH and OpenSSL.",
		"evidence": {"asset": object.get(comp, "name", "")},
		"remediation": {
			"role": "generate_pqc_ssh_hostkeys",
			"automation": "manual",
			"disruption": "medium",
		},
	}
}

findings contains finding if {
	some comp in object.get(input, "components", [])
	comp.cryptoProperties
	object.get(comp.cryptoProperties, "assetType", "") == "related-crypto-material"
	object.get(comp.cryptoProperties.relatedCryptoMaterialProperties, "type", "") in {"public-key", "private-key"}
	has_any(asset_text(comp), pqc_markers)

	finding := {
		"rule_id": "pqc_cbom_key_material",
		"title": "Key Material Is Post-Quantum",
		"status": "pass",
		"severity": "medium",
		"category": "Key Material",
		"asset_ref": object.get(comp, "bom-ref", object.get(comp, "name", "")),
		"description": "Public and private key material must move to ML-DSA or SLH-DSA when PQC key generation is available.",
		"check_text": "Inspect the key: openssl pkey -in <path> -noout -text or ssh-keygen -l -f <path>",
		"fix_text": "No action required.",
		"evidence": {"asset": object.get(comp, "name", "")},
		"remediation": {"role": "", "automation": "none", "disruption": "low"},
	}
}

findings contains finding if {
	rhel9_detected
	not pqrpm_present

	finding := {
		"rule_id": "pqc_cbom_rpm_supply_chain",
		"title": "RPMv6 Signature Verification Is Missing on RHEL 9",
		"status": "fail",
		"severity": "medium",
		"category": "Supply Chain",
		"asset_ref": object.get(object.get(input.metadata, "component", {}), "name", ""),
		"description": "On RHEL 9, dnf-plugin-multisig and pqrpm verify RPMv6 post-quantum signatures. Neither was found in the CBOM.",
		"check_text": "Run: rpm -q dnf-plugin-multisig pqrpm",
		"fix_text": "Install dnf-plugin-multisig, which also installs pqrpm, and import the classical and PQC release keys.",
		"evidence": {"os": "rhel-9", "pqrpm": false},
		"remediation": {
			"role": "install_pqrpm",
			"automation": "manual",
			"disruption": "low",
		},
	}
}

findings contains finding if {
	rhel9_detected
	pqrpm_present

	finding := {
		"rule_id": "pqc_cbom_rpm_supply_chain",
		"title": "RPMv6 Signature Verification Is Available on RHEL 9",
		"status": "pass",
		"severity": "medium",
		"category": "Supply Chain",
		"asset_ref": object.get(object.get(input.metadata, "component", {}), "name", ""),
		"description": "On RHEL 9, dnf-plugin-multisig and pqrpm verify RPMv6 post-quantum signatures.",
		"check_text": "Run: rpm -q dnf-plugin-multisig pqrpm",
		"fix_text": "No action required.",
		"evidence": {"os": "rhel-9", "pqrpm": true},
		"remediation": {"role": "", "automation": "none", "disruption": "low"},
	}
}

findings contains finding if {
	rhel10_detected

	finding := {
		"rule_id": "pqc_cbom_rpm_supply_chain",
		"title": "RPMv6 Signature Verification Is Available on RHEL 10",
		"status": "pass",
		"severity": "medium",
		"category": "Supply Chain",
		"asset_ref": object.get(object.get(input.metadata, "component", {}), "name", ""),
		"description": "System RPM 6 on RHEL 10 verifies RPMv6 post-quantum signatures natively.",
		"check_text": "Run: rpm --version",
		"fix_text": "No action required.",
		"evidence": {"os": "rhel-10", "pqrpm": true},
		"remediation": {"role": "", "automation": "none", "disruption": "low"},
	}
}

# ---------------------------------------------------------------- crypto-policy

bom_property(name) := value if {
	some prop in object.get(input, "properties", [])
	prop.name == name
	is_string(prop.value)
	value := prop.value
}

policy_parts := [lower(trim_space(part)) |
	some part in split(bom_property("rhel:crypto-policy:profile"), ":")
	trim_space(part) != ""
]

policy_disables if {
	some part in policy_parts
	part in {"no-pq", "no-pqc", "nopqc"}
}

policy_enables if {
	some part in policy_parts
	part in {"pqc", "pq", "test-pq"}
}

os_tokens contains token if {
	some prop in object.get(input, "properties", [])
	prop.name in {"rhel:os-release:id", "rhel:os-release:id-like"}
	is_string(prop.value)
	some piece in split(lower(prop.value), " ")
	token := trim(piece, "\"")
	token != ""
}

native_platform if {
	some token in os_tokens
	token in {"rhel", "centos", "rocky", "almalinux", "ol", "redhat"}
	parts := regex.find_all_string_submatch_n(`^([0-9]+)(?:\.([0-9]+))?`, trim(bom_property("rhel:os-release:version-id"), "\""), 1)
	count(parts) == 1
	major := to_number(parts[0][1])
	minor := version_piece(parts[0], 2)
	major > 10
} else if {
	some token in os_tokens
	token in {"rhel", "centos", "rocky", "almalinux", "ol", "redhat"}
	parts := regex.find_all_string_submatch_n(`^([0-9]+)(?:\.([0-9]+))?`, trim(bom_property("rhel:os-release:version-id"), "\""), 1)
	count(parts) == 1
	major := to_number(parts[0][1])
	minor := version_piece(parts[0], 2)
	major == 10
	minor >= 1
}

version_piece(match, index) := to_number(match[index]) if {
	count(match) > index
	match[index] != ""
} else := 0

crypto_policy_is_ready if {
	not policy_disables
	policy_enables
} else if {
	not policy_disables
	native_platform
	count(policy_parts) > 0
	policy_parts[0] in {"default", "legacy", "future", "fips"}
}

crypto_policy_present if {
	is_string(bom_property("rhel:crypto-policy:profile"))
	trim_space(bom_property("rhel:crypto-policy:profile")) != ""
}

findings contains finding if {
	crypto_policy_present
	not crypto_policy_is_ready

	finding := {
		"rule_id": "pqc_cbom_crypto_policy",
		"title": "Crypto-Policy Does Not Enable Post-Quantum Algorithms",
		"status": "fail",
		"severity": "low",
		"category": "System Configuration",
		"asset_ref": object.get(object.get(input.metadata, "component", {}), "name", ""),
		"description": "The active crypto-policy must enable post-quantum algorithms. Append the first installed module among PQ and TEST-PQ.",
		"check_text": "Run: update-crypto-policies --show",
		"fix_text": "Append PQ, or TEST-PQ when that is the installed module, to the active policy. pqc.ansible.remediate_crypto_policy selects the module that is installed.",
		"evidence": {"asset": bom_property("rhel:crypto-policy:profile")},
		"remediation": {"role": "remediate_crypto_policy", "automation": "ansible", "disruption": "medium"},
	}
}

findings contains finding if {
	crypto_policy_present
	crypto_policy_is_ready

	finding := {
		"rule_id": "pqc_cbom_crypto_policy",
		"title": "Crypto-Policy Enables Post-Quantum Algorithms",
		"status": "pass",
		"severity": "low",
		"category": "System Configuration",
		"asset_ref": object.get(object.get(input.metadata, "component", {}), "name", ""),
		"description": "The active crypto-policy must enable post-quantum algorithms.",
		"check_text": "Run: update-crypto-policies --show",
		"fix_text": "No action required.",
		"evidence": {"asset": bom_property("rhel:crypto-policy:profile")},
		"remediation": {"role": "", "automation": "none", "disruption": "low"},
	}
}

# ---------------------------------------------------------------- summary

summary := {
	"total": count(findings),
	"pass": count([f |
		some f in findings
		f.status == "pass"
	]),
	"fail": count([f |
		some f in findings
		f.status == "fail"
	]),
}

default compliant := false

compliant if {
	summary.total > 0
	summary.fail == 0
}
