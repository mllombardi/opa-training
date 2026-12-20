package deploy.checks_test

import data.deploy.checks

manifest := {
	"kind": "Deployment",
	"metadata": {"name": "payments", "labels": {"team": "billing"}},
	"containers": [
		{"name": "api", "image": "registry.example.com/payments:1.4.2", "privileged": false, "ports": [8080]},
		{"name": "sidecar", "image": "docker.io/library/nginx:latest", "privileged": true, "ports": [80, 443]},
	],
}

clean := object.union(manifest, {"containers": [manifest.containers[0]]})

test_deny_messages if {
	checks.deny == {
		"container \"sidecar\" uses the :latest tag",
		"container \"sidecar\" uses untrusted image \"docker.io/library/nginx:latest\"",
	} with input as manifest
}

test_clean_manifest_has_no_denies if {
	count(checks.deny) == 0 with input as clean
}

test_some_and_every if {
	checks.has_privileged with input as manifest
	checks.all_named with input as manifest
	checks.right_none_privileged with input as clean
}

test_comprehensions if {
	checks.port_set == {80, 443, 8080} with input as manifest
	checks.privileged_count == 1 with input as manifest
	checks.image_by_name.api == "registry.example.com/payments:1.4.2" with input as manifest
	checks.images[1] == "docker.io/library/nginx:latest" with input as manifest
	[1, "sidecar"] in checks.container_index with input as manifest
}

# The trap: "some container is not privileged" is true even though one is.
test_negation_trap if {
	checks.wrong_none_privileged with input as manifest
	not checks.right_none_privileged with input as manifest
}
