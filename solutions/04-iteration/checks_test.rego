package deploy.checks_test

import data.deploy.checks

api := {"name": "api", "image": "registry.example.com/payments:1.4.2", "ports": [8080]}

good := {"metadata": {"labels": {"team": "billing"}}, "containers": [api]}

# good, but with the api container's fields replaced.
with_api(fields) := object.union(good, {"containers": [object.union(api, fields)]})

test_good_manifest_passes if {
	count(checks.deny) == 0 with input as good
	checks.all_pinned with input as good
}

test_ex1_port_22 if {
	"container \"api\" exposes port 22" in checks.deny with input as with_api({"ports": [22]})
}

test_ex2_registry_allow_list if {
	count(checks.deny) == 0 with input as with_api({"image": "ghcr.io/acme/tool:2.0"})
	msg := "container \"api\" uses untrusted image \"docker.io/nginx:1.27\""
	msg in checks.deny with input as with_api({"image": "docker.io/nginx:1.27"})
}

test_ex3_all_pinned if {
	not checks.all_pinned with input as with_api({"image": "registry.example.com/x:latest"})
}

test_ex4_ports_by_container if {
	web := {"name": "web", "image": "registry.example.com/web:1", "ports": [80, 443]}
	checks.ports_by_container == {"api": {8080}, "web": {80, 443}} with input as {"containers": [api, web]}
}

test_ex5_team_label if {
	"missing team label" in checks.deny with input as {"metadata": {"labels": {}}, "containers": [api]}
}
