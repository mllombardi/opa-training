package main_test

import data.main

test_root_deployment_denied if {
	"Deployments must set runAsNonRoot" in main.deny with input as {
		"kind": "Deployment",
		"spec": {"template": {"spec": {"containers": []}}},
	}
}

test_non_root_deployment_allowed if {
	count(main.deny) == 0 with input as {
		"kind": "Deployment",
		"spec": {"template": {"spec": {"securityContext": {"runAsNonRoot": true}}}},
	}
}
