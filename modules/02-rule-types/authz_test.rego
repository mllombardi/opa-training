package httpapi.authz_test

import data.httpapi.authz

good := {"method": "GET", "path": ["finance", "salary", "alice"], "user": {"name": "alice", "roles": ["employee"]}}

bad := {"method": "POST", "path": ["finance", "salary", "bob"], "user": {"name": "alice", "roles": []}}

test_good_request_allowed if {
	authz.decision == {"allow": true, "reasons": set()} with input as good
}

test_bad_request_collects_every_reason if {
	authz.deny == {
		"alice may not read salary of bob",
		"salary records are read-only",
		"user has no roles",
	} with input as bad
	not authz.allow with input as bad
}

test_hr_reads_any_salary if {
	authz.allow with input as object.union(good, {
		"path": ["finance", "salary", "bob"],
		"user": {"name": "alice", "roles": ["hr"]},
	})
}

test_partial_object if {
	authz.checks == {"is_finance": true, "method": "GET"} with input as good
}

test_risk_levels if {
	authz.risk == "high" with input as bad
	authz.risk == "medium" with input as good
	authz.risk == "low" with input as object.union(good, {"path": ["profile"]})
}
