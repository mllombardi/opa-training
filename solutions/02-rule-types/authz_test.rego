package httpapi.authz_test

import data.httpapi.authz

own := {"method": "GET", "path": ["finance", "salary", "alice"], "user": {"name": "alice", "roles": ["employee"]}}

test_ex1_delete_denied if {
	"DELETE is never allowed" in authz.deny with input as object.union(own, {"method": "DELETE", "path": ["profile"]})
}

test_ex2_hr_reads_any_salary if {
	authz.decision == {"allow": true, "reasons": set()} with input as {
		"method": "GET",
		"path": ["finance", "salary", "bob"],
		"user": {"name": "alice", "roles": ["hr"]},
	}
}

test_ex3_risk_without_else if {
	authz.risk == "high" with input as object.union(own, {"method": "POST"})
	authz.risk == "medium" with input as own
	authz.risk == "low" with input as object.union(own, {"path": ["profile"]})
}

test_ex4_permissions if {
	authz.permissions == {"read": true, "write": false, "delete": false} with input as own
}

test_no_roles_denied if {
	"user has no roles" in authz.deny with input as object.union(own, {"user": {"name": "alice", "roles": []}})
}

test_other_salary_message if {
	"alice may not read salary of bob" in authz.deny with input as object.union(own, {"path": ["finance", "salary", "bob"]})
}

test_own_salary_allowed if {
	authz.allow with input as own
}

test_default_allow_false if {
	authz.allow == false with input as object.union(own, {"method": "DELETE"})
}
