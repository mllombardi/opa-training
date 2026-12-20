package httpapi.authz_test

import data.httpapi.authz

test_reads_own_salary if {
	authz.allow with input as {
		"method": "GET",
		"path": ["finance", "salary", "alice"],
		"user": {"name": "alice", "roles": ["employee"]},
	}
}

test_cannot_read_other_salary if {
	not authz.allow with input as {
		"method": "GET",
		"path": ["finance", "salary", "bob"],
		"user": {"name": "alice", "roles": ["employee"]},
	}
}

test_health_is_public if {
	authz.allow with input as {"method": "GET", "path": ["health"], "user": {"name": "anon", "roles": []}}
}

test_is_admin if {
	authz.is_admin with input as {"user": {"roles": ["admin"]}}
}

# Undefined is not false: is_admin has no default.
test_is_admin_undefined_for_employee if {
	not authz.is_admin with input as {"user": {"roles": ["employee"]}}
}
