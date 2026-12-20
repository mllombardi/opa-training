package httpapi.rbac_test

import data.httpapi.rbac

# A basic test: a rule whose name starts with test_.
test_alice_reads_own_salary if {
	rbac.allow with input as {
		"method": "GET",
		"path": ["finance", "salary", "alice"],
		"user": {"name": "alice"},
	}
}

# Negative test: assert the decision is false.
test_alice_cannot_read_bobs_salary if {
	not rbac.allow with input as {
		"method": "GET",
		"path": ["finance", "salary", "bob"],
		"user": {"name": "alice"},
	}
}

# Replace data for one test only.
test_new_hr_user_from_mocked_data if {
	rbac.allow with input as {"method": "PUT", "path": ["finance", "salary", "alice"], "user": {"name": "erin"}}
		with data.user_roles as {"erin": ["hr"]}
}

# Table-driven: one test, many cases.
cases := [
	{"user": "alice", "method": "GET", "path": ["profile"], "want": true},
	{"user": "alice", "method": "PUT", "path": ["finance", "salary", "alice"], "want": false},
	{"user": "bob", "method": "PUT", "path": ["finance", "salary", "alice"], "want": true},
	{"user": "carol", "method": "DELETE", "path": ["anything"], "want": true},
	{"user": "mallory", "method": "GET", "path": ["profile"], "want": false},
]

test_table if {
	every c in cases {
		got := rbac.allow with input as {"method": c.method, "path": c.path, "user": {"name": c.user}}
		got == c.want
	}
}
