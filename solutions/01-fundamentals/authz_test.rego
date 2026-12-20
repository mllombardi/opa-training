package httpapi.authz_test

import data.httpapi.authz

# Exercise 1: alice asking for bob's salary is denied.
test_ex1_other_salary_denied if {
	not authz.allow with input as {"method": "GET", "path": ["finance", "salary", "bob"], "user": {"name": "alice", "roles": ["employee"]}}
}

test_ex1_own_salary_and_health_allowed if {
	authz.allow with input as {"method": "GET", "path": ["finance", "salary", "alice"], "user": {"name": "alice", "roles": []}}
	authz.allow with input as {"method": "GET", "path": ["health"], "user": {"name": "anon", "roles": []}}
}

test_ex2_admin_can_do_anything if {
	authz.allow with input as {"method": "DELETE", "path": ["finance", "salary", "bob"], "user": {"name": "carol", "roles": ["admin"]}}
}

test_ex3_is_read if {
	authz.is_read with input as {"method": "HEAD"}
	authz.is_read == false with input as {"method": "POST"}
}
