package httpapi.rbac_test

import data.httpapi.rbac

req(user, method, path) := {"method": method, "path": path, "user": {"name": user}}

# Exercise 1 is a data-only change: give alice "hr" and she can read bob's salary.
test_ex1_data_change if {
	rbac.allow with input as req("alice", "GET", ["finance", "salary", "bob"])
		with data.user_roles.alice as ["employee", "hr"]
}

test_ex2_unknown_user_message if {
	rbac.deny == {"unknown user"} with input as req("mallory", "GET", ["profile"])
}

test_ex2_no_grant_message if {
	rbac.deny == {"no grant for GET on salary_any"} with input as req("alice", "GET", ["finance", "salary", "bob"])
}

test_ex3_auditor_reads_but_cannot_write if {
	rbac.allow with input as req("dave", "GET", ["finance", "salary", "alice"])
	not rbac.allow with input as req("dave", "PUT", ["profile"])
}

# bob only has "hr" in data, but inherits employee's profile grant.
test_ex4_inheritance if {
	rbac.roles == {"hr", "employee"} with input as req("bob", "GET", ["profile"])
	rbac.allow with input as req("bob", "GET", ["profile"])
}

test_admin_wildcard if {
	rbac.allow with input as req("carol", "DELETE", ["anything"])
	count(rbac.deny) == 0 with input as req("carol", "DELETE", ["anything"])
}

test_employee_reads_own_salary if {
	rbac.allow with input as req("alice", "GET", ["finance", "salary", "alice"])
}
