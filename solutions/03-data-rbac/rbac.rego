package httpapi.rbac

import data.role_grants
import data.role_inherits
import data.user_roles

default allow := false

resource := "salary_self" if {
	input.path == ["finance", "salary", input.user.name]
} else := "salary_any" if {
	input.path[0] == "finance"
	input.path[1] == "salary"
} else := "profile" if {
	input.path[0] == "profile"
}

# Exercise 4: expand roles through inheritance.
# Every role must be a key in role_inherits, or graph.reachable drops it.
roles := graph.reachable(role_inherits, user_roles[input.user.name])

allow if {
	some role in roles
	some grant in role_grants[role]
	method_matches(grant.method)
	resource_matches(grant.resource)
}

method_matches(m) if m == "*"

method_matches(m) if m == input.method

resource_matches(r) if r == "*"

resource_matches(r) if r == resource

# Exercise 2: explain every denial.
deny contains "unknown user" if not user_roles[input.user.name]

deny contains sprintf("no grant for %s on %s", [input.method, resource]) if {
	user_roles[input.user.name]
	not allow
}
