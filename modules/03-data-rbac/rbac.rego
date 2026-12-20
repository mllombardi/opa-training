package httpapi.rbac

import data.role_grants
import data.user_roles

default allow := false

# Which resource is the request for?
resource := "salary_self" if {
	input.path == ["finance", "salary", input.user.name]
} else := "salary_any" if {
	input.path[0] == "finance"
	input.path[1] == "salary"
} else := "profile" if {
	input.path[0] == "profile"
}

# Roles come from data, not from the request.
roles := user_roles[input.user.name]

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
