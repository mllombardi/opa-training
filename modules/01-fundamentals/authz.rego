package httpapi.authz

default allow := false

# Anyone may read the public health endpoint.
allow if {
	input.method == "GET"
	input.path == ["health"]
}

# Employees may read their own salary record.
allow if {
	input.method == "GET"
	input.path == ["finance", "salary", input.user.name]
}

is_admin if "admin" in input.user.roles
