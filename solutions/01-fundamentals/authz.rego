package httpapi.authz

default allow := false

allow if {
	input.method == "GET"
	input.path == ["health"]
}

allow if {
	input.method == "GET"
	input.path == ["finance", "salary", input.user.name]
}

# Exercise 2: admins may do anything.
allow if "admin" in input.user.roles

# Exercise 3: reads are GET or HEAD.
default is_read := false

is_read if input.method in {"GET", "HEAD"}
