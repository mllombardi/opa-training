package httpapi.authz

deny contains "salary records are read-only" if {
	input.path[0] == "finance"
	input.method != "GET"
}

deny contains msg if {
	input.path[1] == "salary"
	input.path[2] != input.user.name
	not "hr" in input.user.roles
	msg := sprintf("%s may not read salary of %s", [input.user.name, input.path[2]])
}

deny contains "user has no roles" if {
	count(input.user.roles) == 0
}

# Exercise 1
deny contains "DELETE is never allowed" if input.method == "DELETE"

default allow := false

allow if count(deny) == 0

decision := {
	"allow": allow,
	"reasons": deny,
}

# Exercise 3: no else. The two bodies must never both match,
# or OPA raises eval_conflict_error.
default risk := "low"

risk := "high" if {
	input.path[0] == "finance"
	input.method != "GET"
}

risk := "medium" if {
	input.path[0] == "finance"
	input.method == "GET"
}

# Exercise 4: re-run deny with each method swapped in.
permissions[action] := allowed if {
	some action, method in {"read": "GET", "write": "PUT", "delete": "DELETE"}
	allowed := count(deny) == 0 with input.method as method
}
