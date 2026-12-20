package httpapi.authz

# Partial set rule: collects every reason to deny.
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

default allow := false

allow if count(deny) == 0

# Partial object rule: one key per check.
checks["is_finance"] := input.path[0] == "finance"

checks["method"] := input.method

# A complete object rule built in one go.
decision := {
	"allow": allow,
	"reasons": deny,
}

# else chains: first match wins.
risk := "high" if {
	input.path[0] == "finance"
	input.method != "GET"
} else := "medium" if {
	input.path[0] == "finance"
} else := "low"
