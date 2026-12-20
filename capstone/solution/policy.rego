package capstone.authz

import data.role_grants
import data.role_inherits
import data.user_roles

# ---------- identity ----------
claims := payload if {
	[valid, _, payload] := io.jwt.decode_verify(input.token, {"secret": "course-secret", "time": now_ns})
	valid
}

now_ns := time.parse_rfc3339_ns(input.time)

# Defaults keep the decision object defined even when these fail.
default user := null

user := claims.sub

# Roles from data, expanded through inheritance.
default roles := set()

roles := graph.reachable(role_inherits, user_roles[user])

# ---------- request classification ----------
resource := "salary_self" if {
	input.path == ["finance", "salary", user]
} else := "salary_any" if {
	input.path[0] == "finance"
	input.path[1] == "salary"
} else := "profile" if {
	input.path[0] == "profile"
} else := "other"

safe_methods := {"GET", "HEAD", "OPTIONS"}

is_write if not input.method in safe_methods

business_hours if {
	[hour, _, _] := time.clock([now_ns, "America/New_York"])
	hour >= 9
	hour < 18
	not time.weekday([now_ns, "America/New_York"]) in {"Saturday", "Sunday"}
}

# ---------- grants ----------
granted if {
	some role in roles
	some grant in role_grants[role]
	grant.method in {"*", input.method}
	grant.resource in {"*", resource}
}

# ---------- reasons ----------
deny contains "invalid or expired token" if not claims

deny contains sprintf("unknown user %q", [user]) if {
	claims
	not user_roles[user]
}

deny contains sprintf("no role grants %s on %s", [input.method, resource]) if {
	user_roles[user]
	not granted
}

deny contains "writes are only allowed 09:00-18:00 ET on weekdays" if {
	is_write
	not business_hours
	not "admin" in roles
}

# ---------- decision ----------
default allow := false

allow if count(deny) == 0

decision := {
	"allow": allow,
	"reasons": deny,
	"user": user,
	"roles": roles,
}
