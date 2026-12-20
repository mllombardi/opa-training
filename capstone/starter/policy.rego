package capstone.authz

# Capstone: build a complete API authorization policy.
# Requirements are in the course doc. Run `make capstone`
# (or `.\make.ps1 capstone` on Windows) until 5/5 tests pass,
# then `make capstone-coverage` to reach 100%.
#
# Suggested order:
#   1. claims   - verify input.token with io.jwt.decode_verify
#                 ({"secret": "course-secret", "time": <input.time in ns>})
#   2. user     - claims.sub (give it a default so decision stays defined)
#   3. roles    - graph.reachable(data.role_inherits, data.user_roles[user])
#   4. resource - salary_self | salary_any | profile | other
#   5. granted  - any role has a grant matching method and resource ("*" = any)
#   6. business_hours - 09:00-17:59 America/New_York, Monday to Friday
#   7. deny     - one message per failed check (see policy_test.rego for exact text)
#   8. allow and decision

default allow := false

decision := {
	"allow": allow,
	"reasons": set(),
	"user": null,
	"roles": set(),
}
