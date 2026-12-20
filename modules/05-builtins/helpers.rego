package httpapi.helpers

# Your own function: inputs in, one value out.
path_string(segments) := concat("/", segments)

# Several bodies = OR. The first argument can be matched against a literal.
is_safe_method("GET")

is_safe_method("HEAD")

is_safe_method("OPTIONS")

# A function with a default-like fallback using object.get.
department(user) := object.get(user, "department", "unknown")

# Strings and patterns
is_internal_email(email) if endswith(lower(email), "@example.com")

valid_ticket(id) if regex.match(`^OPS-[0-9]{3,6}$`, id)

matches_route(path) if glob.match("finance/*/self", ["/"], path)

# Networks
from_office(ip) if net.cidr_contains("10.20.0.0/16", ip)

# Time: business hours in New York, Monday to Friday 09:00-17:59
business_hours(ns) if {
	[hour, _, _] := time.clock([ns, "America/New_York"])
	hour >= 9
	hour < 18
	day := time.weekday([ns, "America/New_York"])
	not day in {"Saturday", "Sunday"}
}

# JWT: verify signature and expiry, then read claims.
claims := payload if {
	[valid, _, payload] := io.jwt.decode_verify(input.token, {"secret": "course-secret"})
	valid
}
