package httpapi.helpers

# Exercise 1: one rule with a set instead of three function bodies.
is_safe_method(m) if m in {"GET", "HEAD", "OPTIONS"}

# Exercise 2
resource_owner(path) := path[2] if {
	path[0] == "finance"
	path[1] == "salary"
}

business_hours(ns) if {
	[hour, _, _] := time.clock([ns, "America/New_York"])
	hour >= 9
	hour < 18
	not time.weekday([ns, "America/New_York"]) in {"Saturday", "Sunday"}
}

# Exercise 3: the clock comes from input, so the rule is easy to test.
deny contains "writes only in business hours" if {
	not is_safe_method(input.method)
	not business_hours(time.parse_rfc3339_ns(input.time))
}
