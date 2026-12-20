package httpapi.helpers_test

import data.httpapi.helpers

key := {"kty": "oct", "k": base64url.encode_no_pad("course-secret")}

test_functions if {
	helpers.path_string(["finance", "salary", "alice"]) == "finance/salary/alice"
	helpers.is_safe_method("GET")
	helpers.is_safe_method("HEAD")
	helpers.is_safe_method("OPTIONS")
	not helpers.is_safe_method("POST")
	helpers.department({"name": "x"}) == "unknown"
	helpers.department({"department": "eng"}) == "eng"
}

test_strings_and_patterns if {
	helpers.is_internal_email("Alice@Example.com")
	not helpers.is_internal_email("alice@example.org")
	helpers.valid_ticket("OPS-1234")
	not helpers.valid_ticket("OPS-12")
	helpers.matches_route("finance/salary/self")
}

test_networks if {
	helpers.from_office("10.20.3.4")
	not helpers.from_office("10.21.0.1")
}

test_business_hours if {
	helpers.business_hours(time.parse_rfc3339_ns("2026-12-16T19:00:00Z")) # Wed 14:00 ET
	not helpers.business_hours(time.parse_rfc3339_ns("2026-12-19T17:00:00Z")) # Sat 12:00 ET
	not helpers.business_hours(time.parse_rfc3339_ns("2026-12-16T08:00:00Z")) # Wed 03:00 ET
}

test_valid_jwt if {
	token := io.jwt.encode_sign({"typ": "JWT", "alg": "HS256"}, {"sub": "alice", "exp": 4102444800}, key)
	helpers.claims.sub == "alice" with input as {"token": token}
}

test_tampered_jwt if {
	token := io.jwt.encode_sign({"typ": "JWT", "alg": "HS256"}, {"sub": "alice", "exp": 4102444800}, key)
	not helpers.claims with input as {"token": concat("", [token, "x"])}
}
