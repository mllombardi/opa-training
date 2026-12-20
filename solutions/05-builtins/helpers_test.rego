package httpapi.helpers_test

import data.httpapi.helpers

test_ex1_is_safe_method if {
	helpers.is_safe_method("OPTIONS")
	not helpers.is_safe_method("PATCH")
}

test_ex2_resource_owner if {
	helpers.resource_owner(["finance", "salary", "bob"]) == "bob"
	not helpers.resource_owner(["profile", "bob"])
}

test_ex3_weekend_write_denied if {
	helpers.deny == {"writes only in business hours"} with input as {"method": "PUT", "time": "2026-12-19T17:00:00Z"}
}

test_ex3_weekday_write_allowed if {
	count(helpers.deny) == 0 with input as {"method": "PUT", "time": "2026-12-16T19:00:00Z"}
}

test_ex3_weekend_read_allowed if {
	count(helpers.deny) == 0 with input as {"method": "GET", "time": "2026-12-19T17:00:00Z"}
}
