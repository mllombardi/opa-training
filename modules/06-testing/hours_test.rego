package hours_test

import data.hours

test_open_at_2pm if {
	hours.open with time.now_ns as time.parse_rfc3339_ns("2026-12-16T19:00:00Z")
}

test_closed_at_3am if {
	not hours.open with time.now_ns as time.parse_rfc3339_ns("2026-12-16T08:00:00Z")
}
