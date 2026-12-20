package httpapi.rbac_test

import data.httpapi.rbac

cases := [
	{"user": "alice", "method": "GET", "path": ["finance", "salary", "alice"], "want": true},
	{"user": "alice", "method": "GET", "path": ["finance", "salary", "bob"], "want": false},
	{"user": "alice", "method": "GET", "path": ["profile"], "want": true},
	{"user": "bob", "method": "PUT", "path": ["finance", "salary", "alice"], "want": true},
	{"user": "carol", "method": "DELETE", "path": ["anything"], "want": true},
	{"user": "mallory", "method": "GET", "path": ["profile"], "want": false},
]

test_table if {
	every c in cases {
		got := rbac.allow with input as {"method": c.method, "path": c.path, "user": {"name": c.user}}
		print(c.user, c.method, c.path, "got", got)
		got == c.want
	}
}
