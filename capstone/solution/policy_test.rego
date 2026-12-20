package capstone.authz_test

import data.capstone.authz

key := {"kty": "oct", "k": base64url.encode_no_pad("course-secret")}

token(sub) := io.jwt.encode_sign({"typ": "JWT", "alg": "HS256"}, {"sub": sub, "exp": 4102444800}, key)

wed_2pm := "2026-12-16T19:00:00Z"

sat_noon := "2026-12-19T17:00:00Z"

req(sub, method, path, t) := {"token": token(sub), "method": method, "path": path, "time": t}

cases := [
	{"name": "employee reads own salary", "in": req("alice", "GET", ["finance", "salary", "alice"], wed_2pm), "want": true},
	{"name": "employee reads other salary", "in": req("alice", "GET", ["finance", "salary", "bob"], wed_2pm), "want": false},
	{"name": "hr inherits employee profile", "in": req("bob", "GET", ["profile"], wed_2pm), "want": true},
	{"name": "hr writes salary in hours", "in": req("bob", "PUT", ["finance", "salary", "alice"], wed_2pm), "want": true},
	{"name": "hr writes salary on saturday", "in": req("bob", "PUT", ["finance", "salary", "alice"], sat_noon), "want": false},
	{"name": "admin writes on saturday", "in": req("carol", "DELETE", ["anything"], sat_noon), "want": true},
	{"name": "auditor reads anything", "in": req("dave", "GET", ["finance", "salary", "alice"], wed_2pm), "want": true},
	{"name": "auditor cannot write", "in": req("dave", "PUT", ["profile"], wed_2pm), "want": false},
	{"name": "unknown user", "in": req("mallory", "GET", ["profile"], wed_2pm), "want": false},
]

test_cases if {
	every c in cases {
		got := authz.allow with input as c.in
		print(c.name, "got", got)
		got == c.want
	}
}

test_tampered_token if {
	r := req("alice", "GET", ["profile"], wed_2pm)
	d := authz.decision with input as object.union(r, {"token": concat("", [r.token, "x"])})
	d.allow == false
	"invalid or expired token" in d.reasons
}

test_unknown_user_reason if {
	d := authz.decision with input as req("mallory", "GET", ["profile"], wed_2pm)
	"unknown user \"mallory\"" in d.reasons
}

test_weekend_reason if {
	d := authz.decision with input as req("bob", "PUT", ["finance", "salary", "alice"], sat_noon)
	d.reasons == {"writes are only allowed 09:00-18:00 ET on weekdays"}
}

test_expired_token if {
	expired := io.jwt.encode_sign({"typ": "JWT", "alg": "HS256"}, {"sub": "alice", "exp": 1000}, key)
	not authz.allow with input as {"token": expired, "method": "GET", "path": ["profile"], "time": wed_2pm}
}
