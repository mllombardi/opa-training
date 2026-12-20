package main_test

import data.main

bucket(address, name, extra) := {
	"address": address,
	"type": "aws_s3_bucket",
	"change": {"after": object.union({"bucket": name}, extra)},
}

sse(name) := {
	"address": sprintf("aws_s3_bucket_server_side_encryption_configuration.%s", [name]),
	"type": "aws_s3_bucket_server_side_encryption_configuration",
	"change": {"after": {"bucket": name}},
}

test_unencrypted_bucket_denied if {
	main.deny == {"aws_s3_bucket.logs has no server-side encryption"} with input as {"resource_changes": [bucket("aws_s3_bucket.logs", "logs", {})]}
}

test_inline_encryption_allowed if {
	count(main.deny) == 0 with input as {"resource_changes": [bucket("aws_s3_bucket.a", "a", {"server_side_encryption_configuration": [{}]})]}
}

test_separate_encryption_resource_allowed if {
	count(main.deny) == 0 with input as {"resource_changes": [bucket("aws_s3_bucket.b", "b", {}), sse("b")]}
}
