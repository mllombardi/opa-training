package main

# Exercise 3: run with `conftest test plan.json -p solutions/07-production`
# after `terraform show -json plan.out > plan.json`.
#
# AWS provider v4+ configures encryption with a separate
# aws_s3_bucket_server_side_encryption_configuration resource,
# so a bucket passes if either form is present in the plan.

encrypted_buckets contains rc.change.after.bucket if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_server_side_encryption_configuration"
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	not rc.change.after.server_side_encryption_configuration
	not rc.change.after.bucket in encrypted_buckets
	msg := sprintf("%s has no server-side encryption", [rc.address])
}
