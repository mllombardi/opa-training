package deploy.checks

# some ... in: is there at least one matching element?
has_privileged if {
	some c in input.containers
	c.privileged
}

# Iteration inside a partial set rule: one message per bad container.
deny contains msg if {
	some c in input.containers
	not startswith(c.image, "registry.example.com/")
	msg := sprintf("container %q uses untrusted image %q", [c.name, c.image])
}

deny contains msg if {
	some c in input.containers
	endswith(c.image, ":latest")
	msg := sprintf("container %q uses the :latest tag", [c.name])
}

# Index and value together.
container_index contains [i, c.name] if {
	some i, c in input.containers
}

# every: all elements must satisfy the body.
all_named if {
	every c in input.containers {
		c.name != ""
	}
}

# Comprehensions
images := [c.image | some c in input.containers]

port_set := {p | some c in input.containers; some p in c.ports}

image_by_name := {c.name: c.image | some c in input.containers}

privileged_count := count([c | some c in input.containers; c.privileged])

# The negation trap
# Reads like "no container is privileged" but means "some container is not".
wrong_none_privileged if {
	some c in input.containers
	not c.privileged
}

right_none_privileged if {
	not has_privileged
}
