package deploy.checks

# Exercise 1
deny contains sprintf("container %q exposes port 22", [c.name]) if {
	some c in input.containers
	22 in c.ports
}

# Exercise 2: "any registry matches" as a helper, then negate it.
trusted(image) if {
	some reg in data.allowed_registries
	startswith(image, reg)
}

deny contains sprintf("container %q uses untrusted image %q", [c.name, c.image]) if {
	some c in input.containers
	not trusted(c.image)
}

# Exercise 3
all_pinned if {
	every c in input.containers {
		not endswith(c.image, ":latest")
	}
}

# Exercise 4
ports_by_container := {c.name: {p | some p in c.ports} | some c in input.containers}

# Exercise 5: a plain lookup with no variables is safe to negate.
deny contains "missing team label" if not input.metadata.labels.team
