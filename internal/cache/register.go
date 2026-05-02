package cache

// register.go is intentionally tiny; its purpose is to be the place that
// downstream driver packages can register themselves into the auto-selector.
// We split the variables into selector.go (which they hook into) and keep
// this file as a stable seam in case the registration shape changes.
