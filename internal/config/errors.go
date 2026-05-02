package config

import (
	"fmt"
	"strings"
)

// MissingRequiredModulesError is returned by Validate when one or more of the
// modules required for a minimal working build are absent from the steps
// list. The error message names each missing module and explains why it is
// required so users do not have to consult external documentation to fix it.
type MissingRequiredModulesError struct {
	Missing []string
}

func (e *MissingRequiredModulesError) Error() string {
	reasons := map[string]string{
		"kernel-install": "a kernel and the systemd UKI stub must be installed for the output stage to assemble a bootable .efi",
		"hostname":       "every image must declare its hostname; defaulting to localhost is treated as a configuration error",
	}
	var b strings.Builder
	fmt.Fprintf(&b, "config validation failed: %d required module(s) missing from `steps`:\n", len(e.Missing))
	for _, id := range e.Missing {
		why := reasons[id]
		if why == "" {
			why = "(no reason recorded)"
		}
		fmt.Fprintf(&b, "  - %s: %s\n", id, why)
	}
	b.WriteString("add these modules to `steps` and re-run `atomos build`.")
	return b.String()
}

// ValidationError aggregates per-field config issues so users see every
// problem on one run instead of fixing them one at a time.
type ValidationError struct {
	Issues []string
}

func (e *ValidationError) Error() string {
	if len(e.Issues) == 1 {
		return "config validation failed: " + e.Issues[0]
	}
	return fmt.Sprintf("config validation failed: %d issues:\n  - %s",
		len(e.Issues), strings.Join(e.Issues, "\n  - "))
}

func (e *ValidationError) add(format string, a ...any) {
	e.Issues = append(e.Issues, fmt.Sprintf(format, a...))
}

func (e *ValidationError) errOrNil() error {
	if len(e.Issues) == 0 {
		return nil
	}
	return e
}
