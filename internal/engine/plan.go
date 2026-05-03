package engine

import (
	"encoding/json"
	"fmt"

	"atomos/internal/cache"
	"atomos/internal/config"
	"atomos/internal/modulekit"
)

// PlannedStep is one entry in the execution plan: an ordered, fully-typed
// description of work the runner will do.
type PlannedStep struct {
	StepID    string
	ModuleID  string
	Module    modulekit.Module
	Config    modulekit.Config
	With      json.RawMessage
	AuxInputs []modulekit.InputDigest
	Key       cache.Digest
	Parent    cache.Digest
}

// Plan turns a validated config + an OCI base digest into an ordered slice
// of PlannedSteps with chained cache keys. Plan does NOT mutate the rootfs
// or hit the cache.
func Plan(atomosVersion, ociPinned string, cfg *config.Config) ([]PlannedStep, error) {
	parent := DeriveLayer0Key(atomosVersion, cfg.Name, ociPinned)
	out := make([]PlannedStep, 0, len(cfg.Steps))

	for i, step := range cfg.Steps {
		mod := modulekit.Get(step.Module)
		if mod == nil {
			return nil, fmt.Errorf("plan: step %s references unknown module %q", step.ID, step.Module)
		}
		mc := mod.NewConfig()
		if len(step.With) > 0 {
			if err := json.Unmarshal(step.With, mc); err != nil {
				return nil, fmt.Errorf("plan: step %s: unmarshal with: %w", step.ID, err)
			}
		}
		if err := mc.Validate(); err != nil {
			return nil, fmt.Errorf("plan: step %s: %w", step.ID, err)
		}

		var aux []modulekit.InputDigest
		if au, ok := mod.(modulekit.AuxInputter); ok {
			a, err := au.AuxInputs(mc)
			if err != nil {
				return nil, fmt.Errorf("plan: step %s: aux inputs: %w", step.ID, err)
			}
			aux = a
		}

		key, err := DeriveStepKey(parent, atomosVersion, step.ID, step.Module, step.With, aux)
		if err != nil {
			return nil, fmt.Errorf("plan: step %s: derive key: %w", step.ID, err)
		}

		out = append(out, PlannedStep{
			StepID:    step.ID,
			ModuleID:  step.Module,
			Module:    mod,
			Config:    mc,
			With:      step.With,
			AuxInputs: aux,
			Key:       key,
			Parent:    parent,
		})
		parent = key
		_ = i
	}
	return out, nil
}
