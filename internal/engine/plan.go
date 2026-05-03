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

// Plan turns a validated config + an OCI base digest into an ordered
// slice of PlannedSteps with chained cache keys.
//
// Composer expansion: when a step's module implements
// modulekit.Composer, Plan inserts the returned sub-steps into the
// plan immediately after the parent. Sub-steps are themselves
// planned through the same code path, so a sub-step that is also a
// Composer expands recursively. Cache keys chain through the
// expansion in plan order.
//
// Plan does NOT mutate the rootfs or hit the cache.
func Plan(atomosVersion, ociPinned string, cfg *config.Config) ([]PlannedStep, error) {
	parent := DeriveLayer0Key(atomosVersion, cfg.Name, ociPinned)
	out := make([]PlannedStep, 0, len(cfg.Steps))

	for _, step := range cfg.Steps {
		expanded, newParent, err := planStep(atomosVersion, step.ID, step.Module, step.With, parent)
		if err != nil {
			return nil, err
		}
		out = append(out, expanded...)
		parent = newParent
	}
	return out, nil
}

// planStep plans a single step (top-level or composed) and recursively
// any sub-steps if the module is a Composer. It returns the planned
// steps in plan order plus the new parent cache digest for the next
// sibling.
func planStep(atomosVersion, stepID, moduleID string, with json.RawMessage, parent cache.Digest) ([]PlannedStep, cache.Digest, error) {
	mod := modulekit.Get(moduleID)
	if mod == nil {
		return nil, parent, fmt.Errorf("plan: step %s references unknown module %q", stepID, moduleID)
	}
	mc := mod.NewConfig()
	if len(with) > 0 {
		if err := json.Unmarshal(with, mc); err != nil {
			return nil, parent, fmt.Errorf("plan: step %s: unmarshal with: %w", stepID, err)
		}
	}
	if err := mc.Validate(); err != nil {
		return nil, parent, fmt.Errorf("plan: step %s: %w", stepID, err)
	}

	var aux []modulekit.InputDigest
	if au, ok := mod.(modulekit.AuxInputter); ok {
		a, err := au.AuxInputs(mc)
		if err != nil {
			return nil, parent, fmt.Errorf("plan: step %s: aux inputs: %w", stepID, err)
		}
		aux = a
	}

	key, err := DeriveStepKey(parent, atomosVersion, stepID, moduleID, with, aux)
	if err != nil {
		return nil, parent, fmt.Errorf("plan: step %s: derive key: %w", stepID, err)
	}

	out := []PlannedStep{{
		StepID:    stepID,
		ModuleID:  moduleID,
		Module:    mod,
		Config:    mc,
		With:      with,
		AuxInputs: aux,
		Key:       key,
		Parent:    parent,
	}}
	cur := key

	// Composer expansion: ask the module for its sub-steps, plan
	// each one with the parent step's key as the chain head, append
	// to the plan in order.
	if comp, ok := mod.(modulekit.Composer); ok {
		subs, err := comp.Compose(stepID, mc)
		if err != nil {
			return nil, parent, fmt.Errorf("plan: step %s: compose: %w", stepID, err)
		}
		for _, sub := range subs {
			subWith, err := json.Marshal(sub.With)
			if err != nil {
				return nil, parent, fmt.Errorf("plan: step %s: marshal sub %s: %w", stepID, sub.ID, err)
			}
			subID := stepID + "." + sub.ID
			expanded, newParent, err := planStep(atomosVersion, subID, sub.Module, subWith, cur)
			if err != nil {
				return nil, parent, err
			}
			out = append(out, expanded...)
			cur = newParent
		}
	}
	return out, cur, nil
}
