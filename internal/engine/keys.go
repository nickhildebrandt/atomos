// Package engine wires every other internal package into the build
// pipeline: it loads the config, resolves the OCI base, derives cache
// keys, walks the plan with cache hit/miss handling, and finally invokes
// the output stage that emits the .efi.
package engine

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"

	"atomos/internal/cache"
	"atomos/internal/modulekit"
)

// DeriveLayer0Key returns the cache key for layer 0 (the OCI base). It is
// just sha256(oci-image@digest) so two builds that pin the same image
// produce identical layer-0 keys.
func DeriveLayer0Key(atomosVersion, ociPinned string) cache.Digest {
	h := sha256.New()
	h.Write([]byte(atomosVersion))
	h.Write([]byte{0})
	h.Write([]byte("layer0"))
	h.Write([]byte{0})
	h.Write([]byte(ociPinned))
	return cache.Digest(h.Sum(nil))
}

// DeriveStepKey computes the cache key for one pipeline step.
//
//	key(step_i) = SHA256(parent || atomosVersion || moduleID
//	    || canonicalJSON(with) || sorted(aux))
func DeriveStepKey(parent cache.Digest, atomosVersion, stepID, moduleID string,
	with json.RawMessage, aux []modulekit.InputDigest) (cache.Digest, error) {

	canon, err := canonicalJSON(with)
	if err != nil {
		return cache.Digest{}, err
	}

	h := sha256.New()
	h.Write(parent[:])
	h.Write([]byte{0})
	h.Write([]byte(atomosVersion))
	h.Write([]byte{0})
	h.Write([]byte(stepID))
	h.Write([]byte{0})
	h.Write([]byte(moduleID))
	h.Write([]byte{0})
	h.Write(canon)
	h.Write([]byte{0})

	sortedAux := append([]modulekit.InputDigest(nil), aux...)
	sort.Slice(sortedAux, func(i, j int) bool {
		if sortedAux[i].Name != sortedAux[j].Name {
			return sortedAux[i].Name < sortedAux[j].Name
		}
		return sortedAux[i].Digest < sortedAux[j].Digest
	})
	for _, a := range sortedAux {
		h.Write([]byte(a.Name))
		h.Write([]byte{0})
		h.Write([]byte(a.Digest))
		h.Write([]byte{0})
	}

	return cache.Digest(h.Sum(nil)), nil
}

// canonicalJSON returns a stable JSON representation of in by unmarshaling
// it into a generic map and re-marshaling with sorted keys at every level.
// Input may be empty/null; both are treated as the JSON null token.
func canonicalJSON(in json.RawMessage) ([]byte, error) {
	if len(in) == 0 || string(in) == "null" {
		return []byte("null"), nil
	}
	var v any
	if err := json.Unmarshal(in, &v); err != nil {
		return nil, fmt.Errorf("engine: canonicalize JSON: %w", err)
	}
	return marshalSorted(v)
}

func marshalSorted(v any) ([]byte, error) {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := []byte("{")
		for i, k := range keys {
			if i > 0 {
				out = append(out, ',')
			}
			ke, _ := json.Marshal(k)
			out = append(out, ke...)
			out = append(out, ':')
			ve, err := marshalSorted(x[k])
			if err != nil {
				return nil, err
			}
			out = append(out, ve...)
		}
		out = append(out, '}')
		return out, nil
	case []any:
		out := []byte("[")
		for i, e := range x {
			if i > 0 {
				out = append(out, ',')
			}
			ve, err := marshalSorted(e)
			if err != nil {
				return nil, err
			}
			out = append(out, ve...)
		}
		out = append(out, ']')
		return out, nil
	default:
		return json.Marshal(v)
	}
}
