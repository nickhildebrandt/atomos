package engine

import (
	"encoding/json"
	"testing"

	"atomos/internal/modulekit"

	"github.com/stretchr/testify/require"
)

func TestDeriveStepKey_StableForSameInputs(t *testing.T) {
	a, err := DeriveStepKey(zero(), "0.1.0", "kernel", "kernel-install",
		json.RawMessage(`{"a":1,"b":2}`), nil)
	require.NoError(t, err)
	b, err := DeriveStepKey(zero(), "0.1.0", "kernel", "kernel-install",
		json.RawMessage(`{"b":2,"a":1}`), nil)
	require.NoError(t, err)
	require.Equal(t, a, b, "key insensitive to JSON key order")
}

func TestDeriveStepKey_ChangesOnParent(t *testing.T) {
	a, _ := DeriveStepKey(zero(), "0.1.0", "k", "m", json.RawMessage(`{}`), nil)
	parent2 := DeriveLayer0Key("0.1.0", "img", "x")
	b, _ := DeriveStepKey(parent2, "0.1.0", "k", "m", json.RawMessage(`{}`), nil)
	require.NotEqual(t, a, b)
}

func TestDeriveStepKey_ChangesOnModule(t *testing.T) {
	a, _ := DeriveStepKey(zero(), "0.1.0", "k", "m1", json.RawMessage(`{}`), nil)
	b, _ := DeriveStepKey(zero(), "0.1.0", "k", "m2", json.RawMessage(`{}`), nil)
	require.NotEqual(t, a, b)
}

func TestDeriveStepKey_ChangesOnWith(t *testing.T) {
	a, _ := DeriveStepKey(zero(), "0.1.0", "k", "m", json.RawMessage(`{"a":1}`), nil)
	b, _ := DeriveStepKey(zero(), "0.1.0", "k", "m", json.RawMessage(`{"a":2}`), nil)
	require.NotEqual(t, a, b)
}

func TestDeriveStepKey_AuxInputsAffectKey(t *testing.T) {
	a, _ := DeriveStepKey(zero(), "0.1.0", "k", "m", json.RawMessage(`{}`),
		[]modulekit.InputDigest{{Name: "f", Digest: "sha256:11"}})
	b, _ := DeriveStepKey(zero(), "0.1.0", "k", "m", json.RawMessage(`{}`),
		[]modulekit.InputDigest{{Name: "f", Digest: "sha256:22"}})
	require.NotEqual(t, a, b)
}

func TestDeriveStepKey_AuxInputsSortedStably(t *testing.T) {
	a, _ := DeriveStepKey(zero(), "0.1.0", "k", "m", json.RawMessage(`{}`),
		[]modulekit.InputDigest{{Name: "b", Digest: "1"}, {Name: "a", Digest: "2"}})
	b, _ := DeriveStepKey(zero(), "0.1.0", "k", "m", json.RawMessage(`{}`),
		[]modulekit.InputDigest{{Name: "a", Digest: "2"}, {Name: "b", Digest: "1"}})
	require.Equal(t, a, b)
}

func TestDeriveLayer0Key_DependsOnPin(t *testing.T) {
	a := DeriveLayer0Key("0.1.0", "x", "debian@sha256:11")
	b := DeriveLayer0Key("0.1.0", "x", "debian@sha256:22")
	require.NotEqual(t, a, b)
}

func TestDeriveLayer0Key_DependsOnName(t *testing.T) {
	a := DeriveLayer0Key("0.1.0", "client-base", "debian@sha256:11")
	b := DeriveLayer0Key("0.1.0", "server-base", "debian@sha256:11")
	require.NotEqual(t, a, b,
		"renaming the build must invalidate the cache chain")
}

func TestCanonicalJSON_NullInput(t *testing.T) {
	got, err := canonicalJSON(nil)
	require.NoError(t, err)
	require.Equal(t, []byte("null"), got)
}

func zero() (z [32]byte) { return }
