package modulekit

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

type stubModule struct{ id string }

type stubConfig struct{}

func (stubConfig) Validate() error { return nil }
func (m *stubModule) ID() string   { return m.id }
func (m *stubModule) NewConfig() Config {
	return stubConfig{}
}
func (m *stubModule) Run(_ Context, _ Config) error { return nil }

func TestRegistry_RegisterAndGet(t *testing.T) {
	ResetForTesting()
	Register(&stubModule{id: "alpha"})
	require.Equal(t, "alpha", Get("alpha").ID())
	require.Nil(t, Get("missing"))
}

func TestRegistry_DuplicatePanics(t *testing.T) {
	ResetForTesting()
	Register(&stubModule{id: "dupe"})
	require.Panics(t, func() { Register(&stubModule{id: "dupe"}) })
}

func TestRegistry_IDsSorted(t *testing.T) {
	ResetForTesting()
	Register(&stubModule{id: "zebra"})
	Register(&stubModule{id: "alpha"})
	Register(&stubModule{id: "mike"})
	require.Equal(t, []string{"alpha", "mike", "zebra"}, IDs())
}

func TestRegistry_RegisteredSet(t *testing.T) {
	ResetForTesting()
	Register(&stubModule{id: "x"})
	set := RegisteredSet()
	require.True(t, set["x"])
	require.False(t, set["y"])
}

// ensure the Module interface compiles with the example types
func TestModule_InterfaceCompiles(t *testing.T) {
	var _ Module = &stubModule{}
	var _ Config = stubConfig{}
	_ = context.Background
}
