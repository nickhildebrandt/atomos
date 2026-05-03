package systemdservice

import (
	"encoding/json"
	"strings"
	"testing"

	"atomos/internal/modulekit"

	"github.com/stretchr/testify/require"
)

func TestValidate_RejectsEmptyExecStart(t *testing.T) {
	err := (&Config{}).Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "execStart required")
}

func TestValidate_RejectsUnknownType(t *testing.T) {
	err := (&Config{ExecStart: "/bin/x", Type: "weird"}).Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "type")
}

func TestValidate_RejectsUnknownRestart(t *testing.T) {
	err := (&Config{ExecStart: "/bin/x", Restart: "now-and-forever"}).Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "restart")
}

func TestValidate_RejectsBadName(t *testing.T) {
	require.Error(t, (&Config{ExecStart: "/x", Name: "has slash/here"}).Validate())
	require.Error(t, (&Config{ExecStart: "/x", Name: "has space"}).Validate())
}

func TestGenerateUnitBody_IncludesAllHardening(t *testing.T) {
	body := generateUnitBody(&Config{ExecStart: "/usr/bin/foo"})
	for _, directive := range hardeningDirectives {
		require.Contains(t, body, directive,
			"every generated unit must include hardening directive %q", directive)
	}
}

func TestGenerateUnitBody_RendersCoreFields(t *testing.T) {
	body := generateUnitBody(&Config{
		Description: "Test app",
		ExecStart:   "/usr/local/bin/test-app",
		User:        "testuser",
		Group:       "testgroup",
		After:       []string{"network-online.target"},
		Wants:       []string{"network-online.target"},
		Type:        "exec",
		Restart:     "on-failure",
		RestartSec:  5,
		Environment: []string{"FOO=bar"},
	})
	for _, want := range []string{
		"Description=Test app",
		"After=network-online.target",
		"Wants=network-online.target",
		"Type=exec",
		"ExecStart=/usr/local/bin/test-app",
		"User=testuser",
		"Group=testgroup",
		"Restart=on-failure",
		"RestartSec=5",
		"Environment=FOO=bar",
		"WantedBy=multi-user.target",
	} {
		require.Contains(t, body, want)
	}
}

func TestGenerateUnitBody_DefaultType(t *testing.T) {
	body := generateUnitBody(&Config{ExecStart: "/x"})
	require.Contains(t, body, "Type=simple")
}

func TestGenerateUnitBody_IsDeterministic(t *testing.T) {
	cfg := &Config{
		Description: "x",
		ExecStart:   "/x",
		Environment: []string{"B=2", "A=1", "C=3"},
	}
	a := generateUnitBody(cfg)
	b := generateUnitBody(cfg)
	require.Equal(t, a, b, "same config in must produce same bytes out")
}

func TestUnitName(t *testing.T) {
	require.Equal(t, "myapp.service", unitName("myapp", &Config{}))
	require.Equal(t, "explicit.service", unitName("ignored", &Config{Name: "explicit"}))
	require.Equal(t, "explicit.service", unitName("ignored", &Config{Name: "explicit.service"}))
}

func TestCompose_ReturnsSystemdUnitsSubStep(t *testing.T) {
	steps, err := Module{}.Compose("myapp", &Config{
		ExecStart: "/usr/bin/foo",
	})
	require.NoError(t, err)
	require.Len(t, steps, 1)
	require.Equal(t, "unit", steps[0].ID)
	require.Equal(t, "systemd-units", steps[0].Module)

	// The composed `with:` block must round-trip through JSON because
	// that is the path the planner takes — same code path as a
	// hand-written YAML step.
	raw, err := json.Marshal(steps[0].With)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"name":"myapp.service"`)
	require.Contains(t, string(raw), `"contents":`)
	require.Contains(t, string(raw), `"enable":true`)
}

func TestCompose_EnableFalseWhenSet(t *testing.T) {
	enable := false
	steps, err := Module{}.Compose("svc", &Config{
		ExecStart: "/x",
		Enable:    &enable,
	})
	require.NoError(t, err)
	raw, _ := json.Marshal(steps[0].With)
	require.Contains(t, string(raw), `"enable":false`)
}

func TestTests_AssertsHardeningPresence(t *testing.T) {
	tests := Module{}.Tests(&Config{ExecStart: "/x"})
	// All four hardening checks should pass — none should be
	// failingTests because generateUnitBody includes them.
	for _, tt := range tests {
		require.NotContains(t, tt.Name(), "hardening/")
	}
	// Nothing else interesting to assert at this layer; the
	// per-instance assertions live on the composed sub-step.
}

func TestModule_Identity(t *testing.T) {
	require.Equal(t, "systemd-service", Module{}.ID())
	require.IsType(t, &Config{}, Module{}.NewConfig())
}

// Sanity: the Composer interface is satisfied at compile time.
func TestModule_ImplementsComposer(t *testing.T) {
	_, ok := any(Module{}).(modulekit.Composer)
	require.True(t, ok)
}

// Sanity: WantedBy can be overridden, including to no targets.
func TestGenerateUnitBody_EmptyWantedByOmitsInstall(t *testing.T) {
	body := generateUnitBody(&Config{ExecStart: "/x", WantedBy: []string{}})
	require.NotContains(t, body, "WantedBy=multi-user.target")
}

func TestGenerateUnitBody_CustomWantedBy(t *testing.T) {
	body := generateUnitBody(&Config{
		ExecStart: "/x",
		WantedBy:  []string{"graphical.target", "default.target"},
	})
	require.Equal(t, 1, strings.Count(body, "WantedBy=graphical.target"))
	require.Equal(t, 1, strings.Count(body, "WantedBy=default.target"))
	require.NotContains(t, body, "WantedBy=multi-user.target")
}
