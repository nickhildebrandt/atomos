package systemdtimer

import (
	"encoding/json"
	"testing"

	"atomos/internal/modulekit"

	"github.com/stretchr/testify/require"
)

func TestValidate_RejectsEmpty(t *testing.T) {
	err := (&Config{}).Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "onCalendar")
}

func TestValidate_AcceptsAnyOneSchedule(t *testing.T) {
	require.NoError(t, (&Config{OnCalendar: "daily"}).Validate())
	require.NoError(t, (&Config{OnBootSec: "5min"}).Validate())
	require.NoError(t, (&Config{OnUnitActiveSec: "1h"}).Validate())
}

func TestValidate_RejectsBadName(t *testing.T) {
	require.Error(t, (&Config{OnCalendar: "daily", Name: "with/slash"}).Validate())
	require.Error(t, (&Config{OnCalendar: "daily", Name: "with space"}).Validate())
}

func TestTimerName(t *testing.T) {
	require.Equal(t, "nightly.timer", timerName("nightly", &Config{}))
	require.Equal(t, "explicit.timer", timerName("ignored", &Config{Name: "explicit"}))
	require.Equal(t, "explicit.timer", timerName("ignored", &Config{Name: "explicit.timer"}))
}

func TestGenerateTimerBody_RendersCoreFields(t *testing.T) {
	body := generateTimerBody(&Config{
		Description:     "Nightly maintenance",
		Unit:            "maintenance.service",
		OnCalendar:      "daily",
		OnUnitActiveSec: "23h",
		Persistent:      true,
	})
	for _, want := range []string{
		"Description=Nightly maintenance",
		"Unit=maintenance.service",
		"OnCalendar=daily",
		"OnUnitActiveSec=23h",
		"Persistent=true",
		"WantedBy=timers.target",
	} {
		require.Contains(t, body, want)
	}
}

func TestGenerateTimerBody_DefaultsTimersTarget(t *testing.T) {
	body := generateTimerBody(&Config{OnCalendar: "hourly"})
	require.Contains(t, body, "WantedBy=timers.target")
}

func TestGenerateTimerBody_IsDeterministic(t *testing.T) {
	cfg := &Config{OnCalendar: "daily", OnBootSec: "5min"}
	require.Equal(t, generateTimerBody(cfg), generateTimerBody(cfg))
}

func TestCompose_ReturnsSystemdUnitsSubStep(t *testing.T) {
	steps, err := Module{}.Compose("nightly", &Config{
		OnCalendar: "daily",
		Unit:       "maintenance.service",
	})
	require.NoError(t, err)
	require.Len(t, steps, 1)
	require.Equal(t, "unit", steps[0].ID)
	require.Equal(t, "systemd-units", steps[0].Module)
	raw, err := json.Marshal(steps[0].With)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"name":"nightly.timer"`)
	require.Contains(t, string(raw), "OnCalendar=daily")
	require.Contains(t, string(raw), "Unit=maintenance.service")
}

func TestCompose_RespectsExplicitEnableFalse(t *testing.T) {
	enable := false
	steps, _ := Module{}.Compose("t", &Config{OnCalendar: "daily", Enable: &enable})
	raw, _ := json.Marshal(steps[0].With)
	require.Contains(t, string(raw), `"enable":false`)
}

func TestModule_Identity(t *testing.T) {
	require.Equal(t, "systemd-timer", Module{}.ID())
	require.IsType(t, &Config{}, Module{}.NewConfig())
}

func TestModule_ImplementsComposer(t *testing.T) {
	_, ok := any(Module{}).(modulekit.Composer)
	require.True(t, ok)
}
