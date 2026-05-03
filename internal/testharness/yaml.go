package testharness

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"atomos/internal/config"

	"sigs.k8s.io/yaml"
)

// augmentConfig returns a test-variant of cfg by appending the daemon
// injection steps and overriding the kernel cmdline. The original is
// not modified.
//
// The cmdline override is unconditional: `atomos test` always boots
// the image into multi-user.target on serial, regardless of what the
// production cmdline looks like. This decouples test reliability from
// every user's cmdline choices.
func augmentConfig(cfg *config.Config, testdHostPath, unitHostPath, outputDir string) (*config.Config, error) {
	out := *cfg
	out.Steps = append([]config.Step(nil), cfg.Steps...)
	// `atomos build --test` produces an ephemeral image — there is no
	// reason to scatter test artefacts under the user's `output.dir`.
	// We override Output.Dir to a per-run temp directory; the testharness
	// removes it on exit.
	out.Output.Dir = outputDir

	binStep, err := stepWith("_atomos-testd-bin", "file-copy", map[string]any{
		"entries": []map[string]any{{
			"src":  testdHostPath,
			"dst":  "/usr/local/bin/atomos-testd",
			"mode": 0o755,
		}},
	})
	if err != nil {
		return nil, err
	}
	svcStep, err := stepWith("_atomos-testd-svc", "systemd-units", map[string]any{
		"units": []map[string]any{{
			"name":   "atomos-testd.service",
			"src":    unitHostPath,
			"enable": true,
		}},
	})
	if err != nil {
		return nil, err
	}
	out.Steps = append(out.Steps, binStep, svcStep)

	// Override the cmdline: `atomos test` is independent of whatever
	// the production cmdline looks like.
	out.Output.UKI.Cmdline = []string{
		"rw",
		"console=tty0",
		"console=ttyS0",
		"systemd.unit=multi-user.target",
		"systemd.mask=serial-getty@ttyS0.service",
	}
	return &out, nil
}

// stepWith builds a config.Step by JSON-marshalling a Go map into the
// step's `with:` block. Used for synthesising the daemon injection
// steps so they go through exactly the same parse path as a
// hand-written YAML step.
func stepWith(id, module string, with map[string]any) (config.Step, error) {
	raw, err := json.Marshal(with)
	if err != nil {
		return config.Step{}, fmt.Errorf("marshal step %s: %w", id, err)
	}
	return config.Step{ID: id, Module: module, With: raw}, nil
}

// writeAugmentedYAML stages testdBinary and unitBody under dir, parses
// the user's YAML at userYAMLPath, augments it (output dir redirected
// into outputDir), marshals the result back to YAML, and writes it
// next to the staged files. Returns the path to the augmented YAML.
func writeAugmentedYAML(dir, userYAMLPath, outputDir string, testdBinary []byte, unitBody string) (string, error) {
	cfg, err := config.LoadFile(userYAMLPath)
	if err != nil {
		return "", err
	}
	testdPath := filepath.Join(dir, "atomos-testd")
	if err := os.WriteFile(testdPath, testdBinary, 0o755); err != nil {
		return "", err
	}
	unitPath := filepath.Join(dir, "atomos-testd.service")
	if err := os.WriteFile(unitPath, []byte(unitBody), 0o644); err != nil {
		return "", err
	}
	augmented, err := augmentConfig(cfg, testdPath, unitPath, outputDir)
	if err != nil {
		return "", err
	}
	body, err := yaml.Marshal(augmented)
	if err != nil {
		return "", fmt.Errorf("marshal augmented config: %w", err)
	}
	outPath := filepath.Join(dir, "atomos.test.yaml")
	if err := os.WriteFile(outPath, body, 0o644); err != nil {
		return "", err
	}
	return outPath, nil
}

// testdServiceUnit is the systemd unit that runs atomos-testd as part
// of multi-user.target.
const testdServiceUnit = `[Unit]
Description=atomos in-VM test daemon
DefaultDependencies=yes

[Service]
Type=simple
ExecStart=/usr/local/bin/atomos-testd
Restart=on-failure
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
`
