//go:build qemu

// Combined-image end-to-end test: drives `atomos test`'s code path
// (internal/testharness) end-to-end so the project's own QEMU smoke
// test and the user-facing CLI exercise exactly the same logic. The
// fixture YAML uses every module with its canonical configuration;
// the testharness augments it with the daemon, builds, boots, and
// runs the testrunner against every module's auto-derived assertions.
//
// One build, one boot, all assertions. Failures surface as named
// subtests so the operator sees `<module>:<facet>` immediately.
package qemu

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"atomos/internal/testharness"

	_ "atomos/internal/modules/all"

	"github.com/stretchr/testify/require"
)

// TestCombinedImage drives testharness.Run against a fixture YAML and
// reports each auto-derived assertion as a named subtest.
func TestCombinedImage(t *testing.T) {
	if _, err := exec.LookPath("qemu-system-x86_64"); err != nil {
		t.Skip("qemu-system-x86_64 not on PATH")
	}
	if _, err := testharness.FindOVMFCode(); err != nil {
		t.Skipf("OVMF firmware not available: %v", err)
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "atomos.yaml")
	require.NoError(t, os.WriteFile(cfgPath,
		[]byte(combinedYAML(dir)), 0o644))

	summary, err := testharness.Run(context.Background(), testharness.Opts{
		ConfigPath:    cfgPath,
		AtomosVersion: "test",
		CacheDir:      cacheDirForTest(),
		QEMUTimeout:   5 * time.Minute,
		Stdout:        testWriter{t},
	})
	if err != nil && len(summary.Results) == 0 {
		// Setup-time error (no results captured): fail outright.
		t.Fatalf("testharness.Run: %v", err)
	}

	for _, r := range summary.Results {
		r := r
		t.Run(r.Name, func(t *testing.T) {
			if r.Skipped {
				t.Skipf("skipped: %s", r.SkipReason)
			}
			if r.Err != nil {
				t.Fatalf("[%s/%s] %v", r.StepID, r.ModuleID, r.Err)
			}
		})
	}
}

// testWriter forwards testharness progress lines into the test log.
type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Logf("%s", string(p))
	return len(p), nil
}

// combinedYAML is the fixture: every module that has runtime-observable
// behaviour appears here with a canonical config. The harness appends
// the daemon-injection steps, so this YAML stays focused on what we
// want to assert about each module.
//
// Stage marker file used by the file-copy test in dir.
func combinedYAML(dir string) string {
	markerPath := filepath.Join(dir, "marker.txt")
	_ = os.WriteFile(markerPath,
		[]byte("atomos-filecopy-marker:thequickbrownfoxjumpsoverthelazydog\n"),
		0o644)
	return fmt.Sprintf(`schema: 1
name: combined
bootstrap:
  source: oci
  image: debian:stable
cache:
  dir: %s
  backend: auto
output:
  dir: %s
steps:
  - id: kernel
    module: kernel-install
    with:
      packages:
        - linux-image-amd64
        - systemd
        - systemd-sysv
        - systemd-boot-efi
        - fakeroot
  - id: tz
    module: timezone
    with: {timezone: Europe/Berlin}
  - id: lang
    module: locale
    with:
      generate: ["de_DE.UTF-8 UTF-8"]
      default: de_DE.UTF-8
  - id: kbd
    module: keyboard
    with:
      layout: de
      variant: nodeadkeys
      options: ["compose:ralt"]
  - id: extras
    module: apt-install
    with: {packages: [jq]}
  - id: accounts
    module: users
    with:
      groups:
        - {name: atomos, gid: 5000}
      users:
        - name: tester
          uid: 5001
          groups: [atomos]
          shell: /bin/bash
          password: secret123
  - id: marker
    module: file-copy
    with:
      entries:
        - {src: %s, dst: /etc/atomos-marker, mode: 0o600}
  - id: maintenance
    module: systemd-service
    with:
      description: Combined-image maintenance service
      execStart: /bin/true
      type: oneshot
      restart: "no"
  - id: nightly
    module: systemd-timer
    with:
      description: Trigger maintenance every night
      onCalendar: daily
      unit: maintenance.service
      persistent: true
  - id: host
    module: hostname
    with: {hostname: combined}
`,
		cacheDirForTest(),
		filepath.Join(dir, "artifacts"),
		markerPath)
}
