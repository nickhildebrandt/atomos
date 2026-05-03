//go:build qemu

// Combined-image end-to-end test: build ONE image that exercises every
// module with its canonical configuration, install the in-VM
// atomos-testd daemon as a systemd service, boot under QEMU with a
// virtio-serial channel wired to the daemon, then run typed Go
// assertions for each module against the daemon over that channel.
//
// One build, one boot, all assertions. Per-module isolated tests stay
// around only for variant configurations (e.g. different timezones)
// when those are added; today the matrix is one canonical config per
// module so the combined image covers everything.
package qemu

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"atomos/internal/atomostestd"
	"atomos/internal/engine"
	"atomos/internal/testdproto"
	"atomos/test/qemu/testclient"

	_ "atomos/internal/modules/all"

	"github.com/stretchr/testify/require"
)

// TestCombinedImage is the load-bearing module-coverage test. The
// subtest set covers every module that has runtime-observable behaviour;
// modules that only make on-disk changes (file-copy, systemd-units' unit
// files) are also exercised so we catch path-resolution regressions.
func TestCombinedImage(t *testing.T) {
	if _, err := exec.LookPath("qemu-system-x86_64"); err != nil {
		t.Skip("qemu-system-x86_64 not on PATH")
	}
	ovmfCode, err := FindOVMFCode()
	if err != nil {
		t.Skipf("OVMF firmware not available: %v", err)
	}
	require.True(t, atomostestd.Available(),
		"embedded atomos-testd binary missing — run `make build`")

	dir := t.TempDir()
	mfst, ukiPath := buildCombinedImage(t, dir)
	t.Logf("built UKI %s (%d bytes)", ukiPath, mustSize(t, ukiPath))

	sock := filepath.Join(dir, "testd.sock")
	cancelQEMU := startQEMU(t, ukiPath, ovmfCode, dir, sock)
	defer cancelQEMU()

	c, err := testclient.Dial(sock, 60*time.Second)
	require.NoError(t, err, "could not connect to testd over virtio-serial")
	defer c.Close()

	// Run all assertions, then shut down cleanly via the daemon.
	t.Run("hostname", func(t *testing.T) { assertHostname(t, c) })
	t.Run("timezone", func(t *testing.T) { assertTimezone(t, c) })
	t.Run("locale", func(t *testing.T) { assertLocale(t, c) })
	t.Run("keyboard", func(t *testing.T) { assertKeyboard(t, c) })
	t.Run("users", func(t *testing.T) { assertUsers(t, c) })
	t.Run("apt-install", func(t *testing.T) { assertAptInstall(t, c) })
	t.Run("file-copy", func(t *testing.T) { assertFileCopy(t, c) })
	t.Run("systemd-units", func(t *testing.T) { assertSystemdUnits(t, c) })

	require.NoError(t, c.Shutdown(), "daemon shutdown")

	_ = mfst // currently unused; kept for future per-module manifest
	// inspections.
}

// ---- assertions -------------------------------------------------------

func assertHostname(t *testing.T, c *testclient.Client) {
	require.Equal(t, "combined\n", string(c.MustReadFile(t, "/etc/hostname")))

	hosts := string(c.MustReadFile(t, "/etc/hosts"))
	require.Contains(t, hosts, "127.0.0.1\tlocalhost")
	require.Contains(t, hosts, "127.0.1.1\tcombined")

	r := c.MustExec(t, []string{"hostname"})
	require.Equal(t, 0, r.ExitCode)
	require.Equal(t, "combined", strings.TrimSpace(string(r.Stdout)))
}

func assertTimezone(t *testing.T, c *testclient.Client) {
	require.Equal(t, "Europe/Berlin\n", string(c.MustReadFile(t, "/etc/timezone")))
	require.Equal(t, "/usr/share/zoneinfo/Europe/Berlin",
		c.MustReadLink(t, "/etc/localtime"))
	r := c.MustExec(t, []string{"date", "+%Z"})
	require.Equal(t, 0, r.ExitCode)
	tzName := strings.TrimSpace(string(r.Stdout))
	require.Contains(t, []string{"CET", "CEST"}, tzName,
		"expected CET/CEST, got %q", tzName)
}

func assertLocale(t *testing.T, c *testclient.Client) {
	def := string(c.MustReadFile(t, "/etc/default/locale"))
	require.Contains(t, def, "LANG=de_DE.UTF-8")

	avail := c.MustExec(t, []string{"locale", "-a"})
	require.Equal(t, 0, avail.ExitCode)
	require.Regexp(t, `(?i)de_DE\.utf-?8`, string(avail.Stdout))

	// Login shell sees LANG: Debian's /etc/profile.d/locale.sh sources
	// /etc/default/locale.
	got := c.MustExec(t, []string{"bash", "-lc", "echo \"$LANG\""})
	require.Equal(t, 0, got.ExitCode)
	require.Equal(t, "de_DE.UTF-8", strings.TrimSpace(string(got.Stdout)))
}

func assertKeyboard(t *testing.T, c *testclient.Client) {
	body := string(c.MustReadFile(t, "/etc/default/keyboard"))
	require.Contains(t, body, `XKBLAYOUT="de"`)
	require.Contains(t, body, `XKBVARIANT="nodeadkeys"`)
	require.Contains(t, body, `XKBOPTIONS="compose:ralt"`)
}

func assertUsers(t *testing.T, c *testclient.Client) {
	g := c.MustExec(t, []string{"getent", "group", "atomos"})
	require.Equal(t, 0, g.ExitCode)
	require.Contains(t, string(g.Stdout), ":5000:")

	u := c.MustExec(t, []string{"getent", "passwd", "tester"})
	require.Equal(t, 0, u.ExitCode)
	fields := strings.Split(strings.TrimSpace(string(u.Stdout)), ":")
	require.GreaterOrEqual(t, len(fields), 7)
	require.Equal(t, "5001", fields[2])
	require.Equal(t, "/bin/bash", fields[6])

	gids := c.MustExec(t, []string{"id", "-nG", "tester"})
	require.Equal(t, 0, gids.ExitCode)
	require.Contains(t, strings.Fields(string(gids.Stdout)), "atomos")

	shadow := c.MustExec(t, []string{"getent", "shadow", "tester"})
	require.Equal(t, 0, shadow.ExitCode)
	hash := strings.Split(string(shadow.Stdout), ":")
	require.GreaterOrEqual(t, len(hash), 2)
	require.NotEqual(t, "", hash[1])
	require.NotEqual(t, "!", hash[1])
	require.NotEqual(t, "*", hash[1])
}

func assertAptInstall(t *testing.T, c *testclient.Client) {
	r := c.MustExec(t, []string{"dpkg", "-s", "jq"})
	require.Equal(t, 0, r.ExitCode, "dpkg -s jq failed: %s", string(r.Stderr))

	out := c.MustExec(t, []string{"jq", "-r", ".k"},
		testclient.WithStdin([]byte(`{"k":"v"}`)))
	require.Equal(t, 0, out.ExitCode)
	require.Equal(t, "v", strings.TrimSpace(string(out.Stdout)))
}

func assertFileCopy(t *testing.T, c *testclient.Client) {
	body := c.MustReadFile(t, "/etc/atomos-marker")
	require.Equal(t, "atomos-filecopy-marker:thequickbrownfoxjumpsoverthelazydog\n",
		string(body))

	fi := c.MustStat(t, "/etc/atomos-marker")
	require.Equal(t, "file", fi.Type)
	require.Equal(t, uint32(0o600), fi.Mode&0o777,
		"mode: got %o, want 0600", fi.Mode)
}

func assertSystemdUnits(t *testing.T, c *testclient.Client) {
	// The unit file we installed exists with the rendered content.
	body := string(c.MustReadFile(t, "/etc/systemd/system/atomos-testd.service"))
	require.Contains(t, body, "ExecStart=/usr/local/bin/atomos-testd")

	// systemctl is-enabled returns 0 + "enabled".
	en := c.MustExec(t, []string{"systemctl", "is-enabled", "atomos-testd.service"})
	require.Equal(t, 0, en.ExitCode)
	require.Equal(t, "enabled", strings.TrimSpace(string(en.Stdout)))

	// systemctl is-active returns 0 + "active" — proves the daemon's own
	// service unit considers itself running, which is also exactly the
	// fact you cannot deny if you got an RPC reply at all.
	ac := c.MustExec(t, []string{"systemctl", "is-active", "atomos-testd.service"})
	require.Equal(t, 0, ac.ExitCode)
	require.Equal(t, "active", strings.TrimSpace(string(ac.Stdout)))
}

// ---- build / boot helpers --------------------------------------------

// buildCombinedImage stages the daemon binary, the unit file, and the
// file-copy marker payload into a per-test scratch directory, writes
// the YAML, and runs the build.
func buildCombinedImage(t *testing.T, dir string) (mfst any, ukiPath string) {
	t.Helper()

	// Stage the daemon binary out of the embedded blob.
	testdPath := filepath.Join(dir, "atomos-testd")
	require.NoError(t, os.WriteFile(testdPath, atomostestd.Binary, 0o755))

	// Stage the daemon's systemd unit file (host-side, will be templated
	// + installed by the systemd-units module).
	unitPath := filepath.Join(dir, "atomos-testd.service")
	require.NoError(t, os.WriteFile(unitPath, []byte(testdServiceUnit), 0o644))

	// Stage the file-copy marker.
	markerPath := filepath.Join(dir, "marker.txt")
	require.NoError(t, os.WriteFile(markerPath,
		[]byte("atomos-filecopy-marker:thequickbrownfoxjumpsoverthelazydog\n"),
		0o644))

	cfgPath := filepath.Join(dir, "atomos.yaml")
	require.NoError(t, os.WriteFile(cfgPath,
		[]byte(combinedYAML(dir, testdPath, unitPath, markerPath)), 0o644))

	m, _, err := engine.BuildAll(context.Background(), engine.Opts{
		ConfigPath:    cfgPath,
		AtomosVersion: "test",
	})
	require.NoError(t, err)
	return m, filepath.Join(dir, "artifacts", m.Outputs.UKI.Path)
}

// startQEMU launches QEMU in the background with a virtio-serial port
// wired to a unix socket. Returns a cancel function that kills QEMU
// and waits for it to exit. The kernel cmdline pins multi-user.target
// (no display manager) and routes /dev/console to the *first* serial
// port (ttyS0) so we can still see kernel/systemd messages on stdio
// for debugging.
func startQEMU(t *testing.T, ukiPath, ovmfCode, dir, sock string) func() {
	t.Helper()
	varsPath := filepath.Join(dir, "OVMF_VARS.fd")
	require.NoError(t, CopyOVMFVars(varsPath))

	args := []string{
		"-machine", "q35,accel=kvm:tcg",
		"-cpu", "host",
		"-m", "2G",
		"-drive", "if=pflash,format=raw,readonly=on,file=" + ovmfCode,
		"-drive", "if=pflash,format=raw,file=" + varsPath,
		"-kernel", ukiPath,
		"-display", "none",
		"-monitor", "none",
		"-serial", "stdio",
		"-no-reboot",
		// Virtio-serial channel for the testd daemon. QEMU listens on
		// `sock`; the host's testclient connects to it. Inside the
		// guest it appears as /dev/virtio-ports/org.atomos.testd.
		"-device", "virtio-serial-pci,id=vs0",
		"-chardev", "socket,id=testd,path=" + sock + ",server=on,wait=off",
		"-device", "virtserialport,bus=vs0.0,chardev=testd,name=" + testdproto.VirtioSerialName,
	}
	t.Logf("qemu argv: %v", args)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	cmd := exec.CommandContext(ctx, "qemu-system-x86_64", args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	require.NoError(t, cmd.Start())

	return func() {
		cancel()
		_ = cmd.Wait()
		t.Logf("---- QEMU output (last 4000 chars) ----\n%s\n----",
			tail(out.String(), 4000))
	}
}

// testdServiceUnit is the systemd unit that runs atomos-testd as part
// of multi-user.target. The unit needs to start before our test client
// dials, but multi-user.target is the natural sync point: by the time
// a typical service has finished starting, the daemon's parent target
// is reached and we can talk to it.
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

// combinedYAML assembles the YAML for one combined-image build. Each
// module appears once with its canonical configuration; the trailing
// file-copy + systemd-units steps stage the daemon and its unit.
//
// The `with:` blocks use flow-style YAML (`{...}`) where it fits on
// one line so the YAML stays compact and grep-friendly when this is
// dumped into a test log.
func combinedYAML(dir, testdPath, unitPath, markerPath string) string {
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
  initramfs:
    compression: zstd
    level: 3
  uki:
    cmdline:
      - rw
      - console=tty0
      - console=ttyS0
      - systemd.unit=multi-user.target
      - systemd.mask=serial-getty@ttyS0.service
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
  - id: testd-bin
    module: file-copy
    with:
      entries:
        - {src: %s, dst: /usr/local/bin/atomos-testd, mode: 0o755}
  - id: testd-svc
    module: systemd-units
    with:
      units:
        - name: atomos-testd.service
          src: %s
          enable: true
  - id: host
    module: hostname
    with: {hostname: combined}
`,
		cacheDirForTest(),
		filepath.Join(dir, "artifacts"),
		markerPath, testdPath, unitPath)
}
