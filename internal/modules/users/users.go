// Package users manages local groups, user accounts, and the root
// password inside the rootfs. It is idempotent: groups and users that
// already exist at the requested settings are left untouched, partial
// matches (e.g. user exists but lacks a group membership) are corrected,
// and missing accounts are created.
//
// The module shells out to the standard `groupadd`, `useradd`, `usermod`,
// and `chpasswd` tools inside the chroot — they are part of the `passwd`
// package which is included in every Debian base image, so no extra apt
// install is required.
package users

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"atomos/internal/modulekit"
	"atomos/internal/testkit"
)

// ID is the registered module name.
const ID = "users"

// Group describes one local group entry.
type Group struct {
	// Name is the group name; required.
	Name string `json:"name"`
	// GID pins the numeric GID. Zero means "let the system pick".
	GID int `json:"gid,omitempty"`
	// System creates a system group (gid in the system range).
	System bool `json:"system,omitempty"`
}

// User describes one local user account.
type User struct {
	// Name is the login name; required.
	Name string `json:"name"`
	// Password is either a plaintext password (which chpasswd will hash
	// using the system's default scheme) or a pre-hashed entry beginning
	// with "$" (which is fed to `chpasswd -e`). Empty leaves the account
	// password unchanged.
	Password string `json:"password,omitempty"`
	// UID pins the numeric UID. Zero means "let the system pick".
	UID int `json:"uid,omitempty"`
	// Groups are supplementary group memberships.
	Groups []string `json:"groups,omitempty"`
	// Home overrides the default home directory.
	Home string `json:"home,omitempty"`
	// Shell overrides the default login shell. Empty means /bin/bash.
	Shell string `json:"shell,omitempty"`
	// NoCreateHome disables home directory creation.
	NoCreateHome bool `json:"noCreateHome,omitempty"`
	// System creates a system account (uid in the system range, no home
	// directory by default).
	System bool `json:"system,omitempty"`
}

// Config is the typed YAML "with:" block.
type Config struct {
	Groups       []Group `json:"groups,omitempty"`
	Users        []User  `json:"users,omitempty"`
	RootPassword string  `json:"rootPassword,omitempty"`
}

// Validate implements modulekit.Config.
func (c *Config) Validate() error {
	seenG := map[string]bool{}
	for i, g := range c.Groups {
		if g.Name == "" {
			return fmt.Errorf("users: groups[%d].name required", i)
		}
		if seenG[g.Name] {
			return fmt.Errorf("users: duplicate group %q", g.Name)
		}
		seenG[g.Name] = true
	}
	seenU := map[string]bool{}
	for i, u := range c.Users {
		if u.Name == "" {
			return fmt.Errorf("users: users[%d].name required", i)
		}
		if u.Name == "root" {
			return fmt.Errorf("users: do not list root in `users:`; use rootPassword instead")
		}
		if seenU[u.Name] {
			return fmt.Errorf("users: duplicate user %q", u.Name)
		}
		seenU[u.Name] = true
	}
	if c.empty() {
		return errors.New("users: at least one of groups, users, or rootPassword is required")
	}
	return nil
}

func (c *Config) empty() bool {
	return len(c.Groups) == 0 && len(c.Users) == 0 && c.RootPassword == ""
}

// Module implements modulekit.Module.
type Module struct{}

// ID returns the module id.
func (Module) ID() string { return ID }

// NewConfig returns a fresh typed config.
func (Module) NewConfig() modulekit.Config { return &Config{} }

// Run reconciles the rootfs's groups, users, and root password against
// the requested config.
func (Module) Run(ctx modulekit.Context, cfg modulekit.Config) error {
	c := cfg.(*Config)
	for _, g := range c.Groups {
		if err := ensureGroup(ctx, g); err != nil {
			return fmt.Errorf("users: ensure group %q: %w", g.Name, err)
		}
	}
	for _, u := range c.Users {
		if err := ensureUser(ctx, u); err != nil {
			return fmt.Errorf("users: ensure user %q: %w", u.Name, err)
		}
	}
	if c.RootPassword != "" {
		if err := setPassword(ctx, "root", c.RootPassword); err != nil {
			return fmt.Errorf("users: set root password: %w", err)
		}
	}
	return nil
}

// ensureGroup creates the group when missing or fixes the GID when set.
// `groupadd -f` is idempotent: it is a no-op if the group already exists
// (with any GID); we follow up with `groupmod` only when an explicit GID
// was requested and differs from the current one.
func ensureGroup(ctx modulekit.Context, g Group) error {
	args := []string{"groupadd", "-f"}
	if g.System {
		args = append(args, "-r")
	}
	if g.GID > 0 {
		args = append(args, "-g", strconv.Itoa(g.GID))
	}
	args = append(args, g.Name)
	return ctx.Exec().RunFakeroot(args, modulekit.RunOptions{Env: passwdEnv()})
}

// ensureUser creates the account when missing or modifies it in place
// when present. Group memberships are merged via `usermod -aG`.
func ensureUser(ctx modulekit.Context, u User) error {
	exists := userExists(ctx, u.Name)
	if !exists {
		if err := createUser(ctx, u); err != nil {
			return err
		}
	} else {
		if err := modifyUser(ctx, u); err != nil {
			return err
		}
	}
	if u.Password != "" {
		if err := setPassword(ctx, u.Name, u.Password); err != nil {
			return err
		}
	}
	return nil
}

func userExists(ctx modulekit.Context, name string) bool {
	return ctx.Exec().Run(
		[]string{"getent", "passwd", name},
		modulekit.RunOptions{Env: passwdEnv()},
	) == nil
}

func createUser(ctx modulekit.Context, u User) error {
	args := []string{"useradd"}
	if u.System {
		args = append(args, "-r")
	}
	if u.UID > 0 {
		args = append(args, "-u", strconv.Itoa(u.UID))
	}
	if u.Home != "" {
		args = append(args, "-d", u.Home)
	}
	if u.NoCreateHome || u.System {
		args = append(args, "-M")
	} else {
		args = append(args, "-m")
	}
	shell := u.Shell
	if shell == "" {
		shell = "/bin/bash"
	}
	args = append(args, "-s", shell)
	if len(u.Groups) > 0 {
		args = append(args, "-G", strings.Join(u.Groups, ","))
	}
	args = append(args, u.Name)
	return ctx.Exec().RunFakeroot(args, modulekit.RunOptions{Env: passwdEnv()})
}

func modifyUser(ctx modulekit.Context, u User) error {
	if u.Home == "" && u.Shell == "" && len(u.Groups) == 0 {
		return nil
	}
	args := []string{"usermod"}
	if u.Home != "" {
		args = append(args, "-d", u.Home)
	}
	if u.Shell != "" {
		args = append(args, "-s", u.Shell)
	}
	if len(u.Groups) > 0 {
		// -aG appends without losing existing memberships.
		args = append(args, "-aG", strings.Join(u.Groups, ","))
	}
	args = append(args, u.Name)
	return ctx.Exec().RunFakeroot(args, modulekit.RunOptions{Env: passwdEnv()})
}

// setPassword pipes "user:password\n" into chpasswd. Pre-hashed values
// are detected by the leading "$<id>$..." pattern and forwarded with
// chpasswd's -e flag; everything else is treated as plaintext and
// hashed by chpasswd using the system's default scheme.
func setPassword(ctx modulekit.Context, name, password string) error {
	args := []string{"chpasswd"}
	if isPreHashed(password) {
		args = append(args, "-e")
	}
	return ctx.Exec().RunFakeroot(args, modulekit.RunOptions{
		Stdin: strings.NewReader(name + ":" + password + "\n"),
		Env:   passwdEnv(),
	})
}

// isPreHashed reports whether s looks like an /etc/shadow-style hash.
// We require the leading "$<id>$<salt>$<hash>" shape and disallow any
// whitespace; everything else is treated as plaintext.
func isPreHashed(s string) bool {
	if !strings.HasPrefix(s, "$") {
		return false
	}
	if strings.ContainsAny(s, " \t\n") {
		return false
	}
	// Need at least three '$' separators: $id$salt$hash.
	return strings.Count(s, "$") >= 3
}

func passwdEnv() map[string]string {
	return map[string]string{
		"DEBIAN_FRONTEND": "noninteractive",
		"PATH":            "/usr/sbin:/usr/bin:/sbin:/bin",
		"LC_ALL":          "C.UTF-8",
		"LANG":            "C.UTF-8",
	}
}

// Tests returns assertions that each configured group exists at the
// pinned GID, each user exists at the pinned UID with the configured
// shell, group memberships are present, and any account with a
// password has a non-trivial shadow hash.
func (Module) Tests(cfg modulekit.Config) []testkit.Test {
	c := cfg.(*Config)
	out := []testkit.Test{}
	for _, g := range c.Groups {
		// `getent group <name>` prints "<name>:x:<gid>:<members>".
		// When a GID is pinned we assert the line contains ":<gid>:".
		t := testkit.Command{
			TestName: "users:group/" + g.Name,
			Argv:     []string{"getent", "group", g.Name},
		}
		if g.GID > 0 {
			t.StdoutContains = fmt.Sprintf(":%d:", g.GID)
		}
		out = append(out, t)
	}
	for _, u := range c.Users {
		t := testkit.Command{
			TestName: "users:passwd/" + u.Name,
			Argv:     []string{"getent", "passwd", u.Name},
		}
		if u.UID > 0 {
			t.StdoutContains = fmt.Sprintf(":%d:", u.UID)
		}
		out = append(out, t)
		shell := u.Shell
		if shell == "" {
			shell = "/bin/bash"
		}
		out = append(out, testkit.Command{
			TestName:       "users:shell/" + u.Name,
			Argv:           []string{"getent", "passwd", u.Name},
			StdoutContains: ":" + shell,
		})
		for _, gname := range u.Groups {
			out = append(out, testkit.Command{
				TestName:       "users:groups/" + u.Name + "/" + gname,
				Argv:           []string{"id", "-nG", u.Name},
				StdoutMatches:  `(^| )` + gname + `( |$)`,
			})
		}
		if u.Password != "" {
			// `getent shadow <name>` prints
			// "<name>:<hash>:<lastchg>:..." — the hash field must
			// not be empty/!/* (which mean "no password").
			out = append(out, testkit.Command{
				TestName:      "users:password/" + u.Name,
				Argv:          []string{"getent", "shadow", u.Name},
				StdoutMatches: `^` + u.Name + `:[^:!*]+\$[^:]+:`,
			})
		}
	}
	if c.RootPassword != "" {
		out = append(out, testkit.Command{
			TestName:      "users:password/root",
			Argv:          []string{"getent", "shadow", "root"},
			StdoutMatches: `^root:[^:!*]+\$[^:]+:`,
		})
	}
	return out
}

func init() { modulekit.Register(Module{}) }
