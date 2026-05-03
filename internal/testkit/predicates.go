package testkit

import (
	"bytes"
	"fmt"
	"regexp"
)

// File asserts properties of a regular file inside the guest. Set
// only the fields that should be checked; zero values are ignored.
//
// Combinations: at most one of Equals / Contains / Matches should be
// set on a single instance — pick the strongest one that fits the
// assertion. Use Mode and Type alongside any of those, or alone.
type File struct {
	// TestName is the value Name() returns. Set explicitly so the
	// runner can report and skip by id. Convention: "<module>:<dst>".
	TestName string

	// Path is the absolute in-guest path to read.
	Path string

	// Equals checks for exact byte-for-byte match. Use for small
	// canonical files (/etc/hostname, /etc/timezone).
	Equals []byte

	// Contains asserts that this substring appears anywhere in the
	// file. Useful for verifying one line in /etc/hosts or one
	// XKBLAYOUT="..." entry in /etc/default/keyboard.
	Contains string

	// Matches asserts the regex matches the body. Compiled once at
	// test time (errors here surface as test failures).
	Matches string

	// Mode asserts the lower 12 bits (perm + setuid/setgid/sticky)
	// equal the value. Zero means "do not check".
	Mode uint32

	// Type asserts the inode kind ("file", "dir", "symlink",
	// "other"). Empty means "do not check".
	Type string
}

// Name implements Test.
func (f File) Name() string { return f.TestName }

// Run implements Test.
func (f File) Run(c Client) error {
	// File body checks first when relevant.
	if len(f.Equals) > 0 || f.Contains != "" || f.Matches != "" {
		body, err := c.ReadFile(f.Path)
		if err != nil {
			return fmt.Errorf("read %s: %w", f.Path, err)
		}
		if len(f.Equals) > 0 && !bytes.Equal(body, f.Equals) {
			return fmt.Errorf("%s: content mismatch:\n  want: %q\n  got:  %q",
				f.Path, string(f.Equals), string(body))
		}
		if f.Contains != "" && !bytes.Contains(body, []byte(f.Contains)) {
			return fmt.Errorf("%s: does not contain %q", f.Path, f.Contains)
		}
		if f.Matches != "" {
			re, err := regexp.Compile(f.Matches)
			if err != nil {
				return fmt.Errorf("regex %q: %w", f.Matches, err)
			}
			if !re.Match(body) {
				return fmt.Errorf("%s: does not match /%s/", f.Path, f.Matches)
			}
		}
	}
	// Mode / type checks via stat.
	if f.Mode != 0 || f.Type != "" {
		st, err := c.Stat(f.Path)
		if err != nil {
			return fmt.Errorf("stat %s: %w", f.Path, err)
		}
		if f.Mode != 0 && st.Mode&0o7777 != f.Mode&0o7777 {
			return fmt.Errorf("%s: mode 0%o, want 0%o",
				f.Path, st.Mode&0o7777, f.Mode&0o7777)
		}
		if f.Type != "" && st.Type != f.Type {
			return fmt.Errorf("%s: type %q, want %q", f.Path, st.Type, f.Type)
		}
	}
	return nil
}

// Link asserts that Path is a symlink whose target equals Target.
type Link struct {
	TestName string
	Path     string
	Target   string
}

// Name implements Test.
func (l Link) Name() string { return l.TestName }

// Run implements Test.
func (l Link) Run(c Client) error {
	got, err := c.ReadLink(l.Path)
	if err != nil {
		return fmt.Errorf("readlink %s: %w", l.Path, err)
	}
	if got != l.Target {
		return fmt.Errorf("%s: target %q, want %q", l.Path, got, l.Target)
	}
	return nil
}

// Command runs argv inside the guest and asserts on the result. Empty
// expectation fields are ignored.
type Command struct {
	TestName string
	Argv     []string
	// Stdin / Env / Dir are forwarded to the daemon's exec verb.
	Stdin []byte
	Env   map[string]string
	Dir   string

	// ExpectExit is the required exit code. Zero is the default and
	// the most common assertion. To allow any exit code, set
	// IgnoreExit.
	ExpectExit int
	IgnoreExit bool

	// StdoutEquals compares the stdout (after trimming a single
	// trailing newline) for exact equality. Use for one-line
	// commands like `hostname`, `systemctl is-active foo`.
	StdoutEquals string

	// StdoutContains asserts the substring is in the captured
	// stdout. Use for `dpkg -s X` (look for "Status: install ok").
	StdoutContains string

	// StderrContains asserts the substring is in stderr.
	StderrContains string

	// StdoutMatches is a regex applied to stdout.
	StdoutMatches string
}

// Name implements Test.
func (c Command) Name() string { return c.TestName }

// Run implements Test.
func (cm Command) Run(c Client) error {
	r, err := c.Exec(cm.Argv, ExecOptions{Stdin: cm.Stdin, Env: cm.Env, Dir: cm.Dir})
	if err != nil {
		return fmt.Errorf("exec %v: %w", cm.Argv, err)
	}
	if !cm.IgnoreExit && r.ExitCode != cm.ExpectExit {
		return fmt.Errorf("exec %v: exit %d, want %d (stderr=%q)",
			cm.Argv, r.ExitCode, cm.ExpectExit, string(r.Stderr))
	}
	if cm.StdoutEquals != "" {
		got := trimOneNewline(r.Stdout)
		if string(got) != cm.StdoutEquals {
			return fmt.Errorf("exec %v: stdout %q, want %q",
				cm.Argv, string(got), cm.StdoutEquals)
		}
	}
	if cm.StdoutContains != "" && !bytes.Contains(r.Stdout, []byte(cm.StdoutContains)) {
		return fmt.Errorf("exec %v: stdout missing %q (stdout=%q)",
			cm.Argv, cm.StdoutContains, string(r.Stdout))
	}
	if cm.StderrContains != "" && !bytes.Contains(r.Stderr, []byte(cm.StderrContains)) {
		return fmt.Errorf("exec %v: stderr missing %q", cm.Argv, cm.StderrContains)
	}
	if cm.StdoutMatches != "" {
		re, err := regexp.Compile(cm.StdoutMatches)
		if err != nil {
			return fmt.Errorf("regex %q: %w", cm.StdoutMatches, err)
		}
		// Trim a trailing newline so anchors like `$` match against
		// the last meaningful character; otherwise `^foo$` against
		// "foo\n" never matches and surprises the caller.
		stdout := trimOneNewline(r.Stdout)
		if !re.Match(stdout) {
			return fmt.Errorf("exec %v: stdout does not match /%s/ (stdout=%q)",
				cm.Argv, cm.StdoutMatches, string(stdout))
		}
	}
	return nil
}

// trimOneNewline removes at most one trailing \n (and the optional \r
// before it) so command-output comparisons against literal strings
// like "active" do not need to know whether the tool ended its line.
func trimOneNewline(b []byte) []byte {
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
		if n2 := len(b); n2 > 0 && b[n2-1] == '\r' {
			b = b[:n2-1]
		}
	}
	return b
}
