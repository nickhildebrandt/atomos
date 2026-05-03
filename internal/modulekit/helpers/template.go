package helpers

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"text/template"
)

// RenderTemplate reads srcPath, parses it as a Go text/template, executes
// it with data, and returns the rendered bytes.
//
// With nil or empty data, files containing no `{{ ... }}` actions pass
// through unchanged. The handler is configured with `missingkey=error`
// so a stray `{{ .foo }}` reference against a data set that does not
// define `.foo` fails the build with a clear error rather than rendering
// the literal string `<no value>` into the output.
//
// Modules that consume host-side config files (systemd unit files,
// network drop-ins, …) call this so atomos has a single, predictable
// templating step in front of every config file it ships into the
// rootfs. The data argument is a map[string]any today and will gain
// per-build globals once the variables system lands.
func RenderTemplate(srcPath string, data any) ([]byte, error) {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return nil, fmt.Errorf("template read %s: %w", srcPath, err)
	}
	t, err := template.New(srcPath).Option("missingkey=error").Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("template parse %s: %w", srcPath, err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("template execute %s: %w", srcPath, err)
	}
	return buf.Bytes(), nil
}

// FileDigest returns "sha256:<hex>" of the file at path. It is used by
// modules that consume host-side files to record an AuxInputs entry so
// the cache key changes when the underlying file is edited even if the
// YAML referencing it is not.
func FileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// HashString returns the hex sha256 digest of s. Used by modules
// that consume an inline string (e.g. a generated unit body) instead
// of a host file and want to record an AuxInputs entry that pins the
// cache key to the string's content.
func HashString(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
