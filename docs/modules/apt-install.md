# apt-install

Installs an arbitrary set of Debian packages into the rootfs.

`apt-get update` runs once per build of this step (cache invalidation
ensures it actually re-fetches when the package list changes); then
`apt-get install -y` is invoked with `--no-install-recommends` by
default to keep image size small.

## Parameters

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `packages` | `[]string` | — | Required. Names as understood by `apt-get install`. |
| `recommends` | `bool` | `false` | When `true`, drops `--no-install-recommends`. |

## Example

```yaml
- id: utils
  module: apt-install
  with:
    packages: [vim, htop, jq, rsync]
```

To pull recommends (useful for desktop packages that expect their
companions):

```yaml
- id: desktop-tools
  module: apt-install
  with:
    packages: [network-manager]
    recommends: true
```

## Auto-derived tests

**What is verified:** every requested package is actually installed
according to dpkg's own database — not just that an apt command
returned success during build.

For each entry in `packages`:

- `apt-install:dpkg-s/<pkg>` (level 2) — runs `dpkg -s <pkg>` and
  checks the output contains `Status: install ok installed`.

The module does not assert package versions (no version pins in the
schema). For "must be at least version X" guarantees, use a manual
[tests](tests.md) module step.

## See also

- [kernel-install](kernel-install.md) — also installs packages but with
  the kernel-specific dependency-suppression machinery atomos uses to
  skip initramfs-tools.
