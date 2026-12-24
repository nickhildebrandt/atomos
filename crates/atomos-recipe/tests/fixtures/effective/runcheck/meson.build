# A run-check, as meson writes one, against the probe library (probe.c),
# found in the directory probe_dir names. meson-log-ran.txt: the directory
# as any other; meson-log.txt: the directory bind-mounted noexec, as a
# `link` input is laid, in a user and mount namespace (unshare -Urm) --
# the loader refuses to map the library and the check answers NO (127).
# atomos-build3, 2026-12-24, meson 1.7.0, GCC 14.
project('runcheck', 'c', meson_version: '>=1.1')
cc = meson.get_compiler('c')
probe = cc.find_library('probe', dirs: [get_option('probe_dir')])
ran = cc.run('int probe(void); int main(void) { return probe(); }', name: 'the probe library runs', dependencies: probe)
summary('probe runs', ran.returncode() == 0)
