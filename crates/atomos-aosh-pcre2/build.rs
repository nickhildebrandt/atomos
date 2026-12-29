// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29: PCRE2 is
// linked dynamically, the base line's libpcre2-32 found by pkg-config, and
// never built from bundled sources (CONTRIBUTING §3, decision 0300); only
// the 32-bit library, the code unit the Shell matches its text in.

fn main() {
    if let Err(error) = pkg_config::probe_library("libpcre2-32") {
        panic!(
            "libpcre2-32 is linked dynamically from the base line's pcre2 and was not found: {error}"
        );
    }
}
