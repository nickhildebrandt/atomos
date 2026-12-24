// SPDX-License-Identifier: Apache-2.0

//! A proxy's address as `atomos build` reads it from the build machine's
//! `http_proxy`, `https_proxy` and `no_proxy` (§7: every parser boundary;
//! PF-3): the reading ends in a proxy or in an error, never in a panic.
//!
//! Checksums: none.

use atomos_https::Proxy;

/// One run: the bytes up to the first NUL as the proxy, after it as the
/// hosts it is not asked for -- read, or refused; then whether it takes a
/// few hosts, on a few ports.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (address, exempt) = text.split_once('\0').unwrap_or((text, ""));
    let Ok(proxy) = Proxy::read(address) else {
        return;
    };
    // An entry of no form is refused, never taken for a name.
    if let Ok(proxy) = proxy.sparing(exempt) {
        for (host, port) in [
            ("deb.debian.org", 80),
            ("10.1.2.3", 443),
            ("[fd00::1]", 8080),
            ("inside.example", 8080),
        ] {
            let _ = proxy.takes(host, port);
        }
        let _ = format!("{proxy} {proxy:?}");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
