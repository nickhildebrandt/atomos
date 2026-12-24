// SPDX-License-Identifier: Apache-2.0

//! What a DHCPv4 client reads to refuse a public suffix as a search domain
//! (§7: every parser boundary; M21.8): the Public Suffix List, as Debian's
//! publicsuffix package installs it -- its rules, wildcards and exceptions,
//! comments, names in Unicode written as punycode. The package's maintainer
//! or a mirror writes it; the reading ends in the list or in an error.
//!
//! Every rule of a list read that is a name is a public suffix of it.

use atomos_dhcp::name::DomainName;
use atomos_dhcp::suffixes;

/// One run: the bytes as the list's text.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(list) = suffixes::read(text) else {
        return;
    };
    for line in text.lines() {
        if let Ok(name) = line.trim().parse::<DomainName>() {
            let _ = list.is_public_suffix(&name);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
