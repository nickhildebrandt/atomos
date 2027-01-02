// SPDX-License-Identifier: Apache-2.0

//! What a request addresses, as atomos-s3 reads it from its `Host` and its
//! path (§7: every parser boundary; decision 0348, roadmap M23.1): the
//! input's first line a host, the rest a path as it came, percent-encoded;
//! read path-style or virtual-hosted under one configured domain, or
//! refused, never a panic. What is read names a bucket S3's rules allow
//! and a key of at most 1,024 bytes; and a key read, its `%` escaped again
//! and addressed both ways, reads as the same key.
//!
//! Checksums: none: a request is read whether it is signed or anonymous,
//! and SigV4's signature, where it has one, is `verify`'s to hold.

use atomos_s3::address::{self, Address, Domain, LONGEST_KEY};

/// The domain the target's service answers under.
const DOMAIN: &str = "s3.example.org";

/// One run: a host line, then the path.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (host, path) = text.split_once('\n').unwrap_or(("", text));
    let host = (!host.is_empty()).then_some(host);
    let domains: Vec<Domain> = vec![DOMAIN.parse().expect("the domain is a host name")];
    let Ok(Address::Object(bucket, key)) = address::read(host, path, &domains) else {
        return;
    };
    assert!(
        bucket.name().parse::<address::Bucket>().is_ok(),
        "a bucket read is one S3 allows"
    );
    assert!(
        !key.text().is_empty() && key.text().len() <= LONGEST_KEY,
        "a key read is within its bound"
    );
    // Each `%` escaped, and every other character as it is: what decodes
    // to the key once.
    let encoded = key.text().replace('%', "%25");
    let expected = Ok(Address::Object(bucket.clone(), key.clone()));
    assert_eq!(
        address::read(None, &format!("/{}/{encoded}", bucket.name()), &domains),
        expected,
        "a key escaped again reads as itself path-style"
    );
    assert_eq!(
        address::read(
            Some(&format!("{}.{DOMAIN}", bucket.name())),
            &format!("/{encoded}"),
            &domains
        ),
        expected,
        "a key escaped again reads as itself virtual-hosted"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
