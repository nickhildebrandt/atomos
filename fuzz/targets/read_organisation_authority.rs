// SPDX-License-Identifier: Apache-2.0

//! An organisation's authority a project names, as atomos-pki reads one
//! (D-20261223-0652-4; §7: every parser boundary): the PEM a project gives,
//! its blocks' labels read for a private key or anything but one
//! certificate, then the certificate through atomos-cryptography down to
//! OpenSSL's decoder, judged an authority, within its days and of a key
//! strong enough. What reads says its name, its fingerprint and its end,
//! as the plan shows them, and its fingerprint is the certificate's. And
//! the same bytes as the pair a build keeps beside the project's keys,
//! read against the seed's P-384 authority under `office.example.com`
//! (D-20261224-1413-11): what reads is two certificates, the second of the
//! authority's key and signed by the first. And the bytes as an
//! authority's own `NameConstraints`, read and narrowed to the domain
//! (`ProjectDomain::held`): what reads counts for names within the domain
//! alone, and what it writes reads back as itself.

use std::sync::OnceLock;

use atomos_pki::domain::ProjectDomain;
use atomos_pki::organisation::{Authority, Constrained};

/// 2026-12-22 00:00:00 UTC: when the authority is judged.
const NOW: i64 = 1_797_897_600;

/// The authority and the domain a kept pair is read against: the seed's
/// P-384 root, under `office.example.com`.
fn held() -> &'static (Authority, ProjectDomain) {
    static HELD: OnceLock<(Authority, ProjectDomain)> = OnceLock::new();
    HELD.get_or_init(|| {
        (
            Authority::read(
                include_str!("../corpus/read_organisation_authority/p384-root.pem"),
                NOW,
            )
            .expect("the seed is an authority"),
            ProjectDomain::read("office.example.com").expect("a domain"),
        )
    })
}

/// One run: the bytes as an authority's own name constraints, as the text
/// a project gives, and as a kept pair.
fn exercise(data: &[u8]) {
    let (authority, domain) = held();
    if let Ok(narrowed) = domain.held(Some(data)) {
        assert!(!narrowed.names().is_empty());
        for name in narrowed.names() {
            assert!(
                domain.permits(name.strip_prefix('.').unwrap_or(name)),
                "{name}"
            );
        }
        assert_eq!(domain.held(Some(narrowed.der())), Ok(narrowed.clone()));
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(pair) = Constrained::read(text, authority, domain, NOW) {
        assert!(pair.cross().issued_by(pair.anchor()).expect("read"));
        assert_eq!(
            pair.cross()
                .public_key()
                .and_then(|key| key.der())
                .expect("a key"),
            authority
                .certificate()
                .public_key()
                .and_then(|key| key.der())
                .expect("a key")
        );
    }
    let Ok(authority) = Authority::read(text, NOW) else {
        return;
    };
    assert!(!authority.name().is_empty());
    assert!(authority.ends() >= NOW);
    let digest = authority
        .certificate()
        .fingerprint()
        .expect("a fingerprint");
    assert_eq!(
        authority.fingerprint(),
        atomos_cryptography::digest::colon_hex(&digest)
    );
    assert!(authority.certificate().is_authority());
    assert!(
        authority
            .certificate()
            .public_key()
            .expect("its key")
            .security_bits()
            >= atomos_pki::organisation::STRENGTH
    );
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_organisation_authority: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
