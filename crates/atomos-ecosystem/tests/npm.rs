// SPDX-License-Identifier: Apache-2.0

//! npm's lock read and pinned (decision 0326 point 21): what a lock of every
//! kind of entry npm writes pins, each refusal the decision names as a
//! breaker of its own, every refusal of a lock said at once, the lock's
//! bounds, and any lock read or refused without a panic.

use atomos_ecosystem::npm::{Error, LARGEST, Lock, MOST};
use atomos_ecosystem::{Admitted, Integrity, Pinned, Platform, Refusal, Refused};
use proptest::prelude::*;

/// A SHA-512 as Subresource Integrity writes it, of `byte` repeated.
fn sha512(byte: u8) -> String {
    format!(
        "sha512-{}",
        atomos_cryptography::base64::encode(&[byte; 64])
    )
}

/// A lock of version 3 holding `packages`, each `"place": {fields}`.
fn lock(packages: &[(&str, String)]) -> Vec<u8> {
    let entries: Vec<String> = std::iter::once("\"\": {\"name\": \"page\"}".to_owned())
        .chain(
            packages
                .iter()
                .map(|(place, fields)| format!("{place:?}: {{{fields}}}")),
        )
        .collect();
    format!(
        "{{\"name\": \"page\", \"lockfileVersion\": 3, \"requires\": true, \"packages\": {{{}}}}}",
        entries.join(", ")
    )
    .into_bytes()
}

/// An entry from the registry, as npm writes one.
fn registry(name: &str, version: &str, byte: u8) -> String {
    let file = name.rsplit('/').next().unwrap_or(name);
    format!(
        "\"version\": {version:?}, \"resolved\": \"https://registry.npmjs.org/{name}/-/{file}-{version}.tgz\", \"integrity\": {:?}, \"license\": \"MIT\"",
        sha512(byte)
    )
}

/// The pin `registry` writes.
fn pinned(place: &str, name: &str, version: &str, byte: u8, install_script: bool) -> Pinned {
    let file = name.rsplit('/').next().unwrap_or(name);
    Pinned {
        entry: place.to_owned(),
        name: name.to_owned(),
        version: version.to_owned(),
        url: format!("https://registry.npmjs.org/{name}/-/{file}-{version}.tgz"),
        integrity: Integrity::Sha512([byte; 64]),
        install_script,
    }
}

/// Verifies: REQ-ECOSYSTEM-1, REQ-ECOSYSTEM-2. Technique: partition -- one
/// entry of every kind npm writes: the project, a package, a scoped one, one
/// nested in another's place, an alias, one with an install script, one
/// bundled inside another's file, one the project bundles itself, a workspace's member and its link, an
/// archive in the project's tree, and optional packages for this platform
/// and for others. Oracle: reference -- npm's documentation of the lock and
/// npm-install-checks' platform check, as the module says them.
#[test]
fn a_lock_of_every_kind_of_entry_pins_exactly_the_files_npm_would_fetch() {
    let packages = [
        ("node_modules/a", registry("a", "1.0.0", 1)),
        ("node_modules/@scope/b", registry("@scope/b", "2.0.0", 2)),
        ("node_modules/a/node_modules/c", registry("c", "3.0.0", 3)),
        (
            "node_modules/alias",
            format!("\"name\": \"real\", {}", registry("real", "4.0.0", 4)),
        ),
        (
            "node_modules/native",
            format!(
                "{}, \"hasInstallScript\": true",
                registry("native", "5.0.0", 5)
            ),
        ),
        (
            "node_modules/a/node_modules/inside",
            "\"version\": \"6.0.0\", \"inBundle\": true".to_owned(),
        ),
        (
            "node_modules/carried",
            format!(
                "{}, \"inBundle\": true",
                registry("carried", "1.0.0", 10)
            ),
        ),
        (
            "packages/web",
            "\"name\": \"web\", \"version\": \"0.1.0\", \"dependencies\": {\"a\": \"^1\"}"
                .to_owned(),
        ),
        (
            "node_modules/web",
            "\"resolved\": \"packages/web\", \"link\": true".to_owned(),
        ),
        (
            "node_modules/vendored",
            "\"version\": \"1.0.0\", \"resolved\": \"file:vendor/vendored-1.0.0.tgz\", \"integrity\": \"sha512-x\""
                .to_owned(),
        ),
        (
            "node_modules/@esbuild/linux-x64",
            format!(
                "{}, \"optional\": true, \"os\": [\"linux\"], \"cpu\": [\"x64\"]",
                registry("@esbuild/linux-x64", "0.25.0", 7)
            ),
        ),
        (
            "node_modules/@esbuild/darwin-arm64",
            format!(
                "{}, \"optional\": true, \"os\": [\"darwin\"], \"cpu\": [\"arm64\"]",
                registry("@esbuild/darwin-arm64", "0.25.0", 8)
            ),
        ),
        (
            "node_modules/@img/linux-x64-musl",
            format!(
                "{}, \"optional\": true, \"os\": \"linux\", \"cpu\": \"x64\", \"libc\": [\"musl\"]",
                registry("@img/linux-x64-musl", "1.0.0", 9)
            ),
        ),
    ];
    let pins = Lock::read(&lock(&packages))
        .expect("read")
        .pins(&Admitted::new([], Platform::BUILD))
        .expect("pinned");
    // In the lock's order, which is its places' order.
    assert_eq!(
        pins.downloads,
        [
            pinned(
                "node_modules/@esbuild/linux-x64",
                "@esbuild/linux-x64",
                "0.25.0",
                7,
                false
            ),
            pinned("node_modules/@scope/b", "@scope/b", "2.0.0", 2, false),
            pinned("node_modules/a", "a", "1.0.0", 1, false),
            pinned("node_modules/a/node_modules/c", "c", "3.0.0", 3, false),
            pinned("node_modules/alias", "real", "4.0.0", 4, false),
            pinned("node_modules/carried", "carried", "1.0.0", 10, false),
            pinned("node_modules/native", "native", "5.0.0", 5, true),
        ]
    );
    assert_eq!(
        pins.own,
        ["node_modules/vendored", "node_modules/web", "packages/web"]
    );
    assert_eq!(
        pins.elsewhere,
        [
            "node_modules/@esbuild/darwin-arm64",
            "node_modules/@img/linux-x64-musl"
        ]
    );
}

/// Verifies: REQ-ECOSYSTEM-3, REQ-ECOSYSTEM-4. Technique: partition -- one
/// entry of each class decision 0326 point 21 refuses, all in one lock
/// beside one it admits. Oracle: specification -- the decision: every
/// refused entry named with its reason, and the lock refused whole, in one
/// answer.
#[test]
fn every_entry_the_decision_refuses_is_named_with_its_reason_in_one_answer() {
    let hash = sha512(1);
    let with = |resolved: &str| {
        format!("\"version\": \"1.0.0\", \"resolved\": {resolved:?}, \"integrity\": {hash:?}")
    };
    let packages = [
        ("node_modules/fine", registry("fine", "1.0.0", 1)),
        ("node_modules/file", with("file:../vendor/file-1.0.0.tgz")),
        ("node_modules/git", with("git+ssh://git@github.com/a/git.git#0123456789abcdef")),
        ("node_modules/plain", with("http://registry.npmjs.org/plain/-/plain-1.0.0.tgz")),
        ("node_modules/elsewhere", with("https://npm.example.org/elsewhere-1.0.0.tgz")),
        ("node_modules/credential", with("https://token@registry.npmjs.org/c/-/c-1.0.0.tgz")),
        (
            "node_modules/weak",
            "\"version\": \"1.0.0\", \"resolved\": \"https://registry.npmjs.org/weak/-/weak-1.0.0.tgz\", \"integrity\": \"sha1-Zm9vYmFyYmF6Zm9vYmFyYmF6MTI=\"".to_owned(),
        ),
        (
            "node_modules/unhashed",
            "\"version\": \"1.0.0\", \"resolved\": \"https://registry.npmjs.org/unhashed/-/unhashed-1.0.0.tgz\"".to_owned(),
        ),
        ("node_modules/nowhere", format!("\"version\": \"1.0.0\", \"integrity\": {hash:?}")),
        ("node_modules/outside", "\"resolved\": \"../shared\", \"link\": true".to_owned()),
        ("node_modules/dangling", "\"link\": true".to_owned()),
        ("node_modules/bundled/../up", "\"inBundle\": true".to_owned()),
        (
            "node_modules/newer",
            format!(
                "\"version\": \"1.0.0\", \"resolved\": \"https://registry.npmjs.org/newer/-/newer-1.0.0.tgz\", \"integrity\": \"sha256-{} sha384-AAAA\"",
                atomos_cryptography::base64::encode(&[1; 32])
            ),
        ),
        ("../vendor/up", registry("up", "1.0.0", 2)),
        ("node_modules/broken", "\"version\": \"1.0.0\", \"resolved\": \"https://registry.npmjs.org/b.tgz\", \"integrity\": \"sha512-short\"".to_owned()),
    ];
    let Err(refusals) = Lock::read(&lock(&packages))
        .expect("read")
        .pins(&Admitted::new([], Platform::BUILD))
    else {
        panic!("the lock is refused");
    };
    let refused = |entry: &str, refusal: Refusal| Refused {
        entry: entry.to_owned(),
        refusal,
    };
    assert_eq!(
        refusals.refused(),
        [
            refused("../vendor/up", Refusal::Path("../vendor/up".to_owned())),
            refused(
                "node_modules/broken",
                Refusal::MalformedHash("sha512-short".to_owned())
            ),
            refused(
                "node_modules/bundled/../up",
                Refusal::Path("node_modules/bundled/../up".to_owned())
            ),
            refused("node_modules/credential", Refusal::Credential),
            refused("node_modules/dangling", Refusal::NoAddress),
            refused(
                "node_modules/elsewhere",
                Refusal::UndeclaredHost("npm.example.org".to_owned())
            ),
            refused(
                "node_modules/file",
                Refusal::Path("file:../vendor/file-1.0.0.tgz".to_owned())
            ),
            refused(
                "node_modules/git",
                Refusal::VersionControl(
                    "git+ssh://git@github.com/a/git.git#0123456789abcdef".to_owned()
                )
            ),
            refused(
                "node_modules/newer",
                Refusal::UnsupportedHash("sha384".to_owned())
            ),
            refused("node_modules/nowhere", Refusal::NoAddress),
            refused(
                "node_modules/outside",
                Refusal::Path("../shared".to_owned())
            ),
            refused(
                "node_modules/plain",
                Refusal::PlainHttp("http://registry.npmjs.org/plain/-/plain-1.0.0.tgz".to_owned())
            ),
            refused("node_modules/unhashed", Refusal::NoHash),
            refused("node_modules/weak", Refusal::WeakHash("sha1".to_owned())),
        ]
    );
    let said = refusals.to_string();
    assert!(
        said.starts_with("14 entries of the lock are not pinned\n"),
        "{said}"
    );
    assert!(
        said.contains(
            "\n  node_modules/weak: it is pinned by sha1, weaker than the SHA-512 or SHA-256"
        ),
        "{said}"
    );
}

/// Verifies: REQ-ECOSYSTEM-4. Technique: partition -- an entry pinned by
/// SHA-1 alone, as npm keeps an old package's on every refresh. Oracle:
/// specification -- the coordinator's ruling of 2026-12-26: refused by
/// name, the refusal saying the way out npm takes, tried once with npm
/// 11.21.3 (an entry taken out is resolved afresh with the registry's
/// SHA-512; a refresh keeps the SHA-1).
#[test]
fn an_entry_pinned_by_sha_1_alone_is_refused_with_the_way_out_npm_takes() {
    let packages = [(
        "node_modules/is-number",
        "\"version\": \"7.0.0\", \"resolved\": \"https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz\", \"integrity\": \"sha1-dTU0W4lnNNX4DE0GxQlVUnoU8Ss=\"".to_owned(),
    )];
    let Err(refusals) = Lock::read(&lock(&packages))
        .expect("read")
        .pins(&Admitted::new([], Platform::BUILD))
    else {
        panic!("the lock is refused");
    };
    let said = refusals.to_string();
    assert!(
        said.contains(
            "take the entry out of package-lock.json and run `npm install --package-lock-only`, \
             and npm resolves it afresh with the SHA-512 the registry publishes"
        ),
        "{said}"
    );
}

/// Verifies: REQ-ECOSYSTEM-3. Technique: state-transition -- the same
/// entry refused, then pinned once the project declares its host, written
/// as DNS compares it. Oracle: specification -- decision 0326 point 21, "or
/// from a host the project declares".
#[test]
fn a_host_the_project_declares_is_admitted_and_no_other() {
    let packages = [(
        "node_modules/private",
        format!(
            "\"version\": \"1.0.0\", \"resolved\": \"https://npm.example.org/private-1.0.0.tgz\", \"integrity\": {:?}",
            sha512(5)
        ),
    )];
    let read = Lock::read(&lock(&packages)).expect("read");
    assert!(read.pins(&Admitted::new([], Platform::BUILD)).is_err());
    let declaring = Admitted::new(["Npm.Example.org."], Platform::BUILD);
    let pins = read.pins(&declaring).expect("pinned");
    assert_eq!(pins.downloads.len(), 1);
    assert_eq!(
        pins.downloads[0].url,
        "https://npm.example.org/private-1.0.0.tgz"
    );
}

/// Verifies: REQ-ECOSYSTEM-2. Technique: boundary -- the optional package
/// for another platform is fetched where the build is that platform.
/// Oracle: reference -- npm-install-checks' platform check, which npm skips
/// only what it cannot install by.
#[test]
fn an_optional_package_is_fetched_where_the_build_is_its_platform() {
    let packages = [(
        "node_modules/@esbuild/linux-arm64",
        format!(
            "{}, \"optional\": true, \"os\": [\"linux\"], \"cpu\": [\"arm64\"]",
            registry("@esbuild/linux-arm64", "0.25.0", 6)
        ),
    )];
    let read = Lock::read(&lock(&packages)).expect("read");
    let on_x64 = read
        .pins(&Admitted::new([], Platform::BUILD))
        .expect("pinned");
    assert_eq!(on_x64.elsewhere, ["node_modules/@esbuild/linux-arm64"]);
    let on_arm = Admitted::new(
        [],
        Platform {
            cpu: "arm64",
            ..Platform::BUILD
        },
    );
    let on_arm = read.pins(&on_arm).expect("pinned");
    assert_eq!(on_arm.downloads.len(), 1);
    assert_eq!(on_arm.elsewhere, Vec::<String>::new());
}

/// Verifies: REQ-ECOSYSTEM-5. Technique: boundary, partition -- what is not
/// a lock atomos reads: the format's first version, a later one without
/// its packages, JSON of another shape, no JSON, one byte past the largest,
/// one package past the most. Oracle: specification -- the bounds the
/// module states, each refusal of its kind.
#[test]
fn what_is_no_lock_atomos_reads_is_refused_by_its_kind() {
    let version_1 = br#"{"name": "old", "lockfileVersion": 1, "dependencies": {}}"#;
    let error = Lock::read(version_1).expect_err("refused");
    assert!(
        matches!(error, Error::Version(1)),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error
            .to_string()
            .contains("npm install --package-lock-only")
    );

    let unpackaged = Lock::read(br#"{"lockfileVersion": 3}"#).expect_err("refused");
    assert!(
        matches!(unpackaged, Error::Unpackaged(3)),
        "{}",
        atomos_error::said(&unpackaged)
    );

    for not_a_lock in [
        &b"[]"[..],
        b"{\"lockfileVersion\": 3, \"packages\": []}",
        b"{\"lockfileVersion\": 3, \"packages\": {\"node_modules/a\": 5}}",
        b"{\"lockfileVersion\": \"3\"}",
        b"not json",
        b"",
    ] {
        let error = Lock::read(not_a_lock).expect_err("refused");
        assert!(
            matches!(error, Error::Unreadable(_)),
            "{}",
            atomos_error::said(&error)
        );
    }

    let mut large = lock(&[]);
    let padding = LARGEST + 1 - large.len();
    large.splice(1..1, std::iter::repeat_n(b' ', padding));
    assert_eq!(large.len(), LARGEST + 1);
    assert!(matches!(
        Lock::read(&large),
        Err(Error::TooLarge { length }) if length == LARGEST + 1
    ));
    large.remove(1);
    assert!(Lock::read(&large).is_ok(), "the largest is read");

    let many: Vec<(String, String)> = (0..MOST)
        .map(|index| (format!("node_modules/p{index}"), String::new()))
        .collect();
    let borrowed: Vec<(&str, String)> = many
        .iter()
        .map(|(place, fields)| (place.as_str(), fields.clone()))
        .collect();
    // The project's own entry makes MOST + 1.
    let error = Lock::read(&lock(&borrowed)).expect_err("refused");
    assert!(
        matches!(error, Error::TooMany { count } if count == MOST + 1),
        "{}",
        atomos_error::said(&error)
    );
    let most = lock(&borrowed[1..]);
    assert!(Lock::read(&most).is_ok(), "the most are read");
    // One more, whose fields are no JSON: read past the most, and refused.
    let mut broken = most[..most.len() - 2].to_vec();
    broken.extend_from_slice(b", \"node_modules/zz\": [1, }}");
    let error = Lock::read(&broken).expect_err("refused");
    assert!(
        matches!(error, Error::Unreadable(_)),
        "{}",
        atomos_error::said(&error)
    );
}

/// One entry a generated lock holds: its place and its fields.
fn any_entry() -> impl Strategy<Value = (String, String)> {
    let place = prop_oneof![
        "[a-z]{1,6}".prop_map(|name| format!("node_modules/{name}")),
        "[a-z]{1,4}".prop_map(|name| format!("node_modules/@s/{name}")),
        "[a-z]{1,4}".prop_map(|name| format!("node_modules/x/node_modules/{name}")),
        "[a-z]{1,4}".prop_map(|name| format!("packages/{name}")),
        "[a-z]{1,4}".prop_map(|name| format!("../{name}")),
    ];
    let resolved = prop_oneof![
        Just(None),
        Just(Some(
            "https://registry.npmjs.org/a/-/a-1.0.0.tgz".to_owned()
        )),
        Just(Some("https://other.example/a.tgz".to_owned())),
        Just(Some("http://registry.npmjs.org/a.tgz".to_owned())),
        Just(Some("git+https://github.com/a/a.git".to_owned())),
        Just(Some("file:a.tgz".to_owned())),
        Just(Some("packages/a".to_owned())),
    ];
    let integrity = prop_oneof![
        Just(None),
        Just(Some(sha512(1))),
        Just(Some("sha1-Zm9v".to_owned())),
        Just(Some("sha512-x".to_owned())),
    ];
    (place, resolved, integrity, any::<[bool; 4]>()).prop_map(
        |(place, resolved, integrity, [link, bundled, optional, script])| {
            let mut fields = vec!["\"version\": \"1.0.0\"".to_owned()];
            fields.extend(resolved.map(|resolved| format!("\"resolved\": {resolved:?}")));
            fields.extend(integrity.map(|integrity| format!("\"integrity\": {integrity:?}")));
            for (set, name) in [
                (link, "link"),
                (bundled, "inBundle"),
                (optional, "optional"),
                (script, "hasInstallScript"),
            ] {
                if set {
                    fields.push(format!("{name:?}: true"));
                }
            }
            if optional {
                fields.push("\"os\": [\"darwin\"]".to_owned());
            }
            (place, fields.join(", "))
        },
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-ECOSYSTEM-1, REQ-ECOSYSTEM-3. Technique: property
    /// over generated locks. Oracle: invariant -- every entry but the
    /// project's is accounted for exactly once -- pinned, the project's own,
    /// for another platform, inside another's file, or refused -- and a
    /// lock with any refusal pins nothing.
    #[test]
    fn every_entry_is_pinned_or_owned_or_elsewhere_or_bundled_or_refused(
        entries in proptest::collection::btree_map(
            any_entry().prop_map(|(place, _)| place),
            any_entry().prop_map(|(_, fields)| fields),
            0..12,
        )
    ) {
        let packages: Vec<(&str, String)> = entries
            .iter()
            .map(|(place, fields)| (place.as_str(), fields.clone()))
            .collect();
        let read = Lock::read(&lock(&packages)).expect("read");
        let bundled = entries
            .iter()
            .filter(|(place, fields)| {
                fields.contains("\"inBundle\": true")
                    && !fields.contains("\"resolved\"")
                    && !place.starts_with("../")
            })
            .count();
        match read.pins(&Admitted::new([], Platform::BUILD)) {
            Ok(pins) => {
                prop_assert_eq!(
                    pins.downloads.len() + pins.own.len() + pins.elsewhere.len() + bundled,
                    entries.len()
                );
                for pinned in &pins.downloads {
                    prop_assert!(pinned.url.starts_with("https://registry.npmjs.org/"));
                    prop_assert_eq!(&pinned.integrity, &Integrity::Sha512([1; 64]));
                }
            }
            Err(refusals) => {
                prop_assert!(!refusals.refused().is_empty());
                prop_assert!(refusals.refused().len() <= entries.len() - bundled);
                for refused in refusals.refused() {
                    prop_assert!(entries.contains_key(&refused.entry));
                }
            }
        }
    }

}
