// SPDX-License-Identifier: Apache-2.0

//! The reader of a crate's origin held to the declaration's form, field by
//! field and kind by kind, and what a build script states of a port.

use std::path::Path;

use proptest::prelude::*;

use super::{
    COMMIT_DIGITS, DAY, Error, Kind, LICENCE, RELEASE, Source, TITLE, Unstated, is_sha256, read,
    stated,
};

/// The manifest `body` beneath its package's name.
fn manifest(body: &str) -> String {
    format!("[package]\nname = \"atomos-a\"\n\n{body}")
}

/// An upstream table of `fields`.
fn upstream(fields: &str) -> String {
    format!(
        "[package.metadata.atomos.origin]\nkind = \"KIND\"\n\n[[package.metadata.atomos.origin.upstream]]\n{fields}"
    )
}

/// What `read` makes of a declaration of `kind` with the upstream
/// `fields`.
fn of(kind: Kind, fields: &str) -> Result<super::Origin, Error> {
    read(&manifest(&upstream(fields).replacen(
        "KIND",
        kind.word(),
        1,
    )))
}

/// The commit the ported upstream below follows, in full.
const COMMIT: &str = "119761e55a61a56d1098ef1bb402cd7da60bf3cf";

/// The fields of a whole crates.io upstream of adopted code.
const CRATES_IO: &str = "checksum = \"0000000000000000000000000000000000000000000000000000000000000000\"\nfollows = \"1.1.7\"\nlicence = \"MIT\"\nname = \"rustix\"\nsource = \"crates.io\"\nversion = \"1.1.6\"\n";

/// The fields of a Git upstream followed at a release, which adopted code
/// says whole and ported code says with its names.
const GIT: &str = "follows = \"48.7\"\nlicence = \"GPL-2.0-or-later\"\nname = \"gnome-shell\"\nsource = \"git+https://gitlab.gnome.org/GNOME/gnome-shell\"\nversion = \"48.7\"\n";

/// The names a ported upstream gives a person.
const NAMES: &str = "binaries = [\"gnome-shell\", \"gnome-extensions\"]\nfamily = \"GNOME\"\ntitle = \"GNOME Shell\"\n";

/// The fields of a whole Git upstream of studied or generated code.
const READ: &str = "licence = \"GPL-2.0-or-later\"\nname = \"gnome-shell\"\nsource = \"git+https://gitlab.gnome.org/GNOME/gnome-shell\"\nversion = \"48.7\"\n";

/// The fields of a whole ported upstream followed at a release.
fn ported() -> String {
    format!("{GIT}{NAMES}")
}

/// The fields of a whole ported upstream followed at [`COMMIT`],
/// committed on 2026-12-03.
fn ported_at_a_commit() -> String {
    format!(
        "{}committed = \"2026-12-03\"\n",
        ported().replace("follows = \"48.7\"", &format!("follows = \"{COMMIT}\""))
    )
}

/// Verifies: REQ-CI-634 (CONTRIBUTING §5d rule 47: every crate
/// declares its kind). Technique: partition, one case a kind.
/// Oracle: specification.
#[test]
fn each_kind_is_read_with_the_fields_it_takes() {
    let own = read(&manifest(
        "[package.metadata.atomos.origin]\nkind = \"own\"\n",
    ))
    .expect("own");
    assert_eq!((own.kind(), own.upstreams().len()), (Kind::Own, 0));
    let adopted = of(Kind::Adopted, CRATES_IO).expect("adopted");
    let rustix = &adopted.upstreams()[0];
    assert_eq!(
        (
            adopted.kind(),
            rustix.name(),
            rustix.source(),
            rustix.version(),
            rustix.follows(),
            rustix.licence(),
            rustix.checksum().map(str::len)
        ),
        (
            Kind::Adopted,
            "rustix",
            &Source::CratesIo,
            "1.1.6",
            Some("1.1.7"),
            "MIT",
            Some(64)
        )
    );
    let ported = of(Kind::Ported, &ported_at_a_commit()).expect("ported");
    assert_eq!(
        (
            ported.upstreams()[0].source(),
            ported.upstreams()[0].follows()
        ),
        (
            &Source::Git("https://gitlab.gnome.org/GNOME/gnome-shell".to_owned()),
            Some(COMMIT)
        )
    );
    assert_eq!(
        (rustix.to_string(), ported.upstreams()[0].to_string()),
        (
            format!(
                "rustix 1.1.6 of crates.io, following 1.1.7, under MIT, its .crate's SHA-256 {}",
                "0".repeat(64)
            ),
            format!(
                "gnome-shell 48.7 of git+https://gitlab.gnome.org/GNOME/gnome-shell, following \
                 {COMMIT}, under GPL-2.0-or-later"
            )
        )
    );
    assert_eq!(
        of(Kind::Studied, READ).expect("studied").upstreams()[0].to_string(),
        "gnome-shell 48.7 of git+https://gitlab.gnome.org/GNOME/gnome-shell, under GPL-2.0-or-later"
    );
    for kind in [Kind::Studied, Kind::Generated] {
        let read = of(kind, READ).expect("read");
        assert_eq!((read.kind(), read.upstreams()[0].follows()), (kind, None));
    }
}

/// Verifies: REQ-CI-634 (a ported upstream names itself as a person meets
/// it, and the point it is followed at in one of two forms). Technique:
/// partition, a release and a commit followed, a family said and not.
/// Oracle: specification (CONTRIBUTING §5d rule 47).
#[test]
fn a_ported_upstream_names_itself_and_the_point_it_is_followed_at() {
    let released = of(Kind::Ported, &ported()).expect("at a release");
    let shell = &released.upstreams()[0];
    assert_eq!(
        (
            shell.title(),
            shell.family(),
            shell.binaries(),
            shell.follows(),
            shell.committed()
        ),
        (
            Some("GNOME Shell"),
            Some("GNOME"),
            ["gnome-shell".to_owned(), "gnome-extensions".to_owned()].as_slice(),
            Some("48.7"),
            None
        )
    );
    let committed = of(Kind::Ported, &ported_at_a_commit()).expect("at a commit");
    assert_eq!(
        (
            committed.upstreams()[0].follows(),
            committed.upstreams()[0].committed()
        ),
        (Some(COMMIT), Some("2026-12-03"))
    );
    let alone = ported()
        .replace("family = \"GNOME\"\n", "")
        .replace("[\"gnome-shell\", \"gnome-extensions\"]", "[]");
    let alone = of(Kind::Ported, &alone).expect("no family, no program");
    assert_eq!(
        (
            alone.upstreams()[0].family(),
            alone.upstreams()[0].binaries().len()
        ),
        (None, 0)
    );
    let sha256 = ported_at_a_commit().replace(COMMIT, &"a".repeat(64));
    assert!(of(Kind::Ported, &sha256).is_ok(), "a SHA-256 commit");
    for kind in [Kind::Adopted, Kind::Studied, Kind::Generated] {
        let fields = if kind == Kind::Adopted { GIT } else { READ };
        let read = of(kind, fields).expect("no names");
        assert_eq!(
            (
                read.upstreams()[0].title(),
                read.upstreams()[0].family(),
                read.upstreams()[0].binaries().len(),
                read.upstreams()[0].committed()
            ),
            (None, None, 0, None)
        );
    }
}

/// Verifies: REQ-CI-634. Technique: partition, a field missing
/// for each kind that asks for it. Oracle: specification (the kinds'
/// fields, CONTRIBUTING §5d rule 47).
#[test]
fn a_field_its_kind_asks_for_and_misses_is_the_reader_s_error() {
    let ported = ported_at_a_commit();
    for (kind, fields, missing) in [
        (Kind::Adopted, CRATES_IO, "name"),
        (Kind::Adopted, CRATES_IO, "source"),
        (Kind::Adopted, CRATES_IO, "version"),
        (Kind::Adopted, CRATES_IO, "follows"),
        (Kind::Adopted, CRATES_IO, "licence"),
        (Kind::Adopted, CRATES_IO, "checksum"),
        (Kind::Ported, ported.as_str(), "follows"),
        (Kind::Ported, ported.as_str(), "licence"),
        (Kind::Ported, ported.as_str(), "title"),
        (Kind::Ported, ported.as_str(), "binaries"),
        (Kind::Ported, ported.as_str(), "committed"),
        (Kind::Studied, READ, "name"),
        (Kind::Studied, READ, "licence"),
        (Kind::Generated, READ, "source"),
        (Kind::Generated, READ, "version"),
    ] {
        let mut without = fields
            .lines()
            .filter(|line| !line.starts_with(&format!("{missing} =")))
            .collect::<Vec<_>>()
            .join("\n");
        without.push('\n');
        assert_eq!(
            of(kind, &without).map(|_| ()),
            Err(Error::Missing {
                key: format!("upstream.{missing}"),
                why: match missing {
                    "name" => "the upstream's name",
                    "source" => "where the upstream is published",
                    "version" => "the release or commit the code comes from",
                    "follows" =>
                        "adopted and ported code says the release or commit it follows now",
                    "licence" => "upstream's licence, as an SPDX expression",
                    "title" =>
                        "a ported upstream names itself as a person meets it, in the about text",
                    "binaries" =>
                        "a ported upstream names the programs it installs, `[]` where it installs none",
                    "committed" =>
                        "a commit followed is shown by the day it was committed, never by its digits",
                    _ =>
                        "an adopted crates.io release is named by its .crate's SHA-256, as a lock names it",
                },
            }),
            "{kind} without {missing}"
        );
    }
    assert_eq!(
        read(&manifest(
            "[package.metadata.atomos.origin]\nkind = \"ported\"\n"
        )),
        Err(Error::Missing {
            key: "upstream".to_owned(),
            why: "code of every kind but own names where it comes from",
        })
    );
    assert_eq!(
        read(&manifest("[package.metadata.atomos.origin]\n")),
        Err(Error::Missing {
            key: "kind".to_owned(),
            why: "the origin's kind",
        })
    );
    assert_eq!(
        read(&manifest(&format!(
            "[[package.metadata.atomos.origin.upstream]]\n{READ}"
        ))),
        Err(Error::Missing {
            key: "kind".to_owned(),
            why: "the origin's kind",
        }),
        "an upstream declared without its origin's table"
    );
    assert_eq!(read(&manifest("")), Err(Error::Absent));
    assert!(matches!(
        read("[package]\nname = \"a\"\n[package\n"),
        Err(Error::Toml(error)) if error.line == 3
    ));
    assert_eq!(
        read(&manifest("[package.metadata.deb]\nassets = []\n")),
        Err(Error::Absent)
    );
}

/// Verifies: REQ-CI-634. Technique: equivalence classes, each of the five
/// kinds. Oracle: specification -- a kind is said by the one word the
/// declaration writes it with, and a refusal names it so.
#[test]
fn a_kind_is_said_by_the_word_the_declaration_writes_it_with() {
    for (kind, word) in [
        (Kind::Own, "own"),
        (Kind::Adopted, "adopted"),
        (Kind::Ported, "ported"),
        (Kind::Studied, "studied"),
        (Kind::Generated, "generated"),
    ] {
        assert_eq!(kind.to_string(), word);
    }
    assert_eq!(
        of(Kind::Studied, GIT)
            .expect_err("studied code follows nothing")
            .to_string(),
        "upstream.follows is no field of studied code: only adopted and ported code follows its \
         upstream"
    );
}

/// Verifies: REQ-CI-634. Technique: partition, a field a kind
/// does not take. Oracle: specification.
#[test]
fn a_field_its_kind_does_not_take_is_the_reader_s_error() {
    assert!(matches!(
        read(&manifest(&format!("[package.metadata.atomos.origin]\nkind = \"own\"\n\n[[package.metadata.atomos.origin.upstream]]\n{GIT}"))),
        Err(Error::Unwanted { key, kind: Kind::Own, .. }) if key == "upstream"
    ));
    assert!(matches!(
        of(Kind::Studied, GIT),
        Err(Error::Unwanted { key, kind: Kind::Studied, .. }) if key == "upstream.follows"
    ));
    assert!(matches!(
        of(Kind::Ported, &format!("{}checksum = \"{}\"\n", ported(), "0".repeat(64))),
        Err(Error::Unwanted { key, kind: Kind::Ported, .. }) if key == "upstream.checksum"
    ));
    let git_adopted = GIT.replace("gnome-shell\"\n", "smithay\"\n");
    assert!(matches!(
        of(Kind::Adopted, &format!("{git_adopted}checksum = \"{}\"\n", "0".repeat(64))),
        Err(Error::Unwanted { key, kind: Kind::Adopted, .. }) if key == "upstream.checksum"
    ));
    assert!(
        of(Kind::Adopted, &git_adopted).is_ok(),
        "a Git upstream of adopted code has no checksum"
    );
    assert!(matches!(
        of(Kind::Adopted, &format!("{CRATES_IO}published = \"1.1.7\"\n")),
        Err(Error::Unwanted { key, kind: Kind::Adopted, .. }) if key == "upstream.published"
    ));
    assert!(matches!(
        of(Kind::Ported, &format!("{}published = \"48.7.0\"\n", ported())),
        Err(Error::Unwanted { key, kind: Kind::Ported, .. }) if key == "upstream.published"
    ));
    for (kind, fields) in [
        (Kind::Adopted, GIT),
        (Kind::Studied, READ),
        (Kind::Generated, READ),
    ] {
        for (key, line) in [
            ("title", "title = \"GNOME Shell\"\n"),
            ("family", "family = \"GNOME\"\n"),
            ("binaries", "binaries = []\n"),
            ("committed", "committed = \"2026-12-03\"\n"),
        ] {
            assert_eq!(
                of(kind, &format!("{fields}{line}")).map(|_| ()),
                Err(Error::Unwanted {
                    key: format!("upstream.{key}"),
                    kind,
                    why: if key == "committed" {
                        "only a ported upstream followed at a commit says the day it was committed"
                    } else {
                        "only a ported upstream names itself as a person meets it"
                    },
                }),
                "{kind} saying {key}"
            );
        }
    }
    assert_eq!(
        of(
            Kind::Ported,
            &format!("{}committed = \"2026-12-03\"\n", ported())
        )
        .map(|_| ()),
        Err(Error::Unwanted {
            key: "upstream.committed".to_owned(),
            kind: Kind::Ported,
            why: "a release followed is shown by its tag; only a commit followed says its day",
        })
    );
}

/// Verifies: REQ-CI-634 (an adopted Git upstream judged by the
/// crates.io release nearest below the commit it follows). Technique:
/// partition, the release named with and without its checksum, and out
/// of its form. Oracle: specification (CONTRIBUTING §5d rule 47: a lock
/// names a release by its .crate's SHA-256).
#[test]
fn an_adopted_git_upstream_names_its_published_release_with_its_checksum() {
    let release = |published: &str| {
        format!(
            "follows = \"c1328901\"\nlicence = \"MIT\"\nname = \"smithay\"\npublished = \
             \"{published}\"\nsource = \"git+https://github.com/Smithay/smithay\"\nversion = \
             \"c1328901\"\n"
        )
    };
    let smithay = release("0.7.0");
    let digest = "0".repeat(64);
    let whole = of(
        Kind::Adopted,
        &format!("{smithay}checksum = \"{digest}\"\n"),
    )
    .expect("published with its checksum");
    let upstream = &whole.upstreams()[0];
    assert_eq!(
        (
            upstream.published(),
            upstream.checksum(),
            upstream.to_string()
        ),
        (
            Some("0.7.0"),
            Some(digest.as_str()),
            format!(
                "smithay c1328901 of git+https://github.com/Smithay/smithay, following \
                 c1328901, under MIT, published on crates.io as 0.7.0, its .crate's SHA-256 \
                 {digest}"
            )
        )
    );
    assert!(matches!(
        of(Kind::Adopted, &smithay),
        Err(Error::Missing { key, .. }) if key == "upstream.checksum"
    ));
    assert!(matches!(
        of(
            Kind::Adopted,
            &format!("{}checksum = \"{digest}\"\n", release("v0.7.0"))
        ),
        Err(Error::Malformed { key, .. }) if key == "upstream.published"
    ));
}

/// Verifies: REQ-CI-634. Technique: partition, an unknown kind,
/// an unknown key in each table, a value of the wrong type. Oracle:
/// specification.
#[test]
fn an_unknown_kind_or_key_is_the_reader_s_error() {
    assert_eq!(
        read(&manifest(
            "[package.metadata.atomos.origin]\nkind = \"forked\"\n"
        )),
        Err(Error::Kind("forked".to_owned()))
    );
    assert!(matches!(
        read(&manifest("[package.metadata.atomos.origin]\nkind = \"own\"\nwhy = \"x\"\n")),
        Err(Error::Unknown { key, .. }) if key == "why"
    ));
    assert!(matches!(
        of(Kind::Ported, &format!("{}commit = \"x\"\n", ported())),
        Err(Error::Unknown { key, .. }) if key == "upstream.commit"
    ));
    assert!(matches!(
        read(&manifest("[package.metadata.atomos.origin]\nkind = 1\n")),
        Err(Error::Shape { key, .. }) if key == "kind"
    ));
    assert!(matches!(
        read(&manifest("[package.metadata.atomos]\norigin = \"own\"\n")),
        Err(Error::Shape { key, .. }) if key == "origin"
    ));
    assert!(matches!(
        read(&manifest("[package.metadata.atomos.origin]\nkind = \"ported\"\nupstream = \"gnome-shell\"\n")),
        Err(Error::Shape { key, what: "no array of tables" }) if key == "upstream"
    ));
    assert!(matches!(
        read(&manifest("[package.metadata.atomos.origin]\nkind = \"ported\"\nupstream = [{ name = \"a\" }]\n")),
        Err(Error::Shape { key, what: "no array of tables, but an array written inline" }) if key == "upstream"
    ));
    assert!(matches!(
        of(Kind::Ported, &ported().replace("version = \"48.7\"", "version = 48")),
        Err(Error::Shape { key, .. }) if key == "upstream.version"
    ));
    assert!(matches!(
        of(Kind::Ported, &ported().replace("[\"gnome-shell\", \"gnome-extensions\"]", "\"gnome-shell\"")),
        Err(Error::Shape { key, what: "no array of strings" }) if key == "upstream.binaries"
    ));
}

/// Verifies: REQ-CI-634 (a key on its own line of its own table, the
/// declaration's one form). Technique: partition, each place a header or
/// a key can stand outside it. Oracle: specification.
#[test]
fn a_key_outside_its_own_table_is_the_reader_s_error() {
    for (body, key, line) in [
        (
            "[package.metadata.atomos]\norigin.kind = \"own\"\n",
            "package.metadata.atomos.origin.kind",
            5,
        ),
        (
            "[package.metadata.atomos]\norigin = { kind = \"own\" }\n",
            "package.metadata.atomos.origin",
            5,
        ),
        (
            "[package.metadata]\natomos = { origin = { kind = \"own\" } }\n",
            "package.metadata.atomos",
            5,
        ),
        (
            "[package.metadata.atomos.origin]\nkind.of = \"own\"\n",
            "kind.of",
            5,
        ),
    ] {
        assert_eq!(
            read(&manifest(body)),
            Err(Error::Placed {
                key: key.to_owned(),
                line,
            }),
            "{body:?}"
        );
    }
    assert!(
        read(&manifest(
            "[package.metadata]\ndeb = { assets = [] }\n\n[package.metadata.atomos.origin]\nkind = \"own\"\n"
        ))
        .is_ok(),
        "an inline table beside the origin's way"
    );
    for (body, wanted) in [
        (
            "[[package.metadata.atomos.origin]]\nkind = \"own\"\n",
            Error::Shape {
                key: "origin".to_owned(),
                what: "no table, but an array of tables",
            },
        ),
        (
            "[package.metadata.atomos.origin]\nkind = \"ported\"\n[package.metadata.atomos.origin.upstream]\nname = \"a\"\n",
            Error::Shape {
                key: "upstream".to_owned(),
                what: "no array of tables",
            },
        ),
        (
            "[package.metadata.atomos.origin.other]\n",
            Error::Unknown {
                key: "other".to_owned(),
                beneath: "",
                known: "kind and upstream",
            },
        ),
        (
            "[package.metadata.atomos.origin.upstream.names]\n",
            Error::Unknown {
                key: "upstream.names".to_owned(),
                beneath: "'s upstream",
                known: "binaries, checksum, committed, family, follows, licence, name, published, \
                        source, title and version",
            },
        ),
        (
            "[package.metadata.atomos.origin]\nkind = \"own\"\nkind = \"own\"\n",
            Error::Twice("kind".to_owned()),
        ),
        (
            "[package.metadata.atomos.origin]\nkind = \"own\"\n[package.metadata.atomos.origin]\n",
            Error::Twice("package.metadata.atomos.origin".to_owned()),
        ),
    ] {
        assert_eq!(read(&manifest(body)), Err(wanted), "{body:?}");
    }
    assert_eq!(
        Error::Placed {
            key: "kind.of".to_owned(),
            line: 5
        }
        .to_string(),
        "kind.of is written on line 5 outside its own table: the declaration says each key on \
         its own line of [package.metadata.atomos.origin] or of an \
         [[package.metadata.atomos.origin.upstream]]"
    );
}

/// Verifies: REQ-CI-634. Technique: partition and boundary, the
/// forms of a source and of its versions. Oracle: specification (a
/// crates.io release is three numbers; a Git source is a URL without a
/// commit, its versions tags or commits).
#[test]
fn a_source_and_its_versions_are_held_to_their_forms() {
    for (field, wrong) in [
        ("source = \"crates.io\"", "source = \"github\""),
        (
            "source = \"crates.io\"",
            "source = \"git+https://github.com/bytecodealliance/rustix#abc\"",
        ),
        (
            "source = \"crates.io\"",
            "source = \"git+https://github.com/bytecodealliance/rustix.git\"",
        ),
        (
            "source = \"crates.io\"",
            "source = \"git+http://github.com/bytecodealliance/rustix\"",
        ),
        ("version = \"1.1.6\"", "version = \"1.1\""),
        ("version = \"1.1.6\"", "version = \"1.1.6-rc.1\""),
        ("follows = \"1.1.7\"", "follows = \"v1.1.7\""),
        ("name = \"rustix\"", "name = \"Rustix\""),
        ("licence = \"MIT\"", "licence = \" MIT\""),
        ("licence = \"MIT\"", "licence = \"MIT\\nOR Apache-2.0\""),
        ("licence = \"MIT\"", "licence = \"MIT\\tOR Apache-2.0\""),
        (
            "checksum = \"0000000000000000000000000000000000000000000000000000000000000000\"",
            "checksum = \"00\"",
        ),
    ] {
        assert!(
            matches!(
                of(Kind::Adopted, &CRATES_IO.replace(field, wrong)),
                Err(Error::Malformed { .. })
            ),
            "{wrong}"
        );
    }
    assert!(matches!(
        of(
            Kind::Ported,
            &ported().replace("version = \"48.7\"", "version = \"48 7\"")
        ),
        Err(Error::Malformed { .. })
    ));
    assert_eq!(
        of(
            Kind::Adopted,
            &CRATES_IO.replace("follows = \"1.1.7\"", "follows = \"1.1.5\"")
        ),
        Err(Error::Behind {
            name: "rustix".to_owned(),
            version: "1.1.6".to_owned(),
            follows: "1.1.5".to_owned(),
        })
    );
    assert!(
        of(
            Kind::Adopted,
            &CRATES_IO.replace("follows = \"1.1.7\"", "follows = \"1.1.6\"")
        )
        .is_ok()
    );
}

/// Verifies: REQ-CI-634 (the point a ported upstream is followed at in
/// one of two forms, a person never shown a commit's digits). Technique:
/// partition and boundary, each form of `follows` and of the day. Oracle:
/// specification (ISO 8601's calendar day; Git's shortest abbreviation,
/// seven digits).
#[test]
fn the_point_a_port_follows_is_held_to_its_two_forms() {
    let at = |follows: &str, committed: Option<&str>| {
        let fields = ported().replace("follows = \"48.7\"", &format!("follows = \"{follows}\""));
        let fields = committed.map_or(fields.clone(), |day| {
            format!("{fields}committed = \"{day}\"\n")
        });
        of(Kind::Ported, &fields).map(|origin| {
            let upstream = &origin.upstreams()[0];
            (
                upstream.follows().map(str::to_owned),
                upstream.committed().map(str::to_owned),
            )
        })
    };
    for (follows, committed) in [
        ("51.0", None),
        ("2.84.4", None),
        ("52.alpha", None),
        ("v123456", None),
        ("46", None),
        ("2024", None),
        ("abcdef", None),
        (COMMIT, Some("2026-12-03")),
        (COMMIT, Some("2024-02-29")),
        (COMMIT, Some("2000-02-29")),
        (COMMIT, Some("2026-01-31")),
        (COMMIT, Some("2026-04-30")),
    ] {
        assert_eq!(
            at(follows, committed),
            Ok((Some(follows.to_owned()), committed.map(str::to_owned))),
            "{follows} {committed:?}"
        );
    }
    for (follows, committed, key, why) in [
        (
            "119761e55a61",
            Some("2026-12-03"),
            "follows",
            "is no commit named in full: 40 lower-case hexadecimal digits, or 64",
        ),
        (
            "119761E55A61A56D1098EF1BB402CD7DA60BF3CF",
            Some("2026-12-03"),
            "follows",
            "is no commit named in full: 40 lower-case hexadecimal digits, or 64",
        ),
        (
            "50.0-g1234567",
            None,
            "follows",
            "is no release a person reads: it holds seven or more hexadecimal digits in a row, \
             which read as a commit",
        ),
        (
            "v20261203",
            None,
            "follows",
            "is no release a person reads: it holds seven or more hexadecimal digits in a row, \
             which read as a commit",
        ),
        (
            "1234567",
            None,
            "follows",
            "is no commit named in full: 40 lower-case hexadecimal digits, or 64",
        ),
    ] {
        assert_eq!(
            at(follows, committed),
            Err(Error::Malformed {
                key: format!("upstream.{key}"),
                value: follows.to_owned(),
                why,
            }),
            "{follows}"
        );
    }
    for day in [
        "2026-12-3",
        "2026/12/03",
        "20261203xx",
        "2026-13-01",
        "2026-00-10",
        "2026-02-29",
        "1900-02-29",
        "2026-04-31",
        "2026-12-00",
        "2026-12-32",
        "2026-1a-03",
    ] {
        assert_eq!(
            at(COMMIT, Some(day)),
            Err(Error::Malformed {
                key: "upstream.committed".to_owned(),
                value: day.to_owned(),
                why: "is no day: YYYY-MM-DD, a day of the calendar",
            }),
            "{day}"
        );
    }
}

/// Verifies: REQ-CI-634 (the names a ported upstream gives a person, each
/// in its form). Technique: partition, each name out of its form.
/// Oracle: specification.
#[test]
fn the_names_a_port_gives_a_person_are_held_to_their_forms() {
    for (from, to, key, value) in [
        ("title = \"GNOME Shell\"", "title = \"\"", "title", ""),
        (
            "title = \"GNOME Shell\"",
            "title = \" GNOME Shell\"",
            "title",
            " GNOME Shell",
        ),
        (
            "family = \"GNOME\"",
            "family = \"GNOME\\n\"",
            "family",
            "GNOME\n",
        ),
        (
            "[\"gnome-shell\", \"gnome-extensions\"]",
            "[\"gnome shell\"]",
            "binaries",
            "gnome shell",
        ),
        (
            "[\"gnome-shell\", \"gnome-extensions\"]",
            "[\"bin/gnome-shell\"]",
            "binaries",
            "bin/gnome-shell",
        ),
        (
            "[\"gnome-shell\", \"gnome-extensions\"]",
            "[\"\"]",
            "binaries",
            "",
        ),
    ] {
        let replaced = ported().replace(from, to);
        assert!(
            matches!(
                of(Kind::Ported, &replaced),
                Err(Error::Malformed { key: said, value: read, .. })
                    if said == format!("upstream.{key}") && read == value
            ),
            "{to}"
        );
    }
    assert_eq!(
        of(
            Kind::Ported,
            &ported().replace(
                "[\"gnome-shell\", \"gnome-extensions\"]",
                "[\"kgx\", \"gapplication\", \"kgx\"]"
            )
        )
        .map(|_| ()),
        Err(Error::Twice("upstream.binaries \"kgx\"".to_owned()))
    );
}

/// Verifies: REQ-CI-634. Technique: partition. Oracle:
/// specification (an upstream is named once a crate).
#[test]
fn an_upstream_named_twice_is_the_reader_s_error() {
    let twice = format!(
        "{}\n[[package.metadata.atomos.origin.upstream]]\n{CRATES_IO}",
        upstream(CRATES_IO).replacen("KIND", "adopted", 1)
    );
    assert_eq!(
        read(&manifest(&twice)),
        Err(Error::Twice("rustix".to_owned()))
    );
}

/// The directives [`stated`] gives for a manifest whose text is `text`.
fn stated_of(text: &str) -> Result<[String; 5], Unstated> {
    let directory = tempfile::tempdir().expect("a directory");
    let manifest = directory.path().join("Cargo.toml");
    std::fs::write(&manifest, text).expect("the manifest written");
    stated(&manifest)
        .map(|lines| lines.map(|line| line.replace(&manifest.display().to_string(), "<manifest>")))
}

/// Verifies: R23.12 (an app's about text says the point its
/// upstream is followed at as the manifest declares it). Technique:
/// partition, a release and a commit followed. Oracle: specification
/// (Cargo's build script directives; the rulebook, R23.12).
#[test]
fn a_build_script_states_the_point_a_port_follows_as_its_manifest_declares_it() {
    let port = |fields: &str| manifest(&upstream(fields).replacen("KIND", "ported", 1));
    assert_eq!(
        stated_of(&port(&ported())).expect("a release"),
        [
            "cargo:rerun-if-changed=<manifest>".to_owned(),
            format!("cargo:rustc-env={TITLE}=GNOME Shell"),
            format!("cargo:rustc-env={RELEASE}=48.7"),
            format!("cargo:rustc-env={DAY}="),
            format!("cargo:rustc-env={LICENCE}=GPL-2.0-or-later"),
        ]
    );
    assert_eq!(
        stated_of(&port(&ported_at_a_commit())).expect("a commit"),
        [
            "cargo:rerun-if-changed=<manifest>".to_owned(),
            format!("cargo:rustc-env={TITLE}=GNOME Shell"),
            format!("cargo:rustc-env={RELEASE}="),
            format!("cargo:rustc-env={DAY}=2026-12-03"),
            format!("cargo:rustc-env={LICENCE}=GPL-2.0-or-later"),
        ]
    );
}

/// Verifies: R23.12. Technique: partition, each manifest a build
/// script cannot state an app's upstream from. Oracle: specification.
#[test]
fn a_build_script_states_nothing_of_a_manifest_that_declares_no_port_of_one_upstream() {
    let unported = stated_of(&manifest(
        &upstream(CRATES_IO).replacen("KIND", "adopted", 1),
    ))
    .expect_err("adopted");
    assert!(
        matches!(
            unported,
            Unstated::Unported {
                kind: Kind::Adopted,
                count: 1,
                ..
            }
        ),
        "{unported:?}"
    );
    let two = format!(
        "{}\n[[package.metadata.atomos.origin.upstream]]\n{}",
        upstream(&ported()).replacen("KIND", "ported", 1),
        ported().replace("gnome-shell\"\nsource", "mutter\"\nsource")
    );
    assert!(matches!(
        stated_of(&manifest(&two)),
        Err(Unstated::Unported {
            kind: Kind::Ported,
            count: 2,
            ..
        })
    ));
    let undeclared = stated_of(&manifest("")).expect_err("no origin");
    assert!(
        matches!(
            &undeclared,
            Unstated::Undeclared {
                error: Error::Absent,
                ..
            }
        ),
        "{undeclared:?}"
    );
    assert!(atomos_error::said(&undeclared).contains("declares no origin that can be read"));
    let missing = stated(Path::new("/nonexistent/atomos/Cargo.toml")).expect_err("no file");
    assert!(
        atomos_error::said(&missing).starts_with("/nonexistent/atomos/Cargo.toml cannot be read: "),
        "{}",
        atomos_error::said(&missing)
    );
}

/// Verifies: REQ-CI-636 (C-ORIGIN-1's records of kept files name their
/// digests as `sha256sum` writes them). Technique: boundary. Oracle:
/// specification.
#[test]
fn a_digest_is_a_sha256_as_sha256sum_writes_it() {
    assert!(is_sha256(&"0f".repeat(32)));
    for digest in [
        "0".repeat(63),
        "0".repeat(65),
        "0F".repeat(32),
        "g".repeat(64),
    ] {
        assert!(!is_sha256(&digest), "{digest}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-CI-634. Technique: property, every TOML
    /// string as a kind. Oracle: invariant (the reader takes exactly
    /// the five names, and nothing else).
    #[test]
    fn a_kind_is_read_only_by_its_one_name(name in "[ -~]{0,12}") {
        let text = format!(
            "[package.metadata.atomos.origin]\nkind = \"{}\"\n",
            name.replace('\\', "\\\\").replace('"', "\\\"")
        );
        let read = read(&manifest(&text));
        match Kind::ALL.into_iter().find(|kind| kind.word() == name) {
            Some(Kind::Own) => prop_assert!(read.is_ok()),
            Some(_) => prop_assert!(
                matches!(read, Err(Error::Missing { .. })),
                "{:?}",
                read
            ),
            None => prop_assert_eq!(read, Err(Error::Kind(name))),
        }
    }

    /// Verifies: REQ-CI-634 and R23.12 (a person is never shown a
    /// commit's digits; the brief aboutorigin, extending the owner's word of
    /// 2026-12-21 on the app's own version). Technique: property, any
    /// point a port may declare -- a commit in full, a run of digits
    /// alone, a tag -- with a day of the calendar, a string of a day's
    /// shape, or none. Oracle: invariant, judged without the reader's own
    /// helpers: what a build script states of the point is one of the two
    /// forms -- the tag followed and no day, or a commit's day and no
    /// release -- neither holds seven hexadecimal digits in a row, and a
    /// commit named in full with a day of the calendar is always read.
    #[test]
    fn the_point_a_port_states_is_one_of_two_forms_and_never_a_commit_s_digits(
        follows in prop_oneof![
            "[0-9a-f]{40}",
            "[0-9a-f]{64}",
            "[0-9a-f]{1,12}",
            "[0-9A-Za-z.\\-_]{1,24}",
        ],
        day in proptest::option::of(prop_oneof![
            (1970_u16..2100, 1_u8..=12, 1_u8..=28)
                .prop_map(|(year, month, day)| format!("{year:04}-{month:02}-{day:02}")),
            "[0-9]{4}-[0-9]{2}-[0-9]{2}",
        ]),
    ) {
        let fields = ported().replace("follows = \"48.7\"", &format!("follows = \"{follows}\""));
        let fields = day
            .as_ref()
            .map_or(fields.clone(), |day| format!("{fields}committed = \"{day}\"\n"));
        let commit = matches!(follows.len(), 40 | 64)
            && follows.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        let calendar = day.as_deref().is_some_and(|day| {
            let parts: Vec<u32> = day.split('-').filter_map(|part| part.parse().ok()).collect();
            matches!(parts.as_slice(), [1970..=2099, 1..=12, 1..=28])
        });
        let digits = |text: &str| {
            text.as_bytes()
                .windows(COMMIT_DIGITS)
                .any(|run| run.iter().all(u8::is_ascii_hexdigit))
        };
        match of(Kind::Ported, &fields) {
            Ok(origin) => {
                let [_, _, release, stated_day, _] =
                    super::directives(Path::new("Cargo.toml"), &origin.upstreams()[0]);
                let release = release
                    .strip_prefix(&format!("cargo:rustc-env={RELEASE}="))
                    .expect("the release's directive")
                    .to_owned();
                let stated_day = stated_day
                    .strip_prefix(&format!("cargo:rustc-env={DAY}="))
                    .expect("the day's directive")
                    .to_owned();
                if commit {
                    prop_assert_eq!(release.as_str(), "");
                    prop_assert_eq!(Some(stated_day.as_str()), day.as_deref());
                } else {
                    prop_assert_eq!(release.as_str(), follows.as_str());
                    prop_assert_eq!(stated_day.as_str(), "");
                }
                prop_assert!(!digits(&release) && !digits(&stated_day), "{} {}", release, stated_day);
            }
            Err(error) => prop_assert!(!(commit && calendar), "{}", atomos_error::said(&error)),
        }
    }
}
