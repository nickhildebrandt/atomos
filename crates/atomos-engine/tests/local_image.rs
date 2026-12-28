// SPDX-License-Identifier: Apache-2.0

//! A workload's image taken from the container tool of the computer that
//! builds (Q-709; CONTRIBUTING §15.20): Podman, else Docker, asked by the
//! image's name, its archive read and every blob kept by its digest.
//!
//! The tools are stand-ins here, each a program at a path of the test's own
//! that answers as the tool does -- `image exists`'s and `image inspect`'s
//! statuses, `save`'s archive on its standard output -- and writes down what
//! it was asked. The real tool is the oracle where it is installed:
//! `real_podman_gives_the_image_it_built` builds an image with Podman and
//! takes it.

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_archive::tar;
use atomos_engine::local_image::{self, Error, Tool, Tools};
use atomos_engine::store::Cache;
use atomos_oci::digest::Digest;
use atomos_oci::local::Name;
use atomos_testkit::timeout::Timeout;

use common::digest;

/// A member under the layout's blobs.
fn blob(bytes: &[u8]) -> String {
    format!("blobs/sha256/{}", &digest(bytes)["sha256:".len()..])
}

/// An image of one layer for `linux/amd64`, saved as Podman saves it: its
/// archive, its manifest's, configuration's and layer's digests, and the
/// bytes of its blobs together.
struct Saved {
    archive: Vec<u8>,
    manifest: String,
    configuration: String,
    layer: Vec<u8>,
    size: u64,
}

fn saved() -> Saved {
    dated(Some("2026-12-27T21:11:00Z"))
}

/// [`saved`]'s image, made at `created`, or with no date of its making.
fn dated(created: Option<&str>) -> Saved {
    let layer = b"a layer's tar, which nothing here unpacks".to_vec();
    let created = created.map_or_else(String::new, |created| format!(r#""created":"{created}","#));
    let configuration = format!(
        r#"{{"architecture":"amd64","os":"linux",{created}"rootfs":{{"type":"layers","diff_ids":["{}"]}}}}"#,
        digest(&layer)
    )
    .into_bytes();
    let manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{}","size":{}}}]}}"#,
        digest(&configuration),
        configuration.len(),
        digest(&layer),
        layer.len()
    )
    .into_bytes();
    let index = format!(
        r#"{{"schemaVersion":2,"manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{}","size":{}}}]}}"#,
        digest(&manifest),
        manifest.len()
    )
    .into_bytes();
    let size = [&configuration, &layer, &manifest]
        .iter()
        .map(|blob| blob.len() as u64)
        .sum();
    let mut archive = Vec::new();
    let mut writer = tar::Writer::new(&mut archive, tar::Format::Pax);
    for (name, bytes) in [
        (blob(&configuration), configuration.clone()),
        (blob(&layer), layer.clone()),
        (blob(&manifest), manifest.clone()),
        ("index.json".to_owned(), index),
        (
            "oci-layout".to_owned(),
            br#"{"imageLayoutVersion":"1.0.0"}"#.to_vec(),
        ),
    ] {
        writer
            .put(
                &tar::Header::file(name.as_bytes(), bytes.len() as u64),
                &mut &bytes[..],
            )
            .expect("a member");
    }
    writer.finish().expect("the end");
    Saved {
        archive,
        manifest: digest(&manifest),
        configuration: digest(&configuration),
        layer,
        size,
    }
}

/// A stand-in tool at `directory/<command>`: it writes down what it was
/// asked in `directory/<command>.asked`, and answers by `body`, a shell
/// script's lines given `$1 $2` as `asked`.
fn stand_in(directory: &Path, command: &str, body: &str) -> PathBuf {
    let path = directory.join(command);
    atomos_testkit::executable::write(
        &path,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nasked=\"$1 $2\"\n{body}\n",
            directory.join(format!("{command}.asked")).display()
        ),
        0o755,
    );
    path
}

/// What the stand-in `command` in `directory` was asked, one line each.
fn questions(directory: &Path, command: &str) -> Vec<String> {
    std::fs::read_to_string(directory.join(format!("{command}.asked")))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The tools at `podman` and `docker`, each quiet for five seconds at most.
fn tools(podman: PathBuf, docker: PathBuf) -> Tools {
    Tools {
        podman,
        docker,
        asking: Timeout::Start.duration(),
        saving: Timeout::Start.duration(),
    }
}

/// The image the tests ask for.
fn shop() -> Name {
    Name::read("localhost/shop:1.4").expect("a name")
}

/// A script that saves the archive at `archive` and holds every image.
fn holding_and_saving(archive: &Path) -> String {
    format!(
        "case \"$asked\" in\n  'image exists'|'image inspect') exit 0 ;;\n  save*) exec cat '{}' ;;\nesac\nexit 64",
        archive.display()
    )
}

/// Requirement: Q-709, an image Podman holds is taken from it by its name --
/// asked whether it holds it, then for it as an OCI archive, the name after
/// `--` -- said by its manifest's digest, its ID and when it was made, and
/// every blob kept in the build's cache by its digest; Docker is not asked.
/// Technique: example-based, with a stand-in Podman. Oracle: the digests of
/// the bytes the archive was written from, and the stand-in's record.
#[test]
fn an_image_podman_holds_is_taken_from_it_and_every_blob_kept() {
    let directory = tempfile::TempDir::new().expect("a directory");
    let image = saved();
    let archive = directory.path().join("image.tar");
    std::fs::write(&archive, &image.archive).expect("the archive");
    let podman = stand_in(directory.path(), "podman", &holding_and_saving(&archive));
    let docker = stand_in(directory.path(), "docker", "exit 64");
    let cache = Cache::at(directory.path().join("cache")).expect("a cache");
    let mut unkept = Vec::new();
    let taken = local_image::take(&shop(), &tools(podman, docker), &cache, &mut unkept)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(taken.tool, Tool::Podman);
    assert_eq!(taken.name, shop());
    assert_eq!(taken.saved.manifest.to_string(), image.manifest);
    assert_eq!(taken.saved.configuration.to_string(), image.configuration);
    assert_eq!(taken.saved.created.as_deref(), Some("2026-12-27T21:11:00Z"));
    assert_eq!(taken.saved.layers, 1);
    assert_eq!(
        questions(directory.path(), "podman"),
        [
            "image exists -- localhost/shop:1.4",
            "save --format oci-archive -- localhost/shop:1.4"
        ]
    );
    assert_eq!(questions(directory.path(), "docker"), Vec::<String>::new());
    let layer = Digest::read(&digest(&image.layer)).expect("a digest");
    assert_eq!(cache.blob(&layer, None), Some(image.layer.clone()));
    assert!(unkept.is_empty(), "{unkept:?}");
    // Every blob is named in what was taken, in the archive's order, so a
    // build that takes the image again marks each used without asking.
    assert_eq!(
        taken
            .blobs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [image.configuration, digest(&image.layer), image.manifest]
    );
}

/// Verifies: REQ-CONTAINER-101. Technique: partition. Oracle: specification.
///
/// The image taken is said as it is taken, in the build's log, where the
/// step that takes it shows its newest line: the tool that gave it, its
/// name, its manifest's digest, its ID as the tool shows it, when it was
/// made -- or that it has no date of its making --, its bytes and its
/// layers; the line expected from the bytes the archive was written from.
#[test]
fn the_image_taken_is_said_by_its_digest_its_id_and_when_it_was_made() {
    for (created, made_said) in [
        (Some("2026-12-27T21:11:00Z"), "made 2026-12-27T21:11:00Z"),
        (None, "with no date of its making"),
    ] {
        let directory = tempfile::TempDir::new().expect("a directory");
        let image = dated(created);
        let archive = directory.path().join("image.tar");
        std::fs::write(&archive, &image.archive).expect("the archive");
        let podman = stand_in(directory.path(), "podman", &holding_and_saving(&archive));
        let log = atomos_testkit::heard::listen();
        let mut unkept = Vec::new();
        local_image::take(
            &shop(),
            &tools(podman, directory.path().join("docker")),
            &Cache::none(),
            &mut unkept,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let id = &image.configuration["sha256:".len().."sha256:".len() + 12];
        let line = format!(
            "Podman gave the image localhost/shop:1.4: {}, its ID {id}, {made_said} ({} bytes, 1 \
             layers)",
            image.manifest, image.size
        );
        assert!(
            log.heard().contains(&(tracing::Level::INFO, line.clone())),
            "{line} in:\n{log}"
        );
    }
}

/// Requirement: a cache that cannot keep a blob does not stop the image
/// from being taken; what it did not keep is said with its cause, as a
/// fetched image's is. Technique: fault injection, the cache's blobs made
/// read-only. Oracle: the parts named, each with the cache's words.
#[test]
fn an_image_the_cache_cannot_keep_is_taken_and_what_was_not_kept_said() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::TempDir::new().expect("a directory");
    let image = saved();
    let archive = directory.path().join("image.tar");
    std::fs::write(&archive, &image.archive).expect("the archive");
    let podman = stand_in(directory.path(), "podman", &holding_and_saving(&archive));
    let cache = Cache::at(directory.path().join("cache")).expect("a cache");
    let blobs = directory.path().join("cache/blobs");
    std::fs::create_dir_all(&blobs).expect("its place");
    std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o500)).expect("read-only");
    let mut unkept = Vec::new();
    let taken = local_image::take(
        &shop(),
        &tools(podman, directory.path().join("docker")),
        &cache,
        &mut unkept,
    );
    std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o700))
        .expect("its own again, to be removed");
    let taken = taken.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(taken.saved.manifest.to_string(), image.manifest);
    assert_eq!(
        unkept.len(),
        3,
        "the configuration, the layer, the manifest: {unkept:?}"
    );
    assert!(
        unkept.iter().all(|unstored| unstored
            .summary
            .starts_with("a part of the local image localhost/shop:1.4, sha256:")),
        "{unkept:?}"
    );
    assert!(unkept.iter().all(|unstored| !unstored.why.is_empty()));
}

/// Requirement: Podman first, else Docker: an image Podman does not hold is
/// asked of Docker, which gives it. Technique: example-based, the partition
/// "the second tool holds it". Oracle: the stand-ins' records and the tool
/// the image is said to come from.
#[test]
fn an_image_podman_does_not_hold_is_taken_from_docker() {
    let directory = tempfile::TempDir::new().expect("a directory");
    let image = saved();
    let archive = directory.path().join("image.tar");
    std::fs::write(&archive, &image.archive).expect("the archive");
    let podman = stand_in(directory.path(), "podman", "exit 1");
    let docker = stand_in(directory.path(), "docker", &holding_and_saving(&archive));
    let taken = local_image::take(
        &shop(),
        &tools(podman, docker),
        &Cache::none(),
        &mut Vec::new(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(taken.tool, Tool::Docker);
    assert_eq!(taken.saved.manifest.to_string(), image.manifest);
    assert_eq!(
        questions(directory.path(), "docker"),
        [
            "image inspect -- localhost/shop:1.4",
            "save -- localhost/shop:1.4"
        ]
    );
}

/// Requirement: the coordinator's ruling 5 (b) of 2026-12-28 -- an image
/// named as `docker build -t` and `podman build -t` are given it, with no
/// host, is asked of each tool as written, and the tool resolves it in its
/// own storage: Docker's `shop:1.4` is its `docker.io/library/shop:1.4`,
/// Podman's its `localhost/shop:1.4`. Technique: partition by the tool that
/// holds the image, each a stand-in that holds only what it is asked for by
/// its own default name's short form. Oracle: what each stand-in was asked,
/// and the tool the image is said to come from. The real Podman's
/// resolution is `real_podman_gives_the_image_it_built`'s.
#[test]
fn an_image_under_each_tool_s_own_default_name_is_asked_for_as_written() {
    let written = Name::read("shop:1.4").expect("a name");
    for (holder, asked) in [
        (
            Tool::Docker,
            ["image inspect -- shop:1.4", "save -- shop:1.4"],
        ),
        (
            Tool::Podman,
            [
                "image exists -- shop:1.4",
                "save --format oci-archive -- shop:1.4",
            ],
        ),
    ] {
        let directory = tempfile::TempDir::new().expect("a directory");
        let image = saved();
        let archive = directory.path().join("image.tar");
        std::fs::write(&archive, &image.archive).expect("the archive");
        // The holder answers for `shop:1.4` alone, the other for nothing.
        let holding = format!(
            "case \"$*\" in\n  *' -- shop:1.4') ;;\n  *) exit 64 ;;\nesac\n{}",
            holding_and_saving(&archive)
        );
        let (held_by, other) = match holder {
            Tool::Podman => ("podman", "docker"),
            Tool::Docker => ("docker", "podman"),
        };
        let holder_path = stand_in(directory.path(), held_by, &holding);
        let other_path = stand_in(directory.path(), other, "exit 1");
        let tools = match holder {
            Tool::Podman => tools(holder_path, other_path),
            Tool::Docker => tools(other_path, holder_path),
        };
        let taken = local_image::take(&written, &tools, &Cache::none(), &mut Vec::new())
            .unwrap_or_else(|error| panic!("{holder}: {}", atomos_error::said(&error)));
        assert_eq!(taken.tool, holder);
        assert_eq!(taken.name.as_str(), "shop:1.4");
        assert_eq!(taken.saved.manifest.to_string(), image.manifest);
        assert_eq!(questions(directory.path(), held_by), asked, "{holder}");
    }
}

/// Requirement: a project that names a local image on a computer with
/// neither tool is refused naming both places looked at; with only Podman,
/// Docker is never needed. Technique: partition of what is installed.
/// Oracle: the error's kind, and the paths it names.
#[test]
fn no_tool_installed_is_said_naming_where_each_was_looked_for() {
    let directory = tempfile::TempDir::new().expect("a directory");
    let refused = local_image::take(
        &shop(),
        &tools(
            directory.path().join("podman"),
            directory.path().join("docker"),
        ),
        &Cache::none(),
        &mut Vec::new(),
    )
    .expect_err("no tool");
    assert!(matches!(&refused, Error::NoTool { .. }), "{refused:?}");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains(&directory.path().join("docker").display().to_string()),
        "{said}"
    );

    let image = saved();
    let archive = directory.path().join("image.tar");
    std::fs::write(&archive, &image.archive).expect("the archive");
    let podman = stand_in(directory.path(), "podman", &holding_and_saving(&archive));
    let taken = local_image::take(
        &shop(),
        &tools(podman, directory.path().join("docker")),
        &Cache::none(),
        &mut Vec::new(),
    )
    .expect("Podman alone");
    assert_eq!(taken.tool, Tool::Podman);
}

/// Requirement: an image no installed tool holds names the command that
/// makes one, of the first tool asked, and what Docker said of it.
/// Technique: partition of which tools are installed and hold nothing.
/// Oracle: the error's words.
#[test]
fn an_image_no_tool_holds_names_the_command_that_makes_it() {
    let directory = tempfile::TempDir::new().expect("a directory");
    let podman = stand_in(directory.path(), "podman", "exit 1");
    let docker = stand_in(
        directory.path(),
        "docker",
        "echo 'Error: No such image: localhost/shop:1.4' >&2\nexit 1",
    );
    let refused = local_image::take(
        &shop(),
        &tools(podman.clone(), docker),
        &Cache::none(),
        &mut Vec::new(),
    )
    .expect_err("held by none");
    assert_eq!(
        atomos_error::said(&refused),
        "neither Podman nor Docker holds the image localhost/shop:1.4 (Docker said: Error: No \
         such image: localhost/shop:1.4): `podman build --tag localhost/shop:1.4 <directory>` \
         makes it from the Containerfile in <directory>, and a build of the project after that \
         takes it"
    );

    let refused = local_image::take(
        &shop(),
        &tools(podman, directory.path().join("docker-none")),
        &Cache::none(),
        &mut Vec::new(),
    )
    .expect_err("held by none");
    assert!(
        atomos_error::said(&refused)
            .starts_with("Podman does not hold the image localhost/shop:1.4: `podman build"),
        "{refused:?}"
    );

    let docker = stand_in(directory.path(), "docker-alone", "exit 1");
    let refused = local_image::take(
        &shop(),
        &tools(directory.path().join("podman-none"), docker),
        &Cache::none(),
        &mut Vec::new(),
    )
    .expect_err("held by none");
    assert!(
        atomos_error::said(&refused).contains(
            "`docker build --tag localhost/shop:1.4 <directory>` makes it from the Dockerfile in \
             <directory>"
        ),
        "{refused:?}"
    );
}

/// Requirement: a Podman that fails to answer keeps no one from Docker's
/// image; where Docker does not hold it either, Podman's failure is what is
/// said. Technique: fault injection, a failing stand-in Podman beside a
/// Docker that holds the image and one that does not. Oracle: the tool the
/// image comes from, and the error's words.
#[test]
fn a_podman_that_fails_leaves_the_image_to_docker() {
    let directory = tempfile::TempDir::new().expect("a directory");
    let image = saved();
    let archive = directory.path().join("image.tar");
    std::fs::write(&archive, &image.archive).expect("the archive");
    let podman = stand_in(
        directory.path(),
        "podman",
        "echo 'cannot set up namespace' >&2\nexit 125",
    );
    let docker = stand_in(directory.path(), "docker", &holding_and_saving(&archive));
    let taken = local_image::take(
        &shop(),
        &tools(podman.clone(), docker),
        &Cache::none(),
        &mut Vec::new(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(taken.tool, Tool::Docker);
    assert_eq!(taken.saved.manifest.to_string(), image.manifest);

    let lacking = stand_in(directory.path(), "docker-lacking", "exit 1");
    let refused = local_image::take(
        &shop(),
        &tools(podman, lacking),
        &Cache::none(),
        &mut Vec::new(),
    )
    .expect_err("held by none");
    assert_eq!(
        atomos_error::said(&refused),
        "Podman was asked `podman image exists -- localhost/shop:1.4` and ended with exit \
         status: 125: cannot set up namespace"
    );
    assert_eq!(
        questions(directory.path(), "docker-lacking"),
        ["image inspect -- localhost/shop:1.4"]
    );
}

/// Requirement: a Podman that cannot be started, or stays silent when asked
/// whether it holds the image, has failed to answer and leaves the image to
/// Docker; where Docker does not hold it either, Podman's failure is said.
/// Technique: fault injection, a stand-in Podman that is no program and one
/// that never answers, each beside a Docker that holds the image and one that
/// does not. Oracle: the tool the image comes from, and the error's kind.
#[test]
fn a_podman_that_does_not_answer_leaves_the_image_to_docker() {
    let directory = tempfile::TempDir::new().expect("a directory");
    let image = saved();
    let archive = directory.path().join("image.tar");
    std::fs::write(&archive, &image.archive).expect("the archive");
    let unstartable = directory.path().join("podman-unstartable");
    std::fs::write(&unstartable, "not a program").expect("a file");
    let silent = stand_in(directory.path(), "podman-silent", "sleep 120\nexit 0");
    let docker = stand_in(directory.path(), "docker", &holding_and_saving(&archive));
    let lacking = stand_in(directory.path(), "docker-lacking", "exit 1");
    let quickly = |podman: &Path, docker: &Path| Tools {
        asking: Duration::from_secs(1),
        ..tools(podman.to_path_buf(), docker.to_path_buf())
    };
    for podman in [&unstartable, &silent] {
        let taken = local_image::take(
            &shop(),
            &quickly(podman, &docker),
            &Cache::none(),
            &mut Vec::new(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(taken.tool, Tool::Docker, "{}", podman.display());
        assert_eq!(taken.saved.manifest.to_string(), image.manifest);
    }
    let refused = local_image::take(
        &shop(),
        &quickly(&unstartable, &lacking),
        &Cache::none(),
        &mut Vec::new(),
    )
    .expect_err("held by none");
    assert!(
        matches!(
            &refused,
            Error::Unstartable {
                tool: Tool::Podman,
                ..
            }
        ),
        "{refused:?}"
    );
    let refused = local_image::take(
        &shop(),
        &quickly(&silent, &lacking),
        &Cache::none(),
        &mut Vec::new(),
    )
    .expect_err("held by none");
    assert!(
        matches!(
            &refused,
            Error::Silent {
                tool: Tool::Podman,
                ..
            }
        ),
        "{refused:?}"
    );
}

/// Requirement: an archive the reader refuses before its end is said by the
/// reader's refusal, not by the tool's end on the pipe nobody reads any
/// more. Technique: fault injection, a stand-in that streams a member the
/// layout does not have and four mebibytes after it -- more than a pipe
/// holds, so that the tool is still writing when the reader stops. Oracle:
/// the error's kind and the member it names.
#[test]
fn an_archive_refused_before_its_end_is_said_by_the_refusal() {
    let directory = tempfile::TempDir::new().expect("a directory");
    let mut archive = Vec::new();
    let mut writer = tar::Writer::new(&mut archive, tar::Format::Pax);
    let after = vec![0x5a; 4 << 20];
    for (name, bytes) in [
        ("etc/passwd".to_owned(), b"root".to_vec()),
        (blob(&after), after.clone()),
    ] {
        writer
            .put(
                &tar::Header::file(name.as_bytes(), bytes.len() as u64),
                &mut &bytes[..],
            )
            .expect("a member");
    }
    writer.finish().expect("the end");
    let path = directory.path().join("foreign.tar");
    std::fs::write(&path, &archive).expect("the archive");
    let podman = stand_in(directory.path(), "podman", &holding_and_saving(&path));
    let refused = local_image::take(
        &shop(),
        &tools(podman, directory.path().join("docker")),
        &Cache::none(),
        &mut Vec::new(),
    )
    .expect_err("refused");
    assert!(
        matches!(
            &refused,
            Error::Archive {
                tool: Tool::Podman,
                source: atomos_oci::local::Error::Member { name, .. },
                ..
            } if name == "etc/passwd"
        ),
        "{refused:?}"
    );
}

/// Requirement: a tool that fails -- asked whether it holds the image, or
/// while it saves it -- is said with how it ended and what it said, before
/// what its cut archive would be; a tool that ends well after an archive
/// that is no image is said by the archive's fault. Technique: fault
/// injection by stand-ins. Oracle: the error's kind and words.
#[test]
fn a_tool_that_fails_is_said_with_its_words_before_its_archive() {
    let directory = tempfile::TempDir::new().expect("a directory");
    let image = saved();
    let half = directory.path().join("half.tar");
    std::fs::write(&half, &image.archive[..image.archive.len() / 2]).expect("half");
    let podman = stand_in(
        directory.path(),
        "podman",
        "echo 'cannot connect to Podman' >&2\nexit 125",
    );
    let refused = local_image::take(
        &shop(),
        &tools(podman, directory.path().join("docker")),
        &Cache::none(),
        &mut Vec::new(),
    )
    .expect_err("failed");
    assert_eq!(
        atomos_error::said(&refused),
        "Podman was asked `podman image exists -- localhost/shop:1.4` and ended with exit \
         status: 125: cannot connect to Podman"
    );

    let mute = stand_in(directory.path(), "podman-mute", "exit 2");
    let refused = local_image::take(
        &shop(),
        &tools(mute, directory.path().join("docker")),
        &Cache::none(),
        &mut Vec::new(),
    )
    .expect_err("failed");
    assert_eq!(
        atomos_error::said(&refused),
        "Podman was asked `podman image exists -- localhost/shop:1.4` and ended with exit \
         status: 2"
    );

    let cut = stand_in(
        directory.path(),
        "podman-cut",
        &format!(
            "case \"$asked\" in\n  'image exists') exit 0 ;;\nesac\ncat '{}'\necho 'no space left' >&2\nexit 125",
            half.display()
        ),
    );
    let refused = local_image::take(
        &shop(),
        &tools(cut, directory.path().join("docker")),
        &Cache::none(),
        &mut Vec::new(),
    )
    .expect_err("failed");
    assert!(
        matches!(&refused, Error::Failed { said, .. } if said == "no space left"),
        "{refused:?}"
    );

    let wrong = stand_in(
        directory.path(),
        "podman-wrong",
        &format!(
            "case \"$asked\" in\n  'image exists') exit 0 ;;\nesac\ncat '{}'",
            half.display()
        ),
    );
    let refused = local_image::take(
        &shop(),
        &tools(wrong, directory.path().join("docker")),
        &Cache::none(),
        &mut Vec::new(),
    )
    .expect_err("no image");
    assert!(
        matches!(
            &refused,
            Error::Archive {
                tool: Tool::Podman,
                ..
            }
        ),
        "{refused:?}"
    );
}

/// Requirement: a tool that stays silent past its bound is ended, its whole
/// group, and said. Technique: fault injection, a stand-in that writes
/// nothing and whose child holds the pipe. Oracle: the error's kind, given
/// within the bound and not after the child's own end.
#[test]
fn a_tool_that_stays_silent_is_ended_with_what_it_started() {
    let directory = tempfile::TempDir::new().expect("a directory");
    let podman = stand_in(
        directory.path(),
        "podman",
        "case \"$asked\" in\n  'image exists') exit 0 ;;\nesac\nsleep 120\nexit 0",
    );
    let tools = Tools {
        asking: Timeout::Start.duration(),
        saving: Duration::from_secs(1),
        ..tools(podman, directory.path().join("docker"))
    };
    let started = std::time::Instant::now();
    let refused =
        local_image::take(&shop(), &tools, &Cache::none(), &mut Vec::new()).expect_err("silent");
    assert!(
        matches!(&refused, Error::Silent { tool: Tool::Podman, silent, .. } if *silent == Duration::from_secs(1)),
        "{refused:?}"
    );
    assert!(
        started.elapsed() < Timeout::Start.duration(),
        "ended within its bound"
    );
}

/// Requirement: a tool silent when asked whether it holds the image is held
/// to the asking bound, not the saving one. Technique: fault injection, a
/// stand-in that never answers the question, the two bounds apart. Oracle:
/// the error's kind, its bound and its question.
#[test]
fn a_tool_silent_when_asked_is_held_to_the_asking_bound() {
    let directory = tempfile::TempDir::new().expect("a directory");
    let podman = stand_in(directory.path(), "podman", "sleep 120\nexit 0");
    let tools = Tools {
        asking: Duration::from_secs(1),
        saving: Timeout::Start.duration(),
        ..tools(podman, directory.path().join("docker"))
    };
    let started = std::time::Instant::now();
    let refused =
        local_image::take(&shop(), &tools, &Cache::none(), &mut Vec::new()).expect_err("silent");
    assert!(
        matches!(
            &refused,
            Error::Silent { tool: Tool::Podman, asked, silent }
                if *silent == Duration::from_secs(1)
                    && asked == "podman image exists -- localhost/shop:1.4"
        ),
        "{refused:?}"
    );
    assert!(
        started.elapsed() < Timeout::Start.duration(),
        "ended within its bound"
    );
}

/// Requirement: a program that cannot be started is said naming it.
/// Technique: fault injection, a file that is no program. Oracle: the
/// error's kind.
#[test]
fn a_tool_that_cannot_be_started_is_said() {
    let directory = tempfile::TempDir::new().expect("a directory");
    let podman = directory.path().join("podman");
    std::fs::write(&podman, "not a program").expect("a file");
    let refused = local_image::take(
        &shop(),
        &tools(podman, directory.path().join("docker")),
        &Cache::none(),
        &mut Vec::new(),
    )
    .expect_err("unstartable");
    assert!(
        matches!(
            &refused,
            Error::Unstartable {
                tool: Tool::Podman,
                ..
            }
        ),
        "{refused:?}"
    );
}

/// Requirement: the tools are asked where Debian installs them, never along
/// `PATH`, and a tool silent while it saves is given the image's whole copy
/// at the slowest disk. Technique: example-based. Oracle: CONTRIBUTING
/// §15.20, and the bound's derivation.
#[test]
fn the_tools_are_where_debian_installs_them() {
    let installed = Tools::installed();
    assert_eq!(installed.podman, Path::new("/usr/bin/podman"));
    assert_eq!(installed.docker, Path::new("/usr/bin/docker"));
    assert_eq!(installed.asking, atomos_oci::fetch::STILL);
    assert_eq!(local_image::SAVING, Duration::from_secs(512));
    assert_eq!(installed.saving, local_image::SAVING);
    assert_eq!(Tool::Podman.to_string(), "Podman");
    assert_eq!(Tool::Docker.command(), "docker");
}

/// Requirement: Q-709 against the real tool -- an image Podman built is
/// taken from it, its archive read by atomos's reader as Podman writes it;
/// and the coordinator's ruling 5 (b) of 2026-12-28 -- built under a name
/// with no host, which Podman keeps under its own default name,
/// `localhost/<name>`, it is taken by the name as written.
/// Technique: oracle, the tool itself. Oracle: Podman's own `image
/// inspect`, the name it keeps the image under, its ID the configuration's
/// digest the reader found, and the one layer a `COPY` onto nothing makes.
///
/// The test leaves no process behind (CONTRIBUTING §5d rule 50): rootless
/// Podman holds its user's namespace in a pause process of its own, which
/// the first command that needs it starts in a session of its own and
/// which outlives it ([`pause_process`]); one the test started is ended as
/// `podman system migrate` ends it -- its pid file removed, the process
/// killed -- and one that was there before is the person's, and stays.
#[test]
#[ignore = "an oracle: needs podman, and the mechanism stage runs it"]
fn real_podman_gives_the_image_it_built() {
    use atomos_testkit::run::Run;

    // Where Podman keeps its runtime files, as it finds them: the user's
    // runtime directory, which its run root is beneath (checked below).
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map_or_else(
        || {
            PathBuf::from(format!(
                "/run/user/{}",
                atomos_syscall::process::getuid().as_raw()
            ))
        },
        PathBuf::from,
    );
    let before = pause_process(&runtime);
    let directory = tempfile::TempDir::new().expect("a directory");
    std::fs::write(directory.path().join("greeting"), "hello\n").expect("a file");
    let containerfile = directory.path().join("Containerfile");
    std::fs::write(&containerfile, "FROM scratch\nCOPY greeting /greeting\n").expect("a file");
    let name = format!("atomos-local-image-oracle:{}", std::process::id());
    let podman = |arguments: &[&str]| {
        let output = Run::new(local_image::PODMAN)
            .args(arguments)
            .timeout(Timeout::Build)
            .output()
            .expect("Podman ran");
        assert!(
            output.status.success(),
            "podman {arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    };
    podman(&[
        "build",
        "--platform",
        "linux/amd64",
        "--tag",
        &name,
        "--file",
        &containerfile.display().to_string(),
        &directory.path().display().to_string(),
    ]);
    let id = podman(&["image", "inspect", "--format", "{{.Id}}", "--", &name]);
    let kept_as = podman(&[
        "image",
        "inspect",
        "--format",
        "{{range .RepoTags}}{{.}} {{end}}",
        "--",
        &name,
    ]);
    let mut unkept = Vec::new();
    let taken = local_image::take(
        &Name::read(&name).expect("a name"),
        &Tools::installed(),
        &Cache::at(directory.path().join("cache")).expect("a cache"),
        &mut unkept,
    );
    podman(&["rmi", "--", &name]);
    let run_root = podman(&["info", "--format", "{{.Store.RunRoot}}"]);
    let started = pause_process(&runtime).filter(|_| before.is_none());
    if let Some(pause) = started {
        end_pause_process(&runtime, pause);
    }
    assert_eq!(
        PathBuf::from(run_root),
        runtime.join("containers"),
        "Podman's run root is beneath the runtime directory its pause process is looked for in"
    );
    let taken = taken.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(kept_as, format!("localhost/{name}"));
    assert_eq!(taken.tool, Tool::Podman);
    assert_eq!(taken.name.as_str(), name);
    assert_eq!(
        taken.saved.configuration.to_string(),
        format!("sha256:{id}")
    );
    assert_eq!(taken.saved.layers, 1);
    assert!(unkept.is_empty(), "{unkept:?}");
}

/// Rootless Podman's pause process, which holds its user's namespace, as
/// its pid file in the runtime directory `runtime` names it
/// (`libpod/tmp/pause.pid`, the file `podman system migrate` removes), where
/// that process lives.
fn pause_process(runtime: &Path) -> Option<u32> {
    let pid: u32 = std::fs::read_to_string(runtime.join("libpod/tmp/pause.pid"))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Path::new(&format!("/proc/{pid}")).exists().then_some(pid)
}

/// The pause process `pause` the test started, ended as `podman system
/// migrate` ends it: its pid file removed first, so that the next Podman
/// starts a fresh one rather than join a number the kernel may give
/// another process, then the process killed with `SIGKILL`, as that
/// command kills it -- and its end waited for, so that the test leaves
/// nothing running.
fn end_pause_process(runtime: &Path, pause: u32) {
    use atomos_syscall_process::process::{Pid, Signal, kill_process};

    std::fs::remove_file(runtime.join("libpod/tmp/pause.pid")).expect("the pid file removed");
    let pid = i32::try_from(pause)
        .ok()
        .and_then(Pid::from_raw)
        .expect("a process's ID");
    kill_process(pid, Signal::KILL).expect("the pause process killed");
    assert!(
        atomos_testkit::processes::ended_within(pause, Timeout::Start.duration())
            .expect("its end waited for"),
        "Podman's pause process {pause} outlived SIGKILL"
    );
}
