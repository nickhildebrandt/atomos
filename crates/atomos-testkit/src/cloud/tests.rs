// SPDX-License-Identifier: Apache-2.0

//! The seed's files and volume, the pinned image, the trust SSH is given
//! and the overlay, held to what cloud-init, OpenSSH and qcow2 read -- all
//! that a machine is made of before it boots, which these tests check
//! without one.

use std::num::{NonZeroU32, NonZeroU64};
use std::ops::ControlFlow;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::process::ExitStatusExt as _;
use std::path::PathBuf;
use std::process::ExitStatus;
use std::time::Duration;

use atomos_qemu::launch::{self, Overdue, Spent, Unsaid};
use atomos_qemu::machine::foreign::SERIAL;

use super::{
    ACCOUNT, DEBIAN_13, FINISHED, Image, Keyed, Machine, OPENSSH, OpenSsh, QEMU_LOG, Reach, Seed,
    Size, Unbooted, Unpinned, Unseeded, judged, keyed, looked, made_key, overlaid, removed, told,
    unseeded,
};
use crate::listening::NotListening;
use crate::run::Run;
use crate::timeout::Timeout;

/// A key's public half, as `ssh-keygen` writes one.
const AUTHORISED: &str = "ssh-ed25519 \
     AAAAC3NzaC1lZDI1NTE5AAAAIK7v1bM2p2s7o0f4n5sVwQd3sUo5c3l0dF0b2xq6r8Ye atomos-readme\n";

/// The host key's public half.
const HOST_PUBLIC: &str = "ssh-ed25519 \
     AAAAC3NzaC1lZDI1NTE5AAAAIGq2b1v0aXf9o7kZ1w2u3y4x5c6v7b8n9m0l1k2j3h4g atomos-readme-host\n";

/// The host key's private half, framed as OpenSSH frames one.
const HOST_PRIVATE: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\n\
     b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
     QyNTUxOQAAACBqtm9b9Gl3/aO5GdcNrt8uOXOur2/J/ZtJdZNpN4eIQAAAAJh2h2Q2dodk\n\
     -----END OPENSSH PRIVATE KEY-----\n";

fn seed() -> Seed<'static> {
    Seed {
        instance: "atomos-readme",
        authorised: AUTHORISED,
        host_private: HOST_PRIVATE,
        host_public: HOST_PUBLIC,
    }
}

#[test]
fn the_seed_s_meta_data_names_its_instance_and_its_user_data_is_a_cloud_config() {
    assert_eq!(seed().meta_data(), "instance-id: atomos-readme\n");
    assert_eq!(
        seed().user_data().expect("written"),
        format!(
            "#cloud-config\n\
             users:\n  - name: {ACCOUNT}\n    shell: /bin/bash\n    sudo: ALL=(ALL) NOPASSWD:ALL\n    \
             ssh_authorized_keys:\n      - {}\n\
             preserve_hostname: true\n\
             ssh_deletekeys: true\n\
             ssh_keys:\n  ed25519_private: |\n    \
             -----BEGIN OPENSSH PRIVATE KEY-----\n    \
             b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n    \
             QyNTUxOQAAACBqtm9b9Gl3/aO5GdcNrt8uOXOur2/J/ZtJdZNpN4eIQAAAAJh2h2Q2dodk\n    \
             -----END OPENSSH PRIVATE KEY-----\n  \
             ed25519_public: {}\n\
             final_message: \"{FINISHED} $UPTIME s\"\n",
            AUTHORISED.trim_end(),
            HOST_PUBLIC.trim_end()
        )
    );
}

#[test]
fn a_value_the_user_data_would_read_otherwise_is_refused_rather_than_written() {
    let refused = |seed: Seed<'_>, field: &str| {
        let Err(Unseeded::Value { field: named, .. }) = seed.user_data() else {
            panic!("{field}: written");
        };
        assert_eq!(named, field);
    };
    refused(
        Seed {
            instance: "atomos readme",
            ..seed()
        },
        "the instance's ID",
    );
    refused(
        Seed {
            instance: "",
            ..seed()
        },
        "the instance's ID",
    );
    refused(
        Seed {
            authorised: "ssh-ed25519 AAAA\nssh-ed25519 BBBB",
            ..seed()
        },
        "the key the account logs in by",
    );
    refused(
        Seed {
            host_public: "ssh-ed25519 AAAA # a comment YAML would drop",
            ..seed()
        },
        "the host key's public half",
    );
    refused(
        Seed {
            host_public: "key: value",
            ..seed()
        },
        "the host key's public half",
    );
    refused(
        Seed {
            host_private: "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ",
            ..seed()
        },
        "the host key's private half",
    );
}

#[test]
fn the_seed_is_a_sparse_volume_labelled_cidata_with_both_files_on_it() {
    let directory = tempfile::tempdir().expect("a directory");
    let file = directory.path().join("seed.raw");
    seed().written(&file).expect("written");
    let metadata = std::fs::metadata(&file).expect("its metadata");
    assert_eq!(metadata.len(), 320 << 20, "320 MiB");
    assert!(
        metadata.blocks() * 512 < 4 << 20,
        "sparse: {} blocks of 512 bytes",
        metadata.blocks()
    );
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    let volume = std::fs::read(&file).expect("read");
    assert_eq!(&volume[71..82], b"CIDATA     ", "BS_VolLab");
    let user_data = seed().user_data().expect("written");
    let found = |what: &[u8]| volume.windows(what.len()).any(|window| window == what);
    assert!(found(user_data.as_bytes()), "user-data's contents on it");
    assert!(found(b"instance-id: atomos-readme\n"), "meta-data's");
    // Made new: one there already is no seed written over.
    assert!(matches!(
        seed().written(&file),
        Err(Unseeded::Unwritten { .. })
    ));
}

/// Verifies the seed against the reader cloud-init reads it with: `PyYAML`'s
/// `safe_load` (cloud-init's `util.load_yaml`), as JSON.
#[test]
#[ignore = "an oracle: needs python3/yaml, and the mechanism stage runs it"]
fn the_seed_reads_as_cloud_init_reads_it() {
    let read = |text: String| {
        let read = Run::new("python3")
            .args([
                "-I",
                "-c",
                "import json, sys, yaml; print(json.dumps(yaml.safe_load(sys.stdin), \
                 sort_keys=True))",
            ])
            .stdin(text)
            .output()
            .expect("python3 ran");
        assert!(
            read.status.success(),
            "{}",
            String::from_utf8_lossy(&read.stderr)
        );
        String::from_utf8(read.stdout).expect("JSON is UTF-8")
    };
    assert_eq!(
        read(seed().meta_data()).trim_end(),
        r#"{"instance-id": "atomos-readme"}"#
    );
    let private = HOST_PRIVATE.replace('\n', "\\n");
    assert_eq!(
        read(seed().user_data().expect("written")).trim_end(),
        format!(
            r#"{{"final_message": "{FINISHED} $UPTIME s", "preserve_hostname": true, "ssh_deletekeys": true, "ssh_keys": {{"ed25519_private": "{private}", "ed25519_public": "{}"}}, "users": [{{"name": "{ACCOUNT}", "shell": "/bin/bash", "ssh_authorized_keys": ["{}"], "sudo": "ALL=(ALL) NOPASSWD:ALL"}}]}}"#,
            HOST_PUBLIC.trim_end(),
            AUTHORISED.trim_end()
        )
    );
}

#[test]
fn an_image_is_used_only_as_pinned_and_from_a_directory_of_this_user_s_alone() {
    let directory = tempfile::tempdir().expect("a directory");
    // The holder closed as the images' is: a temporary directory is made
    // as the umask says, which may let the group write.
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
        .expect("closed");
    let images = directory.path().join("images");
    std::fs::create_dir(&images).expect("made");
    std::fs::set_permissions(&images, std::fs::Permissions::from_mode(0o700)).expect("closed");
    // SHA-256 of "an image".
    let held = Image {
        name: "vendor.qcow2",
        sha256: "a5df3fde7b200c3fa2791144c7e05c5c2bced4c6ad863d3a4cf76c972c1712f9",
        url: "https://vendor.example/vendor.qcow2",
    };
    let image = Image {
        sha256: "4de7e3e1ba5da5d5ab1b2d0f2f5f5f5bd8bd0c6c3b7c1a5e5a49d1d0e2b7d4f9",
        ..held
    };
    assert_eq!(
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"an image")),
        held.sha256
    );
    // Not there: the command that makes the directories, fetches the image
    // and checks it.
    let absent = held.pinned(&images).expect_err("not there");
    assert!(
        matches!(absent, Unpinned::Absent { .. }),
        "{}",
        atomos_error::said(&absent)
    );
    let said = absent.to_string();
    let path = images.join("vendor.qcow2");
    assert!(
        said.contains(&format!(
            "install -d -m 0700 '{}' '{}' && curl -fLo '{}' 'https://vendor.example/vendor.qcow2' \
             && echo '{}  {}' | sha256sum --check",
            directory.path().display(),
            images.display(),
            path.display(),
            held.sha256,
            path.display()
        )),
        "{said}"
    );
    std::fs::write(&path, b"an image").expect("written");
    assert_eq!(held.pinned(&images).expect("pinned"), path);
    // Another image under its name is not the one pinned.
    assert!(matches!(
        image.pinned(&images),
        Err(Unpinned::Absent { .. })
    ));
    // A directory others write to holds nothing checked for long, and nor
    // does one in a directory others write to, who could rename it away and
    // put another in its place between the check and the boot.
    std::fs::set_permissions(&images, std::fs::Permissions::from_mode(0o770)).expect("opened");
    assert!(matches!(
        held.pinned(&images),
        Err(Unpinned::Shared { mode: 0o770, directory: shared, .. }) if shared == images
    ));
    std::fs::set_permissions(&images, std::fs::Permissions::from_mode(0o700)).expect("closed");
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o777))
        .expect("opened");
    assert!(matches!(
        held.pinned(&images),
        Err(Unpinned::Shared { mode: 0o777, directory: shared, .. }) if shared == directory.path()
    ));
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
        .expect("closed");
    // Nor does a link, which whoever owns it may turn elsewhere: one to the
    // images' own directory, which holds the image pinned.
    let linked = directory.path().join("linked");
    std::os::unix::fs::symlink(&images, &linked).expect("a link to the images");
    assert!(matches!(
        held.pinned(&linked),
        Err(Unpinned::Shared { directory: shared, .. }) if shared == linked
    ));
    // Neither directory there: absent, the command making both.
    assert!(matches!(
        held.pinned(&directory.path().join("none").join("images")),
        Err(Unpinned::Absent { .. })
    ));
    // What cannot be read is said as such, never taken for absent: a
    // directory under the image's name, and a place of the images below a
    // file.
    std::fs::remove_file(&path).expect("taken away");
    std::fs::create_dir(&path).expect("a directory in its place");
    assert!(matches!(
        held.pinned(&images),
        Err(Unpinned::Unread { path: unread, .. }) if unread == path
    ));
    // A name that cannot be opened at all -- a link to itself -- whoever
    // asks.
    std::fs::remove_dir(&path).expect("taken away");
    std::os::unix::fs::symlink("vendor.qcow2", &path).expect("a link to itself");
    assert!(matches!(
        held.pinned(&images),
        Err(Unpinned::Unread { path: unread, .. }) if unread == path
    ));
    let below = directory.path().join("a file");
    std::fs::write(&below, b"").expect("written");
    assert!(matches!(
        held.pinned(&below.join("place").join("images")),
        Err(Unpinned::Unread { .. })
    ));
    // A file where the holder is, which is no directory.
    assert!(matches!(
        held.pinned(&below.join("images")),
        Err(Unpinned::Shared { .. })
    ));
}

/// Verifies cloud-init's own last word is told from the seed's. Technique:
/// equivalence partitioning -- the line as cloud-init 25.1 said it on a
/// machine that found no seed (2026-12-26), the seed's own word, a line
/// that holds one part alone, and none. Oracle: cloud-init's default
/// `final_message`.
#[test]
fn cloud_init_s_own_last_word_is_told_from_the_seed_s() {
    let none = "[    9.807927] cloud-init[601]: Cloud-init v. 25.1.4 finished at Sat, 26 Dec 2026 \
                19:32:32 +0000. Datasource DataSourceNone.  Up 9.80 seconds\r\n";
    assert_eq!(
        unseeded(&format!("booting\n{none}login: ")),
        Some(
            "Cloud-init v. 25.1.4 finished at Sat, 26 Dec 2026 19:32:32 +0000. Datasource \
             DataSourceNone.  Up 9.80 seconds"
        )
    );
    assert_eq!(
        unseeded(&format!("[ 20.1] cloud-init[7]: {FINISHED} 20.10 s\n")),
        None
    );
    assert_eq!(
        unseeded("cloud-init[601]: Cloud-init v. 25.1.4 running 'init' at Sat\n"),
        None
    );
    assert_eq!(unseeded("the job finished at noon\n"), None);
    assert_eq!(unseeded(""), None);
}

/// Verifies SSH and scp are told to trust the machine's key alone.
/// Technique: example, and the refusal of a public half that is no key.
/// Oracle: `ssh(1)`'s options and `known_hosts`' form for a port of its
/// own (`sshd(8)`, its `SSH_KNOWN_HOSTS FILE FORMAT`).
#[test]
fn ssh_trusts_the_machine_s_own_host_key_alone() {
    let directory = tempfile::tempdir().expect("a directory");
    let key = directory.path().join("key");
    let Reach { programs, ssh, scp } =
        Reach::trusting(&OPENSSH, directory.path(), &key, HOST_PUBLIC, 40022);
    assert_eq!(programs, OPENSSH);
    let known = directory.path().join("known_hosts");
    let held = std::fs::read_to_string(&known).expect("known_hosts");
    let fields: Vec<&str> = HOST_PUBLIC.split_whitespace().collect();
    assert_eq!(
        held,
        format!("[127.0.0.1]:40022 {} {}\n", fields[0], fields[1])
    );
    let trusted = [
        "-i".to_owned(),
        key.display().to_string(),
        "-o".to_owned(),
        "BatchMode=yes".to_owned(),
        "-o".to_owned(),
        "StrictHostKeyChecking=yes".to_owned(),
        "-o".to_owned(),
        format!("UserKnownHostsFile={}", known.display()),
        "-q".to_owned(),
    ];
    assert_eq!(ssh[..9], trusted);
    assert_eq!(ssh[9..], ["-p", "40022", &format!("{ACCOUNT}@127.0.0.1")]);
    assert_eq!(scp[..9], trusted);
    assert_eq!(scp[9..], ["-P", "40022", "-r"]);
    let refused = std::panic::catch_unwind(|| {
        Reach::trusting(&OPENSSH, directory.path(), &key, "ssh-ed25519", 1)
    });
    assert!(refused.is_err(), "a public half without its key");
}

/// Verifies the machine's disk is an overlay made anew of the image.
/// Technique: example, and a file there already. Oracle: the qcow2
/// specification -- its magic, version 3 and the backing file's name.
#[test]
fn the_disk_is_an_overlay_of_the_image_made_anew() {
    let directory = tempfile::tempdir().expect("a directory");
    let disk = directory.path().join("disk.qcow2");
    let image = std::path::Path::new("/var/tmp/images/debian.qcow2");
    overlaid(image, &disk, 20).expect("written");
    let written = std::fs::read(&disk).expect("read");
    assert_eq!(&written[..4], b"QFI\xfb");
    assert_eq!(&written[4..8], &3u32.to_be_bytes());
    assert_eq!(
        u64::from_be_bytes(written[24..32].try_into().expect("eight")),
        20 << 30,
        "its size"
    );
    let found = |what: &[u8]| written.windows(what.len()).any(|window| window == what);
    assert!(
        found(image.as_os_str().as_encoded_bytes()),
        "the backing file"
    );
    assert_eq!(
        std::fs::metadata(&disk)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        overlaid(image, &disk, 20).map_err(|error| error.kind()),
        Err(std::io::ErrorKind::AlreadyExists)
    );
}

/// Verifies a file a machine's start writes anew is gone before it, there
/// or not, and what cannot be taken away is said. Technique: equivalence
/// partitioning -- a file, none, and a directory in its place. Oracle:
/// `unlink(2)`'s `EISDIR`.
#[test]
fn a_file_written_anew_at_each_start_is_gone_first_or_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let file = directory.path().join("disk.qcow2");
    std::fs::write(&file, b"an earlier attempt's").expect("written");
    removed(&file).expect("taken away");
    assert!(!file.exists(), "gone");
    removed(&file).expect("nothing to take away");
    std::fs::create_dir(&file).expect("a directory in its place");
    assert_eq!(
        removed(&file).map_err(|error| error.kind()),
        Err(std::io::ErrorKind::IsADirectory)
    );
}

/// Verifies a key is made as the seed and SSH take it. Technique: example,
/// and a place no key can be made. Oracle: `ssh-keygen(1)` -- the private
/// half closed to its owner, the public half beside it as `<file>.pub` in
/// `authorized_keys`' form, the comment last.
#[test]
fn a_key_is_made_by_ssh_keygen_with_its_public_half_beside_it() {
    let directory = tempfile::tempdir().expect("a directory");
    let key = directory.path().join("key");
    made_key(OPENSSH.keygen, &key, "atomos-made");
    assert_eq!(
        std::fs::metadata(&key)
            .expect("the private half")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let public = std::fs::read_to_string(key.with_extension("pub")).expect("the public half");
    let fields: Vec<&str> = public.split_whitespace().collect();
    assert_eq!(
        (fields.len(), fields[0], fields[2]),
        (3, "ssh-ed25519", "atomos-made"),
        "{public}"
    );
    let nowhere = directory.path().join("absent").join("key");
    let refused = std::panic::catch_unwind(|| made_key(OPENSSH.keygen, &nowhere, "atomos-nowhere"));
    assert!(refused.is_err(), "a key made in no directory");
}

/// Verifies a machine's reach says what SSH and scp say where no machine
/// answers: SSH's own status, and a copy refused with scp's words.
/// Technique: example, port 0, which no machine can be reached at (RFC
/// 6335 §6: reserved; a TCP peer cannot listen on it), so the answer does
/// not hang on what else this host runs. Oracle: `ssh(1)` -- "ssh exits
/// with the exit status of the remote command or with 255 if an error
/// occurred".
#[test]
fn a_reach_where_no_machine_answers_says_so() {
    let directory = tempfile::tempdir().expect("a directory");
    let key = directory.path().join("key");
    made_key(OPENSSH.keygen, &key, "atomos-unanswered");
    let reach = Reach::trusting(&OPENSSH, directory.path(), &key, HOST_PUBLIC, 0);
    let ran = reach.run("true", Timeout::Answer);
    assert_eq!(
        ran.status.code(),
        Some(255),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let refused = std::panic::catch_unwind(|| reach.copy(&key.with_extension("pub"), "key.pub"));
    assert!(refused.is_err(), "a copy to no machine");
}

/// Verifies what a machine is given before it starts is made in its
/// directory and agrees with itself: the seed hands the machine the host
/// key whose public half SSH is told to trust, and lets the account in by
/// the run's key. Technique: example, and a seed there already. Oracle:
/// `ssh-keygen(1)`'s files and [`Seed::user_data`].
#[test]
fn a_machine_s_keys_and_seed_are_made_in_its_directory_and_agree() {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let Keyed {
        key,
        host_public,
        seed,
    } = keyed(&OPENSSH, "given", at);
    assert_eq!(
        (key.clone(), seed.clone()),
        (at.join("key"), at.join("seed.raw"))
    );
    let read = |file: &str| std::fs::read_to_string(at.join(file)).expect("made");
    assert_eq!(host_public, read("host.pub"));
    let volume = std::fs::read(&seed).expect("the seed");
    let found = |what: &str| {
        volume
            .windows(what.len())
            .any(|window| window == what.as_bytes())
    };
    assert!(found("instance-id: atomos-given\n"), "the instance");
    assert!(found(read("key.pub").trim_end()), "the account's key");
    assert!(found(host_public.trim_end()), "the host key's public half");
    // A seed there already is never written over.
    let again = tempfile::tempdir().expect("a directory");
    std::fs::write(again.path().join("seed.raw"), b"").expect("written");
    let refused = std::panic::catch_unwind(|| keyed(&OPENSSH, "again", again.path()));
    assert!(refused.is_err(), "a seed written over another");
}

/// OpenSSH's programs where none is: each start of one fails.
const MISSING: OpenSsh = OpenSsh {
    ssh: "/nonexistent/atomos-ssh",
    scp: "/nonexistent/atomos-scp",
    keygen: "/nonexistent/atomos-ssh-keygen",
};

/// What `act` panicked with, which it must.
fn panicked(act: impl FnOnce() + std::panic::UnwindSafe) -> String {
    let payload = std::panic::catch_unwind(act).expect_err("it panicked");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&str>()
                .map(|said| (*said).to_owned())
        })
        .unwrap_or_default()
}

/// Verifies a program of OpenSSH that cannot be started, and a
/// `known_hosts` that cannot be written, are named where they fail, never
/// taken for a machine's answer. Technique: error guessing -- each program
/// at a path where none is, and the reach's directory not there. Oracle:
/// the path the test gave, in the panic's words.
#[test]
fn what_cannot_be_started_or_written_is_named() {
    let directory = tempfile::tempdir().expect("a directory");
    let key = directory.path().join("key");
    let said = panicked(|| made_key(MISSING.keygen, &key, "atomos-missing"));
    assert!(said.contains(MISSING.keygen), "{said}");
    let reach = Reach::trusting(&MISSING, directory.path(), &key, HOST_PUBLIC, 0);
    let said = panicked(|| drop(reach.run("true", Timeout::Answer)));
    assert!(
        said.starts_with("true: ") && said.contains(MISSING.ssh),
        "{said}"
    );
    let said = panicked(|| reach.copy(&key, "key"));
    assert!(said.contains(&key.display().to_string()), "{said}");
    let nowhere = directory.path().join("absent");
    let said = panicked(|| drop(Reach::trusting(&OPENSSH, &nowhere, &key, HOST_PUBLIC, 0)));
    assert!(said.contains("known_hosts"), "{said}");
}

/// Verifies a copy is held to scp's own status: one that ends well copied,
/// and the keys are read back from the files `ssh-keygen` was to make.
/// Technique: a stand-in for each program -- `true`, which ends well and
/// does nothing. Oracle: the copy returns; the keys' files are missing and
/// named.
#[test]
fn a_copy_scp_ended_well_and_keys_never_made_are_told_apart() {
    let directory = tempfile::tempdir().expect("a directory");
    let key = directory.path().join("key");
    let ended_well = OpenSsh {
        scp: "true",
        keygen: "true",
        ..OPENSSH
    };
    let reach = Reach::trusting(&ended_well, directory.path(), &key, HOST_PUBLIC, 0);
    reach.copy(directory.path(), "anywhere");
    let said = panicked(|| drop(keyed(&ended_well, "unmade", directory.path())));
    assert!(said.contains("host.pub"), "{said}");
}

/// Verifies a machine is never booted from an image other than the one
/// pinned: the refusal comes before any key, seed or disk is made.
/// Technique: example. Oracle: [`Image::pinned`]'s refusals.
#[test]
fn a_machine_of_an_image_not_pinned_is_refused_before_anything_is_made() {
    let directory = tempfile::tempdir().expect("a directory");
    let images = tempfile::tempdir().expect("the images' directory");
    let image = Image {
        name: "atomos-never-fetched.qcow2",
        sha256: "0000000000000000000000000000000000000000000000000000000000000000",
        url: "https://vendor.example/atomos-never-fetched.qcow2",
    };
    let size = Size {
        processors: NonZeroU32::MIN,
        memory: NonZeroU64::MIN,
        disk: 1,
    };
    let refused = std::panic::catch_unwind(|| {
        Machine::booted("refused", &image, images.path(), size, directory.path())
    });
    assert!(refused.is_err(), "booted from an image not pinned");
    assert_eq!(
        std::fs::read_dir(images.path()).expect("listed").count(),
        0,
        "nothing fetched or made among the images"
    );
    assert_eq!(
        std::fs::read_dir(directory.path()).expect("listed").count(),
        0,
        "nothing made"
    );
}

/// Verifies the seed's `Debug` withholds the host key's private half.
/// Technique: example. Oracle: §5d.48 -- no secret printed.
#[test]
fn a_seed_s_debug_withholds_the_host_key_s_private_half() {
    let said = format!("{:?}", seed());
    assert!(!said.contains("OPENSSH PRIVATE KEY"), "{said}");
    assert!(
        said.contains("(withheld)") && said.contains("atomos-readme"),
        "{said}"
    );
}

/// Verifies each look at the console finds the seed's last word,
/// cloud-init's own with its line, or neither yet. Technique:
/// equivalence partitioning -- one console of each. Oracle: [`FINISHED`]
/// and cloud-init's own last word, as it says them.
#[test]
fn a_look_finds_the_seed_s_last_word_cloud_init_s_own_or_neither_yet() {
    assert_eq!(
        looked(&format!("boot\n{FINISHED} 31.5 seconds\n")),
        ControlFlow::Break(None)
    );
    assert_eq!(
        looked(&format!("[   31.5] cloud-init[812]: {OWN}\n")),
        ControlFlow::Break(Some(OWN.to_owned()))
    );
    assert_eq!(
        looked("[  OK  ] Reached target"),
        ControlFlow::Continue(None)
    );
}

/// cloud-init's own last word, which it says in place of the seed's.
const OWN: &str = "Cloud-init v. 25.1.4 finished at Sat, 27 Dec 2026 09:12:01 +0000. \
                   Datasource DataSourceNone.  Up 31.50 seconds";

/// Verifies a machine that did not come up set up is refused with why --
/// each way it can fail -- and what it and QEMU said last, read from their
/// files in its directory. Technique: equivalence partitioning -- one
/// refusal of each kind, the files written as QEMU and the serial line
/// write them. Oracle: the cause and the files' last lines, in the words.
#[test]
fn a_machine_not_set_up_is_refused_with_why_and_the_last_lines_of_its_files() {
    let directory = tempfile::tempdir().expect("a directory");
    std::fs::write(directory.path().join(SERIAL), "Booting\nlogin:\n").expect("written");
    std::fs::write(directory.path().join(QEMU_LOG), "qemu: terminating\n").expect("written");
    let refused = |unbooted: Unbooted| told(&unbooted, directory.path());
    let unpinned = refused(Unbooted::from(Unpinned::Absent {
        image: DEBIAN_13,
        path: PathBuf::from("/nowhere/image.qcow2"),
    }));
    assert!(
        unpinned.starts_with("/nowhere/image.qcow2 is not there"),
        "{unpinned}"
    );
    assert!(!unpinned.contains("said:"), "{unpinned}");
    let unlaunched = refused(Unbooted::from(NotListening::Attempts {
        attempts: vec!["port 40000: it ended".to_owned()],
    }));
    assert!(
        unlaunched.starts_with("QEMU holds no port of its own")
            && unlaunched.contains("port 40000: it ended")
            && unlaunched.ends_with("QEMU said:\n  qemu: terminating"),
        "{unlaunched}"
    );
    let unwatched = refused(Unbooted::from(launch::Error::Directory {
        directory: PathBuf::from("/nowhere"),
        source: std::io::Error::from(std::io::ErrorKind::NotFound),
    }));
    assert!(
        unwatched.starts_with("the machine's serial line cannot be watched")
            && unwatched.contains("/nowhere")
            && !unwatched.contains("said:"),
        "{unwatched}"
    );
    let unseeded = refused(judged(Ok(Some(OWN.to_owned()))).expect_err("refused"));
    assert!(
        unseeded.starts_with("cloud-init set the machine up without the seed's user data")
            && unseeded.contains(OWN)
            && unseeded.ends_with("it said:\n  Booting\n  login:"),
        "{unseeded}"
    );
    for (ended, how) in [
        (
            Unsaid::Ended(ExitStatus::from_raw(1 << 8)),
            "QEMU ended (exit status: 1)",
        ),
        (Unsaid::Halted, "the machine halted"),
        (
            Unsaid::Spent(Spent(Box::new(Overdue(Duration::from_secs(600))))),
            "its patience was spent: 600.0 s passed by the clock",
        ),
    ] {
        let unsaid = refused(judged(Err(ended)).expect_err("refused"));
        assert!(
            unsaid.starts_with("the machine did not say it was set up")
                && unsaid.contains(how)
                && unsaid.contains("it said:\n  Booting\n  login:")
                && unsaid.ends_with("QEMU said:\n  qemu: terminating"),
            "{unsaid}"
        );
    }
    assert!(
        judged(Ok(None)).is_ok(),
        "the seed's last word is no refusal"
    );
}
