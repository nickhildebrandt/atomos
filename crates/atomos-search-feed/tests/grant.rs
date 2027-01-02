// SPDX-License-Identifier: Apache-2.0

//! Whether a home is granted a feed, as far as a user without a mount of
//! their own reaches it: every refusal, judged by what the kernel says of
//! the home passed and of the table's place for its mount, and the
//! datasets beneath a home that is granted -- `/`, root's, against a table
//! that says it is a home dataset, ZFS's `<pool>/atomos-homes/<name>`. A
//! root the person owns on any other mount is refused, and a mount
//! beneath the home that is no child dataset of it is left out. A home
//! that is a file system of the user's own, and a dataset beneath it, are
//! tests/namespaced.rs; the refusals as the reply names
//! them are each turned into the reply and back.

mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use atomos_json::{Map, json};
use atomos_mounts::Mount;
use atomos_search_feed::grant::granted;
use atomos_search_feed_interface::INTERFACE;
use atomos_search_feed_interface::refusal::Refusal;
use atomos_syscall_process::Errno;
use atomos_varlink::message::Reply;

use common::{me, opened};

/// The mount `/` is, as this process's table says it.
fn root_mount() -> Mount {
    atomos_mounts::table()
        .expect("the mount table")
        .into_iter()
        .rfind(|mount| mount.point == Path::new("/"))
        .expect("a root")
}

/// The home dataset a table that says `/` is root's home would name.
const HOME: &str = "tank/atomos-homes/root";

/// The mount `/` is, said to show its file system whole, a file system of
/// the type `kind` from the source `source`.
fn root_as(kind: &str, source: &str) -> Mount {
    Mount {
        root: PathBuf::from("/"),
        kind: kind.to_owned(),
        source: source.into(),
        ..root_mount()
    }
}

#[test]
fn a_home_that_is_no_directory_another_s_or_no_mount_s_root_is_refused() {
    let home = tempfile::tempdir().expect("a home");
    let mounts = atomos_mounts::table().expect("the mount table");
    fs::write(home.path().join("file"), b"").expect("written");
    assert_eq!(
        granted(me(), &opened(&home.path().join("file")), &mounts).map(drop),
        Err(Refusal::NoDirectory)
    );
    assert_eq!(
        granted(me().wrapping_add(1), &opened(home.path()), &mounts).map(drop),
        Err(Refusal::Foreign {
            owner: me(),
            peer: me().wrapping_add(1),
        })
    );
    assert_eq!(
        granted(me(), &opened(home.path()), &mounts).map(drop),
        Err(Refusal::NoMountRoot)
    );
}

#[test]
fn a_mount_root_this_process_does_not_see_whole_and_in_its_place_is_refused() {
    // `/` is root's, a mount's root, and its file system's whole.
    let root = opened(Path::new("/"));
    assert_eq!(
        granted(0, &root, &[]).map(drop),
        Err(Refusal::Unmounted {
            device: root_mount().device
        })
    );
    let part = Mount {
        root: PathBuf::from("/srv/part"),
        ..root_as("zfs", HOME)
    };
    assert_eq!(
        granted(0, &root, &[part]).map(drop),
        Err(Refusal::Part {
            root: PathBuf::from("/srv/part"),
        })
    );
    // (`/` itself may show a part: a Btrfs subvolume shows `/@`, and is
    // refused as one where it is.) A table whose place is another
    // directory, or none, is refused too.
    let elsewhere = tempfile::tempdir().expect("a directory");
    let covered = Mount {
        point: elsewhere.path().to_path_buf(),
        ..root_as("zfs", HOME)
    };
    assert_eq!(
        granted(0, &root, &[covered]).map(drop),
        Err(Refusal::Elsewhere {
            point: elsewhere.path().to_path_buf(),
        })
    );
    let gone = Mount {
        point: elsewhere.path().join("none"),
        ..root_as("zfs", HOME)
    };
    assert_eq!(
        granted(0, &root, &[gone]).map(drop),
        Err(Refusal::Kernel(Errno::NOENT))
    );
}

/// Verifies: REQ-PERM-299. Technique: boundary values of the depth a link
/// is planted at. Oracle: open(2): a place is opened name by name from `/`
/// with `O_NOFOLLOW | O_DIRECTORY` on every name, which a link anywhere on
/// the way answers `ENOTDIR`.
#[test]
fn a_place_reached_by_a_symbolic_link_is_refused_and_not_followed() {
    // The table's place for `/` written as a link to `/`: followed, it
    // would be the very directory passed; it is refused unfollowed.
    let place = tempfile::tempdir().expect("a place");
    let within = fs::canonicalize(place.path()).expect("its path through no link");
    let link = within.join("root");
    symlink("/", &link).expect("a link");
    let linked = Mount {
        point: link,
        ..root_as("zfs", HOME)
    };
    assert_eq!(
        granted(0, &opened(Path::new("/")), &[linked]).map(drop),
        Err(Refusal::Kernel(Errno::NOTDIR))
    );
    // A link at each depth of a place three directories down, to a copy of
    // the way outside it: refused wherever it lies.
    for depth in 0..3 {
        let names = ["a", "b", "c"];
        let planted: PathBuf = names[..=depth].iter().collect();
        let deep: PathBuf = names.iter().collect();
        fs::create_dir_all(within.join("way").join(&deep)).expect("the way");
        fs::create_dir_all(within.join("copy").join(&deep)).expect("a copy");
        fs::remove_dir_all(within.join("way").join(&planted)).expect("a part taken away");
        symlink(
            within.join("copy").join(&planted),
            within.join("way").join(&planted),
        )
        .expect("a link planted");
        let at = Mount {
            point: within.join("way").join(&deep),
            ..root_as("zfs", HOME)
        };
        assert_eq!(
            granted(0, &opened(Path::new("/")), &[at]).map(drop),
            Err(Refusal::Kernel(Errno::NOTDIR)),
            "a link at depth {depth}"
        );
        fs::remove_dir_all(within.join("way")).expect("the way taken away");
        fs::remove_dir_all(within.join("copy")).expect("the copy taken away");
    }
}

#[test]
fn a_root_the_person_owns_on_a_mount_that_is_no_home_dataset_is_refused_unmarked() {
    // `/` is root's, a mount's root, shown whole and in its place: had it
    // been granted, its whole file system would be marked. On a FAT or
    // exFAT stick mapped to the person, on another file system, as a
    // dataset not named as a home, as the homes' parent, a dataset
    // beneath a home or a home's snapshot, it is refused, by its type and
    // its source.
    let root = opened(Path::new("/"));
    for (kind, source) in [
        ("vfat", "/dev/sdb1"),
        ("exfat", "/dev/sdc1"),
        ("btrfs", HOME),
        ("ext4", "/dev/mapper/shared"),
        ("zfs", "tank/shared"),
        ("zfs", "tank/home/root"),
        ("zfs", "tank/atomos-homes"),
        ("zfs", "tank/atomos-homes/"),
        ("zfs", "/atomos-homes/root"),
        ("zfs", "tank/atomos-homes/root/child"),
        ("zfs", "tank/atomos-homes/root@kept"),
        ("zfs", ""),
    ] {
        assert_eq!(
            granted(0, &root, &[root_as(kind, source)]).map(drop),
            Err(Refusal::NotAHome {
                kind: kind.to_owned(),
                origin: source.to_owned(),
            }),
            "{kind} from {source:?}"
        );
    }
    let said = atomos_error::said(&Refusal::NotAHome {
        kind: "vfat".to_owned(),
        origin: "/dev/sdb1".to_owned(),
    });
    assert!(
        said.contains("vfat") && said.contains("/dev/sdb1") && said.contains("no home dataset"),
        "{said}"
    );
}

#[test]
fn a_home_dataset_is_granted_with_the_child_datasets_beneath_it_alone() {
    // `/` said to be root's home dataset, and the table's other mounts as
    // they are: `/proc` is a file system of its own, whole, root's,
    // beneath `/` on every Linux system -- a child dataset of the home's
    // where the table says it is one, ZFS and named beneath the home.
    let root = opened(Path::new("/"));
    let table = atomos_mounts::table().expect("the mount table");
    let id = root_mount().id;
    let proc_mount = table
        .iter()
        .find(|mount| mount.point == Path::new("/proc"))
        .expect("/proc")
        .clone();
    let proc_as = |kind: &str, source: &str| Mount {
        kind: kind.to_owned(),
        source: source.into(),
        ..proc_mount.clone()
    };
    let with = |home: Mount, proc_said: Mount| -> Vec<Mount> {
        table
            .iter()
            .map(|mount| {
                if mount.id == id {
                    home.clone()
                } else if mount.id == proc_mount.id {
                    proc_said.clone()
                } else {
                    mount.clone()
                }
            })
            .collect()
    };
    let paths = |mounts: &[Mount]| -> Vec<String> {
        granted(0, &root, mounts)
            .expect("granted")
            .into_iter()
            .map(|dataset| dataset.path)
            .collect()
    };
    let child = format!("{HOME}/proc");
    let datasets = paths(&with(root_as("zfs", HOME), proc_as("zfs", &child)));
    assert!(datasets.iter().any(|path| path == "proc"), "{datasets:?}");
    assert!(datasets.is_sorted(), "{datasets:?}");
    assert!(
        datasets.windows(2).all(|pair| pair[0] != pair[1]),
        "{datasets:?}"
    );
    // The same rule for each mount beneath the home: one of another type
    // than the home's, or a ZFS dataset not named beneath the home's --
    // a stick, a FUSE mount, a shared dataset mounted there, the home's
    // snapshot or its child's, a dataset whose name only begins as the
    // home's -- is
    // none, and is not opened.
    for (kind, source) in [
        ("vfat", child.as_str()),
        ("exfat", "/dev/sdb1"),
        ("fuse.sshfs", "host:/srv"),
        ("zfs", "tank/shared"),
        ("zfs", "tank/atomos-homes/other"),
        ("zfs", HOME),
        ("zfs", "tank/atomos-homes/root@kept"),
        ("zfs", "tank/atomos-homes/root/proc@kept"),
        ("zfs", "tank/atomos-homes/rooted/proc"),
        ("zfs", "tank/atomos-homes/root/"),
    ] {
        let datasets = paths(&with(root_as("zfs", HOME), proc_as(kind, source)));
        assert!(
            !datasets.iter().any(|path| path == "proc"),
            "{kind} from {source:?}: {datasets:?}"
        );
    }
    // Nor is a part shown beneath it, nor one whose place is no mount's
    // root now.
    let shown_part = Mount {
        root: PathBuf::from("/self"),
        ..proc_as("zfs", &child)
    };
    let moved = Mount {
        device: root_mount().device,
        ..proc_as("zfs", &child)
    };
    for mounts in [
        vec![root_as("zfs", HOME), shown_part],
        vec![root_as("zfs", HOME), moved],
    ] {
        assert_eq!(paths(&mounts), Vec::<String>::new());
    }
    if me() != 0 {
        assert_eq!(
            granted(
                me(),
                &root,
                &with(root_as("zfs", HOME), proc_as("zfs", &child))
            )
            .map(drop),
            Err(Refusal::Foreign {
                owner: 0,
                peer: me()
            })
        );
    }
}

#[test]
fn each_refusal_is_its_reply_and_back_and_is_said() {
    for refusal in [
        Refusal::NoHome { passed: 2 },
        Refusal::ExpectedUpgrade,
        Refusal::NoDirectory,
        Refusal::Foreign { owner: 1, peer: 2 },
        Refusal::NoMountRoot,
        Refusal::Unmounted {
            device: "0:7".to_owned(),
        },
        Refusal::Part {
            root: PathBuf::from("/x"),
        },
        Refusal::NotAHome {
            kind: "vfat".to_owned(),
            origin: "/dev/sdb1".to_owned(),
        },
        Refusal::Elsewhere {
            point: PathBuf::from("/x"),
        },
        Refusal::Unexamined(Errno::NOTCONN),
        Refusal::MountsUnreadable,
        Refusal::Kernel(Errno::PERM),
        Refusal::Other {
            error: "org.varlink.service.MethodNotFound".to_owned(),
        },
    ] {
        let reply = refusal.reply();
        assert_eq!(reply.error.as_deref(), Some(refusal.word().as_str()));
        assert_eq!(Refusal::of(&reply), refusal);
        assert_ne!(atomos_error::said(&refusal), "");
    }
    assert_eq!(
        Refusal::NoMountRoot.word(),
        format!("{INTERFACE}.NoMountRoot")
    );
    // A name of the interface whose parameters are not as it declares
    // them, and a reply that names no error, are another error.
    let object = |value| match value {
        atomos_json::Value::Object(map) => map,
        _ => Map::new(),
    };
    for (member, parameters) in [
        ("NoHome", json!({ "passed": "two" })),
        ("Foreign", json!({ "owner": 1 })),
        ("Unmounted", json!({ "device": 7 })),
        ("Part", json!({ "root": 1 })),
        ("NotAHome", json!({ "kind": "vfat" })),
        ("NotAHome", json!({ "kind": "vfat", "origin": 1 })),
        ("Elsewhere", json!({})),
        ("Unexamined", json!({ "errno": "gone" })),
        ("Kernel", json!({ "errno": -1 })),
        ("Unknown", json!({})),
    ] {
        let name = format!("{INTERFACE}.{member}");
        let reply = Reply::failed(&name, object(parameters));
        assert_eq!(Refusal::of(&reply), Refusal::Other { error: name });
    }
    assert_eq!(
        Refusal::of(&Reply::new(Map::new())),
        Refusal::Other {
            error: String::new()
        }
    );
}
