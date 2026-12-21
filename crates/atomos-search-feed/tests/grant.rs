// SPDX-License-Identifier: Apache-2.0

//! Whether a home is granted a feed, as far as a user without a mount of
//! their own reaches it: every refusal, judged by what the kernel says of
//! the home passed and of the table's place for its mount, and the
//! datasets beneath a home that is granted -- `/`, root's, against a table
//! that shows it whole. A home that is a file system of the user's own,
//! and a dataset beneath it, are atomos-search's tests/namespaced.rs; the
//! refusals as the reply names them are each turned into the reply and
//! back.

mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use atomos_mounts::Mount;
use atomos_search_feed::INTERFACE;
use atomos_search_feed::grant::Refusal;
use atomos_search_feed::grant::granted;
use atomos_syscall_process::Errno;
use atomos_varlink::message::Reply;
use serde_json::{Map, json};

use common::{me, opened};

/// The mount `/` is, as this process's table says it.
fn root_mount() -> Mount {
    atomos_mounts::table()
        .expect("the mount table")
        .into_iter()
        .rfind(|mount| mount.point == Path::new("/"))
        .expect("a root")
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
    let mount = root_mount();
    assert_eq!(
        granted(0, &root, &[]).map(drop),
        Err(Refusal::Unmounted { id: mount.id })
    );
    let part = Mount {
        root: PathBuf::from("/srv/part"),
        ..mount.clone()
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
        root: PathBuf::from("/"),
        point: elsewhere.path().to_path_buf(),
        ..mount.clone()
    };
    assert_eq!(
        granted(0, &root, &[covered]).map(drop),
        Err(Refusal::Elsewhere {
            point: elsewhere.path().to_path_buf(),
        })
    );
    let gone = Mount {
        root: PathBuf::from("/"),
        point: elsewhere.path().join("none"),
        ..mount
    };
    assert_eq!(
        granted(0, &root, &[gone]).map(drop),
        Err(Refusal::Kernel(Errno::NOENT))
    );
}

#[test]
fn a_place_reached_by_a_symbolic_link_is_refused_and_not_followed() {
    // The table's place for `/` written as a link to `/`: followed, it
    // would be the very directory passed; it is refused unfollowed.
    let place = tempfile::tempdir().expect("a place");
    let link = place.path().join("root");
    symlink("/", &link).expect("a link");
    let linked = Mount {
        root: PathBuf::from("/"),
        point: link,
        ..root_mount()
    };
    assert_eq!(
        granted(0, &opened(Path::new("/")), &[linked]).map(drop),
        Err(Refusal::Kernel(Errno::LOOP))
    );
}

#[test]
fn a_home_granted_names_the_datasets_beneath_it_of_its_kind_whole_and_its_user_s() {
    // `/` shown whole, and the table's other mounts as they are: `/proc`
    // is a file system of its own, whole, root's, beneath `/` on every
    // Linux system -- and of `/`'s own kind where the table says `/` is
    // a proc file system too.
    let root = opened(Path::new("/"));
    let table = atomos_mounts::table().expect("the mount table");
    let id = root_mount().id;
    let proc_mount = table
        .iter()
        .find(|mount| mount.point == Path::new("/proc"))
        .expect("/proc")
        .clone();
    let whole = |kind: &str| Mount {
        root: PathBuf::from("/"),
        kind: kind.to_owned(),
        ..root_mount()
    };
    let with_root = |kind: &str| -> Vec<Mount> {
        table
            .iter()
            .map(|mount| {
                if mount.id == id {
                    whole(kind)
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
    let datasets = paths(&with_root(&proc_mount.kind));
    assert!(datasets.iter().any(|path| path == "proc"), "{datasets:?}");
    assert!(datasets.is_sorted(), "{datasets:?}");
    assert!(
        datasets.windows(2).all(|pair| pair[0] != pair[1]),
        "{datasets:?}"
    );
    // One of another kind than the home's is none, and is not opened: a
    // stick or a FUSE mount beneath a home.
    let datasets = paths(&with_root("zfs"));
    assert!(!datasets.iter().any(|path| path == "proc"), "{datasets:?}");
    // Nor is a part shown beneath it, nor one whose place is no mount's
    // root now.
    let shown_part = Mount {
        root: PathBuf::from("/self"),
        ..proc_mount.clone()
    };
    let moved = Mount {
        id,
        ..proc_mount.clone()
    };
    for mounts in [
        vec![whole(&proc_mount.kind), shown_part],
        vec![whole(&proc_mount.kind), moved],
    ] {
        assert_eq!(paths(&mounts), Vec::<String>::new());
    }
    if me() != 0 {
        assert_eq!(
            granted(me(), &root, &with_root(&proc_mount.kind)).map(drop),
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
        Refusal::Unmounted { id: 7 },
        Refusal::Part {
            root: PathBuf::from("/x"),
        },
        Refusal::Elsewhere {
            point: PathBuf::from("/x"),
        },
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
        serde_json::Value::Object(map) => map,
        _ => Map::new(),
    };
    for (member, parameters) in [
        ("NoHome", json!({ "passed": "two" })),
        ("Foreign", json!({ "owner": 1 })),
        ("Unmounted", json!({})),
        ("Part", json!({ "root": 1 })),
        ("Elsewhere", json!({})),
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
