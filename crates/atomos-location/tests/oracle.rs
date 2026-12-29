// SPDX-License-Identifier: Apache-2.0

//! systemd's own Varlink client, `varlinkctl` -- the image's, Debian's
//! pinned (decision 0077) -- as the oracle of the interface: its description valid by systemd's parser, and the program on
//! its socket answering systemd's client -- its information, its
//! description, its methods, and a refusal of a call it does not take.

use std::os::unix::net::UnixListener;
use std::path::Path;
use std::time::{Duration, SystemTime};

use atomos_location::coarsening::Offset;
use atomos_location::program::{Running, hour_of, serve};
use atomos_location::service::Service;
use atomos_location::settings::{Caller, Method, Settings};
use atomos_peer::{Roots, UserUnit, group_of};
use atomos_testkit::peers::{own_uid, written};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The image's `varlinkctl` with `arguments`: whether it succeeded, and
/// what it printed and said.
fn varlinkctl(arguments: &[&str]) -> (bool, String) {
    let pinned = atomos_testkit::oracle::words("varlinkctl");
    let output = Run::new(&pinned[0])
        .args(&pinned[1..])
        .args(arguments)
        .timeout(Timeout::Answer)
        .output()
        .expect("unshare ran");
    (
        output.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

/// Roots under `directory` that say every process of this test's own
/// control group -- `varlinkctl`'s too, which inherit it -- runs in the
/// caller `varlinkctl.service` of a person logged in: its `cgroup.procs` the
/// kernel's own of that group, linked.
fn callers_of(directory: &Path) -> Roots {
    let uid = own_uid();
    let group = group_of(
        uid,
        &UserUnit {
            slice: atomos_location::program::SLICE,
            name: "varlinkctl.service",
        },
    );
    let at = written(
        directory,
        (uid, std::process::id()),
        &[&group],
        Some("active"),
    );
    let own = std::fs::read_to_string("/proc/self/cgroup").expect("this process's group");
    let own = own
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .expect("the unified hierarchy's line");
    let listed = at
        .groups
        .join(group.trim_start_matches('/'))
        .join("cgroup.procs");
    std::fs::remove_file(&listed).expect("the written list gone");
    std::os::unix::fs::symlink(
        Path::new("/sys/fs/cgroup")
            .join(own.trim_start_matches('/'))
            .join("cgroup.procs"),
        &listed,
    )
    .expect("the kernel's list linked");
    Roots {
        groups: at.groups,
        users: at.users,
        sessions: at.sessions,
    }
}

#[test]
#[ignore = "an oracle: needs the pinned varlinkctl, and the mechanism stage runs it"]
fn systemd_s_varlinkctl_finds_the_interface_s_description_valid() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/de.ts13.atomos.Location.varlink");
    let (valid, said) = varlinkctl(&["validate-idl", path.to_str().expect("a path")]);
    assert!(valid, "{said}");
}

#[test]
#[ignore = "an oracle: needs the pinned varlinkctl, and the mechanism stage runs it"]
fn systemd_s_varlinkctl_speaks_with_the_socket() {
    let directory =
        atomos_testkit::shallow::directory("location").expect("a directory of the test's own");
    let socket = directory.path().join("socket");
    let listener = UnixListener::bind(&socket).expect("the socket");
    let settings = Settings {
        lookup: None,
        callers: vec![Caller {
            unit: "varlinkctl.service".to_owned(),
            methods: vec![Method::Watch, Method::Uses],
        }],
    };
    let running = Running {
        offset: directory.path().join("offset"),
        look: None,
        // Long enough for systemd's client to connect between its calls.
        idle: Duration::from_secs(5),
        callers: settings.callers.clone(),
        peers: callers_of(directory.path()),
    };
    let offset = Offset::drawn(hour_of(SystemTime::now()), [1; 16]);
    let serving = std::thread::spawn(move || {
        serve(
            &listener,
            Service::new(settings, offset),
            &running,
            &mut Vec::new(),
        )
    });
    let address = format!("unix:{}", socket.display());
    let (answered, info) = varlinkctl(&["info", &address]);
    assert!(answered, "{info}");
    assert!(info.contains("atomos-location"), "{info}");
    assert!(info.contains("de.ts13.atomos.Location"), "{info}");
    let (answered, introspected) = varlinkctl(&["introspect", &address, "de.ts13.atomos.Location"]);
    assert!(answered, "{introspected}");
    assert!(
        introspected.contains("interface de.ts13.atomos.Location"),
        "{introspected}"
    );
    assert!(introspected.contains("method Watch("), "{introspected}");
    let (answered, methods) = varlinkctl(&["list-methods", &address, "de.ts13.atomos.Location"]);
    assert!(answered, "{methods}");
    assert!(
        methods.contains("de.ts13.atomos.Location.Uses"),
        "{methods}"
    );
    // A session without more is refused, as Varlink's own error says.
    let (answered, refused) = varlinkctl(&[
        "call",
        "--graceful=org.varlink.service.ExpectedMore",
        &address,
        "de.ts13.atomos.Location.Uses",
        "{}",
    ]);
    assert!(answered, "{refused}");
    assert_eq!(serving.join().expect("served"), 0);
}
