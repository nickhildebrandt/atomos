// SPDX-License-Identifier: Apache-2.0

//! `sees-only <unit> <place> <shown>...` (docs/boot/testd.md): the service
//! `unit` sees of `place` only what it is shown -- an empty file system laid
//! there (`TemporaryFileSystem=`), no path of the machine's bound writable
//! (`BindPaths=`), and of those bound read-only (`BindReadOnlyPaths=`)
//! exactly `shown`, each where the machine has it.
//!
//! Asked of what the manager took in of the unit, drop-ins and all, which
//! it says of a unit that ran and ended -- a key's maker, run once at a
//! boot -- as of one running; never of the namespace itself, which ends
//! with the run. Read of systemd's manager on its private socket, as root
//! asks it with no bus between, by atomos's one client of it
//! (`atomos-systemd-client`): the unit loaded where it is not (`LoadUnit`),
//! then the service's three lists, one call each on one connection.

use std::time::Duration;

use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_error::said;
use atomos_systemd_client::manager;
use atomos_systemd_client::service::{self, Bound, Laid};

use crate::answer::{Answer, value};

/// The kind of the claim it answers.
pub(crate) const KIND: &str = "sees-only";

/// How long the manager is given to answer each call: it answers at once.
const PATIENCE: Duration = Duration::from_secs(10);

/// `sees-only` asked with `fields`: none where they are not a unit and a
/// place, the paths shown after them.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    about_on(kind, fields, manager::PRIVATE_SOCKET)
}

/// [`about`], of the manager at `manager`.
fn about_on(kind: &str, fields: &[&str], manager: &str) -> Option<Answer> {
    match (kind, fields) {
        (KIND, [unit, place, shown @ ..]) => Some(if unit.ends_with(".service") {
            match read(manager, unit) {
                Ok(mounts) => judged(unit, place, shown, &mounts),
                Err(why) => Answer::Failed(format!("what {unit} sees was not read: {why}")),
            }
        } else {
            Answer::Failed(format!("`{unit}` is no service's unit"))
        }),
        _ => None,
    }
}

/// What the manager took in of a service's mount namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mounts {
    /// The empty file systems laid in it (`TemporaryFileSystem`).
    temporary: Vec<Laid>,
    /// The paths of the machine's bound writable (`BindPaths`).
    writable: Vec<Bound>,
    /// The paths of the machine's bound read-only (`BindReadOnlyPaths`).
    read_only: Vec<Bound>,
}

/// What the manager at `manager` took in of the mount namespace of the
/// service `unit`, loaded where it was not.
fn read(manager: &str, unit: &str) -> Result<Mounts, String> {
    let mut bus = PeerConnection::open(manager, PATIENCE)
        .map_err(|error| format!("its manager could not be reached: {}", said(&error)))?;
    let asked = |error: atomos_systemd_client::Error| said(&error);
    let path = manager::load_unit(unit)
        .and_then(|call| call.on(&mut bus, PATIENCE))
        .map_err(asked)?;
    let temporary = service::TEMPORARY_FILE_SYSTEMS
        .of(&path)
        .and_then(|call| call.on(&mut bus, PATIENCE))
        .map_err(asked)?;
    let mut bound = |property: &atomos_systemd_client::Property<Vec<Bound>>| {
        property
            .of(&path)
            .and_then(|call| call.on(&mut bus, PATIENCE))
            .map_err(asked)
    };
    Ok(Mounts {
        temporary,
        writable: bound(&service::BIND_PATHS)?,
        read_only: bound(&service::BIND_READ_ONLY_PATHS)?,
    })
}

/// Whether `mounts`, the namespace of `unit` as its manager took it in,
/// shows of `place` only `shown`: held, said with what it is shown; failed,
/// said with each way it is not.
fn judged(unit: &str, place: &str, shown: &[&str], mounts: &Mounts) -> Answer {
    let mut departures = Vec::new();
    if !mounts.temporary.iter().any(|laid| laid.place == place) {
        departures.push(format!(
            "its manager lays no empty file system at {place}, so that it sees the machine's \
             (empty file systems laid: {})",
            listed(mounts.temporary.iter().map(|laid| laid.place.as_str()))
        ));
    }
    let writable: Vec<String> = mounts.writable.iter().map(said_bound).collect();
    if !writable.is_empty() {
        departures.push(format!("it is shown {} writable", writable.join(", ")));
    }
    let mut wanted: Vec<&str> = shown.to_vec();
    wanted.sort_unstable();
    let mut found: Vec<String> = mounts.read_only.iter().map(said_bound).collect();
    found.sort_unstable();
    if found != wanted {
        departures.push(format!(
            "it is shown {} read-only, not {}",
            listed(found.iter().map(String::as_str)),
            listed(wanted.iter().copied())
        ));
    }
    if departures.is_empty() {
        Answer::Ok(value(format!(
            "{place} of its own, {} shown read-only",
            listed(wanted.iter().copied())
        )))
    } else {
        Answer::Failed(format!(
            "{unit} does not see {place} of its own: {}",
            departures.join("; ")
        ))
    }
}

/// A bind as the claim names what it shows: the machine's path where the
/// service sees it at the same place, else `<source> at <place>`.
fn said_bound(bound: &Bound) -> String {
    if bound.source == bound.place {
        bound.source.clone()
    } else {
        format!("{} at {}", bound.source, bound.place)
    }
}

/// `items` apart by commas, or `nothing`.
fn listed<'a>(items: impl Iterator<Item = &'a str>) -> String {
    let items: Vec<&str> = items.collect();
    if items.is_empty() {
        "nothing".to_owned()
    } else {
        items.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use atomos_systemd_client::service::{Bound, Laid};
    use atomos_testkit::timeout::Timeout;

    use super::{KIND, Mounts, about_on, judged, read};
    use crate::answer::value;

    /// The keyring's socket a host key's maker hands the key to.
    const KEEP: &str = "/run/atomos-keyring/keep";

    /// An empty file system at `place`, with `options`.
    fn laid(place: &str, options: &str) -> Laid {
        Laid {
            place: place.to_owned(),
            options: options.to_owned(),
        }
    }

    /// The machine's `source` bound at `place`, with the whole tree below
    /// it (`MS_REC`), as systemd 257 said it of `sshd-keygen.service`.
    fn bound(source: &str, place: &str) -> Bound {
        Bound {
            source: source.to_owned(),
            place: place.to_owned(),
            if_present: false,
            mount_flags: 16_384,
        }
    }

    /// The namespace `sshd-keygen`'s manifest gives it: `/run` and
    /// `/dev/shm` of its own, the keep socket alone shown, where `kept`.
    fn its_manifest_s(kept: bool) -> Mounts {
        Mounts {
            temporary: vec![laid("/run", ""), laid("/dev/shm", "mode=1777")],
            writable: Vec::new(),
            read_only: if kept {
                vec![bound(KEEP, KEEP)]
            } else {
                Vec::new()
            },
        }
    }

    /// Verifies: M4.318. Technique: partition. Oracle: specification,
    /// docs/boot/testd.md's row of `sees-only`; systemd.exec(5).
    ///
    /// The namespace its manifest gives holds, shown the keep socket or
    /// nothing; each way a namespace shows more -- the machine's `/run`,
    /// a path bound writable, a path beside the one shown, a path shown
    /// elsewhere -- or less -- the one shown missing -- fails, saying each.
    #[test]
    fn a_service_is_judged_by_each_list_of_its_namespace() {
        let answer = judged(
            "sshd-keygen.service",
            "/run",
            &[KEEP],
            &its_manifest_s(true),
        );
        assert!(answer.holds(), "{answer:?}");
        let answer = judged("sshd-keygen.service", "/run", &[], &its_manifest_s(false));
        assert_eq!(
            answer.raw(),
            Some(value("/run of its own, nothing shown read-only")),
            "{answer:?}"
        );
        let failed = |mounts: &Mounts, shown: &[&str]| {
            let answer = judged("sshd-keygen.service", "/run", shown, mounts);
            assert!(answer.fails(), "{answer:?}");
            answer.detail().to_owned()
        };
        let mut machine_s = its_manifest_s(true);
        machine_s.temporary = vec![laid("/dev/shm", "mode=1777")];
        assert_eq!(
            failed(&machine_s, &[KEEP]),
            "sshd-keygen.service does not see /run of its own: its manager lays no empty file \
             system at /run, so that it sees the machine's (empty file systems laid: /dev/shm)"
        );
        machine_s.temporary.clear();
        assert!(failed(&machine_s, &[KEEP]).ends_with("(empty file systems laid: nothing)"));
        let mut writable = its_manifest_s(true);
        writable.writable = vec![bound("/srv", "/srv"), bound("/var/lib/x", "/run/x")];
        assert_eq!(
            failed(&writable, &[KEEP]),
            "sshd-keygen.service does not see /run of its own: it is shown /srv, /var/lib/x at \
             /run/x writable"
        );
        let mut beside = its_manifest_s(true);
        beside
            .read_only
            .push(bound("/run/systemd/private", "/run/systemd/private"));
        assert_eq!(
            failed(&beside, &[KEEP]),
            "sshd-keygen.service does not see /run of its own: it is shown \
             /run/atomos-keyring/keep, /run/systemd/private read-only, not \
             /run/atomos-keyring/keep"
        );
        let mut elsewhere = its_manifest_s(true);
        elsewhere.read_only = vec![bound(KEEP, "/run/keep")];
        assert!(failed(&elsewhere, &[KEEP]).ends_with(
            "shown /run/atomos-keyring/keep at /run/keep read-only, not /run/atomos-keyring/keep"
        ));
        // The bind a reset took away (QEMU 2026-12-30), and one shown
        // where nothing is to be.
        assert!(
            failed(&its_manifest_s(false), &[KEEP])
                .ends_with("shown nothing read-only, not /run/atomos-keyring/keep")
        );
        assert!(
            failed(&its_manifest_s(true), &[])
                .ends_with("shown /run/atomos-keyring/keep read-only, not nothing")
        );
        // Each way said, apart by semicolons.
        let mut all = its_manifest_s(false);
        all.temporary.clear();
        all.writable = vec![bound("/srv", "/srv")];
        assert_eq!(failed(&all, &[KEEP]).matches("; ").count(), 2);
    }

    /// The object systemd gives `sshd-keygen.service`.
    const KEYGEN: &str = "/org/freedesktop/systemd1/unit/sshd_2dkeygen_2eservice";

    /// A manager on `socket` that answers one connection as systemd 257
    /// answers `LoadUnit` of `sshd-keygen.service` and a service's `Get` of
    /// each of the three lists of its object -- its manifest's, the keep
    /// socket shown --, and refuses the call `refused` names, a method or
    /// a property, as systemd refuses arguments that are none
    /// (`InvalidArgs`), and every call asking another unit or object.
    fn a_manager(socket: &std::path::Path, refused: &'static str) -> std::thread::JoinHandle<()> {
        use atomos_dbus::authentication::Guid;
        use atomos_dbus::message::Message;
        use atomos_dbus::names::ObjectPath;
        use atomos_dbus::peer_to_peer::PeerConnection;
        use atomos_dbus::signature::Type;
        use atomos_dbus::specified::INVALID_ARGS;
        use atomos_dbus::value::{Array, Value};

        let listener = std::os::unix::net::UnixListener::bind(socket).expect("bound");
        listener.set_nonblocking(true).expect("taken as it comes");
        std::thread::spawn(move || {
            let within = Timeout::Answer.duration();
            assert!(
                atomos_testkit::peers::readable(&listener, Timeout::Answer),
                "no connection came to the played manager"
            );
            let stream = atomos_serving::accepting::Listener::accept_stream(&listener)
                .expect("accepted")
                .expect("a connection waits");
            let mut connection = PeerConnection::accept(stream.into(), Guid::new([7; 16]), within)
                .expect("accepted");
            let pair =
                |place: &str, options: &str| Value::Struct(vec![place.into(), options.into()]);
            let bind = |path: &str| {
                Value::Struct(vec![
                    path.into(),
                    path.into(),
                    Value::Boolean(false),
                    Value::Uint64(16_384),
                ])
            };
            let binds = Type::Struct(vec![
                Type::String,
                Type::String,
                Type::Boolean,
                Type::Uint64,
            ]);
            while let Ok(Some(call)) = connection.receive(within) {
                let member = call.member().map_or_default(ToString::to_string);
                let path = call.path().map_or_default(ToString::to_string);
                let body = call.body().map_or_default(<[Value]>::to_vec);
                let property = body.get(1).and_then(Value::string).unwrap_or_default();
                let variant = |value: Array| vec![Value::Variant(Box::new(Value::Array(value)))];
                let asked = match member.as_str() {
                    "LoadUnit" => body == vec![Value::from("sshd-keygen.service")],
                    _ => path == KEYGEN,
                };
                let answer = if !asked || member == refused || property == refused {
                    Message::error(&call, INVALID_ARGS, "Invalid argument")
                } else {
                    Message::method_return(&call).and_then(|reply| {
                        reply.with_body(match (member.as_str(), property) {
                            ("LoadUnit", _) => {
                                vec![Value::ObjectPath(ObjectPath::read(KEYGEN).expect("a path"))]
                            }
                            (_, "TemporaryFileSystem") => variant(
                                Array::new(
                                    Type::Struct(vec![Type::String, Type::String]),
                                    vec![pair("/run", ""), pair("/dev/shm", "mode=1777")],
                                )
                                .expect("an a(ss)"),
                            ),
                            (_, "BindPaths") => {
                                variant(Array::new(binds.clone(), Vec::new()).expect("an a(ssbt)"))
                            }
                            _ => variant(
                                Array::new(binds.clone(), vec![bind(KEEP)]).expect("an a(ssbt)"),
                            ),
                        })
                    })
                }
                .expect("an answer");
                connection.send(&answer, within).ok();
            }
        })
    }

    /// Verifies: M4.318. Technique: partition. Oracle:
    /// org.freedesktop.systemd1(5).
    ///
    /// A service's namespace is read of its manager by atomos's one client
    /// of it, on the manager's own socket: the unit loaded, then its three
    /// lists, each of the object the load named -- or why not, each call
    /// refused in turn and no manager. The manager is played, answering as
    /// systemd 257 answers; a unit of another kind is refused before
    /// anything is asked.
    #[test]
    fn a_service_s_namespace_is_read_of_its_manager_on_its_own_socket() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let socket = directory.path().join("private");
        let manager = a_manager(&socket, "none");
        let address = format!("unix:path={}", socket.display());
        let answer =
            about_on(KIND, &["sshd-keygen.service", "/run", KEEP], &address).expect("its kind");
        assert_eq!(
            answer.raw(),
            Some(value(
                "/run of its own, /run/atomos-keyring/keep shown read-only"
            )),
            "{answer:?}"
        );
        manager.join().expect("the manager ended");
        for refused in [
            "LoadUnit",
            "TemporaryFileSystem",
            "BindPaths",
            "BindReadOnlyPaths",
        ] {
            let socket = directory.path().join(refused);
            let manager = a_manager(&socket, refused);
            let why = read(
                &format!("unix:path={}", socket.display()),
                "sshd-keygen.service",
            )
            .expect_err("a call refused");
            assert!(
                why.contains("org.freedesktop.DBus.Error.InvalidArgs"),
                "{refused}: {why}"
            );
            manager.join().expect("the manager ended");
        }
        // Another unit asked of the manager that answers for sshd-keygen
        // alone is refused at its load.
        let other = directory.path().join("other");
        let manager = a_manager(&other, "none");
        assert!(
            read(&format!("unix:path={}", other.display()), "ssh.service").is_err(),
            "another unit's load"
        );
        manager.join().expect("the manager ended");
        let gone = format!("unix:path={}", directory.path().join("gone").display());
        let answer = about_on(KIND, &["sshd-keygen.service", "/run"], &gone).expect("its kind");
        assert!(
            answer.detail().starts_with(
                "what sshd-keygen.service sees was not read: its manager could not be reached: "
            ),
            "{answer:?}"
        );
        let answer = about_on(KIND, &["sshd-keygen.socket", "/run"], &gone).expect("its kind");
        assert_eq!(answer.detail(), "`sshd-keygen.socket` is no service's unit");
        assert!(about_on(KIND, &["sshd-keygen.service"], &gone).is_none());
        assert!(about_on("unit-active", &["sshd-keygen.service", "/run"], &gone).is_none());
    }
}
