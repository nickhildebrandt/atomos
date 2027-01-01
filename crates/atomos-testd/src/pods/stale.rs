// SPDX-License-Identifier: Apache-2.0

//! Whether k3s's container runtime ever collects an attachment it does not
//! hold -- the CNI specification 1.1.0's `GC`, which hands each plugin of
//! the chain every attachment the runtime still holds
//! (`cni.dev/valid-attachments`) -- asked on the daemon's line, `stale
//! attach` and then `stale read <seconds>`: a measurement, said and judged
//! by nobody (the block podbridge).
//!
//! `attach` makes a pod's network as `pod-network add` makes it
//! ([`super::network`]), by k3s's own chain of CNI plugins, in a network
//! namespace of its own, `atomos-pod-stale`: containerd never knows of it,
//! so a `GC` it sends lists no such attachment, and the last plugin of the
//! chain, the pods' ports' (`atomos-pod-ports`), takes away the pod's file
//! below `/run/atomos-k3s-pods`, as nothing else but a `DEL` of the pod
//! does -- its element of the set `pod_ports` of the table `bridge atomos`
//! it keeps, as a `GC` takes away only the elements of no port of the
//! bridge, and the pod's port stays on it while its namespace stands.
//! `read` says whether each is still there -- the file taken away and the
//! element kept is a `GC`'s mark -- and takes the pod away: the chain's
//! `DEL`, and its namespace.

use std::path::Path;
use std::time::Duration;

use super::network;

/// The pod's container: its identifier, as CNI names it, and its network
/// namespace's name.
const CONTAINER: &str = "atomos-pod-stale";

/// Its network namespace, as `ip netns` lays it.
const NAMESPACE: &str = "/run/netns/atomos-pod-stale";

/// The list of the pods' plugins k3s lays for containerd from atomos's
/// own (`flannel-cni-conf`), as the claims of the pods read it.
const LIST: &str = "/var/lib/rancher/k3s/agent/etc/cni/net.d/10-flannel.conflist";

/// Where containerd finds the pods' plugins.
const PLUGINS: &str = "/var/lib/rancher/k3s/data/cni";

/// The pods' bridge (`atomos_config::project::POD_BRIDGE`).
const BRIDGE: &str = "cni0";

/// Where the pods' ports' plugin writes each attachment's file,
/// `<container>.<interface>.nft` (`atomos_pod_ports_definition::DIRECTORY`).
const FILES: &str = "/run/atomos-k3s-pods";

/// containerd's socket, as k3s lays it: laid anew at each start of
/// containerd, which k3s starts and which ends with it.
const SOCKET: &str = "/run/k3s/containerd/containerd.sock";

/// Where a plugin finds what it runs itself: k3s's own programs first, as
/// the claims of the pods put them -- the plugins of the chain run
/// `iptables` and others of k3s's.
const SEARCHED: &str = "/var/lib/rancher/k3s/data/current/bin:\
/var/lib/rancher/k3s/data/current/bin/aux:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin";

/// How long each command is given: a namespace's, and nft's listing.
const PATIENCE: Duration = Duration::from_secs(30);

/// What the line asks of the pod.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stale {
    /// `stale attach`: the pod made.
    Attach,
    /// `stale read <seconds>`: whether its file and element are still
    /// there, said as that many seconds after it was made, and the pod
    /// taken away.
    Read(u64),
}

impl Stale {
    /// What `words`, the line's after `stale`, ask, if anything.
    pub(crate) fn asked(words: &str) -> Option<Self> {
        match words.split_once(' ') {
            None if words == "attach" => Some(Self::Attach),
            Some(("read", seconds)) => seconds.parse().ok().map(Self::Read),
            _ => None,
        }
    }
}

/// What the pod is made, read and taken away on.
pub(crate) struct Machine<'a> {
    /// Runs a command, its program and its arguments: what it printed, or
    /// why it failed.
    pub(crate) command: &'a dyn Fn(&[&str]) -> Result<String, String>,
    /// Runs a plugin of the chain.
    pub(crate) plugin: network::Run<'a>,
    /// The chain's list of plugins, and their directory.
    pub(crate) chain: (&'a str, &'a str),
    /// Where the chain's results are kept for a `DEL`, the directory the
    /// pods' ports' plugin writes each attachment's file in, and
    /// containerd's socket.
    pub(crate) places: (&'a str, &'a str, &'a str),
}

/// The machine the daemon runs on.
pub(crate) const MACHINE: Machine<'static> = Machine {
    command: &command,
    plugin: &plugin_searching,
    chain: (LIST, PLUGINS),
    places: (network::KEPT, FILES, SOCKET),
};

/// `argv` run on the machine.
///
/// # Errors
///
/// Where it could not be run, or failed: how, and what it said.
fn command(argv: &[&str]) -> Result<String, String> {
    let ran = crate::answer::ran_fed(argv, (&[], None), PATIENCE)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!("{} {}", ran.status(), ran.said.trim()))
    }
}

/// A plugin run as [`network::plugin_run`] runs it, with [`SEARCHED`] its
/// `PATH`.
///
/// # Errors
///
/// As [`network::plugin_run`].
fn plugin_searching(
    program: &str,
    environment: &[(&str, &str)],
    request: &[u8],
) -> Result<String, String> {
    let mut environment = environment.to_vec();
    environment.push(("PATH", SEARCHED));
    network::plugin_run(program, &environment, request)
}

/// The lines the daemon says for `asked` on `machine`: at `attach`, the
/// pod's attachment and when containerd's socket was laid ([`laid`]), then
/// `TESTD stale attach` -- or after a tab why it was not made, whatever
/// was made of it taken away; at `read`, whether its file and its element
/// are still there, `kept` or `taken away` each, and when containerd's
/// socket was laid -- later than at `attach` where containerd started
/// again in between -- then `TESTD stale read` once the pod is taken away,
/// or after a tab why something was not read or taken away
/// (docs/boot/testd.md).
pub(crate) fn answered(asked: Stale, machine: &Machine<'_>) -> Vec<String> {
    match asked {
        Stale::Attach => match attached(machine) {
            Ok(attachment) => vec![
                format!(
                    "TESTD podbridge: an attachment containerd does not hold, made: {CONTAINER} \
                     {} {attachment}; {}",
                    network::INTERFACE,
                    laid(machine.places.2)
                ),
                "TESTD stale attach".to_owned(),
            ],
            Err(why) => {
                let _ = taken_away(machine);
                vec![format!("TESTD stale attach\t{why}")]
            }
        },
        Stale::Read(seconds) => {
            let seen = seen(machine);
            let taken = taken_away(machine);
            let mut lines = Vec::new();
            let mut why = Vec::new();
            match seen {
                Ok((file, element)) => lines.push(format!(
                    "TESTD podbridge: the attachment containerd does not hold, {seconds} s after it \
                     was made: its file {}, its element {}; {}",
                    kept(file),
                    kept(element),
                    laid(machine.places.2)
                )),
                Err(unseen) => why.push(unseen),
            }
            why.extend(taken.err());
            lines.push(if why.is_empty() {
                "TESTD stale read".to_owned()
            } else {
                format!("TESTD stale read\t{}", why.join("; "))
            });
            lines
        }
    }
}

/// When containerd's socket at `socket` was laid, as a line says it:
/// `containerd's socket laid at <seconds since the epoch>`, nought for a
/// time before it -- or why it could not be read.
fn laid(socket: &str) -> String {
    match std::fs::metadata(socket).and_then(|socket| socket.modified()) {
        Ok(laid) => format!(
            "containerd's socket laid at {}",
            laid.duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        ),
        Err(error) => format!("containerd's socket unread: {}", atomos_error::said(&error)),
    }
}

/// Whether a thing is still there, as a line says it.
const fn kept(there: bool) -> &'static str {
    if there { "kept" } else { "taken away" }
}

/// The arguments of `pod-network <command>` for the pod on `machine`.
fn pod_network(command: &str, machine: &Machine<'_>) -> Vec<String> {
    let (list, plugins) = machine.chain;
    [command, list, plugins, BRIDGE, CONTAINER, NAMESPACE]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// The pod made on `machine`: its namespace, its loopback up, and its
/// network by the chain -- its attachment, as `pod-network add` says it.
///
/// # Errors
///
/// What failed first.
fn attached(machine: &Machine<'_>) -> Result<String, String> {
    (machine.command)(&["ip", "netns", "add", CONTAINER])?;
    (machine.command)(&["ip", "-n", CONTAINER, "link", "set", "lo", "up"])?;
    network::verb(
        &pod_network("add", machine),
        machine.plugin,
        Path::new(machine.places.0),
    )
}

/// Whether the pod's file, and its element of the bridge's set, are still
/// there on `machine`: its port read from the result its `ADD` kept.
///
/// # Errors
///
/// No result kept, a file whose being there cannot be asked, or a set nft
/// does not list.
fn seen(machine: &Machine<'_>) -> Result<(bool, bool), String> {
    let (kept, files, _) = machine.places;
    let attachment = network::kept_attachment(Path::new(kept), (BRIDGE, CONTAINER, NAMESPACE))?;
    let port = attachment.split(' ').nth(2).unwrap_or_default();
    let file = Path::new(files).join(format!("{CONTAINER}.{}.nft", network::INTERFACE));
    let file = file
        .try_exists()
        .map_err(|error| format!("{}: {}", file.display(), atomos_error::said(&error)))?;
    let listed = (machine.command)(&[
        "/usr/sbin/nft",
        "list",
        "set",
        "bridge",
        "atomos",
        "pod_ports",
    ])?;
    Ok((file, listed.contains(&format!("\"{port}\""))))
}

/// The pod taken away on `machine`: the chain's `DEL`, and its namespace,
/// each whatever came of the other.
///
/// # Errors
///
/// What failed, each.
fn taken_away(machine: &Machine<'_>) -> Result<(), String> {
    let deleted = network::verb(
        &pod_network("del", machine),
        machine.plugin,
        Path::new(machine.places.0),
    );
    let gone = (machine.command)(&["ip", "netns", "delete", CONTAINER]);
    let failed: Vec<String> = [deleted.err(), gone.err()].into_iter().flatten().collect();
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::os::unix::fs::PermissionsExt as _;

    use super::{Machine, Stale, answered};

    /// The list k3s lays for containerd, its last plugin the pods' ports'.
    const LIST: &str = r#"{
        "name": "cbr0",
        "cniVersion": "1.1.0",
        "plugins": [
            {"type": "flannel", "delegate": {"hairpinMode": true}},
            {"type": "atomos-pod-ports", "bridge": "cni0"}
        ]
    }"#;

    /// The chain's result for the pod, as flannel's delegate returns it.
    const RESULT: &str = r#"{
        "cniVersion": "1.1.0",
        "interfaces": [
            {"name": "cni0", "mac": "0a:58:0a:2a:00:01"},
            {"name": "veth5e2f", "mac": "6e:1d:aa:00:00:01"},
            {"name": "eth0", "mac": "0a:58:0a:2a:00:07", "sandbox": "/run/netns/atomos-pod-stale"}
        ],
        "ips": [
            {"interface": 2, "address": "10.42.0.7/24", "gateway": "10.42.0.1"}
        ]
    }"#;

    /// The set as nft lists it with the pod's element in it.
    const ELEMENT: &str = "table bridge atomos {\n\tset pod_ports {\n\t\ttype ifname . \
        ether_addr . ipv4_addr\n\t\telements = { \"veth5e2f\" . 0a:58:0a:2a:00:07 . 10.42.0.7 }\n\
        \t}\n}\n";

    /// A directory of the test's own with the list in it, and its places
    /// for the kept results and the plugin's files.
    struct Places {
        directory: tempfile::TempDir,
    }

    impl Places {
        fn new() -> Self {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            std::fs::write(directory.path().join("list"), LIST).expect("written");
            std::fs::create_dir(directory.path().join("files")).expect("made");
            Self { directory }
        }

        fn path(&self, name: &str) -> String {
            self.directory
                .path()
                .join(name)
                .to_str()
                .expect("a path of text")
                .to_owned()
        }
    }

    /// Verifies: M5.157. Technique: partition. Oracle: specification.
    /// Inputs: the line's words. Decided by: docs/boot/testd.md, "Asked on
    /// its line".
    #[test]
    fn the_line_asks_an_attach_or_a_read_of_so_many_seconds() {
        assert_eq!(Stale::asked("attach"), Some(Stale::Attach));
        assert_eq!(Stale::asked("read 180"), Some(Stale::Read(180)));
        for not in ["", "attach 1", "read", "read soon", "gc"] {
            assert_eq!(Stale::asked(not), None, "{not}");
        }
    }

    /// Verifies: M5.157. Technique: scenario. Oracle: specification.
    /// Inputs: the pod made, read with its file and element there and with both
    /// taken away, as a `GC` takes them, and taken away by the chain's `DEL`
    /// and its namespace. Decided by: docs/boot/testd.md and the CNI
    /// specification 1.1.0 (`DEL` handed the `ADD`'s result).
    #[test]
    fn the_pod_is_made_read_and_taken_away_and_its_file_and_element_said() {
        let places = Places::new();
        let (list, kept, files) = (
            places.path("list"),
            places.path("kept"),
            places.path("files"),
        );
        let socket = places.path("list");
        let element = RefCell::new(true);
        let commands = RefCell::new(Vec::new());
        let command = |argv: &[&str]| -> Result<String, String> {
            commands.borrow_mut().push(argv.join(" "));
            Ok(
                if argv.first() == Some(&"/usr/sbin/nft") && *element.borrow() {
                    ELEMENT.to_owned()
                } else {
                    String::new()
                },
            )
        };
        let plugins = RefCell::new(Vec::new());
        let plugin =
            |program: &str, environment: &[(&str, &str)], _: &[u8]| -> Result<String, String> {
                let command = environment
                    .iter()
                    .find(|(key, _)| *key == "CNI_COMMAND")
                    .map_or("", |(_, value)| *value);
                plugins.borrow_mut().push(format!("{command} {program}"));
                Ok(RESULT.to_owned())
            };
        let machine = Machine {
            command: &command,
            plugin: &plugin,
            chain: (&list, "/plugins"),
            places: (&kept, &files, &socket),
        };
        let laid = super::laid(&socket);
        assert!(laid.starts_with("containerd's socket laid at "), "{laid}");
        assert_eq!(
            answered(Stale::Attach, &machine),
            [
                format!(
                    "TESTD podbridge: an attachment containerd does not hold, made: \
                     atomos-pod-stale eth0 10.42.0.7 0a:58:0a:2a:00:07 veth5e2f 10.42.0.1; {laid}"
                ),
                "TESTD stale attach".to_owned(),
            ]
        );
        std::fs::write(
            std::path::Path::new(&files).join("atomos-pod-stale.eth0.nft"),
            "",
        )
        .expect("the plugin's file");
        assert_eq!(
            answered(Stale::Read(180), &machine),
            [
                format!(
                    "TESTD podbridge: the attachment containerd does not hold, 180 s after it \
                     was made: its file kept, its element kept; {laid}"
                ),
                "TESTD stale read".to_owned(),
            ]
        );
        assert_eq!(
            commands.take(),
            [
                "ip netns add atomos-pod-stale",
                "ip -n atomos-pod-stale link set lo up",
                "/usr/sbin/nft list set bridge atomos pod_ports",
                "ip netns delete atomos-pod-stale",
            ]
        );
        assert_eq!(
            plugins.take(),
            [
                "ADD /plugins/flannel",
                "ADD /plugins/atomos-pod-ports",
                "DEL /plugins/atomos-pod-ports",
                "DEL /plugins/flannel",
            ]
        );
        // Made again, and its file taken away meanwhile, as a `GC` takes
        // it; its element too, as nothing but a `DEL` takes it.
        assert_eq!(answered(Stale::Attach, &machine).len(), 2);
        std::fs::remove_file(std::path::Path::new(&files).join("atomos-pod-stale.eth0.nft"))
            .expect("taken away");
        *element.borrow_mut() = false;
        assert_eq!(
            answered(Stale::Read(60), &machine),
            [
                format!(
                    "TESTD podbridge: the attachment containerd does not hold, 60 s after it \
                     was made: its file taken away, its element taken away; {laid}"
                ),
                "TESTD stale read".to_owned(),
            ]
        );
    }

    /// Verifies: M5.157. Technique: fault-injection. Oracle: specification.
    /// Inputs: each command refused. Decided by: docs/boot/testd.md: why is
    /// said after a tab, and what was made of a pod not made is taken away.
    #[test]
    fn what_is_refused_is_said_and_a_pod_not_made_taken_away() {
        let places = Places::new();
        let (list, kept, files) = (
            places.path("list"),
            places.path("kept"),
            places.path("files"),
        );
        let commands = RefCell::new(Vec::new());
        let refusing = |argv: &[&str]| -> Result<String, String> {
            commands.borrow_mut().push(argv.join(" "));
            Err(format!(
                "{} refused",
                argv.first().copied().unwrap_or_default()
            ))
        };
        let failing = |program: &str, _: &[(&str, &str)], _: &[u8]| -> Result<String, String> {
            Err(format!("{program} failed"))
        };
        let machine = Machine {
            command: &refusing,
            plugin: &failing,
            chain: (&list, "/plugins"),
            places: (&kept, &files, "/nonexistent/containerd.sock"),
        };
        assert_eq!(
            answered(Stale::Attach, &machine),
            ["TESTD stale attach\tip refused"]
        );
        assert_eq!(
            commands.take(),
            [
                "ip netns add atomos-pod-stale",
                "ip netns delete atomos-pod-stale"
            ]
        );
        let said = answered(Stale::Read(60), &machine);
        assert!(
            matches!(
                said.as_slice(),
                [only] if only.starts_with("TESTD stale read\t")
                    && only.contains("atomos-pod-stale.json: ")
                    && only.contains("DEL by atomos-pod-ports: /plugins/atomos-pod-ports failed")
                    && only.ends_with("; ip refused")
            ),
            "{said:?}"
        );
        // Kept, but nft lists no set.
        std::fs::create_dir_all(&kept).expect("made");
        std::fs::write(
            std::path::Path::new(&kept).join("atomos-pod-stale.json"),
            RESULT,
        )
        .expect("kept");
        let said = answered(Stale::Read(60), &machine);
        assert!(
            matches!(said.as_slice(), [only] if only.starts_with("TESTD stale read\t/usr/sbin/nft refused; ")),
            "{said:?}"
        );
        // Kept, but the plugin's files in a directory that may not be
        // searched: whether its file is there cannot be asked.
        std::fs::set_permissions(&files, std::fs::Permissions::from_mode(0o000)).expect("closed");
        let said = answered(Stale::Read(60), &machine);
        std::fs::set_permissions(&files, std::fs::Permissions::from_mode(0o700)).expect("opened");
        let unasked = format!("TESTD stale read\t{files}/atomos-pod-stale.eth0.nft: ");
        assert!(
            matches!(said.as_slice(), [only] if only.starts_with(&unasked)),
            "{said:?}"
        );
    }

    /// Verifies: M5.157. Technique: partition. Oracle: observation.
    /// Inputs: containerd's socket: there, and not there. Decided by:
    /// stat(2)'s time of last modification, in seconds since the epoch.
    #[test]
    fn when_containerd_s_socket_was_laid_is_said_or_why_not() {
        let places = Places::new();
        let socket = places.path("list");
        std::fs::File::options()
            .write(true)
            .open(&socket)
            .and_then(|laid| laid.set_modified(std::time::UNIX_EPOCH))
            .expect("its time set");
        assert_eq!(super::laid(&socket), "containerd's socket laid at 0");
        assert!(
            super::laid("/nonexistent/containerd.sock").starts_with("containerd's socket unread: ")
        );
    }

    /// Verifies: M5.157. Technique: scenario. Oracle: specification.
    /// Decided by: the CNI specification 1.1.0 (a plugin's request on its
    /// standard input) and the claims of the pods (k3s's own programs first on
    /// a plugin's `PATH`).
    #[test]
    fn a_plugin_finds_k3s_s_programs_first_and_reads_its_request() {
        let places = Places::new();
        let plugin = places.path("plugin");
        atomos_testkit::executable::write(
            std::path::Path::new(&plugin),
            "#!/bin/sh\necho \"$PATH\"\ncat\n",
            0o755,
        );
        assert_eq!(
            super::plugin_searching(&plugin, &[], b"{}"),
            Ok(format!("{}\n{{}}", super::SEARCHED))
        );
        assert!(super::command(&["/nonexistent/ip"]).is_err());
        assert_eq!(
            super::command(&["/bin/echo", "made"]),
            Ok("made\n".to_owned())
        );
    }
}
