// SPDX-License-Identifier: Apache-2.0

//! `pod-network`: a pod's network made and taken away by the cluster's own
//! chain of CNI plugins, as the container runtime runs it for a pod's
//! sandbox (the CNI specification 1.1.0, "Execution of Network
//! Configuration Lists") -- with no image and no container, on a network
//! namespace the claim made: each plugin of the list k3s laid for
//! containerd run in turn at `ADD`, handed the result of the one before
//! (`prevResult`), and at `DEL` in the reverse order, each whatever the one
//! after it said, each handed the chain's result of the `ADD` as the
//! runtime keeps it -- kept here in a file of the container's, below
//! [`KEPT`]. So the plugin that holds a pod's port on the pods' bridge
//! (`atomos-pod-ports`, last in the list) records the pod as it records a
//! real one, and takes it away again.
//!
//! What it decides -- the arguments, each plugin's request and environment,
//! and the pod's address, hardware address, port and gateway read from the
//! chain's last result -- is here and covered by the unit tests; a plugin
//! is run by [`plugin_run`].

use std::time::Duration;

use atomos_json::{Map, Value};

/// How long each plugin is given: flannel waits for its subnet's file, the
/// bridge plugin for the interface's address to settle.
const PATIENCE: Duration = Duration::from_secs(60);

/// The pod's interface in its namespace, as the kubelet names it.
pub(super) const INTERFACE: &str = "eth0";

/// Where the chain's result of each container's `ADD` is kept for its
/// `DEL`, as the container runtime keeps it (CNI 1.1.0, "Deleting a
/// network attachment": `prevResult` the result of the `ADD`): a file
/// `<container>.json`, taken away once the `DEL` worked.
pub(super) const KEPT: &str = "/run/atomos-testd-pods";

/// What `pod-network` is asked to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    /// The pod's network made: `ADD`.
    Add,
    /// The pod's network taken away: `DEL`.
    Del,
}

impl Command {
    /// The command its argument names: `add` or `del`.
    fn read(word: &str) -> Option<Self> {
        match word {
            "add" => Some(Self::Add),
            "del" => Some(Self::Del),
            _ => None,
        }
    }

    /// As `CNI_COMMAND` names it.
    const fn word(self) -> &'static str {
        match self {
            Self::Add => "ADD",
            Self::Del => "DEL",
        }
    }
}

/// The pod whose network is made: the list of plugins (a file of JSON), the
/// directory they are found in, the pods' bridge, the container's
/// identifier and its network namespace's path.
#[derive(Debug, Clone, Copy)]
struct Pod<'a> {
    plugins: &'a str,
    bridge: &'a str,
    container: &'a str,
    namespace: &'a str,
}

/// What runs one plugin: its program, its environment's variables, its
/// request on its standard input -- what it printed where it worked, or
/// why it did not.
pub(super) type Run<'r> = &'r dyn Fn(&str, &[(&str, &str)], &[u8]) -> Result<String, String>;

/// A plugin run as its runtime runs it: its request on its standard input,
/// its context in its environment, [`PATIENCE`] at most; what it printed
/// where it ended well, else how it ended and what it said -- a CNI error's
/// JSON among it.
///
/// # Errors
///
/// The plugin could not be run, ended otherwise, or took too long.
pub(super) fn plugin_run(
    program: &str,
    environment: &[(&str, &str)],
    request: &[u8],
) -> Result<String, String> {
    let ran = crate::answer::ran_fed(&[program], (environment, Some(request)), PATIENCE)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!("{} {}", ran.status(), ran.said.trim()))
    }
}

/// `pod-network <add|del> <list> <plugins> <bridge> <container> <namespace>`:
/// the chain of the list's plugins run for the pod -- at `add`, said as
/// `<address> <hardware address> <port> <gateway>`, the pod's IPv4 address
/// and its interface's hardware address, the bridge's port its interface's
/// other end is and the pod's gateway, as the last plugin's result says
/// them; at `del`, said as `<container> deleted`.
///
/// # Errors
///
/// Arguments that are not those, a list that cannot be read or is no list
/// of plugins, a container's identifier that names a path, a plugin that
/// failed -- at `del` each one that failed, all the others run -- a result
/// that says no pod's interface and address, or one not kept in `kept` or
/// read from it.
pub(super) fn verb(
    arguments: &[String],
    run: Run<'_>,
    kept: &std::path::Path,
) -> Result<String, String> {
    let [command, list, plugins, bridge, container, namespace] = arguments else {
        return Err(
            "takes add or del, a list of plugins, their directory, the pods' bridge, a \
             container's identifier and its network namespace"
                .to_owned(),
        );
    };
    let command =
        Command::read(command).ok_or_else(|| format!("{command:?} is neither add nor del"))?;
    let listed = std::fs::read_to_string(list)
        .map_err(|error| format!("{list}: {}", atomos_error::said(&error)))?;
    let listed: Value = atomos_json::from_str(&listed)
        .map_err(|error| format!("{list}: {}", atomos_error::said(&error)))?;
    let chain = Chain::read(&listed).map_err(|why| format!("{list}: {why}"))?;
    if container.is_empty() || container.contains('/') {
        return Err(format!("{container:?} is no container's identifier"));
    }
    let result_of = kept.join(format!("{container}.json"));
    let unkept =
        |error: std::io::Error| format!("{}: {}", result_of.display(), atomos_error::said(&error));
    let pod = Pod {
        plugins,
        bridge,
        container,
        namespace,
    };
    match command {
        Command::Add => {
            let result = chain.added(&pod, run)?;
            std::fs::create_dir_all(kept)
                .and_then(|()| std::fs::write(&result_of, result.to_string()))
                .map_err(unkept)?;
            attached(&result, &pod)
        }
        Command::Del => {
            let added = match std::fs::read_to_string(&result_of) {
                Ok(text) => Some(atomos_json::from_str::<Value>(&text).map_err(|error| {
                    format!("{}: {}", result_of.display(), atomos_error::said(&error))
                })?),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(unkept(error)),
            };
            chain.deleted(&pod, run, added.as_ref())?;
            // A result left behind is overwritten by the container's next
            // `ADD`, and handed to no other container's `DEL`.
            let _ = std::fs::remove_file(&result_of);
            Ok(format!("{container} deleted"))
        }
    }
}

/// A list of plugins (the specification's network configuration list): its
/// network's name, its version and its plugins, each an object that names
/// its type.
#[derive(Debug)]
struct Chain<'a> {
    name: &'a str,
    version: &'a str,
    plugins: Vec<(&'a str, &'a Map<String, Value>)>,
}

impl<'a> Chain<'a> {
    /// The chain `listed` is.
    fn read(listed: &'a Value) -> Result<Self, String> {
        let text = |key: &str| {
            listed
                .get(key)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("no {key} said"))
        };
        let (name, version) = (text("name")?, text("cniVersion")?);
        let plugins = listed
            .get("plugins")
            .and_then(Value::as_array)
            .filter(|plugins| !plugins.is_empty())
            .ok_or("no plugins listed")?
            .iter()
            .map(|plugin| {
                let plugin = plugin.as_object().ok_or("a plugin that is no object")?;
                plugin
                    .get("type")
                    .and_then(Value::as_str)
                    .filter(|kind| !kind.is_empty() && !kind.contains('/'))
                    .map(|kind| (kind, plugin))
                    .ok_or("a plugin of no type, or of a path")
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            name,
            version,
            plugins,
        })
    }

    /// The request `plugin` is handed: its own configuration, the network's
    /// name and version, and the result before it where there is one.
    fn request(&self, plugin: &Map<String, Value>, previous: Option<&Value>) -> Value {
        let mut request = plugin.clone();
        request.insert("name".to_owned(), Value::from(self.name));
        request.insert("cniVersion".to_owned(), Value::from(self.version));
        if let Some(previous) = previous {
            request.insert("prevResult".to_owned(), previous.clone());
        }
        Value::Object(request)
    }

    /// Each plugin run in turn for `pod` at `ADD`, each handed the result
    /// before it: the last one's result -- a chain is never empty
    /// ([`Chain::read`]).
    fn added(&self, pod: &Pod<'_>, run: Run<'_>) -> Result<Value, String> {
        let mut previous = None;
        for (kind, plugin) in &self.plugins {
            let request = self.request(plugin, previous.as_ref()).to_string();
            let printed = run(
                &format!("{}/{kind}", pod.plugins),
                &environment(Command::Add, pod),
                request.as_bytes(),
            )
            .map_err(|why| format!("ADD by {kind}: {why}"))?;
            previous = Some(
                atomos_json::from_str(&printed)
                    .map_err(|error| format!("ADD by {kind}: {}", atomos_error::said(&error)))?,
            );
        }
        Ok(previous.unwrap_or_default())
    }

    /// Each plugin run for `pod` at `DEL`, the last first, every one
    /// whatever the one before said, each handed the result of the `ADD`
    /// where it was kept.
    fn deleted(&self, pod: &Pod<'_>, run: Run<'_>, added: Option<&Value>) -> Result<(), String> {
        let failed: Vec<String> = self
            .plugins
            .iter()
            .rev()
            .filter_map(|(kind, plugin)| {
                run(
                    &format!("{}/{kind}", pod.plugins),
                    &environment(Command::Del, pod),
                    self.request(plugin, added).to_string().as_bytes(),
                )
                .err()
                .map(|why| format!("DEL by {kind}: {why}"))
            })
            .collect();
        if failed.is_empty() {
            Ok(())
        } else {
            Err(failed.join("; "))
        }
    }
}

/// A plugin's environment for `command` on `pod` (the specification's
/// "Parameters").
fn environment<'a>(command: Command, pod: &Pod<'a>) -> [(&'static str, &'a str); 5] {
    [
        ("CNI_COMMAND", command.word()),
        ("CNI_CONTAINERID", pod.container),
        ("CNI_NETNS", pod.namespace),
        ("CNI_IFNAME", INTERFACE),
        ("CNI_PATH", pod.plugins),
    ]
}

/// The attachment of `container`'s pod on `bridge`, its network namespace
/// `namespace`, as the chain's result of its `ADD` kept below `kept` says it
/// -- as `add` said it: `<address> <hardware address> <port> <gateway>`.
///
/// # Errors
///
/// No result kept, or one that is no JSON or says no attachment.
pub(super) fn kept_attachment(
    kept: &std::path::Path,
    (bridge, container, namespace): (&str, &str, &str),
) -> Result<String, String> {
    let result_of = kept.join(format!("{container}.json"));
    let unread = |error: &dyn std::error::Error| {
        format!("{}: {}", result_of.display(), atomos_error::said(error))
    };
    let text = std::fs::read_to_string(&result_of).map_err(|error| unread(&error))?;
    let result: Value = atomos_json::from_str(&text).map_err(|error| unread(&error))?;
    attached(
        &result,
        &Pod {
            plugins: "",
            bridge,
            container,
            namespace,
        },
    )
}

/// The pod's attachment, as the chain's last `result` says it:
/// `<address> <hardware address> <port> <gateway>` -- its interface the one
/// in its namespace, its address the IPv4 one on it, its port the interface
/// beside the bridge outside any namespace.
fn attached(result: &Value, pod: &Pod<'_>) -> Result<String, String> {
    let interfaces = result
        .get("interfaces")
        .and_then(Value::as_array)
        .map_or_default(Vec::as_slice);
    let named = |interface: &Value, key: &str| {
        interface
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let (index, hardware) = interfaces
        .iter()
        .enumerate()
        .find(|(_, interface)| named(interface, "sandbox").as_deref() == Some(pod.namespace))
        .and_then(|(index, interface)| Some((index, named(interface, "mac")?)))
        .ok_or_else(|| format!("no interface in {} said: {result}", pod.namespace))?;
    let port = interfaces
        .iter()
        .filter(|interface| named(interface, "sandbox").unwrap_or_default().is_empty())
        .filter_map(|interface| named(interface, "name"))
        .find(|name| name != pod.bridge)
        .ok_or_else(|| format!("no port beside {} said: {result}", pod.bridge))?;
    let (address, gateway) = result
        .get("ips")
        .and_then(Value::as_array)
        .map_or_default(Vec::as_slice)
        .iter()
        .filter(|ip| ip.get("interface").and_then(Value::as_u64) == u64::try_from(index).ok())
        .find_map(|ip| {
            let address = named(ip, "address")?;
            let address = address
                .split('/')
                .next()?
                .parse::<std::net::Ipv4Addr>()
                .ok()?;
            Some((address, named(ip, "gateway")?))
        })
        .ok_or_else(|| format!("no IPv4 address and gateway of {INTERFACE} said: {result}"))?;
    Ok(format!("{address} {hardware} {port} {gateway}"))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::{INTERFACE, kept_attachment, plugin_run, verb};

    /// The list k3s lays for containerd from atomos's (atomos-modules
    /// `k3s::pods_network`), its last plugin the pods' ports'.
    const LIST: &str = r#"{
        "name": "cbr0",
        "cniVersion": "1.1.0",
        "plugins": [
            {"type": "flannel", "delegate": {"hairpinMode": true}},
            {"type": "portmap", "capabilities": {"portMappings": true}},
            {"type": "atomos-pod-ports", "bridge": "cni0"}
        ]
    }"#;

    /// The result the bridge plugin hands on, as flannel's delegate
    /// returns it (the lab of the block podbridge, 2026-12-31).
    const RESULT: &str = r#"{
        "cniVersion": "1.1.0",
        "interfaces": [
            {"name": "cni0", "mac": "0a:58:0a:2a:00:01"},
            {"name": "veth5e2f", "mac": "6e:1d:aa:00:00:01"},
            {"name": "eth0", "mac": "0a:58:0a:2a:00:05", "sandbox": "/run/netns/pod-a"}
        ],
        "ips": [
            {"interface": 2, "address": "10.42.0.5/24", "gateway": "10.42.0.1"}
        ]
    }"#;

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|&word| word.to_owned()).collect()
    }

    /// Where the results of `directory`'s pods are kept.
    fn kept(directory: &tempfile::TempDir) -> std::path::PathBuf {
        directory.path().join("kept")
    }

    /// The list written in a directory of the test's own, and the
    /// arguments of `pod-network <command>` for it.
    fn asked(command: &str, list: &str) -> (tempfile::TempDir, Vec<String>) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("10-flannel.conflist");
        std::fs::write(&path, list).expect("written");
        let arguments = words(&[
            command,
            path.to_str().expect("a path of text"),
            "/var/lib/rancher/k3s/data/cni",
            "cni0",
            "atomos-pod-a",
            "/run/netns/pod-a",
        ]);
        (directory, arguments)
    }

    /// Verifies: M5.157. Technique: scenario. Oracle: specification.
    ///
    /// `pod-network add` runs every plugin of the list in its order from the
    /// list's directory, each told the command, the container, the namespace,
    /// the interface `eth0` and the plugins' directory, each handed its own
    /// configuration with the network's name and version and the result before
    /// it; and says the pod's address, hardware address, port and gateway from
    /// the last result (the CNI specification 1.1.0, "Execution of Network
    /// Configuration Lists"). Inputs: a recorded run of three plugins. Decided
    /// by: the specification.
    #[test]
    fn add_runs_each_plugin_in_turn_and_says_the_pod_s_attachment() {
        let ran = RefCell::new(Vec::new());
        let run = |program: &str,
                   environment: &[(&str, &str)],
                   request: &[u8]|
         -> Result<String, String> {
            let request: atomos_json::Value =
                atomos_json::from_slice(request).expect("a request of JSON");
            ran.borrow_mut().push((
                program.to_owned(),
                environment
                    .iter()
                    .map(|(key, value)| format!("{key}={value}"))
                    .collect::<Vec<_>>(),
                request,
            ));
            Ok(RESULT.to_owned())
        };
        let (directory, arguments) = asked("add", LIST);
        assert_eq!(
            verb(&arguments, &run, &kept(&directory)),
            Ok("10.42.0.5 0a:58:0a:2a:00:05 veth5e2f 10.42.0.1".to_owned())
        );
        let ran = ran.into_inner();
        assert_eq!(
            ran.iter()
                .map(|(program, _, _)| program.as_str())
                .collect::<Vec<_>>(),
            [
                "/var/lib/rancher/k3s/data/cni/flannel",
                "/var/lib/rancher/k3s/data/cni/portmap",
                "/var/lib/rancher/k3s/data/cni/atomos-pod-ports"
            ]
        );
        for (_, environment, request) in &ran {
            assert_eq!(
                environment,
                &[
                    "CNI_COMMAND=ADD",
                    "CNI_CONTAINERID=atomos-pod-a",
                    "CNI_NETNS=/run/netns/pod-a",
                    &format!("CNI_IFNAME={INTERFACE}"),
                    "CNI_PATH=/var/lib/rancher/k3s/data/cni"
                ]
            );
            assert_eq!(request["name"], "cbr0");
            assert_eq!(request["cniVersion"], "1.1.0");
        }
        assert!(ran[0].2.get("prevResult").is_none(), "the first has none");
        assert_eq!(ran[0].2["delegate"]["hairpinMode"], true);
        let previous: atomos_json::Value = atomos_json::from_str(RESULT).expect("JSON");
        assert_eq!(ran[2].2["prevResult"], previous);
        assert_eq!(ran[2].2["bridge"], "cni0");
    }

    /// Verifies: M5.157. Technique: scenario. Oracle: specification.
    ///
    /// `pod-network del` runs every plugin of the list, the last first, each
    /// told `DEL` and handed the chain's result of the `ADD` as
    /// `prevResult`, which the `ADD` kept and the `DEL` takes away; a `DEL`
    /// with no result kept hands none; and every plugin runs though one
    /// before failed, each that failed said, the result kept for the next
    /// `DEL`. Inputs: an `ADD`, then a `DEL` that worked, one with nothing
    /// kept and one a plugin failed. Decided by: the specification ("Network
    /// Configuration List Runtime Examples": `DEL` in reverse order, with the
    /// `ADD`'s result).
    #[test]
    fn del_runs_each_plugin_the_last_first_with_the_add_s_result() {
        let ran = RefCell::new(Vec::new());
        let failing = RefCell::new(None::<&str>);
        let run = |program: &str,
                   environment: &[(&str, &str)],
                   request: &[u8]|
         -> Result<String, String> {
            let request: atomos_json::Value =
                atomos_json::from_slice(request).expect("a request of JSON");
            let name = program.rsplit('/').next().unwrap_or_default().to_owned();
            ran.borrow_mut().push((
                name.clone(),
                environment[0].1.to_owned(),
                request.get("prevResult").cloned(),
            ));
            match *failing.borrow() {
                Some(failing) if failing == name => Err("exit status: 1 gone".to_owned()),
                _ => Ok(RESULT.to_owned()),
            }
        };
        let (directory, mut arguments) = asked("add", LIST);
        let result: atomos_json::Value = atomos_json::from_str(RESULT).expect("JSON");
        verb(&arguments, &run, &kept(&directory)).expect("added");
        let kept_at = kept(&directory).join("atomos-pod-a.json");
        assert_eq!(
            atomos_json::from_str::<atomos_json::Value>(
                &std::fs::read_to_string(&kept_at).expect("kept")
            )
            .expect("JSON"),
            result
        );
        ran.borrow_mut().clear();
        arguments[0] = "del".to_owned();
        assert_eq!(
            verb(&arguments, &run, &kept(&directory)),
            Ok("atomos-pod-a deleted".to_owned())
        );
        assert_eq!(
            ran.take(),
            ["atomos-pod-ports", "portmap", "flannel"].map(|name| (
                name.to_owned(),
                "DEL".to_owned(),
                Some(result.clone())
            ))
        );
        assert!(!kept_at.exists(), "taken away");
        assert_eq!(
            verb(&arguments, &run, &kept(&directory)),
            Ok("atomos-pod-a deleted".to_owned())
        );
        assert_eq!(
            ran.take(),
            ["atomos-pod-ports", "portmap", "flannel"].map(|name| (
                name.to_owned(),
                "DEL".to_owned(),
                None
            ))
        );
        arguments[0] = "add".to_owned();
        verb(&arguments, &run, &kept(&directory)).expect("added");
        ran.borrow_mut().clear();
        arguments[0] = "del".to_owned();
        *failing.borrow_mut() = Some("portmap");
        assert_eq!(
            verb(&arguments, &run, &kept(&directory)),
            Err("DEL by portmap: exit status: 1 gone".to_owned())
        );
        assert_eq!(ran.take().len(), 3);
        assert!(kept_at.exists(), "kept for the next DEL");
    }

    /// Verifies: M5.157. Technique: fault-injection. Oracle: specification.
    ///
    /// A container's identifier that is empty or names a path is refused
    /// before any plugin runs; a result that cannot be kept fails the `ADD`,
    /// and a kept one that cannot be read, or is no JSON, fails the `DEL`
    /// before any plugin runs. Inputs: each fault where it occurs -- the
    /// place to keep a file, a directory where the result is kept, a result
    /// of no JSON. Decided by: the verb's own words.
    #[test]
    fn a_result_that_cannot_be_kept_or_read_fails_its_command() {
        let ran = RefCell::new(0);
        let never = |_: &str, _: &[(&str, &str)], _: &[u8]| -> Result<String, String> {
            *ran.borrow_mut() += 1;
            Err("exit status: 1".to_owned())
        };
        let (directory, mut arguments) = asked("add", LIST);
        for container in ["", "../x"] {
            arguments[4] = container.to_owned();
            assert_eq!(
                verb(&arguments, &never, &kept(&directory)),
                Err(format!("{container:?} is no container's identifier"))
            );
        }
        arguments[4] = "atomos-pod-a".to_owned();
        let added = |_: &str, _: &[(&str, &str)], _: &[u8]| -> Result<String, String> {
            Ok(RESULT.to_owned())
        };
        std::fs::write(kept(&directory), "a file").expect("written");
        assert!(
            verb(&arguments, &added, &kept(&directory)).is_err_and(|why| why.starts_with(
                &format!("{}/atomos-pod-a.json: ", kept(&directory).display())
            )),
            "not kept"
        );
        std::fs::remove_file(kept(&directory)).expect("removed");
        let kept_at = kept(&directory).join("atomos-pod-a.json");
        std::fs::create_dir_all(&kept_at).expect("made");
        arguments[0] = "del".to_owned();
        assert!(
            verb(&arguments, &never, &kept(&directory))
                .is_err_and(|why| why.starts_with(&format!("{}: ", kept_at.display()))),
            "not read"
        );
        std::fs::remove_dir(&kept_at).expect("removed");
        std::fs::write(&kept_at, "not JSON").expect("written");
        assert!(
            verb(&arguments, &never, &kept(&directory))
                .is_err_and(|why| why.starts_with(&format!("{}: ", kept_at.display()))),
            "no JSON"
        );
        assert_eq!(*ran.borrow(), 0, "no plugin is run");
        std::fs::remove_file(&kept_at).expect("removed");
        arguments[0] = "add".to_owned();
        assert_eq!(
            verb(&arguments, &never, &kept(&directory)),
            Err("ADD by flannel: exit status: 1".to_owned())
        );
        assert_eq!(
            *ran.borrow(),
            1,
            "the first plugin is run once nothing fails before it"
        );
    }

    /// Verifies: M5.157. Technique: fault-injection. Oracle: specification.
    ///
    /// an `ADD` that a plugin fails, or answers with no JSON, ends there,
    /// naming the plugin; the plugins after it are not run. Inputs: partition
    /// (failed, no JSON). Decided by: the specification ("the runtime must stop
    /// executing the list" on an error).
    #[test]
    fn add_ends_at_the_first_plugin_that_failed_or_said_no_result() {
        let (directory, arguments) = asked("add", LIST);
        let ran = RefCell::new(0);
        let failed = |_: &str, _: &[(&str, &str)], _: &[u8]| -> Result<String, String> {
            *ran.borrow_mut() += 1;
            Err("exit status: 1 {\"code\": 11}".to_owned())
        };
        assert_eq!(
            verb(&arguments, &failed, &kept(&directory)),
            Err("ADD by flannel: exit status: 1 {\"code\": 11}".to_owned())
        );
        assert_eq!(*ran.borrow(), 1);
        let unread = |_: &str, _: &[(&str, &str)], _: &[u8]| -> Result<String, String> {
            Ok("not JSON".to_owned())
        };
        assert!(
            verb(&arguments, &unread, &kept(&directory))
                .is_err_and(|why| why.starts_with("ADD by flannel: ")),
            "said"
        );
    }

    /// Verifies: M5.157. Technique: partition. Oracle: specification.
    ///
    /// a last result that names no interface in the pod's namespace, no port
    /// beside the bridge, or no IPv4 address with a gateway on the pod's
    /// interface is refused, saying which and the result. Inputs: partition
    /// (each missing; an IPv6 address alone). Decided by: the specification's
    /// result type.
    #[test]
    fn a_result_without_the_pod_s_interface_port_or_address_is_refused() {
        let (directory, arguments) = asked("add", LIST);
        for (result, why) in [
            (
                r#"{"interfaces": [], "ips": []}"#,
                "no interface in /run/netns/pod-a said",
            ),
            (
                r#"{"interfaces": [{"name": "eth0", "mac": "0a:58:0a:2a:00:05",
                    "sandbox": "/run/netns/pod-a"}, {"name": "cni0"}], "ips": []}"#,
                "no port beside cni0 said",
            ),
            (
                r#"{"interfaces": [{"name": "veth1"}, {"name": "eth0", "mac": "0a:58:0a:2a:00:05",
                    "sandbox": "/run/netns/pod-a"}],
                    "ips": [{"interface": 1, "address": "fd00::5/64", "gateway": "fd00::1"},
                            {"interface": 0, "address": "10.42.0.5/24", "gateway": "10.42.0.1"},
                            {"interface": 1, "address": "10.42.0.6/24"}]}"#,
                "no IPv4 address and gateway of eth0 said",
            ),
            (
                r#"{"cniVersion": "1.1.0"}"#,
                "no interface in /run/netns/pod-a said",
            ),
        ] {
            let run = |_: &str, _: &[(&str, &str)], _: &[u8]| -> Result<String, String> {
                Ok(result.to_owned())
            };
            assert!(
                verb(&arguments, &run, &kept(&directory)).is_err_and(|said| said.starts_with(why)),
                "{why}"
            );
        }
    }

    /// Verifies: M5.157. Technique: partition. Oracle: specification.
    ///
    /// arguments that are not six, a command that is neither `add` nor `del`, a
    /// list not there or no JSON, and a list that names no network, version or
    /// plugin, or a plugin that is no object, has no type or names a path, are
    /// each refused before any plugin is run. Inputs: partition. Decided by:
    /// the specification's list.
    #[test]
    fn what_is_no_pod_and_no_list_of_plugins_is_refused_before_any_plugin_runs() {
        let ran = RefCell::new(0);
        let never = |_: &str, _: &[(&str, &str)], _: &[u8]| -> Result<String, String> {
            *ran.borrow_mut() += 1;
            Err("exit status: 1".to_owned())
        };
        assert!(
            verb(
                &words(&["add"]),
                &never,
                std::path::Path::new("/nonexistent")
            )
            .is_err_and(|why| why.starts_with("takes add"))
        );
        let (directory, mut arguments) = asked("remove", LIST);
        assert_eq!(
            verb(&arguments, &never, &kept(&directory)),
            Err("\"remove\" is neither add nor del".to_owned())
        );
        arguments[0] = "add".to_owned();
        arguments[1] = "/nonexistent/atomos-list".to_owned();
        assert!(
            verb(&arguments, &never, &kept(&directory))
                .is_err_and(|why| why.starts_with("/nonexistent/"))
        );
        for (list, why) in [
            ("{", ""),
            (r#"{"cniVersion": "1.1.0", "plugins": []}"#, "no name said"),
            (r#"{"name": "cbr0", "plugins": []}"#, "no cniVersion said"),
            (
                r#"{"name": "cbr0", "cniVersion": "1.1.0", "plugins": []}"#,
                "no plugins listed",
            ),
            (
                r#"{"name": "cbr0", "cniVersion": "1.1.0"}"#,
                "no plugins listed",
            ),
            (
                r#"{"name": "cbr0", "cniVersion": "1.1.0", "plugins": [1]}"#,
                "a plugin that is no object",
            ),
            (
                r#"{"name": "cbr0", "cniVersion": "1.1.0", "plugins": [{}]}"#,
                "a plugin of no type, or of a path",
            ),
            (
                r#"{"name": "cbr0", "cniVersion": "1.1.0", "plugins": [{"type": "../sh"}]}"#,
                "a plugin of no type, or of a path",
            ),
        ] {
            let (directory, arguments) = asked("add", list);
            assert!(
                verb(&arguments, &never, &kept(&directory)).is_err_and(|said| said.ends_with(why)),
                "{list}"
            );
        }
        assert_eq!(*ran.borrow(), 0, "no plugin is run");
        let (directory, arguments) = asked("add", LIST);
        assert_eq!(
            verb(&arguments, &never, &kept(&directory)),
            Err("ADD by flannel: exit status: 1".to_owned())
        );
        assert_eq!(
            *ran.borrow(),
            1,
            "the first plugin is run of a list that is one"
        );
    }

    /// Verifies: M5.157. Technique: partition. Oracle: observation.
    ///
    /// a plugin is run with its request on its standard input and its context
    /// in its environment, and what it printed is its result; one that ends
    /// otherwise is said with how it ended and what it said; one not there is
    /// said as such. Inputs: the shell as a plugin, its request a script it
    /// reads from its standard input -- it prints a variable it was given, and
    /// fails where told. Decided by: what the shell printed.
    #[test]
    fn a_plugin_is_handed_its_request_and_environment_and_said_as_it_ended() {
        let script =
            b"echo \"$CNI_COMMAND\"\n[ \"$CNI_COMMAND\" = ADD ] || { echo refused >&2; exit 3; }\n";
        assert_eq!(
            plugin_run("/bin/sh", &[("CNI_COMMAND", "ADD")], script),
            Ok("ADD\n".to_owned())
        );
        assert_eq!(
            plugin_run("/bin/sh", &[("CNI_COMMAND", "DEL")], script),
            Err("exit status: 3 DEL\nrefused".to_owned())
        );
        assert!(
            plugin_run("/nonexistent/atomos-plugin", &[], b"").is_err(),
            "not there"
        );
    }

    /// Verifies: M5.157. Technique: partition. Oracle: specification.
    /// Inputs: what is kept of a pod's `ADD`: its result, none, and one
    /// that is no JSON. Decided by: the attachment as `add` says it.
    #[test]
    fn a_kept_result_says_the_pod_s_attachment_as_add_said_it() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let pod = ("cni0", "atomos-pod-a", "/run/netns/pod-a");
        let why = kept_attachment(directory.path(), pod).expect_err("nothing kept");
        assert!(why.contains("atomos-pod-a.json: "), "{why}");
        std::fs::write(directory.path().join("atomos-pod-a.json"), RESULT).expect("kept");
        assert_eq!(
            kept_attachment(directory.path(), pod),
            Ok("10.42.0.5 0a:58:0a:2a:00:05 veth5e2f 10.42.0.1".to_owned())
        );
        std::fs::write(directory.path().join("atomos-pod-a.json"), "{").expect("kept");
        assert!(kept_attachment(directory.path(), pod).is_err());
    }
}
