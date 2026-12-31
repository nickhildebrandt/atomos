// SPDX-License-Identifier: Apache-2.0

//! A sound card hosted by PipeWire's own daemon, with no session manager
//! (roadmap M22.619; what decision 0332's amendment of 2026-12-29 put
//! atomos's own policy, `atomos-media-policy`, in WirePlumber's place on):
//! on a desktop session with an Intel HD Audio card, the session's policy
//! is stopped, and what a policy does for the card is asked of the daemon
//! by a client of its native protocol -- the guest's own `pw-cli` and
//! `pw-play`, as the policy asks it through `atomos-pipewire`:
//!
//! - ALSA's enumerator (`api.alsa.enum.udev`) hosted in the daemon through
//!   `spa-device-factory`, no card's device made by hand, under the image's
//!   confinement of `pipewire@<uid>.service` and with netlink allowed by a
//!   drop-in of the test's own: whether the daemon makes the cards'
//!   devices and their nodes of it by itself, and what it says;
//! - the card hosted in the daemon through `spa-device-factory`
//!   (`api.alsa.acp.device`), its nodes made by the daemon and wrapped in
//!   `audio.adapt` (`impl-device.c`, `device_add_object`) -- first with no
//!   port configuration, the control, then with the adapter's own
//!   (`adapter.auto-port-config`);
//! - ACP's own choice of profile and route, then a profile and a route
//!   set (`Device::SetParam`);
//! - a stream's ports configured (`Node::SetParam` of `PortConfig`, what
//!   WirePlumber's `si-audio-adapter` sets) and linked to the card's sink
//!   through `link-factory`; the sink gone and the stream moved to another
//!   sink, then back to the card;
//! - a USB headset (QEMU's `usb-audio`) plugged in over QMP while the
//!   stream plays: hosted as the card is, the stream moved to it, and back
//!   to the card once it is pulled out;
//! - the `default` metadata the daemon itself holds, as the image's
//!   drop-in makes it, left once the policy is gone and written;
//! - the daemon's memory with the card hosted, beside the daemon's and the
//!   policy's before, and WirePlumber's recorded number; and the sound
//!   services' journal;
//! - and on a machine with two virtual Bluetooth controllers (the machine
//!   of `bluetooth.rs`, its one boot tested here as that module tests its
//!   own), BlueZ's enumerator (`api.bluez5.enum.dbus`) hosted by the
//!   daemon the same way, BlueZ holding the daemon's endpoints; and what
//!   PipeWire's Bluetooth plugin holds of its own, looked at once.
//!
//! The daemon's graph is read as it changes: one `pw-dump --monitor` over
//! one login, each of its listings read as it comes, so every wait ends at
//! the event that meets it, or at an answer's timeout. Every finding is
//! printed on a line of its own that starts with [`MEASURED`].

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::BTreeMap;
use std::io::{BufReader, Read};
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use atomos_config::schema::Target;
use atomos_json::Value;
use atomos_qemu::machine;
use atomos_qemu::monitor::Qmp;
use atomos_testkit::qemu::{beside, workspace};
use atomos_testkit::timeout::Timeout;
use serde::Deserialize;

use super::alarms::{Desktop, a_desktop_with};
use super::bluetooth::{
    ENDPOINTS_AWAITED, a_machine_with_bluetooth, asked_with_controllers, within_a_start,
    words_after,
};
use super::desktop::its_hardware;
use super::login::{HeldLogin, logged_in_as, ssh_as};
use super::media::{PLAYBACK, the_card_is_the_default, the_sound_services_journal, tone};
use super::pooled::a_crate_s_tests;

/// What starts every line of a finding.
const MEASURED: &str = "MEASURED hosted-sound";

/// The card's device, as WirePlumber's `alsa.lua` asks for it, ACP's own
/// choice of profile and port left on (`alsa-acp-device.c`, its defaults)
/// and its nodes wrapped in the adapter; `ports` is what the adapter is
/// told of its ports, where anything.
fn the_card(ports: &str) -> String {
    the_card_at("hw:0", ports)
}

/// [`the_card`] of the ALSA card at `path` (`hw:1`).
fn the_card_at(path: &str, ports: &str) -> String {
    format!(
        "create-device spa-device-factory '{{ factory.name = api.alsa.acp.device \
         api.alsa.path = \"{path}\" api.acp.auto-profile = true api.acp.auto-port = true \
         device.object.properties = {{ node.adapter = audio.adapt {ports}}} }}'"
    )
}

/// What the adapter is told of a hosted node's ports, as PipeWire's own
/// `minimal.conf` tells it: DSP ports and the sink's monitor. On the
/// image's PipeWire (1.4.2) each node got one port of it (`playback_1`,
/// `capture_1`), not one a channel, so the ports are then configured as
/// WirePlumber configures them ([`ports_configured`]).
const DSP_PORTS: &str =
    "adapter.auto-port-config = { mode = dsp monitor = true position = preserve } ";

/// The sink the stream is moved to when the card's goes: PipeWire's own
/// null sink, in the adapter, made by the daemon.
const FALLBACK: &str = "create-node adapter '{ factory.name = support.null-audio-sink \
     media.class = Audio/Sink node.name = atomos-test-fallback audio.position = [ FL FR ] \
     object.linger = true }'";

/// The stream's ports configured as WirePlumber's `si-audio-adapter` does:
/// DSP ports of planar floats, one a channel of the sink's -- the adapter
/// mixes the tone's one channel up to the two -- so that each links to
/// the sink's port of its channel, as WirePlumber links them.
const STREAM_PORTS: &str = "{ \"direction\": \"Output\", \"mode\": \"dsp\", \
     \"monitor\": false, \"control\": false, \"format\": { \"mediaType\": \"audio\", \
     \"mediaSubtype\": \"raw\", \"format\": \"F32P\", \"rate\": 48000, \"channels\": 2, \
     \"position\": [ \"FL\", \"FR\" ] } }";

/// The file of the stream's tone: [`tone`]'s samples, its WAVE header's 44
/// bytes left off.
pub(crate) const TONE_FILE: &str = "hosted-tone.raw";

/// The stream: the tone played as raw samples from its input (`pw-play
/// --raw /dev/stdin`; `-` without `--raw` goes to `sndfile`, which refused
/// it in run 10), its file given again each time it ends, so that it plays
/// however long the steps take; each pass said on the errors, whose write
/// ends the loop -- and with it the stream -- once the login is gone.
pub(crate) const PLAYER: &str = "while cat hosted-tone.raw; do echo again >&2; done | \
     pw-play --raw --format s16 --rate 48000 --channels 1 /dev/stdin";

/// The daemon's graph, as one `pw-dump --monitor` tells it: every object
/// by its id, each as it was last listed.
pub(crate) struct Graph<'a> {
    /// The machine.
    desktop: &'a Desktop,
    /// What the clients the test started said, by name: said where a wait
    /// fails.
    heard: Vec<(String, Arc<Mutex<Vec<u8>>>)>,
    /// The login `pw-dump` runs in.
    follower: Child,
    /// Each listing, as it comes, or why it could not be read.
    listings: mpsc::Receiver<Result<Value, String>>,
    /// The objects, by their ids.
    objects: BTreeMap<u64, Value>,
}

impl<'a> Graph<'a> {
    /// The graph of `ada`'s daemon, followed from now on.
    pub(crate) fn followed(desktop: &'a Desktop) -> Self {
        let mut follower = desktop.started("ada", "exec stdbuf -oL pw-dump --monitor --no-colors");
        let output = follower.stdout.take().expect("its output");
        let errors = Arc::new(Mutex::new(Vec::new()));
        drained(
            follower.stderr.take().expect("its errors"),
            Some(Arc::clone(&errors)),
        );
        let (sent, listings) = mpsc::channel();
        std::thread::spawn(move || {
            let mut read = atomos_json::Deserializer::from_reader(BufReader::new(output));
            // The follower's end after a whole listing ends the listings.
            while read.end().is_err() {
                // A listing not read, one cut off too, is said where the wait
                // it ends fails.
                let listing =
                    Value::deserialize(&mut read).map_err(|error| atomos_error::said(&error));
                let unread = listing.is_err();
                if sent.send(listing).is_err() || unread {
                    return;
                }
            }
        });
        Self {
            desktop,
            heard: vec![("pw-dump".to_owned(), errors)],
            follower,
            listings,
            objects: BTreeMap::new(),
        }
    }

    /// What `session` says, said where a wait fails, as `name`.
    pub(crate) fn hear(&mut self, name: &str, session: &PwCli) {
        self.heard
            .push((name.to_owned(), Arc::clone(&session.said)));
    }

    /// A listing taken in: each object as listed, one listed as gone
    /// (`"info": null`) removed.
    fn take(&mut self, listing: &Value) {
        for object in listing.as_array().into_iter().flatten() {
            let Some(id) = object.get("id").and_then(Value::as_u64) else {
                continue;
            };
            let gone = ["info", "props"]
                .iter()
                .any(|part| object.get(part).is_some_and(Value::is_null));
            if gone {
                self.objects.remove(&id);
            } else {
                self.objects.insert(id, object.clone());
            }
        }
    }

    /// What `found` finds in the graph, waited for as the graph changes,
    /// an answer's timeout at most; the graph said where it does not come.
    pub(crate) fn until<T>(&mut self, what: &str, found: impl Fn(&Self) -> Option<T>) -> T {
        self.until_within(what, Timeout::Answer.duration(), found)
    }

    /// [`Self::until`], waited for `patience` at most: for what follows a
    /// start, which a boot's bound holds.
    pub(crate) fn until_within<T>(
        &mut self,
        what: &str,
        patience: Duration,
        found: impl Fn(&Self) -> Option<T>,
    ) -> T {
        match self.within_for(patience, found) {
            Ok(found) => found,
            Err(why) => panic!(
                "{what}: not within {patience:?} ({why}); the graph:\n{self}\n{}\nthe sound \
                 services' journal:\n{}",
                self.heard
                    .iter()
                    .map(|(name, said)| format!("{name} said:\n{}", collected(said)))
                    .collect::<Vec<_>>()
                    .join("\n"),
                the_sound_services_journal(self.desktop)
            ),
        }
    }

    /// What `found` finds in the graph, waited for as the graph changes,
    /// an answer's timeout at most; where it does not come, why: the
    /// timeout, or `pw-dump`'s listing that could not be read.
    pub(crate) fn within<T>(&mut self, found: impl Fn(&Self) -> Option<T>) -> Result<T, String> {
        self.within_for(Timeout::Answer.duration(), found)
    }

    /// [`Self::within`], waited for `patience` at most.
    fn within_for<T>(
        &mut self,
        patience: Duration,
        found: impl Fn(&Self) -> Option<T>,
    ) -> Result<T, String> {
        let deadline = Instant::now() + patience;
        loop {
            if let Some(found) = found(self) {
                return Ok(found);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            match self.listings.recv_timeout(left) {
                Ok(Ok(listing)) => self.take(&listing),
                Ok(Err(why)) => return Err(format!("pw-dump's listing unread: {why}")),
                Err(ended) => return Err(atomos_error::said(&ended)),
            }
        }
    }

    /// The object `id`.
    pub(crate) fn get(&self, id: u64) -> Option<&Value> {
        self.objects.get(&id)
    }

    /// The objects of the interface `kind` (`Node`, `Port`), with their ids.
    pub(crate) fn of<'g>(&'g self, kind: &'g str) -> impl Iterator<Item = (u64, &'g Value)> + 'g {
        self.objects
            .iter()
            .filter(move |(_, object)| interface(object) == kind)
            .map(|(id, object)| (*id, object))
    }

    /// The nodes of the media class `class` the device `device` holds.
    pub(crate) fn nodes_of(&self, class: &str, device: u64) -> Vec<u64> {
        self.of("Node")
            .filter(|(_, node)| {
                text(node, "media.class").as_deref() == Some(class)
                    && number(node, "device.id") == Some(device)
            })
            .map(|(id, _)| id)
            .collect()
    }

    /// The node of `class` whose `key` is `value`.
    pub(crate) fn node_with(&self, class: &str, key: &str, value: &str) -> Option<u64> {
        self.of("Node")
            .find(|(_, node)| {
                text(node, "media.class").as_deref() == Some(class)
                    && text(node, key).as_deref() == Some(value)
            })
            .map(|(id, _)| id)
    }

    /// The ports of the node `node` of the direction `direction` (`input`,
    /// `output`), its monitor's left out.
    pub(crate) fn ports(&self, node: u64, direction: &str) -> Vec<u64> {
        self.of("Port")
            .filter(|(_, port)| {
                number(port, "node.id") == Some(node)
                    && port.pointer("/info/direction").and_then(Value::as_str) == Some(direction)
                    && !matches!(prop(port, "port.monitor"), Some(Value::Bool(true)))
                    && text(port, "port.monitor").as_deref() != Some("true")
            })
            .map(|(id, _)| id)
            .collect()
    }

    /// Every port of the node `node`, its monitor's too.
    pub(crate) fn all_ports(&self, node: u64) -> usize {
        self.of("Port")
            .filter(|(_, port)| number(port, "node.id") == Some(node))
            .count()
    }

    /// The links from the node `from` -- into `into` where it names one --
    /// with their states.
    pub(crate) fn links(&self, from: u64, into: Option<u64>) -> Vec<(u64, String)> {
        self.of("Link")
            .filter(|(_, link)| {
                link.pointer("/info/output-node-id").and_then(Value::as_u64) == Some(from)
                    && into.is_none_or(|into| {
                        link.pointer("/info/input-node-id").and_then(Value::as_u64) == Some(into)
                    })
            })
            .map(|(id, link)| {
                (
                    id,
                    link.pointer("/info/state")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                )
            })
            .collect()
    }

    /// The node's state, as the daemon says it.
    pub(crate) fn state(&self, node: u64) -> Option<String> {
        self.get(node)
            .and_then(|node| node.pointer("/info/state"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    /// Who made `object`, as the daemon says: the application of its
    /// `client.id`'s client, and the name of its `factory.id`'s factory.
    pub(crate) fn made_by(&self, object: &Value) -> (Option<String>, Option<String>) {
        let client = number(object, "client.id")
            .and_then(|client| self.get(client))
            .and_then(|client| text(client, "application.name"));
        let factory = number(object, "factory.id")
            .and_then(|factory| self.get(factory))
            .and_then(|factory| factory.pointer("/info/name"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        (client, factory)
    }

    /// The device's parameter `param`, every value of it.
    pub(crate) fn params(&self, device: u64, param: &str) -> Vec<Value> {
        self.get(device)
            .and_then(|device| device.pointer(&format!("/info/params/{param}")))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    }
}

impl std::fmt::Display for Graph<'_> {
    /// The graph, one line an object: its id, interface and what names it.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lines = self
            .objects
            .iter()
            .map(|(id, object)| {
                let named = [
                    "media.class",
                    "node.name",
                    "device.id",
                    "node.id",
                    "port.name",
                    "audio.channel",
                    "client.id",
                    "application.name",
                    "metadata.name",
                ]
                .into_iter()
                .filter_map(|key| text(object, key).map(|value| format!("{key}={value}")));
                let stated = [
                    "state",
                    "error",
                    "direction",
                    "output-node-id",
                    "output-port-id",
                    "input-node-id",
                    "input-port-id",
                ]
                .into_iter()
                .filter_map(|key| {
                    object
                        .pointer(&format!("/info/{key}"))
                        .map(|value| format!("{key}={value}"))
                });
                std::iter::once(format!("{id} {}", interface(object)))
                    .chain(named)
                    .chain(stated)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect::<Vec<_>>()
            .join("\n");
        formatter.write_str(&lines)
    }
}

impl Drop for Graph<'_> {
    fn drop(&mut self) {
        let _ = self.follower.kill();
        let _ = self.follower.wait();
    }
}

/// `object`'s interface, the last word of its type
/// (`PipeWire:Interface:Node` is `Node`).
fn interface(object: &Value) -> &str {
    object
        .get("type")
        .and_then(Value::as_str)
        .and_then(|kind| kind.rsplit(':').next())
        .unwrap_or_default()
}

/// `object`'s property `key`, as `pw-dump` lists it.
fn prop<'a>(object: &'a Value, key: &str) -> Option<&'a Value> {
    object
        .pointer("/info/props")
        .or_else(|| object.get("props"))
        .and_then(|props| props.get(key))
}

/// `object`'s property `key` as text: a string as it is, any other value
/// as JSON writes it.
pub(crate) fn text(object: &Value, key: &str) -> Option<String> {
    prop(object, key).map(|value| match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    })
}

/// `object`'s property `key` as a number, listed as one or as text.
pub(crate) fn number(object: &Value, key: &str) -> Option<u64> {
    prop(object, key).and_then(|value| {
        value
            .as_u64()
            .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
    })
}

/// What `from` gives, kept in `into` where there is one, until it ends.
fn drained(mut from: impl Read + Send + 'static, into: Option<Arc<Mutex<Vec<u8>>>>) {
    std::thread::spawn(move || {
        let mut buffer = [0_u8; 4096];
        while let Ok(read @ 1..) = from.read(&mut buffer) {
            if let Some(into) = &into
                && let Ok(mut kept) = into.lock()
            {
                kept.extend_from_slice(&buffer[..read]);
            }
        }
    });
}

/// What `drained` kept in `said`, as text.
fn collected(said: &Mutex<Vec<u8>>) -> String {
    said.lock().map_or_else(
        |poisoned| String::from_utf8_lossy(&poisoned.into_inner()).into_owned(),
        |said| String::from_utf8_lossy(&said).into_owned(),
    )
}

/// `pw-cli` as a client of `ada`'s that stays: one command run, and the
/// client kept connected after it (`--monitor`), as a policy's would be --
/// `spa-device-factory` binds a device's life to its creator's
/// (`module-spa-device-factory.c`, `resource_destroy`; `object.linger` is
/// not read there).
pub(crate) struct PwCli {
    /// Its login.
    cli: Child,
    /// What it said.
    said: Arc<Mutex<Vec<u8>>>,
}

impl PwCli {
    /// `pw-cli` started in `ada`'s desktop session, running `command`.
    pub(crate) fn started(desktop: &Desktop, command: &str) -> Self {
        println!("{MEASURED} pw-cli, staying: {command}");
        Self::of(desktop.started("ada", &format!("exec pw-cli --monitor {command}")))
    }

    /// A client as `cli`'s login runs it -- `pw-cli`, or the stream's
    /// player --, its output and errors piped and kept, its login ended
    /// when it is dropped.
    pub(crate) fn of(mut cli: Child) -> Self {
        drop(cli.stdin.take());
        let said = Arc::new(Mutex::new(Vec::new()));
        drained(
            cli.stdout.take().expect("its output"),
            Some(Arc::clone(&said)),
        );
        drained(
            cli.stderr.take().expect("its errors"),
            Some(Arc::clone(&said)),
        );
        Self { cli, said }
    }

    /// What it said so far.
    pub(crate) fn said(&self) -> String {
        collected(&self.said)
    }
}

impl Drop for PwCli {
    fn drop(&mut self) {
        let _ = self.cli.kill();
        let _ = self.cli.wait();
    }
}

/// The resident memory of the person's `units`, each as its process's
/// `smaps_rollup` says it, read by root: the unit, and its `Pss` and `Rss`
/// in kibibytes.
fn memory(desktop: &Desktop, units: &[&str]) -> Vec<(String, u64, u64)> {
    let said = desktop.as_root(&format!(
        "for unit in {}; do\n\
         \x20 pid=$(systemctl show -p MainPID --value $unit)\n\
         \x20 echo \"$unit $(awk '/^Pss:/ {{p=$2}} /^Rss:/ {{r=$2}} END {{print p, r}}' /proc/$pid/smaps_rollup)\"\n\
         done",
        units.join(" ")
    ));
    said.lines()
        .map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                [unit, pss, rss] => (
                    (*unit).to_owned(),
                    pss.parse().expect("a Pss in kibibytes"),
                    rss.parse().expect("an Rss in kibibytes"),
                ),
                _ => panic!("no memory read of a unit: {said}"),
            }
        })
        .collect()
}

/// `command` run by a `pw-cli` of its own, one login's, which ends with
/// it: what it said, where it refused nothing.
pub(crate) fn pw_cli(desktop: &Desktop, command: &str) -> String {
    println!("{MEASURED} pw-cli {command}");
    let said = desktop.as_ada(&format!("pw-cli {command} 2>&1"));
    assert!(
        !said.to_lowercase().contains("error"),
        "pw-cli refused {command}: {said}"
    );
    said
}

/// A parameter set on the object `id` by `pw-cli`, one login of its own.
pub(crate) fn set(desktop: &Desktop, id: u64, param: &str, value: &str) {
    pw_cli(desktop, &format!("set-param {id} {param} '{value}'"));
}

/// What the daemon is given beside the image's configuration, as a
/// drop-in of `pipewire.conf.d`, what PipeWire's own configuration for a
/// daemon with no session manager holds (`minimal.conf`): the library of
/// the adapter a hosted device's nodes are wrapped in (`impl-device.c`
/// loads `node.adapter`'s factory by its name, and the image's
/// configuration names no library for `audio.adapt`). The `default`
/// metadata the daemon implements itself is the image's own, laid by the
/// media module for the session's policy. Laid in the system's
/// configuration, on this machine of the test's alone -- the person's
/// daemon, a unit of the system's manager, sees nothing of the person's
/// home but its runtime directory --; the sound services are started again
/// on it.
const DAEMON_CONFIGURATION: &str = "\
context.spa-libs = { audio.adapt = audioconvert/libspa-audioconvert }
";

/// [`DAEMON_CONFIGURATION`] laid, and the sound services started again on
/// it.
fn the_daemon_configured(desktop: &Desktop) {
    // Where the person's daemon, a unit of the system's manager that sees
    // nothing of the person's home but its runtime directory, reads its
    // configuration: the system's, on this machine of the test's alone.
    let [pipewire, policy, pulse] = sound_units(desktop);
    let said = desktop.as_root(&format!(
        "mkdir -p {DAEMON_DROP_INS} && cat > {DAEMON_DROP_INS}/80-atomos-hosted.conf <<'EOF'\n\
         {DAEMON_CONFIGURATION}EOF\n\
         systemctl restart {pipewire} {policy} {pulse} 2>&1 && \
         systemctl show -p ActiveState --value {pipewire} {policy}"
    ));
    println!(
        "{MEASURED} the daemon configured as minimal.conf hosts devices:\n{DAEMON_CONFIGURATION}{said}"
    );
    assert_eq!(
        said.lines().filter(|state| *state == "active").count(),
        2,
        "the sound services did not start again: {said}"
    );
}

/// The card hosted by the daemon, and every step after: what each proves
/// is said at the step.
pub(crate) fn hosted_by_pipewire_s_own_daemon(desktop: &Desktop, at: &Path) {
    the_daemon_configured(desktop);
    the_card_is_the_default(desktop);
    let mut graph = Graph::followed(desktop);
    let before = under_the_policy(desktop, &mut graph);
    without_the_policy(desktop, &mut graph);
    drop(graph);
    enumerated_under_each_confinement(desktop);
    // What the confinement refuses from here on is the daemon's hosting
    // the card under the image's confinement; before, the enumeration's
    // refusals were the step's finding.
    let refusals_from = the_sound_services_journal(desktop).lines().count();
    the_client_hosts_the_card(desktop, at);
    let mut graph = Graph::followed(desktop);
    let (device, session) = hosted(desktop, &mut graph);
    let profile = acp_chose(desktop, &mut graph, device);
    let sink = linked_and_moved(desktop, &mut graph, device, profile);
    the_default_written(desktop, &mut graph, sink);
    let [pipewire, ..] = sound_units(desktop);
    let after = memory(desktop, &[pipewire.as_str()]);
    let together: u64 = before.iter().map(|(_, pss, _)| pss).sum();
    println!(
        "{MEASURED} memory before (the session's policy hosting the card): {before:?}, Pss \
         together {together} KiB; after (the daemon hosting it, a stream linked): {after:?}; \
         WirePlumber held 8.9 MiB Pss at rest in its place (measurement 0389, run 2)"
    );
    println!("{MEASURED} pw-cli said:\n{}", session.said());
    drop(session);
    journal_refuses_nothing(desktop, refusals_from);
}

/// Under the session's policy, as the image runs it: the card's device
/// exported by the policy's process -- its client's -- and the memory of
/// the daemon and of the policy.
fn under_the_policy(desktop: &Desktop, graph: &mut Graph<'_>) -> Vec<(String, u64, u64)> {
    let device = graph.until("the policy's card", |graph| {
        graph
            .of("Device")
            .find(|(_, device)| text(device, "media.class").as_deref() == Some("Audio/Device"))
            .map(|(id, device)| (id, device.clone()))
    });
    // Who made it, as the daemon says: the client of `client.id`, and the
    // factory of `factory.id` -- `client-device` where a client exports it.
    let (client, factory) = graph.made_by(&device.1);
    println!(
        "{MEASURED} under the session's policy: device {} of the client of {client:?}, made \
         by the factory {factory:?}; its properties: {}",
        device.0,
        device.1.pointer("/info/props").cloned().unwrap_or_default()
    );
    assert_eq!(
        (client.as_deref(), factory.as_deref()),
        (
            Some(atomos_programs::MEDIA_POLICY.name),
            Some("client-device")
        ),
        "the card's device is not the policy's export"
    );
    let [pipewire, policy, _] = sound_units(desktop);
    let memory = memory(desktop, &[pipewire.as_str(), policy.as_str()]);
    println!("{MEASURED} memory under the policy (unit, Pss KiB, Rss KiB): {memory:?}");
    memory
}

/// The session's policy stopped, kept from starting again for the boot:
/// the card's device goes with it, its nodes linger in the daemon, as they
/// do through the policy's restart (REQ-MEDIAPOLICY-18), and are taken
/// away here, so that the daemon may host the card by itself.
fn without_the_policy(desktop: &Desktop, graph: &mut Graph<'_>) {
    let [_, unit, _] = sound_units(desktop);
    let said = desktop.as_root(&format!(
        "{}systemctl stop {unit} 2>&1; systemctl show -p ActiveState --value {unit}",
        held_away(&unit)
    ));
    println!("{MEASURED} the session's policy stopped: {said}");
    assert!(said.contains("inactive"), "the policy still runs: {said}");
    let card_nodes = |graph: &Graph<'_>| -> Vec<u64> {
        graph
            .of("Node")
            .filter(|(_, node)| {
                matches!(
                    text(node, "media.class").as_deref(),
                    Some("Audio/Sink" | "Audio/Source")
                )
            })
            .map(|(id, _)| id)
            .collect()
    };
    let lingering = graph.until(
        "the card's device gone with the policy, its nodes lingering",
        |graph| {
            let devices = graph
                .of("Device")
                .any(|(_, device)| text(device, "media.class").as_deref() == Some("Audio/Device"));
            let nodes = card_nodes(graph);
            (!devices && !nodes.is_empty()).then_some(nodes)
        },
    );
    for node in lingering {
        pw_cli(desktop, &format!("destroy {node}"));
    }
    graph.until("the card's nodes taken away", |graph| {
        card_nodes(graph).is_empty().then_some(())
    });
    let defaults: Vec<String> = graph
        .of("Metadata")
        .filter_map(|(_, metadata)| text(metadata, "metadata.name"))
        .collect();
    println!("{MEASURED} metadata left without the policy: {defaults:?}");
}

/// The test's own drop-in of the person's `pipewire@<uid>.service`, over
/// the unit's own confinement: laid by root under `/run`, so that it is
/// gone with the boot, and read by the system's service manager.
fn test_drop_in(pipewire: &str) -> String {
    format!("/run/systemd/system/{pipewire}.d/95-atomos-test-confinement.conf")
}

/// Where PipeWire's daemon reads the system's additions to its
/// configuration, which the person's unit sees.
const DAEMON_DROP_INS: &str = "/etc/pipewire/pipewire.conf.d";

/// What keeps `unit`, a person's sound unit of the system's manager, from
/// starting again for the boot: a drop-in of the test's own under `/run`
/// whose condition never holds -- a mask under /run would lie beneath the
/// instance's own unit file, which the media module writes under /etc, and
/// PipeWire's start would start it again with the next reload; every
/// directory's drop-ins are read -- and the manager told to read its units
/// again: a shell's lines, each ended.
fn held_away(unit: &str) -> String {
    format!(
        "mkdir -p /run/systemd/system/{unit}.d && \
         printf '[Unit]\\nConditionPathExists=/run/atomos-test-{unit}-wanted\\n' \
         > /run/systemd/system/{unit}.d/95-atomos-test-held.conf && \
         systemctl daemon-reload 2>&1 && "
    )
}

/// The person `ada`'s sound units, in [`atomos_config::media::sound_units`]'s
/// order: PipeWire's, the session's policy's and the PulseAudio server's.
fn sound_units(desktop: &Desktop) -> [String; 3] {
    crate::acceptance::media::ada_s_sound_units(desktop)
        .try_into()
        .expect("three sound units")
}

/// What the daemon made of the card's objects of ALSA's enumerator by
/// itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Card {
    /// Nothing.
    Nothing,
    /// The card's device, but none of its nodes.
    Device,
    /// The card's device and its nodes.
    Nodes,
}

/// What the daemon made, by ALSA's enumerator, of a headset plugged in and
/// pulled out while the enumerator is hosted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Headset {
    /// Nothing: no device as it is plugged in.
    Unseen,
    /// Its device as it is plugged in, which stays once it is pulled out.
    Plugged,
    /// Its device as it is plugged in, gone as it is pulled out.
    Followed,
}

/// What the daemon made of ALSA's enumerator by itself: of the card, and of
/// the headset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Enumerated {
    /// Of the card.
    card: Card,
    /// Of the headset, where it made the card's device.
    headset: Headset,
}

/// Each confinement of `pipewire@<uid>.service` ALSA's enumerator is hosted
/// under -- what the drop-in [`test_drop_in`] says -- with what the runs
/// found the daemon make of it. Not the image's own
/// (`RestrictAddressFamilies=AF_UNIX`, `PrivateNetwork=yes`): the
/// enumerator's udev monitor is a netlink socket, which it refuses, and
/// the daemon made nothing of the card under it (`Card::Nothing`, the
/// headset unseen, in the runs up to 2027-01-01); hosted there, every run
/// provoked a refusal that fails the machine, and the image never hosts the
/// enumerator in the daemon, where the session's policy hears the kernel
/// announce the cards.
const CONFINEMENTS: [(&str, &str, Enumerated); 2] = [
    // Netlink allowed, in the unit's own network namespace still.
    (
        "AF_NETLINK allowed, the unit's own network namespace",
        "[Service]\nRestrictAddressFamilies=AF_NETLINK\n",
        Enumerated {
            card: Card::Nodes,
            headset: Headset::Unseen,
        },
    ),
    // And the host's network namespace, which the kernel's and udev's
    // announcements reach, as WirePlumber's unit has it.
    (
        "AF_NETLINK allowed, the host's network namespace",
        "[Service]\nRestrictAddressFamilies=AF_NETLINK\nPrivateNetwork=no\n",
        Enumerated {
            card: Card::Nodes,
            headset: Headset::Followed,
        },
    ),
];

/// ALSA's enumerator hosted by the daemon under each of [`CONFINEMENTS`],
/// the daemon started again under each, with the graph followed anew, and
/// what the daemon made of it held to what the runs found; the image's
/// confinement laid again after them, and the daemon started again on it,
/// for the steps that follow.
fn enumerated_under_each_confinement(desktop: &Desktop) {
    let mut unlike = Vec::new();
    for (what, drop_in, found) in CONFINEMENTS {
        confined(desktop, what, drop_in);
        let mut graph = Graph::followed(desktop);
        let journal = the_sound_services_journal(desktop).lines().count();
        let (made, how) = alsa_s_enumerator_hosted(desktop, &mut graph);
        let said: Vec<String> = the_sound_services_journal(desktop)
            .lines()
            .skip(journal)
            .filter(|line| {
                [
                    "udev",
                    "netlink",
                    "address family",
                    "monitor",
                    "alsa",
                    "acp",
                ]
                .iter()
                .any(|word| line.to_lowercase().contains(word))
            })
            .map(str::to_owned)
            .collect();
        println!(
            "{MEASURED} finding, {what}: the daemon made of the hosted enumerator by itself \
             {made:?} ({how}); the daemon said of it:\n{}",
            said.join("\n")
        );
        if made != found {
            unlike.push(format!(
                "{what}: {made:?}, where the runs found {found:?} ({how})"
            ));
        }
    }
    confined(desktop, "the image's confinement again", "");
    assert!(
        unlike.is_empty(),
        "the daemon's enumeration is not as the runs found it:\n{}",
        unlike.join("\n")
    );
}

/// `pipewire@<uid>.service` confined by its unit and `drop_in` --
/// none where it is empty -- and started again on it, with the PulseAudio
/// server, the session's policy still held away: said, as systemd holds the
/// unit.
fn confined(desktop: &Desktop, what: &str, drop_in: &str) {
    let [pipewire, policy, pulse] = sound_units(desktop);
    let drop_in_path = test_drop_in(&pipewire);
    let laid = if drop_in.is_empty() {
        desktop.as_root(&format!("rm -f {drop_in_path} && echo none laid"))
    } else {
        desktop.as_root(&format!(
            "mkdir -p $(dirname {drop_in_path}) && printf '{drop_in}' > {drop_in_path} && cat {drop_in_path}"
        ))
    };
    let said = desktop.as_root(&format!(
        "systemctl daemon-reload 2>&1 && \
         systemctl restart {pipewire} {pulse} 2>&1 && \
         systemctl show -p ActiveState -p RestrictAddressFamilies -p PrivateNetwork \
         {pipewire}"
    ));
    let policy = desktop.as_root(&format!("systemctl show -p ActiveState --value {policy}"));
    println!("{MEASURED} {what}: the drop-in laid:\n{laid}\n{pipewire}:\n{said}");
    assert!(
        said.contains("ActiveState=active") && policy.trim() == "inactive",
        "{what}: PipeWire did not start again alone: {said}"
    );
}

/// Whether `device` is ALSA's: the enumerator, or a card's device it or a
/// client made.
fn alsa(device: &Value) -> bool {
    text(device, "device.api").is_some_and(|api| api.starts_with("alsa"))
        || text(device, "factory.name").is_some_and(|name| name.starts_with("api.alsa"))
}

/// The ALSA card's device of the card `card` (`0`, `1`) in the graph: not
/// the enumerator.
fn card_s_device(graph: &Graph<'_>, card: u64) -> Option<u64> {
    graph
        .of("Device")
        .find(|(_, device)| {
            text(device, "factory.name").as_deref() != Some("api.alsa.enum.udev")
                && (number(device, "api.alsa.card") == Some(card)
                    || text(device, "api.alsa.path").as_deref() == Some(&format!("hw:{card}")))
        })
        .map(|(id, _)| id)
}

/// ALSA's enumerator (`api.alsa.enum.udev`) hosted by the daemon at
/// `pw-cli`'s word, as WirePlumber's `alsa.lua` hosts it in its own
/// process -- its cards' devices of ACP (`alsa.use-acp`, as WirePlumber
/// asks) --, and no card's device made by hand: the control, no ALSA device
/// in the graph. What the daemon makes of the enumerator's objects by
/// itself: the card's device and its nodes, and, where it made the card's,
/// the headset's as it is plugged in over QMP and its going as it is
/// pulled out; with what each was. The enumerator destroyed through the
/// registry, and whatever it made gone with it. Where the daemon makes
/// none, the wait for it ends at an answer's bound: that negative is a
/// window's, not an event's.
fn alsa_s_enumerator_hosted(desktop: &Desktop, graph: &mut Graph<'_>) -> (Enumerated, String) {
    assert!(
        !graph.of("Device").any(|(_, device)| alsa(device)),
        "an ALSA device before the enumerator is hosted:\n{graph}"
    );
    let enumerator = PwCli::started(
        desktop,
        "create-device spa-device-factory '{ factory.name = api.alsa.enum.udev \
         alsa.use-acp = true }'",
    );
    graph.hear("pw-cli, ALSA's enumerator", &enumerator);
    let hosted = graph.until("ALSA's enumerator, made at pw-cli's word", |graph| {
        graph.of("Device").find_map(|(id, device)| {
            (text(device, "factory.name").as_deref() == Some("api.alsa.enum.udev")
                && graph.made_by(device).0.as_deref() == Some("pw-cli"))
            .then_some(id)
        })
    });
    println!("{MEASURED} ALSA's enumerator hosted by the daemon: device {hosted}");
    let mut how = Vec::new();
    // The card's device, where the daemon makes it of the enumerator's
    // object: it does so as it takes the enumerator's objects in, before
    // anything later is listed, so an answer's bound is ample.
    let card = graph.within(|graph| card_s_device(graph, 0));
    let nodes = card.as_ref().ok().map(|card| {
        graph.within(|graph| {
            let nodes: Vec<u64> = graph
                .of("Node")
                .filter(|(_, node)| number(node, "device.id") == Some(*card))
                .map(|(id, _)| id)
                .collect();
            (!nodes.is_empty()).then_some(nodes)
        })
    });
    how.push(format!("the card's device: {card:?}; its nodes: {nodes:?}"));
    if let Ok(card) = card {
        let object = graph.get(card).cloned().unwrap_or_default();
        println!(
            "{MEASURED} the enumerated card's device {card}, made by {:?}: {}",
            graph.made_by(&object),
            object.pointer("/info/props").cloned().unwrap_or_default()
        );
        for node in nodes.iter().flatten().flatten() {
            println!(
                "{MEASURED} the enumerated card's node {node}: {}",
                graph
                    .get(*node)
                    .and_then(|node| node.pointer("/info/props"))
                    .cloned()
                    .unwrap_or_default()
            );
        }
    }
    let mut made = Enumerated {
        card: match (&card, &nodes) {
            (Err(_), _) => Card::Nothing,
            (Ok(_), Some(Ok(_))) => Card::Nodes,
            (Ok(_), _) => Card::Device,
        },
        headset: Headset::Unseen,
    };
    if card.is_ok() {
        let mut qmp = the_headset_plugged_in(desktop);
        let plugged = graph.within(|graph| card_s_device(graph, 1));
        how.push(format!(
            "the headset's device as it is plugged in: {plugged:?}"
        ));
        the_headset_pulled_out(desktop, &mut qmp);
        if let Ok(headset) = plugged {
            let pulled = graph.within(|graph| graph.get(headset).is_none().then_some(()));
            how.push(format!(
                "the headset's device as it is pulled out: {pulled:?}"
            ));
            made.headset = if pulled.is_ok() {
                Headset::Followed
            } else {
                Headset::Plugged
            };
        }
    }
    // `pw-cli` outlives its login (run 10: the enumerator's client was
    // still there at the end), so the enumerator is destroyed through the
    // registry; what it made goes with it, or is destroyed after it.
    pw_cli(desktop, &format!("destroy {hosted}"));
    if graph
        .within(|graph| (!graph.of("Device").any(|(_, device)| alsa(device))).then_some(()))
        .is_err()
    {
        let left: Vec<u64> = graph
            .of("Device")
            .filter(|(_, device)| alsa(device))
            .map(|(id, _)| id)
            .collect();
        how.push(format!("left once the enumerator went: {left:?}"));
        for device in left {
            pw_cli(desktop, &format!("destroy {device}"));
        }
        graph.until("what the enumerator made destroyed", |graph| {
            (!graph.of("Device").any(|(_, device)| alsa(device))).then_some(())
        });
    }
    drop(enumerator);
    (made, how.join("; "))
}

/// The test of `atomos-pipewire`'s own that a session policy's client hosts
/// a session's card through: run in the guest, as `ada`.
const THE_CLIENT_S_TEST: &str =
    "a_session_s_card_hosted_by_the_client_takes_its_profile_route_ports_and_default";

/// `atomos-pipewire`'s own client -- the one a policy of atomos's own
/// speaks through -- hosting the machine's card in `ada`'s daemon, no
/// session manager running and no card hosted: its test program
/// ([`THE_CLIENT_S_TEST`]) built for the host beneath `at`, handed to the
/// guest, and run there by `ada` against her session's daemon, the card's
/// ALSA path handed in `ATOMOS_PIPEWIRE_CARD`; its one test passed, and
/// every line it said kept.
fn the_client_hosts_the_card(desktop: &Desktop, at: &Path) {
    let program = a_crate_s_tests(at, "atomos-pipewire", "policy");
    desktop.write_as_ada("atomos-pipewire-policy", &program);
    let said = desktop.as_ada(&format!(
        "chmod 0700 atomos-pipewire-policy && ATOMOS_PIPEWIRE_CARD=hw:0 \
         ./atomos-pipewire-policy --exact {THE_CLIENT_S_TEST} --nocapture 2>&1; \
         echo \"exited $?\"; rm -f atomos-pipewire-policy"
    ));
    for line in said.lines() {
        println!("{MEASURED} the client in the guest: {line}");
    }
    assert!(
        said.contains("test result: ok. 1 passed") && said.contains("exited 0"),
        "atomos-pipewire's client did not host the session's card: {said}"
    );
}

/// The card hosted by the daemon at `pw-cli`'s word: its device made by
/// `spa-device-factory`, its nodes by the daemon, in the adapter. First
/// with nothing said of their ports -- the control: what ports the nodes
/// get -- then, destroyed and made again, with the adapter's own port
/// configuration: DSP ports, one a channel, as WirePlumber sets them.
fn hosted(desktop: &Desktop, graph: &mut Graph<'_>) -> (u64, PwCli) {
    let control = PwCli::started(desktop, &the_card(""));
    graph.hear("pw-cli, the control's card", &control);
    let (device, sink, source) = the_hosted_card(graph, false);
    let ports = (graph.all_ports(sink), graph.all_ports(source));
    println!(
        "{MEASURED} control, no port configuration: the sink {sink} has {} ports, the source \
         {source} {}",
        ports.0, ports.1
    );
    assert_eq!(ports, (0, 0), "a hosted node has ports no one configured");
    pw_cli(desktop, &format!("destroy {device}"));
    graph.until("the control's device and nodes gone", |graph| {
        (graph.get(device).is_none() && graph.get(sink).is_none() && graph.get(source).is_none())
            .then_some(())
    });
    drop(control);
    let session = PwCli::started(desktop, &the_card(DSP_PORTS));
    graph.hear("pw-cli, the card", &session);
    let (device, sink, source) = the_hosted_card(graph, true);
    for node in [sink, source] {
        ports_configured(desktop, graph, node);
    }
    for node in [sink, source] {
        let object = graph.get(node).cloned().unwrap_or_default();
        println!(
            "{MEASURED} hosted node {node}: {}",
            [
                "media.class",
                "node.name",
                "node.description",
                "node.nick",
                "object.path",
                "priority.session",
                "priority.driver",
                "factory.name",
                "api.alsa.path",
                "device.profile.name",
                "client.id",
            ]
            .iter()
            .map(|key| format!("{key}={:?}", text(&object, key)))
            .collect::<Vec<_>>()
            .join(" ")
        );
        println!(
            "{MEASURED} hosted node {node}, every property: {}",
            object.pointer("/info/props").cloned().unwrap_or_default()
        );
    }
    (device, session)
}

/// The card's device, made at `pw-cli`'s word, and its sink and source,
/// made by the daemon: each waited for -- with their DSP ports where
/// `ported`.
fn the_hosted_card(graph: &mut Graph<'_>, ported: bool) -> (u64, u64, u64) {
    let (device, cli) = graph.until("the card's device, made at pw-cli's word", |graph| {
        graph.of("Device").find_map(|(id, device)| {
            let client = number(device, "client.id")?;
            let by_pw_cli = graph
                .get(client)
                .and_then(|client| text(client, "application.name"))
                .as_deref()
                == Some("pw-cli");
            (text(device, "media.class").as_deref() == Some("Audio/Device") && by_pw_cli)
                .then_some((id, client))
        })
    });
    let object = graph.get(device).cloned().unwrap_or_default();
    let (_, factory) = graph.made_by(&object);
    println!(
        "{MEASURED} hosted device {device} of pw-cli's client {cli}: device.api={:?} \
         factory.name={:?} made by the factory {factory:?} device.name={:?} \
         device.description={:?}",
        text(&object, "device.api"),
        text(&object, "factory.name"),
        text(&object, "device.name"),
        text(&object, "device.description")
    );
    assert_eq!(
        factory.as_deref(),
        Some("spa-device-factory"),
        "the card's device is not the daemon's"
    );
    let (sink, source) = graph.until(
        &format!(
            "the hosted card's sink and source{}",
            if ported { " with their DSP ports" } else { "" }
        ),
        |graph| {
            let sink = *graph.nodes_of("Audio/Sink", device).first()?;
            let source = *graph.nodes_of("Audio/Source", device).first()?;
            if ported
                && (graph.ports(sink, "input").is_empty()
                    || graph.ports(source, "output").is_empty())
            {
                return None;
            }
            Some((sink, source))
        },
    );
    (device, sink, source)
}

/// ACP's own choice, made in the daemon: a profile that is not "off" and
/// an output route on it. Then a profile set -- "off", and the card's nodes
/// go; the chosen again, and they come back -- and a route set, its mute
/// and volumes read back. The profile chosen, its index.
fn acp_chose(desktop: &Desktop, graph: &mut Graph<'_>, device: u64) -> u64 {
    let (profile, route) = graph.until("ACP's chosen profile and route", |graph| {
        let profile = graph.params(device, "Profile").first().cloned()?;
        let route = graph
            .params(device, "Route")
            .into_iter()
            .find(|route| route.get("direction").and_then(Value::as_str) == Some("Output"))?;
        Some((profile, route))
    });
    println!("{MEASURED} ACP chose the profile {profile} and the output route {route}");
    println!(
        "{MEASURED} the card's profiles: {}",
        Value::Array(graph.params(device, "EnumProfile"))
    );
    println!(
        "{MEASURED} the card's routes: {}",
        Value::Array(graph.params(device, "EnumRoute"))
    );
    assert!(
        profile
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|name| name != "off"),
        "ACP chose no profile: {profile}"
    );
    let chosen = profile
        .get("index")
        .and_then(Value::as_u64)
        .expect("the profile's index");
    let off = off_index(graph, device);

    profiled(desktop, graph, device, off, false);
    profiled(desktop, graph, device, chosen, true);

    let route = graph.until("the output route again", |graph| {
        graph
            .params(device, "Route")
            .into_iter()
            .find(|route| route.get("direction").and_then(Value::as_str) == Some("Output"))
    });
    let index = route
        .get("index")
        .and_then(Value::as_u64)
        .expect("the route's index");
    let on = route
        .get("device")
        .and_then(Value::as_u64)
        .expect("the route's device");
    let channels = route
        .pointer("/props/channelVolumes")
        .and_then(Value::as_array)
        .map_or(2, Vec::len);
    for (mute, volume) in [(true, 0.25), (false, 1.0)] {
        let volumes = vec![volume.to_string(); channels].join(", ");
        set(
            desktop,
            device,
            "Route",
            &format!(
                "{{ \"index\": {index}, \"device\": {on}, \"props\": {{ \"mute\": {mute}, \
                 \"channelVolumes\": [ {volumes} ] }}, \"save\": false }}"
            ),
        );
        let read = graph.until(&format!("the route muted {mute} at {volume}"), |graph| {
            graph.params(device, "Route").into_iter().find(|route| {
                route.get("index").and_then(Value::as_u64) == Some(index)
                    && route.pointer("/props/mute").and_then(Value::as_bool) == Some(mute)
                    && route
                        .pointer("/props/channelVolumes")
                        .and_then(Value::as_array)
                        .is_some_and(|volumes| {
                            volumes.iter().all(|read| {
                                read.as_f64()
                                    .is_some_and(|read| (read - volume).abs() < 0.05)
                            })
                        })
            })
        });
        println!("{MEASURED} the route read back: {read}");
    }
    chosen
}

/// The profile `index` set on the card: its sink and source there where
/// `sounds`, with their ports, and gone where not.
fn profiled(desktop: &Desktop, graph: &mut Graph<'_>, device: u64, index: u64, sounds: bool) {
    set(
        desktop,
        device,
        "Profile",
        &format!("{{ \"index\": {index}, \"save\": false }}"),
    );
    graph.until(
        &format!("the card's nodes under the profile {index}"),
        |graph| {
            let sinks = graph.nodes_of("Audio/Sink", device);
            let sources = graph.nodes_of("Audio/Source", device);
            let profile = graph
                .params(device, "Profile")
                .first()?
                .get("index")?
                .as_u64()?;
            let ported = sinks
                .iter()
                .all(|sink| !graph.ports(*sink, "input").is_empty());
            let held = if sounds {
                !sinks.is_empty() && !sources.is_empty() && ported
            } else {
                sinks.is_empty() && sources.is_empty()
            };
            (held && profile == index).then_some(())
        },
    );
    println!(
        "{MEASURED} profile {index} set: sinks {:?}, sources {:?}",
        graph.nodes_of("Audio/Sink", device),
        graph.nodes_of("Audio/Source", device)
    );
    let nodes = [
        graph.nodes_of("Audio/Sink", device),
        graph.nodes_of("Audio/Source", device),
    ]
    .concat();
    for node in nodes {
        ports_configured(desktop, graph, node);
    }
}

/// The hosted node `node`'s ports configured as WirePlumber's
/// `si-audio-adapter` configures a device's node: DSP ports of planar
/// floats, one a channel of the node's own (`audio.channels`,
/// `audio.position`), a sink's monitor beside them (`Node::SetParam` of
/// `PortConfig`); waited for until a port of each channel is there.
fn ports_configured(desktop: &Desktop, graph: &mut Graph<'_>, node: u64) {
    let object = graph.get(node).cloned().unwrap_or_default();
    let sink = text(&object, "media.class").as_deref() == Some("Audio/Sink");
    // `FL,FR` as ACP says it, `[ FL FR ]` as a configuration does.
    let positions: Vec<String> = text(&object, "audio.position")
        .unwrap_or_else(|| "FL,FR".to_owned())
        .split(|character: char| {
            character == ',' || character == '[' || character == ']' || character.is_whitespace()
        })
        .filter(|position| !position.is_empty())
        .map(str::to_owned)
        .collect();
    println!(
        "{MEASURED} ports of {node} before its PortConfig: {:?}",
        graph
            .of("Port")
            .filter(|(_, port)| number(port, "node.id") == Some(node))
            .map(|(_, port)| text(port, "port.name"))
            .collect::<Vec<_>>()
    );
    set(
        desktop,
        node,
        "PortConfig",
        &format!(
            "{{ \"direction\": \"{}\", \"mode\": \"dsp\", \"monitor\": {sink}, \
             \"control\": false, \"format\": {{ \"mediaType\": \"audio\", \
             \"mediaSubtype\": \"raw\", \"format\": \"F32P\", \"rate\": 48000, \
             \"channels\": {}, \"position\": [ {} ] }} }}",
            if sink { "Input" } else { "Output" },
            positions.len(),
            positions
                .iter()
                .map(|position| format!("\"{position}\""))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );
    let direction = if sink { "input" } else { "output" };
    let channels = graph.until(&format!("a port of each channel of {node}"), |graph| {
        let channels: Vec<String> = graph
            .ports(node, direction)
            .into_iter()
            .filter_map(|port| graph.get(port).and_then(|port| text(port, "audio.channel")))
            .collect();
        positions
            .iter()
            .all(|position| channels.contains(position))
            .then_some(channels)
    });
    println!("{MEASURED} ports of {node} once configured: {channels:?}");
}

/// A stream, which no session manager links, linked as a policy links it:
/// its ports configured, linked to the card's sink through `link-factory`
/// -- the link active and the card's playback stream running in the
/// kernel --; the card's sink gone, its links with it, and the stream
/// moved to another sink; the card back, and the stream moved back to it.
fn linked_and_moved(desktop: &Desktop, graph: &mut Graph<'_>, device: u64, chosen: u64) -> u64 {
    let wave = tone(10);
    desktop.write_as_ada(TONE_FILE, wave.get(44..).expect("a WAVE header"));
    let player = PwCli::of(desktop.started("ada", PLAYER));
    graph.hear("pw-play", &player);
    let stream = graph.until("pw-play's stream", |graph| {
        graph.node_with("Stream/Output/Audio", "application.name", "pw-play")
    });
    println!(
        "{MEASURED} control, the stream {stream} with no session manager: ports {}, links {:?}, \
         state {:?}",
        graph.all_ports(stream),
        graph.links(stream, None),
        graph.state(stream)
    );
    assert!(
        graph.links(stream, None).is_empty(),
        "a link the test did not make: {:?}",
        graph.links(stream, None)
    );
    assert_eq!(
        graph.all_ports(stream),
        0,
        "the stream has ports no one configured"
    );
    set(desktop, stream, "PortConfig", STREAM_PORTS);
    graph.until("the stream's ports", |graph| {
        (!graph.ports(stream, "output").is_empty()).then_some(())
    });
    // The control: the card plays nothing before the stream is linked.
    let idle = desktop.as_ada(&format!("cat {PLAYBACK}"));
    println!("{MEASURED} the card's playback stream before the link:\n{idle}");
    assert!(
        !idle.contains("state: RUNNING"),
        "the card plays before the stream is linked: {idle}"
    );

    let card = moved_to(desktop, graph, stream, |graph| {
        graph.nodes_of("Audio/Sink", device).first().copied()
    });
    the_card_plays(desktop, PLAYBACK, "while linked");
    let back = moved_away_and_back(desktop, graph, (stream, card), device, chosen);
    a_headset_plugged_while_it_plays(desktop, graph, stream, back);
    println!("{MEASURED} pw-play said: {}", player.said());
    drop(player);
    let ended = graph.within(|graph| graph.get(stream).is_none().then_some(()));
    println!(
        "{MEASURED} the stream once its login is ended: {}",
        ended.map_or_else(|why| format!("still there ({why})"), |()| "gone".to_owned())
    );
    back
}

/// The kernel's playback stream `playback` of a card running, read `when`.
fn the_card_plays(desktop: &Desktop, playback: &str, when: &str) {
    let status = desktop.as_ada(&format!("cat {playback}"));
    println!("{MEASURED} the card's playback stream {when}:\n{status}");
    assert!(
        status.contains("state: RUNNING"),
        "the card does not play {when}: {status}"
    );
}

/// The QEMU device of the USB headset plugged in while the stream plays.
const HEADSET: &str = "atomos-test-headset";

/// The headset's playback stream, as the kernel says it: the machine's
/// second card's.
pub(crate) const HEADSET_PLAYBACK: &str = "/proc/asound/card1/pcm0p/sub0/status";

/// A desktop session for `ada` on the test machine's own hardware -- its
/// screen and its sound card, named in its configuration as every machine
/// with one names it (`hardware: [audio]`) -- with a USB controller a
/// headset is plugged into while the machine runs: QEMU's xHCI controller,
/// which a machine has where it has a USB stick, so a blank stick of a
/// mebibyte is on its first port.
pub(crate) fn a_desktop_with_a_usb_port(at: &Path) -> Desktop {
    let stick = at.join("stick.raw");
    std::fs::File::create(&stick)
        .and_then(|file| file.set_len(1 << 20))
        .expect("a blank stick");
    a_desktop_with(
        at,
        "",
        "hardware: [audio]\n",
        |network| machine::Machine {
            disks: vec![beside(&stick, machine::Bus::Usb, 0)],
            ..its_hardware(at, network)
        },
        &[],
        Target::Vm,
    )
    .0
}

/// A USB headset -- QEMU's `usb-audio` -- plugged in over QMP while the
/// stream plays on the card's sink `card`, as a policy meets it: the
/// kernel announces a second card (the control: one before); the policy
/// hosts it in the daemon as it hosts the first, configures its sink's
/// ports, and moves the stream to it, the headset's kernel stream running.
/// The headset pulled out again: the kernel's card gone, the policy
/// destroys the device it hosted, and the stream is linked to the card
/// again, which plays.
fn a_headset_plugged_while_it_plays(
    desktop: &Desktop,
    graph: &mut Graph<'_>,
    stream: u64,
    card: u64,
) {
    let mut qmp = the_headset_plugged_in(desktop);

    let policy = PwCli::started(desktop, &the_card_at("hw:1", DSP_PORTS));
    graph.hear("pw-cli, the headset", &policy);
    let (headset, sink) = graph.until("the headset's device and sink", |graph| {
        let (device, _) = graph.of("Device").find(|(_, device)| {
            text(device, "api.alsa.path").as_deref() == Some("hw:1")
                && text(device, "media.class").as_deref() == Some("Audio/Device")
        })?;
        let sink = *graph.nodes_of("Audio/Sink", device).first()?;
        Some((device, sink))
    });
    println!(
        "{MEASURED} the headset hosted: device {headset}, {}; its sink {sink}",
        graph
            .get(headset)
            .and_then(|device| device.pointer("/info/props"))
            .cloned()
            .unwrap_or_default()
    );
    ports_configured(desktop, graph, sink);
    unlinked(desktop, graph, stream);
    moved_to(desktop, graph, stream, |_| Some(sink));
    assert!(
        graph.links(stream, Some(card)).is_empty(),
        "the stream is still linked to the card: {:?}",
        graph.links(stream, None)
    );
    the_card_plays(
        desktop,
        HEADSET_PLAYBACK,
        "on the headset, the stream moved to it",
    );

    the_headset_pulled_out(desktop, &mut qmp);
    // What the daemon made of the card gone under its device, before the
    // policy destroys it.
    let left = graph.get(headset).map(|device| {
        (
            device.pointer("/info/props").cloned().unwrap_or_default(),
            graph.state(sink),
            graph.links(stream, None),
        )
    });
    println!(
        "{MEASURED} the headset's device once its card is gone, before the policy acts: {left:?}"
    );
    if graph.get(headset).is_some() {
        pw_cli(desktop, &format!("destroy {headset}"));
    }
    graph.until("the headset's device, sink and links gone", |graph| {
        (graph.get(headset).is_none()
            && graph.get(sink).is_none()
            && graph.links(stream, None).is_empty())
        .then_some(())
    });
    drop(policy);
    moved_to(desktop, graph, stream, |graph| {
        graph.get(card).map(|_| card)
    });
    the_card_plays(
        desktop,
        PLAYBACK,
        "once the headset is gone and the stream is back",
    );
}

/// The headset plugged in over QMP, the kernel announcing a second card --
/// the control: none before it --; QMP's connection, for the headset to
/// be pulled out by. Always into the controller's second port, the stick
/// on its first: QEMU gives a freed xHCI port to no later device of its
/// own accord, so a headset plugged in again lands in the same socket.
pub(crate) fn the_headset_plugged_in(desktop: &Desktop) -> Qmp {
    let bound = Timeout::Answer.duration().as_secs();
    let cards = desktop.as_root("cat /proc/asound/cards; ls /dev/snd");
    println!("{MEASURED} the kernel's cards before the headset:\n{cards}");
    assert!(
        !cards.contains("controlC1"),
        "a second card before the headset is plugged in: {cards}"
    );
    let mut qmp = desktop.machine.monitor().expect("QMP");
    qmp.execute(&format!(
        r#"{{"execute": "device_add", "arguments": {{"driver": "usb-audio", "id": "{HEADSET}", "bus": "usb.0", "port": "2", "audiodev": "sound"}}}}"#
    ))
    .unwrap_or_else(|why| panic!("the headset was not plugged in: {}", atomos_error::said(&why)));
    let announced = desktop.as_root(&format!(
        "udevadm wait --timeout={bound} /dev/snd/controlC1 2>&1 && cat /proc/asound/cards"
    ));
    println!("{MEASURED} the headset plugged in, the kernel's cards:\n{announced}");
    assert!(
        announced
            .lines()
            .any(|line| line.trim_start().starts_with("1 [")),
        "the kernel announced no second card: {announced}\n{}",
        desktop.as_root("journalctl -b -q --no-pager -k -n 40")
    );

    qmp
}

/// The headset pulled out over QMP: QEMU says it gone, and the kernel's
/// second card is gone.
pub(crate) fn the_headset_pulled_out(desktop: &Desktop, qmp: &mut Qmp) {
    let bound = Timeout::Answer.duration().as_secs();
    qmp.execute(&format!(
        r#"{{"execute": "device_del", "arguments": {{"id": "{HEADSET}"}}}}"#
    ))
    .unwrap_or_else(|why| {
        panic!(
            "the headset was not pulled out: {}",
            atomos_error::said(&why)
        )
    });
    let deleted = qmp
        .awaited("DEVICE_DELETED", Timeout::Answer.duration())
        .unwrap_or_else(|why| {
            panic!(
                "QEMU did not say the headset gone: {}",
                atomos_error::said(&why)
            )
        });
    let removed = desktop.as_root(&format!(
        "udevadm wait --removed --timeout={bound} /dev/snd/controlC1 2>&1 && cat /proc/asound/cards"
    ));
    println!("{MEASURED} the headset pulled out ({deleted}), the kernel's cards:\n{removed}");
    assert!(
        !removed
            .lines()
            .any(|line| line.trim_start().starts_with("1 [")),
        "the kernel still has a second card: {removed}"
    );
}

/// Every link of the stream `stream` destroyed, through the registry, and
/// waited for gone.
fn unlinked(desktop: &Desktop, graph: &mut Graph<'_>, stream: u64) {
    for (link, _) in graph.links(stream, None) {
        pw_cli(desktop, &format!("destroy {link}"));
    }
    graph.until("the stream's links gone", |graph| {
        graph.links(stream, None).is_empty().then_some(())
    });
}

/// The stream linked to the card's sink `card` moved as a policy moves it:
/// the card's profile set to "off", its sink and the stream's links gone;
/// the stream linked to a sink the daemon makes; the card's profile
/// `chosen` again, the stream's links to that sink destroyed and the
/// stream linked to the card's new sink alone, which plays.
fn moved_away_and_back(
    desktop: &Desktop,
    graph: &mut Graph<'_>,
    (stream, card): (u64, u64),
    device: u64,
    chosen: u64,
) -> u64 {
    set(
        desktop,
        device,
        "Profile",
        &format!(
            "{{ \"index\": {}, \"save\": false }}",
            off_index(graph, device)
        ),
    );
    graph.until(
        "the card's sink and the stream's links to it gone",
        |graph| (graph.get(card).is_none() && graph.links(stream, None).is_empty()).then_some(()),
    );
    println!(
        "{MEASURED} the card's sink {card} gone: the stream's links {:?}, its state {:?}",
        graph.links(stream, None),
        graph.state(stream)
    );

    pw_cli(desktop, FALLBACK);
    let fallback = graph.until("the fallback sink", |graph| {
        graph.node_with("Audio/Sink", "node.name", "atomos-test-fallback")
    });
    ports_configured(desktop, graph, fallback);
    moved_to(desktop, graph, stream, |_| Some(fallback));

    profiled(desktop, graph, device, chosen, true);
    let links: Vec<u64> = graph
        .links(stream, Some(fallback))
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    let unlinked = desktop.as_ada(&format!(
        "for link in {}; do pw-cli destroy $link 2>&1; done",
        links
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    ));
    println!("{MEASURED} the stream's links to the fallback destroyed: {unlinked}");
    let back = moved_to(desktop, graph, stream, |graph| {
        let sink = *graph.nodes_of("Audio/Sink", device).first()?;
        (!graph.ports(sink, "input").is_empty() && graph.links(stream, Some(fallback)).is_empty())
            .then_some(sink)
    });
    assert!(
        graph.links(stream, None).iter().all(|(link, _)| graph
            .links(stream, Some(back))
            .iter()
            .any(|(to, _)| to == link)),
        "the stream is linked elsewhere than the card: {:?}",
        graph.links(stream, None)
    );
    the_card_plays(desktop, PLAYBACK, "once the stream is back");
    back
}

/// The index of the card's "off" profile, which ACP gives every card.
fn off_index(graph: &Graph<'_>, device: u64) -> u64 {
    graph
        .params(device, "EnumProfile")
        .iter()
        .find(|profile| profile.get("name").and_then(Value::as_str) == Some("off"))
        .and_then(|profile| profile.get("index").and_then(Value::as_u64))
        .expect("an \"off\" profile")
}

/// Each of the stream's ports linked, through `link-factory` (`pw-cli
/// create-link`, the link kept once `pw-cli` ends), to the input of its
/// channel of the sink `sink` finds -- or of its place, where the sink's
/// channels are not positioned --, once it has them: the links active,
/// and the sink running. The sink.
fn moved_to(
    desktop: &Desktop,
    graph: &mut Graph<'_>,
    stream: u64,
    sink: impl Fn(&Graph<'_>) -> Option<u64>,
) -> u64 {
    let (sink, inputs) = graph.until("the sink to link to, with its inputs", |graph| {
        let sink = sink(graph)?;
        let inputs = graph.ports(sink, "input");
        (!inputs.is_empty()).then_some((sink, inputs))
    });
    let outputs = graph.ports(stream, "output");
    // In the order of their `port.id`: where the sink's channels are not
    // positioned (`AUX0`, `AUX1`, as QEMU's USB headset says them), each
    // output goes to the input of its place, as WirePlumber links them.
    let ordered = |ports: &[u64]| {
        let mut ports = ports.to_vec();
        ports.sort_by_key(|port| graph.get(*port).and_then(|port| number(port, "port.id")));
        ports
    };
    let in_order = ordered(&inputs);
    for (place, output) in ordered(&outputs).iter().enumerate() {
        let channel = graph
            .get(*output)
            .and_then(|port| text(port, "audio.channel"));
        let input = inputs
            .iter()
            .find(|input| {
                graph
                    .get(**input)
                    .and_then(|port| text(port, "audio.channel"))
                    == channel
            })
            .or_else(|| in_order.get(place))
            .unwrap_or_else(|| panic!("no input of {channel:?} on {sink}:\n{graph}"));
        pw_cli(
            desktop,
            &format!("create-link {stream} {output} {sink} {input} '{{ object.linger = true }}'"),
        );
    }
    let links = graph.until(&format!("the stream's links to {sink} active"), |graph| {
        let links = graph.links(stream, Some(sink));
        (links.len() == outputs.len()
            && links.iter().all(|(_, state)| state == "active")
            && graph.state(sink).as_deref() == Some("running"))
        .then_some(links)
    });
    println!(
        "{MEASURED} the stream's links to {sink}: {links:?}, the sink {:?}, the stream {:?}",
        graph.state(sink),
        graph.state(stream)
    );
    sink
}

/// The `default` metadata the daemon holds itself -- made by its own
/// configuration (`context.objects`, the image's drop-in), the
/// `resource == NULL` path of `module-metadata.c`, so implemented in the
/// daemon and not by a client that may go -- left once the policy is
/// gone, the card's sink `sink` written to it as the default by a client
/// (`pw-metadata`, `Metadata::SetProperty`) and read back both by that
/// tool and by the graph.
fn the_default_written(desktop: &Desktop, graph: &mut Graph<'_>, sink: u64) {
    let name = graph
        .get(sink)
        .and_then(|sink| text(sink, "node.name"))
        .unwrap_or_else(|| sink.to_string());
    // Each answer within an answer's bound, as every wait here.
    let bound = Timeout::Answer.duration().as_secs();
    let listed = desktop.as_ada(&format!("timeout {bound} pw-metadata --list 2>&1"));
    println!("{MEASURED} metadata without the policy, pw-metadata --list:\n{listed}");
    let value = format!("{{ \"name\": \"{name}\" }}");
    let written = desktop.as_ada(&format!(
        "timeout {bound} pw-metadata --name default 0 default.audio.sink '{value}' \
         Spa:String:JSON 2>&1 && timeout {bound} pw-metadata --name default 2>&1"
    ));
    println!("{MEASURED} default.audio.sink written as {value}; pw-metadata read:\n{written}");
    let read = graph.until(
        "the default sink in the daemon's default metadata",
        |graph| {
            graph.of("Metadata").find_map(|(_, metadata)| {
                (text(metadata, "metadata.name").as_deref() == Some("default"))
                    .then(|| metadata.get("metadata").cloned())
                    .flatten()
                    .filter(|entries| {
                        entries.as_array().is_some_and(|entries| {
                            entries.iter().any(|entry| {
                                entry.get("key").and_then(Value::as_str)
                                    == Some("default.audio.sink")
                                    && entry.pointer("/value/name").and_then(Value::as_str)
                                        == Some(name.as_str())
                            })
                        })
                    })
            })
        },
    );
    println!("{MEASURED} the daemon's default metadata, as the graph reads it: {read}");
}

/// The sound services' journal through all of this: nothing refused by
/// their confinement from its line `from` on -- the card hosted, played,
/// a headset plugged in -- though the daemon now opens the card's control
/// device itself: no file, permission, operation or address family.
fn journal_refuses_nothing(desktop: &Desktop, from: usize) {
    let journal = the_sound_services_journal(desktop);
    println!("{MEASURED} the sound services' journal:\n{journal}");
    let refused: Vec<&str> = journal
        .lines()
        .skip(from)
        .filter(|line| {
            [
                "Read-only file system",
                "Permission denied",
                "Operation not permitted",
                "Address family not supported",
            ]
            .iter()
            .any(|refused| line.contains(refused))
        })
        .collect();
    assert!(
        refused.is_empty(),
        "the confinement refused the daemon something:\n{}",
        refused.join("\n")
    );
}

/// `ada`'s PipeWire started alone -- no session manager on the machine:
/// no WirePlumber, and ada's sound session policy kept from starting
/// ([`her_policy_kept_away`]) -- and the first controller's service UUIDs
/// read: the control -- none of PipeWire's Bluetooth endpoints. Run by
/// root: her sound stack's units are the system's manager's. The daemon is
/// made the host of Bluetooth's enumerator, which the image's own
/// configuration never makes it: it is granted, by a drop-in of the test's
/// own, what the host opens -- Bluetooth's sockets, in the machine's
/// network namespace, the one the kernel opens them in (`bt_sock_create`)
/// --, and started again on it.
const PIPEWIRE_ALONE: &str = "\
uid=$(id -u ada)
mkdir -p /run/systemd/system/pipewire@$uid.service.d
printf '[Service]\\nRestrictAddressFamilies=AF_BLUETOOTH\\nPrivateNetwork=no\\n' \\
  > /run/systemd/system/pipewire@$uid.service.d/95-atomos-test-bluetooth-host.conf
systemctl daemon-reload 2>&1
systemctl restart pipewire@$uid.service 2>&1
echo pipewire: $(systemctl show -P ActiveState pipewire@$uid.service)
echo manager: $(systemctl show -P ActiveState atomos-media-policy@$uid.service) $(command -v wireplumber || echo no-wireplumber)
echo uuids: $(busctl --system get-property org.bluez /org/bluez/hci0 org.bluez.Adapter1 UUIDs)
";

/// The sound services' states -- ada's units of the system's manager --,
/// once PipeWire's endpoints are awaited ([`ENDPOINTS_AWAITED`], as
/// `bluetooth.rs` awaits them).
const STATES: &str = "\
echo pipewire: $(systemctl show -P ActiveState pipewire@$(id -u).service)
echo manager: $(systemctl show -P ActiveState atomos-media-policy@$(id -u).service) $(command -v wireplumber || echo no-wireplumber)
";

/// The UUIDs of the services PipeWire's endpoints give the controller,
/// with what each is.
const ENDPOINT_UUIDS: [(&str, &str); 3] = [
    ("0000110a", "A2DP's source"),
    ("0000110b", "A2DP's sink"),
    ("0000111f", "HFP's audio gateway"),
];

/// `ada`'s sound session policy, which the media module lays for every
/// person of a machine with sound (REQ-MEDIAPOLICY-20), stopped and kept
/// from starting for the boot by root: no session manager of any kind runs.
fn her_policy_kept_away(port: u16, root: &Path) {
    let unit = super::ada_s_policy();
    let (stopped, said) = logged_in_as(
        "root",
        port,
        root,
        &format!("{}systemctl stop {unit} 2>&1", held_away(&unit)),
    );
    assert!(
        stopped,
        "ada's sound session policy was not stopped: {said}"
    );
}

/// Bluetooth's enumerator hosted by PipeWire's own daemon, with no session
/// manager (roadmap M22.619): on a machine with two virtual controllers,
/// in one login of `ada`'s held throughout -- so that her service manager
/// outlives every step --, her PipeWire
/// started alone -- PipeWire's endpoints not registered with BlueZ, the
/// control -- then `api.bluez5.enum.dbus` made in the daemon through
/// `spa-device-factory` at `pw-cli`'s word, as a policy would ask for it:
/// the daemon holds it as a device of `pw-cli`'s client, BlueZ holds the
/// daemon's A2DP endpoints and HFP's audio gateway, and no session manager
/// runs. A headset's switch between A2DP and HFP needs a headset,
/// which BlueZ's emulator is not: that is the test laptop's.
fn the_bluetooth_enumerator_hosted_by_the_daemon(port: u16, ada: &Path, root: &Path) {
    let held = HeldLogin::opened("ada", port, ada);
    her_policy_kept_away(port, root);
    let (ran, alone) = logged_in_as("root", port, root, PIPEWIRE_ALONE);
    println!("{MEASURED} PipeWire alone:\n{alone}");
    assert!(ran, "PipeWire did not start alone: {alone}");
    assert!(alone.contains("pipewire: active"), "{alone}");
    assert!(
        alone.contains("manager: inactive no-wireplumber"),
        "{alone}"
    );
    let control = words_after(&alone, "uuids:").join(" ");
    for (uuid, what) in ENDPOINT_UUIDS {
        assert!(
            !control.contains(uuid),
            "{what} ({uuid}) before the enumerator is hosted: {alone}"
        );
    }

    let session = PwCli::of(
        ssh_as(
            "ada",
            port,
            ada,
            "export XDG_RUNTIME_DIR=/run/user/$(id -u); exec pw-cli --monitor create-device \
             spa-device-factory '{ factory.name = api.bluez5.enum.dbus }'",
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("ssh runs"),
    );
    let (_, said) = logged_in_as(
        "ada",
        port,
        ada,
        &within_a_start(&format!("{ENDPOINTS_AWAITED}{STATES}")),
    );
    println!("{MEASURED} the enumerator hosted by the daemon:\n{said}");
    assert!(
        said.contains("manager: inactive no-wireplumber"),
        "a session manager runs, and may hold the endpoints: {said}"
    );
    let (dumped, dump) = logged_in_as(
        "ada",
        port,
        ada,
        "export XDG_RUNTIME_DIR=/run/user/$(id -u); pw-dump --no-colors",
    );
    assert!(dumped, "pw-dump failed: {dump}");
    let objects: Vec<Value> = atomos_json::from_str(&dump).unwrap_or_else(|error| {
        panic!(
            "pw-dump's listing unread ({}): {dump}",
            atomos_error::said(&error)
        )
    });
    // The enumerator, and the client that made it, as the daemon says.
    let enumerator = objects.iter().find(|object| {
        interface(object) == "Device"
            && text(object, "factory.name").as_deref() == Some("api.bluez5.enum.dbus")
    });
    let maker = enumerator
        .and_then(|enumerator| number(enumerator, "client.id"))
        .and_then(|client| {
            objects
                .iter()
                .find(|object| object.get("id").and_then(Value::as_u64) == Some(client))
        })
        .and_then(|client| text(client, "application.name"));
    println!(
        "{MEASURED} the daemon's enumerator: {}, made by the client of {maker:?}\n{MEASURED} \
         pw-cli said:\n{}",
        enumerator
            .and_then(|enumerator| enumerator.pointer("/info/props"))
            .cloned()
            .unwrap_or_default(),
        session.said()
    );
    let uuids = words_after(&said, "uuids:").join(" ");
    for (uuid, what) in ENDPOINT_UUIDS {
        assert!(
            uuids.contains(uuid),
            "{what} ({uuid}) is not among the controller's services:\n{said}"
        );
    }
    assert_eq!(
        maker.as_deref(),
        Some("pw-cli"),
        "the daemon holds no enumerator of pw-cli's: {dump}"
    );
    drop(session);
    let journal = logged_in_as(
        "root",
        port,
        root,
        "journalctl -b --no-pager -o short-monotonic -u bluetooth.service --grep 'regist' || true",
    )
    .1;
    println!("{MEASURED} BlueZ's journal of registrations:\n{journal}");
    bluez5_s_own_objects(port, root);
    held.ended();
}

/// What PipeWire's own Bluetooth plugin holds, looked at once: the
/// factories `spa-inspect` lists of its library, and any of its own words
/// for something standing in (`dummy`, `test`, `fake`, `null`,
/// `emulat...`) -- whether a device of the plugin's own could stand in
/// for a headset in a machine with none. The control: the enumerator's
/// factory, which the step before hosted, is among them. The finding,
/// held: no factory stands in for a headset; the one stand-in the plugin
/// names is `bluez5.dummy-avrcp-player`, an option of its enumerator that
/// registers an AVRCP media player with BlueZ.
fn bluez5_s_own_objects(port: u16, root: &Path) {
    let (inspected, listed) = logged_in_as(
        "root",
        port,
        root,
        "library=/usr/lib/x86_64-linux-gnu/spa-0.2/bluez5/libspa-bluez5.so; \
         spa-inspect $library 2>&1 | grep -i -E 'name|factor'; \
         grep -a -o -i -E '[a-z0-9._-]*(dummy|test|fake|null|emulat)[a-z0-9._-]*' $library \
         | grep -i -E 'bluez|bt|a2dp|hfp|hsp|sco|device|endpoint|avrcp' | sort -u \
         | sed 's/^/standing in: /'",
    );
    println!("{MEASURED} PipeWire's Bluetooth plugin, its factories and stand-ins:\n{listed}");
    assert!(inspected, "the plugin was not inspected: {listed}");
    let factories: Vec<&str> = listed
        .split(|character: char| character.is_whitespace() || character == '\'' || character == '"')
        .filter(|word| word.starts_with("api.bluez5.") && !word.contains('='))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let standing_in: Vec<&str> = listed
        .lines()
        .filter_map(|line| line.strip_prefix("standing in: "))
        .collect();
    println!(
        "{MEASURED} finding: PipeWire's Bluetooth plugin has no device standing in for a \
         headset -- its factories {factories:?}, its one stand-in {standing_in:?} (an AVRCP \
         media player its enumerator registers with BlueZ). Without a headset it shows the \
         enumerator hosted, its A2DP and HFP endpoints and codecs registered with BlueZ; it \
         cannot show a transport opened, the switch between A2DP and HFP, or a call's SCO \
         sockets, which need a headset BlueZ connects: the test laptop's"
    );
    assert!(
        factories.contains(&"api.bluez5.enum.dbus"),
        "the enumerator's factory is not among the plugin's: {listed}"
    );
    assert_eq!(
        standing_in,
        ["bluez5.dummy-avrcp-player"],
        "the plugin names another stand-in, which may stand in for a headset: {listed}"
    );
}

#[test]
fn bluetooth_s_enumerator_is_hosted_by_pipewire_s_own_daemon_with_no_session_manager() {
    // Roadmap M22.619: the machine of `bluetooth.rs`, with two virtual
    // controllers, whose PipeWire holds BlueZ's enumerator itself once a
    // client asks it to -- no WirePlumber.
    let _machines = atomos_testkit::qemu::declared(atomos_testkit::qemu::Machines::of(
        1,
        super::bluetooth::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let (mut machine, port, root, ada) = a_machine_with_bluetooth(&at);
    asked_with_controllers(port, &root);
    the_bluetooth_enumerator_hosted_by_the_daemon(port, &ada, &root);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}
