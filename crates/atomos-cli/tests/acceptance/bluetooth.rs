// SPDX-License-Identifier: Apache-2.0

//! Bluetooth on a machine that has it (roadmap M22.20): the machine's own
//! BlueZ, confined and under atomos's pairing policy, driving two virtual
//! controllers the test gives it -- the kernel's `hci_vhci` with BlueZ's
//! emulator, `btvirt`, a package of the test's own and never the product's.
//! Its one boot is tested here, beside what it is made of, as the alarms'
//! is: `qemu.rs` is at its length (§5d rule 10).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use atomos_bluetooth::agent::{Answer, Question};
use atomos_bluetooth::client::{Bluetooth, Event};
use atomos_bluetooth::model::Adapter;
use atomos_qemu::machine;
use atomos_testkit::qemu::{self, Machine, Machines, workspace};
use atomos_testkit::timeout::Timeout;

use super::login::{a_machine_of_its_project_to_log_in_to, logged_in_as};
use crate::common::administrator::{Acknowledged, acknowledging};
use crate::common::fixtures::edited;

/// The machine's file in its project, as the login's fixture names it.
const MACHINE: &str = "bounded.atomos.yaml";

/// What the test adds to the machine, a laptop's: Bluetooth, a sound
/// server for its headsets, and Wi-Fi, which brings the supplicant
/// [`SUPPLICANT`] asks; and BlueZ's emulator, which only the test runs.
const BLUETOOTH: &str = "\nhardware: [bluetooth, audio, wifi]\npackages: [bluez-test-tools]\n";

/// The project's site, as the login's fixture writes it, given the country
/// its radio obeys: `UTC` names none, and a site with a radio writes its
/// own (decision 0100).
const SITE: (&str, &str) = ("    timezone: UTC", "    country: DE\n    timezone: UTC");

/// What [`BLUETOOTH`] raises, and why its test builds it anyway: what a
/// machine with no pool loses at every start, its bonds among it (decision
/// 0094) -- a test machine pairs nothing it keeps. Written by
/// [`acknowledging`] as the finding raised says it, its digest among it.
const IN_MEMORY: &[Acknowledged] = &[Acknowledged {
    warning: "state-in-memory",
    because: "a test machine, started for its claims and thrown away with all it paired",
}];

/// The virtual controllers stood up and BlueZ waited for: `hci_vhci`
/// loaded, `btvirt -l2` started as a unit of its own -- it outlives the
/// login -- and the second controller powered on the bus, as `AutoEnable`
/// has it. The wait has one deadline, `WITHIN` seconds from its start
/// ([`within_a_start`]): each call is given only the time left, as a call
/// to a name being activated waits out D-Bus's own 25 s otherwise, and 120
/// of them waited past every bound the test has (2026-12-27, a `bluetoothd`
/// that never started). At the deadline it says both units' state and
/// their last lines, and fails.
const STOOD_UP: &str = "\
set -e
modprobe hci_vhci
systemd-run --unit=atomos-test-btvirt --collect /usr/bin/btvirt -l2
ends=$(($(date +%s) + WITHIN))
while left=$((ends - $(date +%s))); [ $left -gt 0 ]; do
  busctl --timeout=$left get-property org.bluez /org/bluez/hci1 org.bluez.Adapter1 Powered \\
    2>/dev/null | grep -qx 'b true' && break
  sleep 0.5
done
echo controllers: $(ls /sys/class/bluetooth)
if [ $left -le 0 ]; then
  echo no controller powered on the bus within WITHIN s
  systemctl show -p Id -p ActiveState -p SubState -p Result -p NRestarts \\
    bluetooth.service atomos-test-btvirt.service
  journalctl -b --no-pager -o short-monotonic -n 40 \\
    -u bluetooth.service -u atomos-test-btvirt.service
  exit 1
fi
";

/// Whether `bluetoothd`'s user reaches a service that trusts its bus
/// policy alone -- `wpa_supplicant`, under atomos's policy for its name
/// (decision 0243, point 9): in the default context nobody holds the name,
/// calls it or hears its signals; its own user, `atomos-wpa-supplicant`,
/// holds it; and what drives the radio, NetworkManager as root, calls it
/// and hears it --: root's call answered, the user's refused, and the same
/// call answered once Debian's grant of `org.freedesktop.DBus.Properties`
/// to every destination, which atomos's Bluetooth policy no longer holds
/// (roadmap M4.179), is laid into it, as a copy laid over it and the bus
/// told to read its policy again, since a user's grant overrides the
/// default context's denial. First, how many of `bluetoothd`'s own calls
/// the bus refused, while it served PipeWire and the pairing -- read where
/// the bus says its refusals, which the account's refused call proves it
/// says there, counted by the account's own number, as the machine's own
/// check of the supplicant's callers (`hardware:wifi/supplicant_callers`)
/// is refused there too, as `nobody`; journald told to store what it was
/// sent before each read, since the bus answers before journald has stored
/// its line. The last step: the machine keeps the copy.
const SUPPLICANT: &str = "\
journalctl --sync
echo bluetoothd-refused: $(journalctl -b --no-pager -o cat -u dbus.service | grep 'Rejected send message' | grep -c 'bluetoothd')
policy=/etc/dbus-1/system.d/atomos-bluetoothd.conf
asked='busctl get-property fi.w1.wpa_supplicant1 /fi/w1/wpa_supplicant1 fi.w1.wpa_supplicant1 DebugLevel'
echo as-root: $($asked 2>&1)
echo as-bluetoothd: $(runuser -u atomos-bluetoothd -- $asked 2>&1)
journalctl --sync
echo refusals-read: $(journalctl -b --no-pager -o cat -u dbus.service | grep 'Rejected send message' | grep 'wpa_supplicant1' | grep -c \"(uid=$(id -u atomos-bluetoothd) \")
sed 's|</policy>|<allow send_interface=\"org.freedesktop.DBus.Properties\"/></policy>|' $policy > /run/atomos-test-policy
mount --bind /run/atomos-test-policy $policy
busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig
echo with-debian-s-grant: $(runuser -u atomos-bluetoothd -- $asked 2>&1)
";

/// The system bus watched from before a session's PipeWire starts, as root
/// may (`BecomeMonitor`): every registration of a GATT application, every
/// read of an object manager, every error, into the journal of a unit of
/// the test's own -- listening once it says so.
const MONITOR: &str = "\
systemd-run --unit=atomos-test-busmonitor --collect timeout 600 busctl --system monitor \\
  --match \"type='method_call',interface='org.bluez.GattManager1',member='RegisterApplication'\" \\
  --match \"type='method_call',interface='org.freedesktop.DBus.ObjectManager',member='GetManagedObjects'\" \\
  --match \"type='error'\"
for _ in $(seq 20); do
  journalctl --sync
  journalctl -b --no-pager -o cat -u atomos-test-busmonitor | grep -q 'Monitoring bus message stream' && break
  sleep 0.5
done
echo monitoring: $(systemctl is-active atomos-test-busmonitor)
";

/// What [`MONITOR`] saw, once a session's PipeWire runs: how many times
/// anything registered BLE-MIDI's device enumeration (`/midi`),
/// how many times `bluetoothd` read it back, how often a BLE-MIDI server's
/// root went by, and how many errors `bluetoothd` answered with.
const MIDI: &str = "\
systemctl stop atomos-test-busmonitor
journalctl --sync
journalctl -b --no-pager -o cat -u atomos-test-busmonitor > /run/atomos-test-monitored
owner=$(busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus GetNameOwner s org.bluez | cut -d'\"' -f2)
echo midi-registered: $(grep -c 'OBJECT_PATH \"/midi\";' /run/atomos-test-monitored)
echo midi-read: $(grep -c \"Sender=$owner .*Path=/midi  Interface=org.freedesktop.DBus.ObjectManager\" /run/atomos-test-monitored)
echo midi-server: $(grep -c midiserver /run/atomos-test-monitored)
echo bluez-errors: $(grep -A1 'Type=error' /run/atomos-test-monitored | grep -c \"Sender=$owner \")
";

/// What the machine is asked once BlueZ drives the controllers, each answer
/// on a line of its own the test reads back.
const ASKED: &str = "\
echo active: $(systemctl show -P ActiveState bluetooth.service)
echo drop-ins: $(systemctl show -P DropInPaths bluetooth.service)
daemon=/proc/$(systemctl show -P MainPID bluetooth.service)
echo user: $(stat -c '%U' $daemon)
echo capabilities: $(sed -n 's/^CapEff:\\s*//p' $daemon/status) $(sed -n 's/^CapAmb:\\s*//p' $daemon/status)
echo threads: $(sed -n 's/^Threads:\\s*//p' $daemon/status) of $(awk '/^Max processes/ {print $3}' $daemon/limits)
echo bonds: $(stat -c '%U %G %a' /var/lib/bluetooth)
for node in /dev/uhid /dev/uinput /dev/rfkill; do echo node $node: $(stat -c '%G %a' $node); done
systemd-analyze security --threshold=$(systemctl cat bluetooth.service | sed -n 's/^X-AtomosExposure=//p' | tail -n 1 | sed 's/\\.//; s/^0*\\(.\\)/\\1/') bluetooth.service >/run/atomos-test-exposure 2>&1
echo under-the-ceiling: $?
grep 'Overall exposure level' /run/atomos-test-exposure
for hci in hci0 hci1; do
  for property in Powered Discoverable Pairable DiscoverableTimeout Name Alias Class; do
    echo $hci $property: $(busctl get-property org.bluez /org/bluez/$hci org.bluez.Adapter1 $property)
  done
done
btmgmt --index 0 info | sed -n 's/^\\s*current settings: /current settings: /p'
btmgmt --index 0 info | sed -n 's/^\\s*supported settings: /supported settings: /p'
echo journal:
journalctl -b --no-pager -o short-monotonic -u bluetooth.service -u atomos-test-btvirt.service
echo kernel:
journalctl -b -k --no-pager -o short-monotonic --grep='Bluetooth|audit|apparmor|seccomp' || true
";

/// Whether the first controller is bondable, and what BlueZ says of its
/// `Pairable`, at each turn of one `bluetoothctl`'s agent: with none, as
/// `bluetoothctl` starts -- it registers an agent of its own at its start
/// --, with that agent taken off, with one registered and not the default,
/// with it the default, and after the program ended. Each look follows
/// `bluetoothctl`'s answer, read from what it wrote, its colours taken out;
/// the commands go through a pipe of its own, held open meanwhile.
const AGENTS: &str = "\
out=/run/atomos-test-agent.out
setting() { btmgmt --index 0 info | sed -n 's/^\\s*current settings: //p'; }
look() {
  sleep 1
  echo \"$1: settings: $(setting)| pairable: $(busctl get-property org.bluez /org/bluez/hci0 \\
    org.bluez.Adapter1 Pairable)\"
}
said() {
  for _ in $(seq 80); do
    [ \"$(sed 's/\\x1b\\[[0-9;]*m//g' $out | grep -c \"$1\")\" -ge \"$2\" ] && return 0
    sleep 0.25
  done
  echo \"bluetoothctl never said, $2 times: $1\"
}
look none
mkfifo /run/atomos-test-agent.in
systemd-run --quiet --unit=atomos-test-agent --collect \\
  sh -c \"bluetoothctl < /run/atomos-test-agent.in > $out 2>&1\"
exec 3> /run/atomos-test-agent.in
said 'Agent registered' 1
look started
echo 'agent off' >&3
said 'Agent unregistered' 1
look off
echo 'agent KeyboardDisplay' >&3
said 'Agent registered' 2
look registered
echo 'default-agent' >&3
said 'Default agent request successful' 1
look default
exec 3>&-
systemctl stop atomos-test-agent
look ended
echo bluetoothctl-said:
sed 's/\\x1b\\[[0-9;]*m//g; s/\\r//g' $out
echo daemon-journal:
journalctl -b --no-pager -o short-monotonic -u bluetooth.service --since=-2min
";

/// A pairing by Just Works under `SecureConnections = on`: the first
/// controller pairs the second, which stands for a headset -- no input, no
/// output -- made visible for it. One `bluetoothctl` with one agent of no
/// input and no output, the default, answers both sides: the one that pairs
/// asks nothing, the other is asked to accept, and is told yes. Then what
/// the first controller knows of the second, and what BlueZ keeps of it.
const PAIRED: &str = "\
out=/run/atomos-test-pair.out
clean() { sed 's/\\x1b\\[[0-9;]*m//g; s/\\r//g' $out; }
said() {
  for _ in $(seq 120); do
    [ \"$(clean | grep -c \"$1\")\" -ge \"$2\" ] && return 0
    sleep 0.25
  done
  echo \"bluetoothctl never said, $2 times: $1\"
}
address() { btmgmt --index $1 info | sed -n 's/^\\s*addr \\([0-9A-F:]*\\) .*/\\1/p'; }
first=$(address 0)
second=$(address 1)
echo addresses: $first $second
mkfifo /run/atomos-test-pair.in
systemd-run --quiet --unit=atomos-test-pair --collect \\
  sh -c \"bluetoothctl < /run/atomos-test-pair.in > $out 2>&1\"
exec 4> /run/atomos-test-pair.in
said 'Agent registered' 1
echo 'agent off' >&4
said 'Agent unregistered' 1
echo 'agent NoInputNoOutput' >&4
said 'Agent registered' 2
echo 'default-agent' >&4
said 'Default agent request successful' 1
echo \"select $second\" >&4
echo 'discoverable on' >&4
said 'Changing discoverable on succeeded' 1
echo \"select $first\" >&4
echo 'scan on' >&4
said \"Device $second\" 1
echo 'scan off' >&4
echo \"pair $second\" >&4
answered=0
for _ in $(seq 120); do
  asked=$(clean | grep -c '(yes/no)')
  while [ $answered -lt $asked ]; do echo yes >&4; answered=$((answered + 1)); done
  clean | grep -q 'Pairing successful\\|Failed to pair' && break
  sleep 0.25
done
echo \"info $second\" >&4
said 'Paired: ' 1
sleep 1
echo \"select $second\" >&4
echo 'discoverable off' >&4
sleep 1
exec 4>&-
for _ in $(seq 40); do systemctl -q is-active atomos-test-pair || break; sleep 0.25; done
echo bluetoothctl-said:
clean
echo kept:
find /var/lib/bluetooth -mindepth 2 -maxdepth 3 | sort
echo daemon-journal:
journalctl -b --no-pager -o short-monotonic -u bluetooth.service --since=-2min
";

/// What [`PAIRED`] said on the machine: every line.
pub(crate) fn asked_to_pair(port: u16, root: &Path) -> String {
    let (_, answered) = logged_in_as("root", port, root, PAIRED);
    println!("{answered}");
    answered
}

/// What [`AGENTS`] said on the machine: every line.
pub(crate) fn asked_with_agents(port: u16, root: &Path) -> String {
    let (_, answered) = logged_in_as("root", port, root, AGENTS);
    println!("{answered}");
    answered
}

/// The memory the machine with Bluetooth is booted with
/// ([`a_machine_with_bluetooth`]), in mebibytes: what a test of it declares
/// its machine at (`atomos_testkit::qemu::Machines`).
pub(crate) const MEMORY: std::num::NonZeroU64 = machine::mebibytes(2048);

/// A machine of the login's fixture with Bluetooth, booted with [`MEMORY`],
/// once every claim it makes held: the machine, its SSH port, root's key
/// and `ada`'s.
pub(crate) fn a_machine_with_bluetooth(
    at: &Path,
) -> (Machine, u16, std::path::PathBuf, std::path::PathBuf) {
    let (machine, port, ada) = a_machine_of_its_project_to_log_in_to(at, MEMORY, |at| {
        let project = at.join(atomos_config::project::FILE);
        let text = std::fs::read_to_string(&project).expect("the project");
        std::fs::write(&project, edited(&text, SITE.0, SITE.1))
            .expect("the project, its site's country written");
        let file = at.join(MACHINE);
        let mut text = std::fs::read_to_string(&file).expect("the machine's file");
        text.push_str(BLUETOOTH);
        std::fs::write(&file, text).expect("the machine's file, written");
        acknowledging(at, MACHINE, IN_MEMORY);
    });
    (machine, port, at.join("keys/ssh-root"), ada)
}

/// What root's script said on the machine, the controllers stood up first:
/// every line, as the machine said it.
pub(crate) fn asked_with_controllers(port: u16, root: &Path) -> String {
    let (stood, said) = logged_in_as("root", port, root, &within_a_start(STOOD_UP));
    assert!(stood, "the virtual controllers did not come up:\n{said}");
    println!("{said}");
    assert!(
        said.contains("controllers: hci0 hci1"),
        "two controllers on the kernel's vhci:\n{said}"
    );
    let (_, answered) = logged_in_as("root", port, root, ASKED);
    println!("{answered}");
    answered
}

/// `script` with its `WITHIN` the seconds of a unit's start
/// ([`Timeout::Start`]): what a wait for BlueZ's answer is bounded by.
pub(crate) fn within_a_start(script: &str) -> String {
    script.replace("WITHIN", &Timeout::Start.duration().as_secs().to_string())
}

/// That `answered` holds the line `line` whole.
pub(crate) fn says(answered: &str, line: &str) {
    assert!(
        answered.lines().any(|said| said.trim_end() == line),
        "{line:?} was not said:\n{answered}"
    );
}

/// The words of the line of `answered` that starts with `start`.
pub(crate) fn words_after<'a>(answered: &'a str, start: &str) -> Vec<&'a str> {
    answered
        .lines()
        .find_map(|line| line.strip_prefix(start))
        .unwrap_or_else(|| panic!("no {start:?} line:\n{answered}"))
        .split_whitespace()
        .collect()
}

/// What the service's journal and the kernel's say that a confinement would
/// make: a refused call, family, device, capability or write.
pub(crate) const REFUSALS: [&str; 7] = [
    "Operation not permitted",
    "Permission denied",
    "Read-only file system",
    "Address family not supported",
    "Bad system call",
    "SECCOMP",
    "code=killed",
];

/// What [`asked_with_agents`] said, held to `AlwaysPairable = false`: the
/// controller bondable exactly while an agent is registered -- any agent,
/// the default or not (measurement 0161) -- so that it takes a bond only
/// while the person pairs.
pub(crate) fn bondable_while_an_agent_is_registered(agents: &str) {
    let bondable =
        |stage: &str| words_after(agents, &format!("{stage}: settings:")).contains(&"bondable");
    let pairable = |stage: &str| {
        agents
            .lines()
            .find(|line| line.starts_with(&format!("{stage}: ")))
            .unwrap_or_else(|| panic!("no {stage} line:\n{agents}"))
            .ends_with("pairable: b true")
    };
    for (stage, registered) in [
        ("none", false),
        ("started", true),
        ("off", false),
        ("registered", true),
        ("default", true),
        ("ended", false),
    ] {
        assert_eq!(bondable(stage), registered, "bondable {stage}:\n{agents}");
        assert_eq!(pairable(stage), registered, "pairable {stage}:\n{agents}");
    }
    assert!(!agents.contains("never said"), "{agents}");
}

/// What [`asked_to_pair`] said: a device of no input and no output -- a
/// headset -- paired by Just Works under `SecureConnections = on`, by the
/// link key of type 0x07, an unauthenticated combination key from P-256;
/// and kept, each controller's record of the other under the kept place.
pub(crate) fn a_headset_paired_and_kept(paired: &str) {
    assert!(!paired.contains("never said"), "{paired}");
    assert!(paired.contains("Pairing successful"), "{paired}");
    assert!(
        paired.lines().any(|line| line.trim() == "Paired: yes"),
        "{paired}"
    );
    assert!(
        paired
            .lines()
            .any(|line| line.contains("new_link_key") && line.contains("type 0x07")),
        "{paired}"
    );
    let kept: Vec<(&str, &str)> = paired
        .split_once("kept:")
        .and_then(|(_, rest)| rest.split_once("daemon-journal:"))
        .map_or_else(|| panic!("no kept files:\n{paired}"), |(kept, _)| kept)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("/var/lib/bluetooth/"))
        .filter_map(|line| line.strip_suffix("/info"))
        .filter_map(|line| line.split_once('/'))
        .collect();
    assert_eq!(kept.len(), 2, "{paired}");
    for (adapter, peer) in &kept {
        assert!(
            adapter != peer && kept.contains(&(*peer, *adapter)),
            "{paired}"
        );
    }
}

/// The daemon's journal in what a `phase` said, refused nothing: while
/// agents came and went, and while a pair bonded -- when the daemon's key
/// storage and its `AF_ALG` sockets do their work.
pub(crate) fn nothing_refused(phase: &str, said: &str) {
    let (_, daemon) = said
        .split_once("daemon-journal:")
        .unwrap_or_else(|| panic!("no daemon journal in the {phase}:\n{said}"));
    for refusal in REFUSALS {
        assert!(!daemon.contains(refusal), "{phase}: {refusal}:\n{daemon}");
    }
}

/// The second controller, standing for a phone, asked to pair with the
/// first, which the test's client has made visible: one `bluetoothctl` on
/// the second controller with an agent of `CAPABILITY`, not the default --
/// the client's agent is, and answers for the first --, any bond of the
/// two removed first, the first found by a search and paired, every
/// question of its own answered yes. Then what it said.
const PHONE: &str = "\
out=/run/atomos-test-phone.out
clean() { sed 's/\\x1b\\[[0-9;]*m//g; s/\\r//g' $out; }
said() {
  for _ in $(seq 120); do
    [ \"$(clean | grep -c \"$1\")\" -ge \"$2\" ] && return 0
    sleep 0.25
  done
  echo \"bluetoothctl never said, $2 times: $1\"
}
address() { btmgmt --index $1 info | sed -n 's/^\\s*addr \\([0-9A-F:]*\\) .*/\\1/p'; }
machine=$(address 0)
phone=$(address 1)
rm -f /run/atomos-test-phone.in $out
mkfifo /run/atomos-test-phone.in
systemd-run --quiet --unit=atomos-test-phone --collect \\
  sh -c \"bluetoothctl < /run/atomos-test-phone.in > $out 2>&1\"
exec 4> /run/atomos-test-phone.in
said 'Agent registered' 1
echo 'agent off' >&4
said 'Agent unregistered' 1
echo 'agent CAPABILITY' >&4
said 'Agent registered' 2
echo \"select $phone\" >&4
echo \"remove $machine\" >&4
sleep 1
echo 'scan on' >&4
said \"NEW] Device $machine\" 1
echo 'scan off' >&4
echo \"pair $machine\" >&4
answered=0
for _ in $(seq 240); do
  asked=$(clean | grep -c '(yes/no)')
  while [ $answered -lt $asked ]; do echo yes >&4; answered=$((answered + 1)); done
  clean | grep -q 'Pairing successful\\|Failed to pair' && break
  sleep 0.25
done
sleep 1
exec 4>&-
for _ in $(seq 40); do systemctl -q is-active atomos-test-phone || break; sleep 0.25; done
echo bluetoothctl-said:
clean
echo daemon-journal:
journalctl -b --no-pager -o short-monotonic -u bluetooth.service --since=-1min
";

/// The first controller's settings as its kernel holds them.
const SETTINGS: &str =
    "btmgmt --index 0 info | sed -n 's/^\\s*current settings: /current settings: /p'";

/// The machine's system bus, reached from the test as `busctl --host`
/// reaches one: a socket of the test's own, whose one connection SSH
/// carries to `systemd-stdio-bridge` on the machine, as root. The
/// connection ends with the client's; the bridge's process with it.
pub(crate) struct Bridged {
    /// The socket's address, as a D-Bus client is given one.
    pub(crate) address: String,
    _held: std::fs::File,
    _directory: tempfile::TempDir,
}

/// [`Bridged`], to the machine at `port`, as root by `key`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
pub(crate) fn bridged(port: u16, key: &Path) -> Bridged {
    let directory = tempfile::Builder::new()
        .prefix("atomos-bluetooth-bus-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    // Bound, and connected to, through the directory's descriptor (§5d rule
    // 31): its own path may be longer than a socket's address holds.
    let held = std::fs::File::open(directory.path()).expect("the directory");
    let path = format!(
        "/proc/self/fd/{}/bus",
        std::os::fd::AsRawFd::as_raw_fd(&held)
    );
    let listener = UnixListener::bind(&path).expect("the socket");
    let key = key.to_owned();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("the client");
        let _ = super::connection::admitted_by_its_firewall(port);
        let mut ssh = atomos_testkit::run::command("ssh")
            .args(["-q", "-T", "-i"])
            .arg(&key)
            .args([
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                super::login::CONNECT_TIMEOUT,
                "-p",
                &port.to_string(),
                "root@127.0.0.1",
                "systemd-stdio-bridge",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("ssh runs; the effect stage checks that it is installed");
        let (mut to, mut from) = (
            ssh.stdin.take().expect("its input"),
            ssh.stdout.take().expect("its output"),
        );
        let (mut reading, mut writing) = (stream.try_clone().expect("the socket"), stream);
        let carried = std::thread::spawn(move || carry(&mut reading, &mut to));
        carry(&mut from, &mut writing);
        let _ = writing.shutdown(std::net::Shutdown::Both);
        let _ = carried.join();
        let _ = ssh.wait();
    });
    Bridged {
        address: format!("unix:path={path}"),
        _held: held,
        _directory: directory,
    }
}

/// What `from` reads written to `to` as it comes, until either ends. Not
/// `std::io::copy`, which -- between this socket and SSH's pipe, where the
/// standard library copies by the kernel's own means -- passed the
/// client's handshake on to no bus: tried, the client waited out its time;
/// a read and a write of what came pass it at once.
fn carry(from: &mut impl Read, to: &mut impl Write) {
    let mut buffer = vec![0_u8; 64 * 1024];
    while let Ok(read @ 1..) = from.read(&mut buffer) {
        if to
            .write_all(&buffer[..read])
            .and_then(|()| to.flush())
            .is_err()
        {
            return;
        }
    }
}

/// What the client says while `asking` runs on a thread beside, a question
/// accepted or not as `accept` says, and for a while more once it is done:
/// the events, and what `asking` returned.
fn followed_beside<T: Send>(
    bluetooth: &mut Bluetooth,
    accept: bool,
    asking: impl FnOnce() -> T + Send,
) -> (Vec<Event>, T) {
    std::thread::scope(|scope| {
        let asking = scope.spawn(asking);
        let mut events = Vec::new();
        let deadline = Instant::now() + Timeout::Boot.duration();
        while !asking.is_finished() {
            assert!(
                Instant::now() < deadline,
                "the phone never finished: {events:?}"
            );
            follow(bluetooth, accept, &mut events, Duration::from_millis(500));
        }
        // What came after, until a while passes with nothing.
        while follow(bluetooth, accept, &mut events, Duration::from_secs(3)) {}
        (events, asking.join().expect("asked"))
    })
}

/// The client's next event within `within`, kept in `events`, a question
/// accepted or not as `accept` says -- by its serial, a comparison by the
/// digits it shows, as Settings answers what it showed; whether one came.
fn follow(
    bluetooth: &mut Bluetooth,
    accept: bool,
    events: &mut Vec<Event>,
    within: Duration,
) -> bool {
    let Some(event) = bluetooth.next(within).unwrap_or_else(|error| {
        panic!(
            "the client: {}, after {events:?}",
            atomos_error::said(&error)
        )
    }) else {
        return false;
    };
    if matches!(event, Event::Asked(_))
        && let Some((serial, question)) = bluetooth.question()
    {
        let answer = match question {
            Question::Compare { passkey, .. } if accept => Answer::Passkey(*passkey),
            Question::Allow { .. } if accept => Answer::Yes,
            _ => Answer::No,
        };
        bluetooth
            .answer(serial, answer)
            .unwrap_or_else(|error| panic!("answered: {}", atomos_error::said(&error)));
    }
    events.push(event);
    true
}

/// The adapter of `bluetooth` whose object ends in `name`.
fn adapter(bluetooth: &Bluetooth, name: &str) -> Adapter {
    bluetooth
        .objects()
        .adapters
        .values()
        .find(|adapter| adapter.path.ends_with(name))
        .unwrap_or_else(|| panic!("no {name}: {:?}", bluetooth.objects()))
        .clone()
}

/// `atomos-bluetooth` over the machine's own bus, on its first controller,
/// the second standing for a phone (decision 0226): made visible, the
/// machine is paired by a device that asks by numeric comparison, both
/// sides showing the same digits, and hidden again with the agent gone;
/// a device that asks by Just Works is never put to the person, and the
/// bond the kernel takes for it is undone at once; and the invitation ends
/// at its time, though nothing comes.
pub(crate) fn invited_over_the_machine_s_bus(port: u16, root: &Path) {
    let bridge = bridged(port, root);
    let mut bluetooth = Bluetooth::open(&bridge.address)
        .unwrap_or_else(|error| panic!("the client: {}", atomos_error::said(&error)));
    let (machine, phone) = (adapter(&bluetooth, "hci0"), adapter(&bluetooth, "hci1"));
    let of_the_phone = |bluetooth: &Bluetooth| {
        bluetooth
            .objects()
            .devices
            .values()
            .find(|device| device.adapter == machine.path && device.address == phone.address)
            .cloned()
    };
    // The bond the system side's run made, forgotten.
    if let Some(device) = of_the_phone(&bluetooth) {
        bluetooth.forget(&device.path).expect("forgotten");
    }

    // Numeric comparison: the person is asked, sees the phone's digits.
    bluetooth
        .visible(&machine.path, Duration::from_secs(60))
        .expect("visible");
    let script = PHONE.replace("CAPABILITY", "KeyboardDisplay");
    let (events, (_, said)) = followed_beside(&mut bluetooth, true, || {
        super::login::logged_in_as("root", port, root, &script)
    });
    println!("{events:?}\n{said}");
    let device = of_the_phone(&bluetooth).expect("the phone, known");
    let passkey = events
        .iter()
        .find_map(|event| match event {
            Event::Asked(Question::Compare {
                device: asked,
                passkey,
            }) if *asked == device.path => Some(*passkey),
            _ => None,
        })
        .unwrap_or_else(|| panic!("never asked to compare: {events:?}"));
    assert!(
        said.contains(&format!("Confirm passkey {passkey:06}")),
        "{said}"
    );
    assert!(said.contains("Pairing successful"), "{said}");
    assert!(
        events.contains(&Event::Paired(device.path.clone())),
        "{events:?}"
    );
    assert!(device.paired && device.trusted, "{device:?}");
    assert!(!adapter(&bluetooth, "hci0").discoverable);
    assert_eq!(bluetooth.wakes(), None);
    nothing_refused("invitation", &said);
    not_bondable(port, root);

    // Just Works: nothing is put to the person, and no bond is kept.
    bluetooth.forget(&device.path).expect("forgotten");
    bluetooth
        .visible(&machine.path, Duration::from_secs(60))
        .expect("visible");
    let script = PHONE.replace("CAPABILITY", "NoInputNoOutput");
    let (events, (_, said)) = followed_beside(&mut bluetooth, true, || {
        super::login::logged_in_as("root", port, root, &script)
    });
    println!("{events:?}\n{said}");
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::Asked(_) | Event::Paired(_))),
        "{events:?}"
    );
    assert!(
        of_the_phone(&bluetooth).is_none_or(|device| !device.paired),
        "{:?}",
        of_the_phone(&bluetooth)
    );
    if said.contains("Pairing successful") {
        assert!(
            events
                .iter()
                .any(|event| matches!(event, Event::Unbidden(_))),
            "{events:?}"
        );
    }
    bluetooth.hide(&machine.path).expect("hidden");

    // The invitation's time up, with nothing come.
    bluetooth
        .visible(&machine.path, Duration::from_secs(2))
        .expect("visible");
    let deadline = Instant::now() + Timeout::Answer.duration();
    while bluetooth.wakes().is_some() || adapter(&bluetooth, "hci0").discoverable {
        assert!(Instant::now() < deadline, "still visible");
        let mut events = Vec::new();
        follow(
            &mut bluetooth,
            false,
            &mut events,
            Duration::from_millis(500),
        );
        assert!(
            !events.iter().any(|event| matches!(event, Event::Asked(_))),
            "{events:?}"
        );
    }
    not_bondable(port, root);
}

/// That the first controller is not bondable: no agent is registered,
/// the client's released.
fn not_bondable(port: u16, root: &Path) {
    let (_, settings) = super::login::logged_in_as("root", port, root, SETTINGS);
    assert!(
        !words_after(&settings, "current settings:").contains(&"bondable"),
        "{settings}"
    );
}

/// The first controller's service UUIDs read until PipeWire's endpoints
/// are among them -- A2DP's source (`110a`) and sink (`110b`), and HFP's
/// audio gateway (`111f`) --, then said on a line `uuids:`: the one poll
/// of them every script here shares, whoever hosts PipeWire's endpoints.
/// Read until one deadline, `WITHIN` seconds from the first read
/// ([`within_a_start`]), each call given the time left, as [`STOOD_UP`]'s.
pub(crate) const ENDPOINTS_AWAITED: &str = "\
ends=$(($(date +%s) + WITHIN))
while left=$((ends - $(date +%s))); [ $left -gt 0 ]; do
  uuids=$(busctl --system --timeout=$left get-property org.bluez /org/bluez/hci0 org.bluez.Adapter1 UUIDs)
  case \"$uuids\" in *0000110a-*) case \"$uuids\" in *0000110b-*) case \"$uuids\" in *0000111f-*) break ;; esac ;; esac ;; esac
  sleep 0.5
done
echo uuids: $uuids
";

/// The sound services of `ada` -- her units of the system's manager, which
/// her login starts -- awaited until PipeWire's is active, as long as a
/// unit's start ([`within_a_start`]); then their states and journal, and
/// the first controller's service UUIDs read once PipeWire runs. No session
/// manager is there to host Bluetooth's plugin: WirePlumber is in no image,
/// and atomos's policy names Bluetooth's plugin but does not load it yet
/// (D-20261229-1411; roadmap M22.20).
const PIPEWIRE: &str = "\
ends=$(($(date +%s) + WITHIN))
until [ \"$(systemctl show -P ActiveState pipewire@$(id -u).service)\" = active ] || [ $(date +%s) -ge $ends ]; do sleep 0.5; done
echo pipewire: $(systemctl show -P ActiveState pipewire@$(id -u).service)
echo uuids: $(busctl --system get-property org.bluez /org/bluez/hci0 org.bluez.Adapter1 UUIDs)
echo wireplumber: $(command -v wireplumber || echo none)
journalctl -b --no-pager -o short-monotonic -u pipewire@$(id -u).service -u atomos-media-policy@$(id -u).service | tail -n 60
";

/// No sound endpoint registered with BlueZ while a session's PipeWire runs
/// with nothing to host Bluetooth's plugin, as `ada` by `key`: A2DP's
/// source and sink and HFP's audio gateway are among none of the
/// controller's services. Registering them is a session manager's, which
/// the daemon does not do of itself, so one read once PipeWire is active
/// tells it, as `hosted_sound.rs`'s control reads it.
pub(crate) fn no_sound_endpoints_held(port: u16, key: &Path) {
    let (_, said) = super::login::logged_in_as("ada", port, key, &within_a_start(PIPEWIRE));
    println!("{said}");
    assert!(said.contains("pipewire: active"), "{said}");
    assert!(said.contains("wireplumber: none"), "{said}");
    let uuids = words_after(&said, "uuids:");
    for (uuid, what) in [
        ("0000110a", "A2DP's source"),
        ("0000110b", "A2DP's sink"),
        ("0000111f", "HFP's audio gateway"),
    ] {
        assert!(
            !uuids
                .iter()
                .any(|said| said.trim_matches('"').starts_with(uuid)),
            "{what} ({uuid}) is among the controller's services, with no session manager:\n{said}"
        );
    }
}

#[test]
fn a_machine_with_bluetooth_drives_its_controllers_confined_and_under_its_pairing_policy() {
    // M22.20, measurement 0161: BlueZ from Debian, under atomos's drop-in and
    // policy, given two virtual controllers -- the kernel's vhci and BlueZ's
    // emulator -- by the test. Each is powered as it appears and neither is
    // visible to others; the controller runs Secure Connections and LE
    // privacy and is neither discoverable nor, with nothing paired,
    // connectable; the daemon runs under its drop-in at a score under its
    // ceiling, and neither its journal nor the kernel's says it was refused
    // anything its work needs.
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    let (mut machine, port, root, ada) = a_machine_with_bluetooth(&at);
    let answered = asked_with_controllers(port, &root);

    says(&answered, "active: active");
    assert!(
        words_after(&answered, "drop-ins:")
            .contains(&"/etc/systemd/system/bluetooth.service.d/90-atomos-hardening.conf"),
        "{answered}"
    );
    says(&answered, "under-the-ceiling: 0");
    // Its own user (M22.104), holding the two capabilities its work
    // needs and no other -- CAP_NET_BIND_SERVICE (10) and CAP_NET_ADMIN
    // (12) --, the owner of its bonds, and the group of the devices it
    // hands input to and switches the radio by.
    says(&answered, "user: atomos-bluetoothd");
    says(&answered, "capabilities: 0000000000001400 0000000000001400");
    // Debian's `LimitNPROC=1` holds for a user that is not root: one task.
    says(&answered, "threads: 1 of 1");
    says(&answered, "bonds: atomos-bluetoothd atomos-bluetoothd 700");
    for (node, mode) in [("uhid", 660), ("uinput", 660), ("rfkill", 664)] {
        says(
            &answered,
            &format!("node /dev/{node}: atomos-bluetoothd {mode}"),
        );
    }
    for hci in ["hci0", "hci1"] {
        says(&answered, &format!("{hci} Powered: b true"));
        says(&answered, &format!("{hci} Discoverable: b false"));
        says(&answered, &format!("{hci} DiscoverableTimeout: u 120"));
    }
    let current = words_after(&answered, "current settings:");
    for setting in ["powered", "secure-conn", "privacy", "le", "br/edr", "ssp"] {
        assert!(current.contains(&setting), "{setting} in {current:?}");
    }
    for setting in ["discoverable", "connectable"] {
        assert!(!current.contains(&setting), "{setting} in {current:?}");
    }
    let (journal, _) = answered
        .split_once("journal:")
        .expect("the journal was read back");
    for refusal in REFUSALS {
        assert!(!journal.contains(refusal), "{refusal}:\n{journal}");
    }
    // And systemd finds the configuration's directory as the drop-in
    // says the package lays it.
    assert!(!journal.contains("the mode is different"), "{journal}");

    // Bondable exactly while an agent is registered; a headset paired by
    // Just Works over Secure Connections, its keys kept; nothing refused
    // in either phase.
    let agents = asked_with_agents(port, &root);
    bondable_while_an_agent_is_registered(&agents);
    let paired = asked_to_pair(port, &root);
    a_headset_paired_and_kept(&paired);
    for (phase, said) in [("agents", &agents), ("pairing", &paired)] {
        nothing_refused(phase, said);
    }
    // The crate over the machine's own bus: a phone invited, a Just Works
    // bond undone, the invitation ended at its time; and a session's
    // PipeWire, no endpoint of its held by BlueZ while Bluetooth's plugin
    // is hosted by nothing (D-20261229-1411).
    invited_over_the_machine_s_bus(port, &root);
    let (_, monitoring) = logged_in_as("root", port, &root, MONITOR);
    says(&monitoring, "monitoring: active");
    no_sound_endpoints_held(port, &ada);
    // BLE-MIDI (M4.179): WirePlumber registered its device enumeration on
    // each controller; with WirePlumber in no image and Bluetooth's plugin
    // not yet hosted by the policy, nothing registers it, and `bluetoothd`
    // reads nothing back and answers no error; no server's root went by.
    let (_, midi) = logged_in_as("root", port, &root, MIDI);
    println!("{midi}");
    for line in [
        "midi-registered: 0",
        "midi-read: 0",
        "midi-server: 0",
        "bluez-errors: 0",
    ] {
        says(&midi, line);
    }
    // Its policy grants each call bluez makes of what registered with it
    // -- the bus refused none of `bluetoothd`'s while a session's PipeWire
    // ran and a headset paired -- and no other service's properties
    // (roadmap M4.179): the one service that trusts its bus policy alone
    // refuses the account, and Debian's grant to every destination, laid
    // in, would let it in.
    let (_, supplicant) = logged_in_as("root", port, &root, SUPPLICANT);
    println!("{supplicant}");
    says(&supplicant, "bluetoothd-refused: 0");
    says(&supplicant, "as-root: s \"info\"");
    let refused = words_after(&supplicant, "as-bluetoothd:").join(" ");
    assert!(
        refused.starts_with("Failed to get property DebugLevel"),
        "{supplicant}"
    );
    // The count of none above was read where the bus says a refusal: the
    // account's refused call is said there.
    says(&supplicant, "refusals-read: 1");
    says(&supplicant, "with-debian-s-grant: s \"info\"");
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}
