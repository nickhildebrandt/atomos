// SPDX-License-Identifier: Apache-2.0

//! What real terminals send a program (CONTRIBUTING §7a rule 18, real
//! peers recorded): the bytes foot, kitty, xterm, VTE (GNOME Terminal),
//! tmux, an SSH hop, a serial line at 9600 baud and the Linux virtual
//! terminal send for every key
//! with every combination of the modifiers, in every mode a program sets,
//! and their answers to the queries atomos-tui asks -- recorded in a
//! machine of their own, as each comes, read by read, with the time
//! between the reads.
//!
//! [`recorded`] boots Debian 13's generic cloud image, its digest pinned,
//! as Debian publishes it -- the generic kernel's, which has the virtual
//! terminals and uinput the cloud kernel leaves out -- with nothing of
//! cloud-init: systemd's credentials hand it the units that set it up --
//! its network, Debian's packages of the peers -- and that run the test's
//! own program again inside it, in the role [`ROLE`] names. There the
//! recorder (`guest`) makes a virtual keyboard and mouse through uinput,
//! so that every key takes the way a person's does -- the kernel, then
//! libinput, xkb and the compositor, sway on its own outputs, then the
//! terminal -- and starts each peer running the same program once more,
//! as the capture (`capture`), which hands on each read of its terminal.
//! After each key a `z` is typed, and the key's bytes are all there once
//! the `z` comes: nothing is waited out. The Linux virtual terminal gets
//! the same keyboard's keys from the kernel's own keyboard handler. The
//! serial line is two of the machine's UARTs joined on the host: foot runs
//! the relay (`relay`), which hands foot's bytes to the one at the
//! line's pace, and the capture reads the other.
//!
//! What a recording holds: a [`Recording`] for each peer, its header
//! saying the peer's version, the system, the keymap and what was not
//! recorded and why, and its [`Row`]s -- a mode, what was typed or asked,
//! and the [`Read`]s that came.

mod capture;
mod guest;
mod keys;
mod relay;

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_qemu::machine::{BLOCK, Bus, Credential, Disk, Format, Written};

use crate::qemu::{Firmware, Machine, NETWORK_CARD, card, described, serial_number, user_network};
use crate::timeout::Timeout;

pub use keys::PASTED;

/// The variable that tells the test's own program which part it plays: the
/// recorder inside the machine (`guest`), the program a peer runs
/// (`capture`), or the program foot runs for the serial line (`relay`).
/// Unset in the test itself.
pub const ROLE: &str = "ATOMOS_TERMINAL_PEERS_ROLE";

/// The variable that names the test, which the recorder starts its
/// program again by.
pub const TEST: &str = "ATOMOS_TERMINAL_PEERS_TEST";

/// The peers recorded, as their recordings are named.
pub const PEERS: [&str; 8] = [
    "linux-console",
    "foot",
    "kitty",
    "xterm",
    "vte",
    "tmux",
    "ssh",
    "serial",
];

/// A read of a peer's terminal: its bytes, and the time since the read
/// before it ended -- for the first of a row, since the key was typed or
/// the query written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// What the read gave.
    pub bytes: Vec<u8>,
    /// The time since the read before it, or since what was done.
    pub after: Duration,
}

/// A read as a recording's row writes it: its bytes in lower-case
/// hexadecimal, `@`, and the microseconds since the read before it.
impl std::fmt::Display for Read {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}@{}",
            atomos_hexadecimal::encode(&self.bytes),
            self.after.as_micros()
        )
    }
}

/// What came of one thing done at a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The mode the program had set: `normal`, `cursor-application`,
    /// `keypad-application`, `kitty-disambiguate`, `paste`, `mouse-sgr` or
    /// `focus`.
    pub mode: String,
    /// What was done: a key with the modifiers held (`shift+control+f5`,
    /// `num-lock+keypad-5`), a query's name, `paste`, a mouse's act
    /// (`press-left`) or focus's (`focus-out`).
    pub input: String,
    /// The reads that came of it, in order; none where nothing came.
    pub reads: Vec<Read>,
}

/// What one peer sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recording {
    /// The peer's name, one of [`PEERS`].
    pub peer: String,
    /// What the recording was made of and on, a line each, and each thing
    /// not recorded with why.
    pub header: Vec<String>,
    /// Its rows, in the order they were recorded.
    pub rows: Vec<Row>,
}

/// What a run of the recorder brought back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    /// Each peer's recording, in [`PEERS`]' order, those that could be
    /// made.
    pub recordings: Vec<Recording>,
    /// The documents the machine's packages carry that the run was asked
    /// to bring: kitty's specification of its keyboard protocol, as its
    /// package `kitty-doc` lays it, by its file's name.
    pub documents: Vec<(String, Vec<u8>)>,
}

/// Whether this program was started to play a part of the recorder, and
/// has played it: the test that starts the recorder asks it first, and
/// returns where it has.
///
/// # Panics
///
/// Where the part fails: the recorder hears its end.
#[must_use]
pub fn played() -> bool {
    match std::env::var(ROLE).as_deref() {
        Ok("guest") => {
            let test = std::env::var(TEST).expect("the recorder is told its test");
            guest::played(&test);
            true
        }
        Ok("capture") => {
            capture::played();
            true
        }
        Ok("relay") => {
            relay::played();
            true
        }
        _ => false,
    }
}

/// Debian 13's generic cloud image of 2026-12-17, its SHA-256 computed
/// from the file whose SHA-512 Debian's `SHA512SUMS` beside it gives
/// (`9f1a8c1f...8fb953c96`).
pub const IMAGE: Pinned = Pinned {
    source: "https://cloud.debian.org/images/cloud/trixie/20261217-2695/\
             debian-13-generic-amd64-20261217-2695.qcow2",
    sha256: "92a8719093c4412930e76414d0a45cda31015dad9a655654a7b30e5aa59ac745",
    size: 437_321_728,
};

/// A file another publishes, pinned: where it is, its SHA-256 and its size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pinned {
    /// Where it is.
    pub source: &'static str,
    /// Its SHA-256, in lower-case hexadecimal.
    pub sha256: &'static str,
    /// Its size, in bytes.
    pub size: u64,
}

/// What each unit of the machine says as it ends, before its name and its
/// result: `ATOMOS-TERMINAL-PEERS record success 0`. The machine's units are
/// the test's to write -- a unit's text is written by no source of the
/// product's (CONTRIBUTING §12, one unit writer) -- named `setup` and
/// `record`; the recording ends with `record`'s line, which says the
/// setup's failure as its own.
pub const ENDED: &str = "ATOMOS-TERMINAL-PEERS ";

/// What the machine's kernel says as it restarts.
const RESTARTED: &str = "reboot: Restarting system";

/// The disk the recorder writes what it recorded to, by its serial number.
pub const RECORDINGS: &str = "ATOMOS-RECORDINGS";

/// The disk the machine is handed the test's program on.
pub const PAYLOAD: &str = "ATOMOS-PAYLOAD";

/// Where the payload is mounted in the machine.
pub const MOUNTED: &str = "/run/payload";

/// The packages the machine installs from Debian's archive: the peers, the
/// compositor they draw on and its X server, its clipboard, what each peer
/// needs to start in a machine without a desktop, `kbd`'s `chvt`, and
/// `gsettings`, which switches GNOME Terminal's menu accelerator off.
pub const PACKAGES: &[&str] = &[
    "sway",
    "xwayland",
    "foot",
    "foot-terminfo",
    "kitty",
    "kitty-doc",
    "xterm",
    "gnome-terminal",
    "dbus-user-session",
    "tmux",
    "openssh-server",
    "openssh-client",
    "wl-clipboard",
    "kbd",
    "libglib2.0-bin",
    "libgl1-mesa-dri",
    "libegl-mesa0",
    "xkb-data",
    "fonts-dejavu-core",
];

/// The peers' bytes, recorded in a machine started from `image` -- the file
/// [`IMAGE`] pins -- in `workspace`, by `program`, the test's own program,
/// run again there to play its parts as its `units` say: systemd's
/// credentials, each a name and its value, which set the machine up and
/// start the recorder ([`ENDED`]). The payload it is handed, mounted at
/// [`MOUNTED`] from the disk [`PAYLOAD`] names, holds the program as
/// `recorder`, the network's `wired.network`, the resolver's `resolv.conf`
/// and the manager's `held.conf`. Its second and third serial lines are
/// joined to each other, by the socket `loop.sock` in `workspace`.
///
/// # Panics
///
/// Where the machine cannot be made or does not record: what it said is
/// in the message.
#[must_use]
pub fn recorded(
    image: &Path,
    workspace: &Path,
    program: &Path,
    units: &[(String, String)],
) -> Recorded {
    let payload = workspace.join("payload");
    std::fs::create_dir_all(&payload).expect("the payload's directory");
    std::fs::copy(program, payload.join("recorder")).expect("the program, into the payload");
    std::fs::write(
        payload.join("wired.network"),
        "[Match]\nType=ether\n\n[Network]\nDHCP=yes\n",
    )
    .expect("the machine's network, into the payload");
    // QEMU's user network's own resolver.
    std::fs::write(payload.join("resolv.conf"), "nameserver 10.0.2.3\n")
        .expect("the machine's resolver, into the payload");
    // Every key reaches the kernel's keyboard handler too, Control+Alt+Delete
    // among them, which asks systemd to restart the machine: its target
    // masked, and seven in two seconds not taken as an order to restart
    // regardless (systemd-system.conf(5), CtrlAltDelBurstAction=).
    std::fs::write(
        payload.join("held.conf"),
        "[Manager]\nCtrlAltDelBurstAction=none\n",
    )
    .expect("the manager's setting, into the payload");
    let out = workspace.join("recordings.raw");
    std::fs::File::create(&out)
        .and_then(|file| file.set_len(256 << 20))
        .expect("the recordings' disk, sparse");

    let db = crate::secure_boot::PROJECT
        .certificate
        .der()
        .expect("the project's certificate in DER");
    // Debian's shim is signed by Microsoft's UEFI CA, which this firmware
    // does not hold: Secure Boot is switched off, as an owner may leave it.
    let firmware = Firmware::enrolled(
        &atomos_qemu::variables::Enrolment {
            pk: &db,
            kek: &db,
            db: &[&db],
        },
        workspace,
    )
    .changed(workspace, "switched-off.vars.fd", |store| {
        store
            .set(
                "SecureBootEnable",
                atomos_qemu::variables::SECURE_BOOT_ENABLE_DISABLE,
                atomos_qemu::variables::SETTING,
                &[0],
            )
            .expect("the store has room for the switch");
    });
    let machine = Machine::start(
        &firmware,
        workspace,
        &atomos_qemu::machine::Machine {
            processors: std::num::NonZeroU32::new(4).expect("four"),
            memory: atomos_qemu::machine::mebibytes(6144),
            disks: vec![
                disk(image.to_owned(), Format::Qcow2, None, Written::Discarded),
                disk(
                    payload,
                    Format::Directory,
                    Some(PAYLOAD),
                    Written::Discarded,
                ),
                disk(out.clone(), Format::Raw, Some(RECORDINGS), Written::Kept),
            ],
            cards: vec![card(NETWORK_CARD, None, user_network())],
            credentials: units
                .iter()
                .map(|(name, value)| kept(workspace, name, value))
                .collect(),
            serial_loop: Some(workspace.join("loop.sock")),
            ..described(workspace)
        },
    );
    let said = machine
        .try_waiting_for(Timeout::Acceptance.duration(), |said| {
            // A restart ends the wait too: the units would run again in
            // the next boot, and the recordings would be of none.
            said.contains(&format!("{ENDED}record ")) || said.contains(RESTARTED)
        })
        .unwrap_or_else(|unheard| panic!("{}", unheard.told("the recorder's end")));
    drop(machine);
    assert!(
        said.contains(&format!("{ENDED}record success 0")),
        "the recorder did not end well:\n{said}"
    );
    let written = std::fs::read(&out).expect("the recordings' disk");
    guest::unbundled(&written)
        .unwrap_or_else(|error| panic!("{}\n{said}", atomos_error::said(&error)))
}

/// The disk of `file`, as `format` is, on virtio, answering with `serial`
/// where it has one and started from where it has none.
fn disk(file: PathBuf, format: Format, serial: Option<&str>, written: Written) -> Disk {
    Disk {
        file,
        format,
        bus: Bus::Virtio,
        slot: None,
        serial: serial.map(serial_number),
        written,
        boot_order: serial.is_none().then_some(0),
        block: BLOCK,
        physical: BLOCK,
    }
}

/// The credential `name`, `value`, kept in a file of `workspace`.
fn kept(workspace: &Path, name: &str, value: &str) -> Credential {
    Credential::kept(&workspace.join(format!("{name}.credential")), name, value)
        .unwrap_or_else(|why| panic!("{name}: {why}"))
}
