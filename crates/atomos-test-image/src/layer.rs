// SPDX-License-Identifier: Apache-2.0

//! The test's layer: the archive after the image's own in a test image's
//! initrd, which the kernel unpacks beside the image's and `atomos-init`
//! lays over the root before it enters it (Q-184) -- every file in it laid
//! by the [`Fitting`] it belongs to ([`Entry`]).
//!
//! Not a module of the build, and deliberately: none of this is part of the
//! system the configuration describes. §5 says a shipped image contains
//! neither the daemon nor anything that talks to it, and neither does the
//! root a test boots: it is the one that ships, byte for byte, and what is
//! tested is what ships.
//!
//! Every unit and every drop-in the layer makes of its own is rendered by
//! the modules' unit builder, in its case for the test's own units
//! (`atomos_modules::systemd::tested`, roadmap M3.259): the daemon that
//! answers the claims, the journal's hand-over, the access points and the
//! stand-in for atomos Setup, each held to the capabilities and families
//! the kernel recorded it using and to every wall of the baseline its case
//! does not lift with a reason; and what the test tells the image's own
//! units, a closed list of what none of them lifts a wall by. The builder
//! hands them back as files, which this layer lays, and places none in an
//! image. A fixture's files ([`Fitting::Fixtures`]) are laid as the test
//! that declared them wrote them: a test's own code, which no image ships.

use atomos_config::accounts::MACHINE_PIDS;
use atomos_engine::deliver::{COMMAND_LINE, TEST_LAYER, Testable};
use atomos_image_names::TEST_PARTS;
use atomos_initramfs::Content;
use atomos_journal::STREAM;
use atomos_modules::systemd::tested::{self, AtTheStop, TestSocket, TestUnit, Tester, Told, Word};
use atomos_program_manifest::Kind;
use atomos_test_world::{FIXTURES, TEST_SLICE};

use crate::fitting::{Aired, Fitting, Observer, SETUP_PROGRAM, TestFitting};

/// A file the unit builder renders for the test, as the layer lays it: its
/// path on the root, its mode -- a unit's text anyone reads, as the image's
/// own units; a link `0777`, as every tool writes one -- and what it is.
fn laid((path, rendered): tested::Laid) -> (String, u32, Content) {
    match rendered {
        tested::Rendered::Text(text) => (path, 0o644, Content::File(text.into_bytes())),
        tested::Rendered::Link(target) => (path, 0o777, Content::Symlink(target)),
    }
}

/// The files of the test's unit `unit`, as the unit module renders them
/// (`atomos_modules::systemd::tested::unit`).
#[expect(
    clippy::disallowed_methods,
    reason = "the test image's layer is the one place that has the unit module render a unit \
              of the test's own, which it lays in the archive no image that ships carries \
              (ci/owners.tsv, roadmap M3.259)"
)]
fn test_unit(unit: &TestUnit<'_>) -> Result<Vec<tested::Laid>, crate::Error> {
    Ok(tested::unit(unit)?)
}

/// A drop-in of the test's over the image's unit `unit`, as the unit
/// module renders it (`atomos_modules::systemd::tested::drop_in`).
#[expect(
    clippy::disallowed_methods,
    reason = "the test image's layer is the one place that has the unit module render a \
              drop-in of the test's over a unit of the image's, which it lays in the archive \
              no image that ships carries (ci/owners.tsv, roadmap M3.259)"
)]
fn test_drop_in(
    unit: &str,
    name: &str,
    because: &[&str],
    told: &[Told<'_>],
) -> Result<(String, String), crate::Error> {
    Ok(tested::drop_in(unit, name, because, told)?)
}

/// The file of the test's socket `socket`, as the unit module renders it
/// (`atomos_modules::systemd::tested::socket`).
#[expect(
    clippy::disallowed_methods,
    reason = "the test image's layer is the one place that has the unit module render a socket \
              of the test's own, which it lays in the archive no image that ships carries \
              (ci/owners.tsv, roadmap M3.259)"
)]
fn test_socket(socket: &TestSocket<'_>) -> Result<tested::Laid, crate::Error> {
    Ok(tested::socket(socket)?)
}

/// The file of the test's slice `name`, as the unit module renders it
/// (`atomos_modules::systemd::tested::slice`).
#[expect(
    clippy::disallowed_methods,
    reason = "the test image's layer is the one place that has the unit module render a slice \
              of the test's own, which it lays in the archive no image that ships carries \
              (ci/owners.tsv, roadmap M3.259)"
)]
fn test_slice(
    name: &str,
    because: &[&str],
    at_the_stop: AtTheStop<'_>,
) -> Result<tested::Laid, crate::Error> {
    Ok(tested::slice(name, because, at_the_stop)?)
}

/// Where journald is told, in a test image read on its second serial line,
/// to forward what it forwards to the console there by name
/// ([`journal_on_the_harness_line`]).
pub const JOURNAL_ON_THE_HARNESS_LINE: &str = "/etc/systemd/journald.conf.d/95-atomos-test.conf";

/// What [`JOURNAL_ON_THE_HARNESS_LINE`] says: the console journald forwards
/// to is the line the harness reads ([`atomos_image_names::HARNESS_TTY`]),
/// not `/dev/console`, which is the machine's screen there
/// ([`Fitting::Console`]). So the journal -- systemd's word of each unit,
/// and what every unit of the test's says, whose `journal+console` journald
/// forwards (journald.conf(5), `TTYPath=`) -- reaches the harness, and the
/// screen shows what the machine as it ships shows. A second path of
/// journal lines beside the machine's port, kept only while the harness's
/// waits on systemd's lines read this line: the block consolewaits moves
/// them onto the port, and this drop-in goes with it (the coordinator,
/// 2026-12-30).
#[must_use]
pub fn journal_on_the_harness_line() -> String {
    format!(
        "# Written by atomos for a test: the journal on the harness's serial line, the\n\
         # machine's console its screen.\n\
         [Journal]\nTTYPath={}\n",
        atomos_image_names::HARNESS_TTY
    )
}

/// Where `line` has the harness read the second serial line, journald told
/// to forward there by name ([`JOURNAL_ON_THE_HARNESS_LINE`]), the
/// machine's console staying its screen: a part of the daemon's. Nothing
/// where the harness reads the first, which is the console.
fn journal_told_the_harness_line(line: &str) -> Option<(String, u32, Content)> {
    (!crate::fitting::read_on_its_serial_console(line)).then(|| {
        (
            JOURNAL_ON_THE_HARNESS_LINE.to_owned(),
            0o644,
            Content::File(journal_on_the_harness_line().into_bytes()),
        )
    })
}

/// Where the assertion daemon goes in a test image: where a claim's script
/// runs it.
const DAEMON: &str = atomos_config::expectations::reading::TESTD;

/// And the claims it answers: the daemon's own `CLAIMS`.
const CLAIMS: &str = "/usr/lib/atomos/expectations";

/// And the networks the configuration declares, which the prober on the other
/// end of the wires reads (Q-144).
const NETWORKS: &str = "/usr/lib/atomos/networks";

/// And what it expects of the world beyond its way out, which the
/// prober stands for there -- and the files its operator's tests place,
/// which the daemon reads there.
const WORLD: &str = atomos_test_world::WORLD;

/// And how each claim is broken where its kind does not say (Q-230).
const BREAKERS: &str = "/usr/lib/atomos/breakers";

/// And the drop-in the daemon holds each unit a claim's breaker stops with
/// while the claim is asked (docs/boot/testd.md, "How each claim is
/// broken"; measurement 0392), copied over the unit as
/// `/run/systemd/system/<unit>.d/`[`HELD`]: [`held_stopped_drop_in`].
pub const HELD_STOPPED: &str = "/usr/lib/atomos/held-stopped.conf";

/// The name the daemon copies [`HELD_STOPPED`] by, in the directory of
/// drop-ins of the unit it holds.
pub const HELD: &str = "atomos-held.conf";

/// What [`HELD_STOPPED`] says, as the unit builder renders it: its one
/// condition is that the copy itself -- `%n` the unit's name, as systemd
/// expands it -- is not there, so that systemd skips every start of the
/// unit while it is, whoever asks.
///
/// # Errors
///
/// [`crate::Error::Unit`] where the builder refuses it.
#[expect(
    clippy::disallowed_methods,
    reason = "the test image's layer is the one place that has the unit module render the \
              drop-in the claims' daemon holds a unit stopped by (ci/owners.tsv, roadmap \
              M3.259)"
)]
pub fn held_stopped_drop_in() -> Result<String, crate::Error> {
    Ok(tested::held_stopped(HELD)?)
}

/// And the drop-in the daemon breaks a service's steadiness with
/// (`unit-steady`, docs/boot/testd.md, "How each claim is broken"), copied
/// over the service as `/run/systemd/system/<unit>.d/atomos-broken.conf`
/// while the claim is asked: [`ended_after_drop_in`].
pub const ENDED_AFTER: &str = "/usr/lib/atomos/ended-after.conf";

/// What [`ENDED_AFTER`] says, as the unit builder renders it: each run of
/// the service ends three seconds after it starts (`RuntimeMaxSec=`, its
/// result `timeout`), which the service's `Restart=on-failure` starts again
/// and its manager counts (systemd.service(5)); a program slow to stop is
/// killed a second after it is told to (`TimeoutStopSec=`), so that the
/// first restart comes within the breaking run's patience whatever the
/// program does.
///
/// # Errors
///
/// [`crate::Error::Unit`] where the builder refuses it.
#[expect(
    clippy::disallowed_methods,
    reason = "the test image's layer is the one place that has the unit module render the \
              drop-in the claims' daemon ends a service's runs by (ci/owners.tsv, roadmap \
              M3.259)"
)]
pub fn ended_after_drop_in() -> Result<String, crate::Error> {
    Ok(tested::ended_after(3, 1)?)
}

/// The daemon's unit, by its name.
const TESTD_UNIT: &str = "atomos-testd.service";

/// The port a machine under test hands its journal out on as it is
/// written, where its harness gives it one (docs/boot/testd.md, "Its
/// journal, as it is written"): the device udev names for the port QEMU
/// calls `de.ts13.atomos.journal` (`atomos_qemu::machine::JOURNAL_PORT`).
pub const JOURNAL_DEVICE: &str = "/dev/virtio-ports/de.ts13.atomos.journal";

/// The drop-in by which journald hands every entry it takes to
/// [`JOURNAL_LISTENED`], in its export format, as it takes it
/// (`ForwardToSocket=`, journald.conf(5)).
const JOURNAL_FORWARDED: &str = "/etc/systemd/journald.conf.d/50-atomos-test-journal.conf";

/// Where journald's entries are handed to: the socket of
/// [`JOURNAL_SOCKET_UNIT`], root's alone.
const JOURNAL_LISTENED: &str = "/run/atomos-test-journal.socket";

/// The socket unit that listens at [`JOURNAL_LISTENED`] where the machine
/// has the port, by its name: [`atomos_test_world::JOURNAL_HANDED`].
const JOURNAL_SOCKET_UNIT: &str = atomos_test_world::JOURNAL_HANDED;

/// The unit an instance of which copies journald's connection onto
/// [`JOURNAL_DEVICE`], by its name.
const JOURNAL_COPIER: &str = "atomos-test-journal@.service";

/// The rule that starts [`JOURNAL_SOCKET_UNIT`] as the port appears, and
/// only where it does: udev's word to systemd, `SYSTEMD_WANTS`, on the
/// port's device -- no wait for it, and nothing started on a machine whose
/// harness gave it none.
const JOURNAL_RULE: &str = "/etc/udev/rules.d/90-atomos-test-journal.rules";

/// The test's slice ([`TEST_SLICE`]) and the slice above it, each laid
/// without systemd's default dependencies: a slice's default dependencies
/// stop it, and with it every unit in it, as a stop of the machine begins,
/// and the hand-over of the journal runs until the stop's end.
const SLICES: [&str; 2] = ["atomos.slice", TEST_SLICE];

/// What a test's slice lives through the stop for ([`SLICES`]).
const SLICE_LIVES: AtTheStop<'static> = AtTheStop::LivesThrough(
    "the journal's hand-over in the test's slice runs until the stop's last unit has ended",
);

/// What the journal's socket and its copier live through the stop for
/// ([`journal_socket`], [`journal_copier`]).
const HAND_OVER_LIVES: AtTheStop<'static> = AtTheStop::LivesThrough(
    "journald hands the harness every entry until the stop's last unit has ended",
);

/// The authority the world's servers are certified by, as a test image
/// keeps it for a program that asks one of them over HTTPS: in a directory
/// of its own, which `SSL_CERT_DIR` names beside the machine's.
const CERTIFICATES_AUTHORITY: &str = "/usr/lib/atomos/test-world/authority.pem";

/// Where the time service's synchronising process is told the authority
/// the world's clock is certified by (decision 0207): a drop-in of the
/// test's over its unit, as for every other program of atomos's that asks
/// the world over TLS -- not the `trust` of its file, so that what the
/// image ships is the same file whether it is tested or not (Q-184).
/// Written wherever the world serves a clock: every machine keeps its clock
/// with the time service, one that serves time to its networks too.
const TIME_TRUSTS: &str = "atomos-time.service";

/// Where `atomos-dyndns`, asking the world's provider of its domain over
/// TLS -- dyndns2's update and `address_from` over HTTPS, an RFC 2136
/// update over DNS over TLS -- is told the authority that provider is
/// certified by: a drop-in of the test's over its unit (Q-135, Q-169).
const DYNDNS_TRUSTS: &str = "atomos-dyndns.service";

/// Where the daemon, whose claims ask the pages the project's tests name
/// over HTTPS, is told the authority the world that serves them in a test
/// is certified by (M1.7): a drop-in of the test's over its unit.
const TESTD_TRUSTS: &str = TESTD_UNIT;

/// Where `atomos-feeds`, fetching the DNS threat feeds over HTTPS from
/// the world that serves them in a test, is told the authority that world
/// is certified by (decision 0089): a drop-in of the test's over its unit.
const THREATS_TRUSTS: &str = "atomos-feeds.service";

/// Where `atomos-node`, shipping the journal to the receiver a test stands
/// at the address the project names (roadmap M7.5), is told the authority
/// the world certifies servers by, as its store would hold any other: a
/// drop-in of the test's over its unit, so that a receiver the world
/// certified is one the shipper's store would take -- and which it refuses,
/// taking the receiver by the project's root alone (decision 0122, item 7).
const TELEMETRY_TRUSTS: &str = "atomos-node-journal.service";

/// The same for `atomos-node ship-metrics`, where the machine ships its
/// metrics to the same receiver (roadmap M7.2): the same view of it.
const METRICS_TRUSTS: &str = "atomos-node-metrics.service";

/// The drop-in, without `.conf`, by which the test tells a unit of the
/// image's what it is to trust of the world.
const WORLD_DROP_IN: &str = "95-atomos-test-world";

/// The same, over the unit that sends the security events to the project's
/// security receiver (roadmap M7.55).
const SECURITY_TELEMETRY_TRUSTS: &str = "atomos-node-security.service";

/// Where a test stands the receiver a machine ships its journal to: on the
/// host, which a guest on QEMU's user network reaches at this address.
const RECEIVER_AT: &str = "10.0.2.2";

/// The names the shipper resolves in a test, which its drop-in lays over
/// `/etc/hosts` for its unit alone: the receiver's name, under the
/// project's domain as the project's CA certifies it (Q-365), at
/// [`RECEIVER_AT`] -- the world's resolver of a guest on QEMU's user
/// network is the host's, which knows no name of the project's.
const TELEMETRY_HOSTS: &str = "/usr/lib/atomos/test-world/hosts";

/// Where the resolver a machine that serves a network runs reads a fragment
/// of the test's own, after what atomos wrote: Unbound's.
const RESOLVER: &str = "/etc/unbound/atomos.d/90-atomos-test-world.conf";

/// Where that resolver, asking the world's resolvers over TLS (RFC 7858),
/// is told the authority the world certifies them by: a drop-in of the
/// test's over its unit.
const RESOLVER_TRUSTS: &str = "unbound.service";

/// Where the test's layer lists the access points the daemon stands for, a
/// line each: the network, the name it broadcasts, the passphrase and the
/// card of its wire, apart by tabs and escaped as the world's fields are.
/// Root's alone: it holds the passphrases.
const TEST_RADIOS: &str = "/usr/lib/atomos/test-radios";

/// The unit that stands the access points up before NetworkManager looks
/// for them.
const RADIOS_UNIT: &str = "atomos-test-radios.service";

/// The test's stand-in for atomos Setup's unit, in the test's layer.
const SETUP_UNIT: &str = "atomos-test-setup.service";

/// The test's stand-in for atomos Setup's definition of atomos's NV
/// indices's unit, in the test's layer.
const PROVISIONING_UNIT: &str = "atomos-test-setup-nv.service";

/// One entry of the test's layer: the fitting that lays it, its path in
/// the archive, its mode and what it is. Shown for debugging without a
/// file's bytes: the vault's copy, the radios' passphrases and the
/// operator's files are among them.
pub struct Entry {
    /// The fitting it belongs to.
    pub fitting: Fitting,
    /// Its path in the archive: below [`TEST_LAYER`], the root's path, but
    /// for the test's line, at [`COMMAND_LINE`].
    pub path: String,
    /// Its permission bits.
    pub mode: u32,
    /// What it is.
    pub content: Content,
}

impl std::fmt::Debug for Entry {
    /// The fitting, the path, the mode, and a file's size or a link's target.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut entry = formatter.debug_struct("Entry");
        entry
            .field("fitting", &self.fitting)
            .field("path", &self.path)
            .field("mode", &format_args!("{:o}", self.mode));
        match &self.content {
            Content::Directory => entry.field("content", &format_args!("a directory")),
            Content::File(bytes) => entry.field("content", &format_args!("{} bytes", bytes.len())),
            Content::Symlink(target) => entry.field("content", &format_args!("a link to {target}")),
        };
        entry.finish()
    }
}

/// The journal on the console as a drop-in of journald's, which the
/// daemon can take away for the attack round, as the kernel's parameter
/// could not be (measurement 0491): its path and its content.
fn journal_on_the_console() -> (&'static str, Content) {
    let (forwarding, forwarded) = atomos_test_world::JOURNAL_ON_THE_CONSOLE;
    (forwarding, Content::File(forwarded.as_bytes().to_vec()))
}

/// Every entry of the test's layer for `fitting`, of an image that says
/// `said` of itself in its sections, its test line `line` -- in the order the archive holds
/// them: the journal on the console, the daemon and its parts -- journald
/// told the harness's line where `line` has the harness read the second
/// serial line ([`JOURNAL_ON_THE_HARNESS_LINE`]) --, the tunnels' profiles with the test's
/// devices, the world's trust, the keyring's short periods, the updater's
/// words, the vault, the certificates a version is admitted by, the radios,
/// the stand-in for Setup, the files a test stands in with, the fixtures,
/// the record of the copies' sources, and the test's command line last.
///
/// # Errors
///
/// [`crate::Error::World`] where OpenSSL could not make the world's
/// authority, [`crate::Error::Device`] where it could not make a device's
/// key, and [`crate::Error::Unit`] where the unit builder refuses a unit or
/// a drop-in of the test's.
pub fn entries(
    fitting: &TestFitting<'_>,
    said: Testable<'_>,
    line: &str,
) -> Result<Vec<Entry>, crate::Error> {
    let mut out = Vec::new();
    let mut lay = |of: Fitting, path: &str, mode: u32, content: Content| {
        out.push(Entry {
            fitting: of,
            path: format!("{TEST_LAYER}{path}"),
            mode,
            content,
        });
    };
    let (forwarding, forwarded) = journal_on_the_console();
    lay(Fitting::JournalOnTheConsole, forwarding, 0o644, forwarded);
    for (path, mode, content) in daemon(fitting.daemon, said)?
        .into_iter()
        .chain(journal_told_the_harness_line(line))
    {
        lay(Fitting::Daemon, &path, mode, content);
    }
    for profile in the_tests_profiles(said.world)? {
        lay(
            Fitting::Devices,
            &format!("/{}", profile.path),
            profile.mode,
            Content::File(profile.contents.into_bytes()),
        );
    }
    for (path, content) in trusting_the_world(said.world)? {
        lay(
            Fitting::WorldTrust,
            &path,
            0o644,
            Content::File(content.into_bytes()),
        );
    }
    for (of, path, content) in told(fitting)? {
        lay(of, &path, 0o644, Content::File(content));
    }
    if let Some((path, content)) = vault_opened_late(said.claims)? {
        lay(
            Fitting::VaultOpenedLate,
            &path,
            0o644,
            Content::File(content.into_bytes()),
        );
    }
    // Where the image carries its vault: the test's copy of it, under the
    // run's own passphrase, root's alone as the image's own is.
    if let Some(vault) = fitting.vault {
        lay(
            Fitting::Vault,
            atomos_config::schema::vault::CARRIED,
            0o600,
            Content::File(vault.as_bytes().to_vec()),
        );
    }
    // The certificates a version is admitted by, the run's own key's among
    // them, over the image's list: what anyone may read, as the image's is.
    if let Some(signers) = fitting.signers {
        lay(
            Fitting::Signers,
            atomos_image::admission::SIGNERS,
            0o644,
            Content::File(signers.as_bytes().to_vec()),
        );
    }
    for (path, mode, content) in radios(fitting.aired)? {
        lay(Fitting::Radios, &path, mode, content);
    }
    for (made_by, path, mode, content) in units_of_the_test_s(fitting)? {
        lay(made_by, &path, mode, content);
    }
    // The session road: the one unit the compositor tells what the session
    // shows, the daemon's own, in the test's slice (D-20261227-1526-4).
    if let Some((path, marker)) = road(fitting.road) {
        lay(Fitting::Road, path, 0o644, marker);
    }
    // Each once: a file laid twice, or where another part lies, is refused
    // by the archive, never the last one taken.
    for file in fitting.laid {
        lay(Fitting::Laid, &file.path, file.mode, file.content.clone());
    }
    for (path, mode, content) in fixtures(fitting) {
        lay(Fitting::Fixtures, &path, mode, content);
    }
    // What each copy was copied from, for the daemon to hold the copies'
    // claims to (roadmap M3.227): root's alone, `0600`, as digests of the
    // operator's files are no other account's.
    if let Some(record) = fitting.sources {
        lay(
            Fitting::Sources,
            atomos_test_world::SOURCES,
            0o600,
            Content::File(record.as_bytes().to_vec()),
        );
    }
    // In a coverage run, each service measured told where its runtime
    // writes what of its code ran (decision 0277 §9).
    for service in &fitting.measured {
        let (path, text) = measured_drop_in(service)?;
        lay(
            Fitting::Measured,
            &path,
            0o644,
            Content::File(text.into_bytes()),
        );
    }
    out.push(parts_said(&out));
    // The test's line over the image's own, where `atomos-init` reads it:
    // the test image's kernel is given the test's line, and held to it.
    out.push(Entry {
        fitting: Fitting::CommandLine,
        path: COMMAND_LINE.to_owned(),
        mode: 0o644,
        content: Content::File(line.as_bytes().to_vec()),
    });
    Ok(out)
}

/// The session road's marker ([`Fitting::Road`]) where `observer` asks for
/// it, and what it holds: the daemon's unit in the test's slice, which the
/// daemon's unit runs in, by its group.
fn road(observer: Observer) -> Option<(&'static str, Content)> {
    (observer == Observer::Agent).then(|| {
        let marker = atomos_image_names::road(TEST_SLICE, TESTD_UNIT);
        (atomos_image_names::ROAD, Content::File(marker.into_bytes()))
    })
}

/// The index of every part of `laid` laid over the root, said where the
/// claim on what the start wrote reads them (STD-STRUCT-27): the layer
/// holds them as the start's own writes, and they are the test's. Each as
/// the root's path, the index's own among them, in order.
fn parts_said(laid: &[Entry]) -> Entry {
    let mut parts: Vec<&str> = laid
        .iter()
        .filter_map(|entry| entry.path.strip_prefix(TEST_LAYER))
        .chain([TEST_PARTS])
        .collect();
    parts.sort_unstable();
    Entry {
        fitting: Fitting::Daemon,
        path: format!("{TEST_LAYER}{TEST_PARTS}"),
        mode: 0o644,
        content: Content::File(
            parts
                .iter()
                .flat_map(|part| [*part, "\n"])
                .collect::<String>()
                .into_bytes(),
        ),
    }
}

/// The drop-in of a coverage run's over the unit of the machine's own
/// service `service` (decision 0277 §9, roadmap M3.155), a path and its
/// text: a state directory of the test's, which systemd makes the
/// service's own whoever it runs as and leaves after it stops, and the
/// variable that has Node.js write V8's coverage there as its process
/// exits -- what the daemon reads once it stopped the service. Every
/// service is told, whatever runs it: only the runtime the variable names
/// reads it, and which runtime runs a service is the machine's to say
/// ([`atomos_test_world::coverage`]). No line of atomos's is handed to an
/// interpreter (CONTRIBUTING §3, "Nothing makeshift ships").
///
/// # Errors
///
/// [`crate::Error::Unit`] where the unit builder refuses the drop-in: a
/// service's name that is no unit's.
pub fn measured_drop_in(service: &str) -> Result<(String, String), crate::Error> {
    let state = format!("{}/{service}", atomos_test_world::coverage::STATE);
    let directory = atomos_test_world::coverage::directory(service);
    test_drop_in(
        &format!("{service}.service"),
        "96-atomos-coverage",
        &[
            "where the service's runtime writes what of its code ran, which the test's daemon \
           reads once it stopped it (a coverage run)",
        ],
        &[Told::Measured {
            state: &state,
            variable: "NODE_V8_COVERAGE",
            value: &directory,
        }],
    )
}

/// The assertion daemon, what it reads and its unit, by their paths on the
/// root. The serial line it answers on carries no getty, as no image's
/// console does (D-20261226-1715): nothing hangs the line up or flushes
/// what it has not yet sent. And the hand-over of the journal to the
/// harness on its port ([`journal_handed_over`]).
///
/// The daemon's unit serves: its start ends once the program runs
/// (`Type=exec`), and nothing waits for it to be ready -- no unit is
/// ordered after it, and `multi-user.target` wants it alone. A oneshot's
/// start job would stay under way for the machine's whole life, and keep
/// systemd's timer of the jobs in progress waking PID 1 twice a second,
/// the machine "starting" until it stops (roadmap M0.466; speed-r14-3).
/// Stopped by an ordered stop -- a reboot a test asks for, a power off --
/// it ends by `SIGTERM`, which systemd counts as a clean end of every type
/// but a oneshot (systemd.service(5), `SuccessExitStatus=`); and it does
/// not remain active after its end, so that systemd says every end on the
/// console -- "Deactivated successfully" -- and the harness tells a stop it
/// ordered from a `SIGTERM` nobody did. Apart from every unit of the
/// machine's, in the test's slice, as the test's own: what a claim about
/// the machine's processes passes over. On the console as well as in the
/// journal -- journald's console, the harness's serial line -- for whoever
/// reads the machine; its judge reads what it says from its transcript, a
/// port of its own (docs/boot/testd.md, "Its transcript"). Everything it
/// starts runs at any process's weight again (its `weighed`).
///
/// # Errors
///
/// [`crate::Error::Unit`] where the unit builder refuses a unit.
fn daemon(program: &[u8], said: Testable<'_>) -> Result<Vec<(String, u32, Content)>, crate::Error> {
    let file =
        |path: &str, mode, bytes: &[u8]| (path.to_owned(), mode, Content::File(bytes.to_vec()));
    let mut out = vec![
        file(DAEMON, 0o755, program),
        file(CLAIMS, 0o644, said.claims.as_bytes()),
        file(NETWORKS, 0o644, said.networks.as_bytes()),
        file(WORLD, 0o644, said.world.as_bytes()),
        file(BREAKERS, 0o644, said.breakers.as_bytes()),
        file(HELD_STOPPED, 0o644, held_stopped_drop_in()?.as_bytes()),
        file(ENDED_AFTER, 0o644, ended_after_drop_in()?.as_bytes()),
    ];
    let units = test_unit(&TestUnit {
        tester: Tester::Claims,
        name: TESTD_UNIT,
        description: "Answer the claims this image was built from",
        kind: Kind::Exec,
        slice: TEST_SLICE,
        early: None,
        wants: &[],
        after: &["multi-user.target"],
        before: &[],
        bound_to: &[],
        conditions: &[],
        restarts: false,
        credentials: &[],
        start: &[Word::Said(DAEMON), Word::Said("verify"), Word::Said(CLAIMS)],
        called: None,
        connection: false,
        output: None,
        runtime: None,
        wanted_by: Some("multi-user.target"),
    })?;
    out.extend(units.into_iter().map(laid));
    out.extend(journal_handed_over()?);
    Ok(out)
}

/// The hand-over of the journal to the harness on its port
/// (docs/boot/testd.md, "Its journal, as it is written"), each file by its
/// path on the root: journald hands every entry it takes, as it takes it
/// and in its export format, which keeps every field, to a socket
/// ([`JOURNAL_FORWARDED`]); the socket listens where the machine has the
/// port, started by udev's rule as the port appears ([`JOURNAL_RULE`],
/// [`journal_socket`]), and an instance of [`journal_copier`] copies
/// journald's connection onto the port. journald writes to nothing it
/// holds open on a file system and runs until the stop's last unit has
/// ended, and so does the copier: the hand-over takes the stop of the
/// machine whole, its unmounts included, as it takes a start in which the
/// journal never reaches its file system. The test's slice and the one
/// above it are laid without their default dependencies ([`SLICES`]).
///
/// # Errors
///
/// [`crate::Error::Unit`] where the unit builder refuses a unit.
fn journal_handed_over() -> Result<Vec<(String, u32, Content)>, crate::Error> {
    let file =
        |path: &str, text: String| (path.to_owned(), 0o644, Content::File(text.into_bytes()));
    let mut out = vec![
        file(
            JOURNAL_FORWARDED,
            format!(
                "# The test image's: every entry journald takes, handed to the test's\n\
                 # harness as it is taken, where the harness gave the machine its port.\n\
                 [Journal]\n\
                 ForwardToSocket={JOURNAL_LISTENED}\n"
            ),
        ),
        laid(journal_socket()?),
    ];
    out.extend(journal_copier()?.into_iter().map(laid));
    out.push(file(JOURNAL_RULE, journal_rule()));
    for slice in SLICES {
        out.push(laid(test_slice(
            slice,
            &[
                "A slice of the test's, which the stop of the machine leaves to its end, so \
                 that the journal's hand-over in it runs until the stop's last unit has ended. \
                 Every unit in it that keeps systemd's default dependencies is stopped by its \
                 own.",
            ],
            SLICE_LIVES,
        )?));
    }
    Ok(out)
}

/// The name of the device unit of the journal's port, as systemd escapes
/// [`JOURNAL_DEVICE`].
const JOURNAL_DEVICE_UNIT: &str = "dev-virtio\\x2dports-de.ts13.atomos.journal.device";

/// [`JOURNAL_SOCKET_UNIT`]: the socket journald hands its entries to,
/// root's alone, bound to the port's device -- there only where the port
/// is, so that journald, which forwards an entry only where it can connect
/// and never waits for it, hands nothing out where nothing takes it.
/// Without systemd's default dependencies: a stop of the machine leaves it
/// listening. One connection at a time, journald's.
///
/// # Errors
///
/// [`crate::Error::Unit`] where the unit builder refuses it.
fn journal_socket() -> Result<tested::Laid, crate::Error> {
    test_socket(&TestSocket {
        name: JOURNAL_SOCKET_UNIT,
        description: "Take the journal journald hands the test's harness",
        early: Some(HAND_OVER_LIVES),
        bound_to: &[JOURNAL_DEVICE_UNIT],
        listens: JOURNAL_LISTENED,
    })
}

/// [`JOURNAL_COPIER`]: an instance for journald's connection, which is its
/// standard input, hands it onto the port, its standard output, which the
/// service manager opens for it -- the test daemon's `hand-journal`, which
/// writes the boot's entries journald forwarded to no one, read from its
/// journal, before the first it forwards, and then each as it comes (row
/// 8d6b2bf092; docs/boot/testd.md, "Its journal, as it is written"); an
/// instance keeps the last entry of the boot it handed over in a directory
/// of its own under `/run` ([`atomos_test_world::JOURNAL_COPIERS_RUN`]),
/// kept as it stops and emptied by the next boot, from which the next
/// connection's hands over. Without systemd's default dependencies, in the
/// test's slice ([`TEST_SLICE`]), which a shipped image never carries: a
/// stop of the machine leaves it to the stop's end, as it leaves journald;
/// and as root, named `@atomos-test-journal`, which systemd-shutdown spares
/// as it ends every process left at the machine's last moment (systemd's
/// "Storage Daemons for the Root File System", argv[0] beginning with
/// `@`): it copies on while journald, which drains what it was given before
/// it ends, writes, until journald closes the connection or the machine
/// ends -- killed with the rest, it lost the stop's last entries. Out of
/// the out-of-memory killer's reach, as the daemon is: journald waits for a
/// connection it writes to. What it says of itself goes to the kernel's
/// log, never the console: it lives through the stop, and a unit that holds
/// the console keeps systemd's job lines off it to the end (fe40f2065f2;
/// natpools on 7b51f0c9407). Without capabilities or a network, in a PID
/// namespace of its own (§12b) -- stopped, should anything stop it, by
/// `SIGKILL`, the one signal that reaches it there --, under §12's baseline
/// but for `ProcSubset=`, which hides the boot's id `journalctl` reads
/// ([`Tester::JournalHandOver`], the coordinator's rulings of 2026-12-27,
/// coretech-r15 Q4), its `/tmp` a file system of its own that no mount is
/// waited for to give (`PrivateTmp=disconnected`, the baseline's): the one
/// device it is granted is the port it writes to.
///
/// # Errors
///
/// [`crate::Error::Unit`] where the unit builder refuses it.
fn journal_copier() -> Result<Vec<tested::Laid>, crate::Error> {
    test_unit(&TestUnit {
        tester: Tester::JournalHandOver,
        name: JOURNAL_COPIER,
        description: "Hand the journal to the test's harness as journald takes it",
        kind: Kind::Simple,
        slice: TEST_SLICE,
        early: Some(HAND_OVER_LIVES),
        wants: &[],
        after: &[],
        before: &[],
        bound_to: &[],
        conditions: &[],
        restarts: false,
        credentials: &[],
        start: &[Word::Said(DAEMON), Word::Said("hand-journal")],
        called: Some("@atomos-test-journal"),
        connection: true,
        output: Some(JOURNAL_DEVICE),
        runtime: Some(atomos_test_world::JOURNAL_COPIERS_RUN),
        wanted_by: None,
    })
}

/// [`JOURNAL_RULE`]'s text.
fn journal_rule() -> String {
    format!(
        "# Written by atomos for a test: the journal to the harness, where it \
         gives the machine its port.\n\
         SUBSYSTEM==\"virtio-ports\", ATTR{{name}}==\"de.ts13.atomos.journal\", \
         TAG+=\"systemd\", ENV{{SYSTEMD_WANTS}}+=\"{}\"\n",
        atomos_test_world::JOURNAL_HANDED
    )
}

/// What a test image is told of the world, by each program that asks the
/// world for something it signs or certifies: the resolver the machine runs
/// where it serves a network, the key the world's names are signed with
/// (Q-151, Q-169); the time service, for the world's clock (Q-150),
/// beside every authority the machine trusts; `atomos-dyndns`, which asks
/// its domain's provider over TLS alone, for the provider the world stands
/// for (Q-135);
/// `atomos-feeds`, for the DNS threat feeds the world serves (decision
/// 0089); `atomos-node`, as its store would hold another authority than the
/// project's, which it must not take the receiver it ships the journal to
/// by (roadmap M7.5), and the receiver's name, at the host the test stands
/// it on; the daemon, where a claim asks a page the
/// project's tests name, which the world serves (M1.7), or a resolver over
/// TLS; and the resolver, where it asks the world's resolvers over TLS
/// (RFC 7858). OpenSSL, which
/// the program's HTTPS is (Q-237), the page's client, `dig`'s TLS and
/// Unbound's, looks a certificate up there by the hash of its subject, and
/// so finds the authority under that name too.
///
/// Unbound checks a resolver against the one bundle `tls-cert-bundle`
/// names, which `SSL_CERT_DIR` does not reach: told `tls-system-cert`
/// besides, it also asks OpenSSL's default places, where the variable puts
/// the world's authority -- beside the bundle the image's own configuration
/// names, which it still reads, as every other program here trusts the
/// authority beside the machine's.
///
/// Each file a path and what it holds, as the test's layer lays it over
/// the image -- public for the oracles that stand a machine's resolver in
/// the world as a test image does.
///
/// # Errors
///
/// [`crate::Error::World`] where OpenSSL could not make the world's
/// authority; [`crate::Error::Unit`] where the unit builder refuses a
/// drop-in.
pub fn trusting_the_world(world: &str) -> Result<Vec<(String, String)>, crate::Error> {
    use std::fmt::Write as _;

    let authority = atomos_engine::world::authority()?;
    let read = atomos_config::expectations::wire::world_read(world).unwrap_or_default();
    let over_tls = read
        .resolvers
        .iter()
        .any(|resolver| resolver.proven.is_some());
    let mut resolver = format!(
        "# Written by atomos for a test: the key of the world the prober serves.\n{}",
        atomos_engine::world::ANCHOR
    );
    if over_tls {
        resolver.push_str(
            "    # And the authority the world's resolvers are certified by, which the\n\
             \x20   # unit's SSL_CERT_DIR names beside the machine's own.\n\
             \x20   tls-system-cert: yes\n",
        );
    }
    let mut out = vec![(RESOLVER.to_owned(), resolver)];
    let keeps = read.keeper.is_some();
    let directory = CERTIFICATES_AUTHORITY.trim_end_matches("/authority.pem");
    // A drop-in over `unit` that tells it the authority `what` is
    // certified by, and `told` besides: its path and its text.
    let trusting = |unit: &str, what: &str, told: &[Told<'_>]| {
        let because = format!("the authority {what} is certified by");
        let trusts: Vec<Told<'_>> = std::iter::once(Told::Trusts(directory))
            .chain(told.iter().copied())
            .collect();
        test_drop_in(unit, WORLD_DROP_IN, &[&because], &trusts)
    };
    if keeps {
        out.push(trusting(
            DYNDNS_TRUSTS,
            "the world's provider of the domain",
            &[],
        )?);
    }
    let asked: Vec<&str> = [
        (!read.pages.is_empty()).then_some("the world that serves the pages the claims ask"),
        over_tls.then_some("each resolver of the world's a claim asks over TLS"),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !asked.is_empty() {
        out.push(trusting(TESTD_TRUSTS, &asked.join(", and "), &[])?);
    }
    if !read.feeds.is_empty() {
        out.push(trusting(
            THREATS_TRUSTS,
            "the world that serves the DNS threat feeds",
            &[],
        )?);
    }
    let clocked = !read.clocks.is_empty();
    if clocked {
        out.push(trusting(TIME_TRUSTS, "the world's clock", &[])?);
    }
    if over_tls {
        out.push(trusting(
            RESOLVER_TRUSTS,
            "each resolver of the world's it asks over TLS",
            &[],
        )?);
    }
    let ships = read.telemetry.is_some();
    if let Some(to) = &read.telemetry {
        // Each shipper's unit -- the journal's, the metrics' where the
        // machine ships them, and the security events' where the project
        // names a security receiver (roadmap M7.55) -- told the world's
        // authority and the receivers' names alike.
        let mut hosts = format!(
            "# Written by atomos for a test: the receivers, which the test stands on the \
             host.\n127.0.0.1\tlocalhost\n{RECEIVER_AT}\t{}\n",
            receiver_host(to)
        );
        if let Some(security) = &read.security {
            let _ = writeln!(hosts, "{RECEIVER_AT}\t{}", receiver_host(security));
        }
        let shippers = std::iter::once(TELEMETRY_TRUSTS)
            .chain(read.metered.then_some(METRICS_TRUSTS))
            .chain(read.security.is_some().then_some(SECURITY_TELEMETRY_TRUSTS));
        for shipper in shippers {
            out.push(trusting(
                shipper,
                "a receiver the shipper refuses",
                &[Told::Resolves(TELEMETRY_HOSTS)],
            )?);
        }
        out.push((TELEMETRY_HOSTS.to_owned(), hosts));
    }
    if keeps || ships || clocked || !asked.is_empty() || !read.feeds.is_empty() {
        out.push((
            format!(
                "{directory}/{}",
                atomos_engine::world::authority_looked_up_as()?
            ),
            authority.clone(),
        ));
        out.push((CERTIFICATES_AUTHORITY.to_owned(), authority));
    }
    Ok(out)
}

/// The host of a receiver's address `to` as the world's `/etc/hosts` names
/// it ([`atomos_config::schema::telemetry::host_of`]); nothing where it
/// names none, which the project's check refused before.
fn receiver_host(to: &str) -> String {
    atomos_config::schema::telemetry::host_of(&atomos_config::schema::address::Url::read(to))
        .unwrap_or_default()
}

/// The profiles of the machine's tunnels a test image lays over the image's,
/// each with the test's own device let in (Q-251): on each network of the
/// machine's own `WireGuard` makes that has room for one and whose profile
/// the build bound, the profile as the image holds it, byte for byte, and
/// the device's group after it -- its key made from the network's name, the
/// same at every run, its address the one the build set aside. What the
/// prober stands on such a network as where it was handed no file of a
/// device whose pair the build made. NetworkManager sets a tunnel's peers
/// from its profile at every start of it, so every start keeps the device,
/// as it keeps every peer the configuration names. Nothing where the
/// machine has no such network.
///
/// # Errors
///
/// [`crate::Error::Device`] where OpenSSL could not make a device's key,
/// and [`crate::Error::Profile`] where the profile cannot hold it.
fn the_tests_profiles(world: &str) -> Result<Vec<atomos_settings::File>, crate::Error> {
    let tunnels =
        atomos_config::expectations::wire::world_read(world).map_or_default(|world| world.tunnels);
    let mut out = Vec::new();
    for tunnel in tunnels {
        let (Some(aside), Some(profile)) = (tunnel.aside, tunnel.profile) else {
            continue;
        };
        let pair = atomos_cryptography::wireguard::Pair::the_tests(&tunnel.network)?;
        let device = atomos_settings::Peer::device(pair.public(), &aside);
        let laid = atomos_settings::with_peer(&tunnel.network, &profile, &device)?;
        out.push(laid);
    }
    Ok(out)
}

/// What the test tells the image's programs in their own configuration:
/// the long run's periods (Q-266) in the keyring's, written by the
/// keyring's own writer -- nothing else says them -- and the updater's
/// words on the console ([`updates_said`]), each where its fitting asks.
fn told(fitting: &TestFitting<'_>) -> Result<Vec<(Fitting, String, Vec<u8>)>, crate::Error> {
    let mut told = Vec::new();
    if fitting.short_certificate_periods {
        let keyring = atomos_keyring::configuration::Configuration {
            periods: atomos_keyring::periods::Periods::Short,
        };
        told.push((
            Fitting::ShortCertificatePeriods,
            atomos_keyring::configuration::FILE.to_owned(),
            keyring.written().into_bytes(),
        ));
    }
    if fitting.updates_said {
        for (path, text) in updates_said()? {
            told.push((Fitting::UpdatesSaid, path, text.into_bytes()));
        }
    }
    Ok(told)
}

/// Where each slot's writer of a machine an administrator pushes versions
/// to is told to say what it does on the console as well, which the
/// harness reads: a serial line it cannot log in on.
fn updates_said() -> Result<Vec<(String, String)>, crate::Error> {
    atomos_config::schema::update::SLOTS
        .into_iter()
        .map(|slot| {
            test_drop_in(
                &atomos_config::schema::update::writer(slot),
                "95-atomos-test",
                &["what the updater says, on the console too"],
                &[Told::SaidOnTheConsole],
            )
        })
        .collect()
}

/// The unit a test holds back ([`vault_opened_late`]) by a drop-in of the
/// test's over it: the keyring's.
const KEYRING_HELD_BACK: &str = atomos_config::schema::vault::KEYRING_UNIT;

/// How long the keyring is held back, in seconds: more than NetworkManager
/// takes from its start to a `PPPoE` session dialled -- a second and a
/// half, the session refused twenty times in it (the QEMU run of
/// 2026-12-25).
const HELD_BACK: u32 = 5;

/// The vault opened late ([`Fitting::VaultOpenedLate`]), where a claim of
/// `claims` -- the claims file, a claim's id first on each line -- asks
/// that a `PPPoE` session waits for its password
/// ([`atomos_config::expectations::DIALS_WITH_ITS_PASSWORD`]): the
/// keyring's start held back [`HELD_BACK`] seconds by a drop-in of the
/// test's, as a person types the passphrase late, or a hypervisor hands it
/// over late -- so that a session dialled before its password is there is
/// dialled while the vault is shut, and the claim sees the provider refuse
/// it. The image that ships opens its vault as soon as it can.
fn vault_opened_late(claims: &str) -> Result<Option<(String, String)>, crate::Error> {
    use atomos_config::expectations::DIALS_WITH_ITS_PASSWORD;
    if !claims
        .lines()
        .any(|claim| claim.starts_with(DIALS_WITH_ITS_PASSWORD))
    {
        return Ok(None);
    }
    let because = format!(
        "the vault opened late, so that a PPPoE session dialled before its password is there \
         is seen ({DIALS_WITH_ITS_PASSWORD})"
    );
    Ok(Some(test_drop_in(
        KEYRING_HELD_BACK,
        WORLD_DROP_IN,
        &[&because],
        &[Told::HeldBack(HELD_BACK)],
    )?))
}

/// What the test's layer holds for the access points it stands for, by
/// path: the kernel told to load `mac80211_hwsim` with two radios a
/// network, the machine's named for its networks -- and given the hardware
/// address each is bound to -- the list the daemon reads, and the unit that
/// has it stand them up. Nothing where the image joins no WLAN.
///
/// # Errors
///
/// [`crate::Error::Unit`] where the unit builder refuses the unit.
fn radios(aired: &[Aired<'_>]) -> Result<Vec<(String, u32, Content)>, crate::Error> {
    use std::fmt::Write as _;

    use atomos_test_world::escape;

    if aired.is_empty() {
        return Ok(Vec::new());
    }
    let file =
        |path: &str, mode, text: String| (path.to_owned(), mode, Content::File(text.into_bytes()));
    let mut out = vec![
        file(
            "/etc/modules-load.d/atomos-test-radios.conf",
            0o644,
            "# Written by atomos for a test: the simulated radios the test stands for\n\
             # the image's WLANs on.\nmac80211_hwsim\n"
                .to_owned(),
        ),
        file(
            "/etc/modprobe.d/atomos-test-radios.conf",
            0o644,
            format!(
                "# Written by atomos for a test: a radio for each WLAN the machine joins,\n\
                 # and one for its access point.\noptions mac80211_hwsim radios={}\n",
                aired.len() * 2
            ),
        ),
    ];
    let mut listed = String::new();
    for (index, network) in aired.iter().enumerate() {
        let given = network
            .port
            .map_or_default(|port| format!("MACAddressPolicy=none\nMACAddress={port}\n"));
        out.push(file(
            &format!("/etc/systemd/network/05-atomos-test-radio-{index}.link"),
            0o644,
            format!(
                "# Written by atomos for a test: the simulated radio that is the WLAN\n\
                 # {name}'s, ahead of the image's own file for the card it stands for.\n\
                 [Match]\nMACAddress={radio}\n\n[Link]\nName={name}\n{given}",
                name = network.network,
                radio = crate::fitting::simulated_radio(index),
            ),
        ));
        let _ = writeln!(
            listed,
            "{}\t{}\t{}\t{}",
            escape(network.network),
            escape(network.ssid),
            escape(network.passphrase),
            escape(network.wire)
        );
    }
    out.push(file(TEST_RADIOS, 0o600, listed));
    out.extend(
        test_unit(&TestUnit {
            tester: Tester::AccessPoints,
            name: RADIOS_UNIT,
            description: "Stand for the access points of the WLANs this image joins",
            kind: Kind::Standing,
            slice: TEST_SLICE,
            early: None,
            wants: &[],
            after: &["systemd-modules-load.service", "systemd-udevd.service"],
            before: &["NetworkManager.service", "wpa_supplicant.service"],
            bound_to: &[],
            conditions: &[],
            restarts: false,
            credentials: &[],
            start: &[
                Word::Said(DAEMON),
                Word::Said("air"),
                Word::Said(TEST_RADIOS),
            ],
            called: None,
            connection: false,
            output: None,
            runtime: None,
            wanted_by: Some("multi-user.target"),
        })?
        .into_iter()
        .map(laid),
    );
    Ok(out)
}

/// The fixtures' directory and each fixture the operator's tests place in
/// it: copied into place by the daemon just before each test is asked,
/// never laid over the root at boot, where a pool's dataset mounted on the
/// place would hide them. Root's alone, `0700`: no other account reads one
/// before or after its test, or runs one whose mode says it may, from
/// here.
fn fixtures(fitting: &TestFitting<'_>) -> Vec<(String, u32, Content)> {
    std::iter::once((FIXTURES.to_owned(), 0o700, Content::Directory))
        .chain(fitting.fixtures.iter().map(|fixture| {
            (
                format!("{FIXTURES}{}", fixture.to),
                fixture.mode,
                Content::File(fixture.content.to_vec()),
            )
        }))
        .collect()
}

/// What a test's layer lays for the journal's file sizes a test measures a
/// reader by ([`Fitting::JournalSizes`]), at rest, started on the daemon's
/// line (decision 0414, point 2): for each size, journald's configuration
/// of a namespace of its own -- `systemd-journald@.service`'s instance,
/// which reads `/etc/systemd/journald@<namespace>.conf` and not the
/// machine's (journald.conf(5)) -- the machine's own as it ships, but its
/// file size that size and no rate limit ([`namespace_configured`]); a
/// template whose instance of a namespace logs there and floods it with
/// the fitting's lines; and the unit that floods each namespace by its
/// unit, one after another, and reads each whole by turns, the fitting's
/// rounds, saying what it measured on the console. Root's, the flood in a
/// PID namespace of its own and the measurement, which asks systemd's
/// manager, in the machine's, saying why; each stopped by the one signal
/// that reaches it wherever it runs; in the test's slice, as every unit of
/// the test's.
fn journal_sizes(asked: crate::fitting::JournalSizes<'_>) -> Vec<(String, u32, Content)> {
    use atomos_test_world::fitted::{
        FLOOD, FLOOD_MOST, FLOOD_VERB, MEASURE, MEASURE_VERB, namespace,
    };

    let file = |path: String, text: String| (path, 0o644, Content::File(text.into_bytes()));
    let mut out: Vec<(String, u32, Content)> = asked
        .mebibytes
        .iter()
        .map(|mebibytes| {
            file(
                format!("/etc/systemd/journald@{}.conf", namespace(*mebibytes)),
                namespace_configured(asked.shipped, *mebibytes),
            )
        })
        .collect();
    let flood_most = FLOOD_MOST.as_secs();
    let lines = asked.lines;
    out.push(file(
        format!("/etc/systemd/system/{FLOOD}"),
        format!(
            "[Unit]\n\
             Description=Flood the journal's namespace %i for a measurement\n\
             Documentation=file:///usr/share/doc/atomos/testd.md\n\
             \n\
             [Service]\n\
             Type=oneshot\n\
             Slice={TEST_SLICE}\n\
             PrivatePIDs=yes\n\
             KillSignal=SIGKILL\n\
             # Its lines into the namespace's journal alone, every one of them.\n\
             LogNamespace=%i\n\
             LogRateLimitIntervalSec=0\n\
             # A oneshot's run is its start: bounded as one.\n\
             TimeoutStartSec={flood_most}\n\
             StandardOutput=journal\n\
             StandardError=journal+console\n\
             # By its stream (decision 0256): its program ends by itself.\n\
             UnsetEnvironment={STREAM}\n\
             ExecStart={DAEMON} {FLOOD_VERB} {lines}\n"
        ),
    ));
    let sizes: Vec<String> = asked.mebibytes.iter().map(u32::to_string).collect();
    out.push(file(
        format!("/etc/systemd/system/{MEASURE}"),
        format!(
            "[Unit]\n\
             Description=Measure what each file size of the journal costs a reader\n\
             Documentation=file:///usr/share/doc/atomos/testd.md\n\
             \n\
             [Service]\n\
             Type=exec\n\
             Slice={TEST_SLICE}\n\
             {MACHINE_PIDS}=it starts each flood by systemd's manager, whose private socket \
             a client reads the pid of and refuses where it is not seen (ENODATA)\n\
             KillSignal=SIGKILL\n\
             StandardOutput=journal+console\n\
             StandardError=journal+console\n\
             # By its stream (decision 0256): its program ends by itself.\n\
             UnsetEnvironment={STREAM}\n\
             ExecStart={DAEMON} {MEASURE_VERB} {} {lines} {}\n",
            asked.rounds,
            sizes.join(" ")
        ),
    ));
    out
}

/// journald's configuration for a namespace a reader is measured at
/// `mebibytes` a file by: the machine's as it ships (`shipped`), every
/// line of it, but two, each said where the shipped one says none -- its
/// `SystemMaxFileSize=`, which is that size; and its `RateLimitIntervalSec=`,
/// none, so that every line of the flood is kept. A unit's own
/// `LogRateLimitIntervalSec=0` is systemd's default, which it does not
/// hand to journald: a namespace's kept the burst of one interval alone,
/// 37,502 entries of 600,000 (QEMU, 2026-12-31), where the reader is
/// measured over a flood's every line.
fn namespace_configured(shipped: &str, mebibytes: u32) -> String {
    let changed = [
        ("SystemMaxFileSize=", format!("{mebibytes}M")),
        ("RateLimitIntervalSec=", "0".to_owned()),
    ];
    let mut text = String::from(
        "# Written by atomos for a test: the machine's journal at a file size a reader\n\
         # is measured by (decisions 0094 and 0100), in a namespace of its own, every\n\
         # line of its flood kept.\n",
    );
    let mut said = [false; 2];
    for line in shipped.lines() {
        let setting = line.trim_start();
        let found = changed
            .iter()
            .zip(said.iter_mut())
            .find(|((key, _), _)| setting.starts_with(key));
        match found {
            Some(((key, value), said)) => {
                text.push_str(key);
                text.push_str(value);
                *said = true;
            }
            None => text.push_str(line),
        }
        text.push('\n');
    }
    for ((key, value), said) in changed.iter().zip(said) {
        if !said {
            text.push_str(key);
            text.push_str(value);
            text.push('\n');
        }
    }
    text
}

/// The drop-in a test's layer lays over the person's session's unit for a
/// compositor taken over ([`Fitting::CompositorTakenOver`]): the daemon's
/// stand-in run the `way` it names in the compositor's place, in the
/// session's own unit -- in the person's name, with the session's PAM and
/// logind's session -- from the machine's start, laid at rest (decision
/// 0414, point 2). Named after the unit's own drop-ins, so that it is read
/// last and its `ExecStart=` is the one that stands; the rest of the unit
/// as shipped, its watchdog among it, which the stand-in feeds.
fn taken_over(way: atomos_test_world::fitted::TakenOver) -> (String, u32, Content) {
    (
        format!(
            "/etc/systemd/system/{}.service.d/96-atomos-test-taken-over.conf",
            atomos_config::schema::desktop::SESSION
        ),
        0o644,
        Content::File(
            format!(
                "# Written by atomos for a test: a compositor taken over (decision 0293).\n\
                 [Service]\n\
                 # It says READY=1, feeds the watchdog and holds the console.\n\
                 ExecStart=\n\
                 ExecStart={DAEMON} {} {}\n",
                atomos_test_world::fitted::TAKEN_OVER_VERB,
                way.word()
            )
            .into_bytes(),
        ),
    )
}

/// The units a test's layer lays beyond the daemon's, each with the
/// fitting that lays it: the stand-in for atomos Setup
/// ([`Fitting::SetupStandIn`]), then those laid at rest, which the daemon
/// starts on its line (decision 0414, points 2 and 4) -- the journal's
/// sizes ([`Fitting::JournalSizes`]), a compositor taken over
/// ([`Fitting::CompositorTakenOver`]), and the loads in a person's slice
/// ([`Fitting::SessionLoads`]).
fn units_of_the_test_s(
    fitting: &TestFitting<'_>,
) -> Result<Vec<(Fitting, String, u32, Content)>, crate::Error> {
    let made_by = |fitting: Fitting| {
        move |(path, mode, content): (String, u32, Content)| (fitting, path, mode, content)
    };
    let mut out: Vec<(Fitting, String, u32, Content)> = standing_in_for_setup(fitting)?
        .into_iter()
        .map(made_by(Fitting::SetupStandIn))
        .collect();
    out.extend(
        fitting
            .journal_sizes
            .map_or_else(Vec::new, journal_sizes)
            .into_iter()
            .map(made_by(Fitting::JournalSizes)),
    );
    out.extend(
        fitting
            .taken_over
            .map(taken_over)
            .map(made_by(Fitting::CompositorTakenOver)),
    );
    out.extend(
        session_loads(fitting.session_loads)
            .into_iter()
            .map(made_by(Fitting::SessionLoads)),
    );
    Ok(out)
}

/// The loads a test's layer lays in a person's slice
/// ([`Fitting::SessionLoads`]), each as [`session_load`] lays it.
fn session_loads(loads: &[crate::fitting::SessionLoad]) -> Vec<(String, u32, Content)> {
    loads.iter().flat_map(|load| session_load(*load)).collect()
}

/// A load a test's layer lays in a person's slice
/// ([`Fitting::SessionLoads`]), units of every person's own service manager
/// (`/etc/systemd/user`), at rest until the daemon asks for it: a socket
/// unit her manager listens on from each of its starts (`sockets.target`),
/// in her runtime directory and hers and root's alone
/// ([`atomos_test_world::fitted::line_of`]), and the load, an instance of
/// which her manager starts by itself for each connection it accepts, the
/// connection its standard input and output (systemd.socket(5),
/// `Accept=yes`) -- the daemon connects as root, asks no manager of hers
/// and takes on no one's identity (decision 0414, points 2 and 4;
/// CONTRIBUTING §7). The ballast a breaker of a memory budget lays holds as
/// many MiB as root says on the line -- bytes no compressor shrinks, so
/// that zram keeps none of it for less --, says so there, is started once it
/// holds them all (`Type=notify`), and ends once the line's input ends.
fn session_load(load: crate::fitting::SessionLoad) -> Vec<(String, u32, Content)> {
    use atomos_test_world::fitted::{BALLAST, BALLAST_SERVICE, line_of};

    match load {
        crate::fitting::SessionLoad::Ballast => {
            let socket = format!("/etc/systemd/user/{BALLAST}");
            vec![
                (
                    socket.clone(),
                    0o644,
                    Content::File(
                        format!(
                            "[Unit]\n\
                             Description=Hear the test's daemon ask for a ballast in the \
                             person's slice\n\
                             Documentation=file:///usr/share/doc/atomos/testd.md\n\
                             \n\
                             [Socket]\n\
                             ListenStream=%t/{line}\n\
                             SocketMode=0600\n\
                             Accept=yes\n\
                             MaxConnections=1\n",
                            line = line_of(BALLAST),
                        )
                        .into_bytes(),
                    ),
                ),
                (
                    format!("/etc/systemd/user/sockets.target.wants/{BALLAST}"),
                    0o777,
                    Content::Symlink(socket),
                ),
                (
                    format!("/etc/systemd/user/{BALLAST_SERVICE}"),
                    0o644,
                    Content::File(
                        format!(
                            "[Unit]\n\
                             Description=Ballast of the MiB the test's daemon asks in the \
                             person's slice, for a breaker of a memory budget\n\
                             Documentation=file:///usr/share/doc/atomos/testd.md\n\
                             \n\
                             [Service]\n\
                             Type=notify\n\
                             NotifyAccess=main\n\
                             StandardInput=socket\n\
                             StandardOutput=socket\n\
                             StandardError=journal\n\
                             # By its stream (decision 0256): its program ends by itself.\n\
                             UnsetEnvironment={STREAM}\n\
                             ExecStart={DAEMON} fill-memory --held-as-asked\n"
                        )
                        .into_bytes(),
                    ),
                ),
            ]
        }
    }
}

/// What a test's layer adds to stand in for atomos Setup
/// ([`TestFitting::setup`], [`TestFitting::provisioning`]): its program,
/// once, and the units of the installation and of the NV indices asked for.
///
/// # Errors
///
/// [`crate::Error::Unit`] where the unit builder refuses a unit.
fn standing_in_for_setup(
    fitting: &TestFitting<'_>,
) -> Result<Vec<(String, u32, Content)>, crate::Error> {
    let program = fitting
        .setup
        .map(|(program, _)| program)
        .or(fitting.provisioning.map(|(program, _)| program));
    let mut out: Vec<(String, u32, Content)> = program
        .map(|program| {
            (
                SETUP_PROGRAM.to_owned(),
                0o755,
                Content::File(program.to_vec()),
            )
        })
        .into_iter()
        .collect();
    if let Some((_, way)) = fitting.setup {
        out.extend(setup_stand_in(way)?.into_iter().map(laid));
    }
    if let Some((_, installed)) = fitting.provisioning {
        out.extend(provisioning_stand_in(installed)?.into_iter().map(laid));
    }
    Ok(out)
}

/// What every unit of the stand-in for atomos Setup starts after: every
/// unit of systemd's that measures into a PCR or makes the storage key
/// before `sysinit.target`.
const AFTER_THE_TPM_S_UNITS: [&str; 5] = [
    "tpm2.target",
    "systemd-tpm2-setup-early.service",
    "systemd-tpm2-setup.service",
    "systemd-pcrmachine.service",
    "systemd-pcrfs-root.service",
];

/// The stand-in for atomos Setup's unit ([`TestFitting::setup`]) for a
/// vault that opens `way`, and the link that starts it with
/// `sysinit.target`: where the ESP keeps no seal -- or, where a passphrase
/// opens the vault, no key wrap -- the first start, its program installs
/// the device's vault as Setup does, through `atomos-tpm`'s one way: the
/// vault the image carries opened once with the unlock key it is handed,
/// the device's own key made, the vault's master key wrapped under it and
/// the key escrowed to the recovery key the image carries put beside the
/// seal's place, and last the key sealed under the moment of the next
/// start, or wrapped under the image's key (D-20261224-0120). Where the
/// TPM opens the vault the machine starts again, as Setup's installation
/// ends, since the seal opens in the moment of the next start alone; where
/// a passphrase opens it, nothing binds the key wrap to a start, and the
/// start goes on as the machine's first. Everything after it is the
/// machine's own -- the keyring opening the seal in the moment, or the key
/// wrap with the passphrase, at every start, none writing anything. Before
/// the keyring's units, after every unit of systemd's that measures into a
/// PCR or makes the storage key before `sysinit.target`
/// ([`AFTER_THE_TPM_S_UNITS`]), and after the journal's hand-over listens,
/// which it wants: the stop it asks for is judged from the journal the
/// harness is handed. Not left active, so that its success is the end that
/// starts the machine again where it does; and stopped as the machine stops,
/// a start of it still queued then given up, so that it never runs inside
/// the stop (natpools' shutdown test on 3147001b3c3).
///
/// # Errors
///
/// [`crate::Error::Unit`] where the unit builder refuses it.
fn setup_stand_in(
    way: atomos_config::schema::vault::Unlock,
) -> Result<Vec<tested::Laid>, crate::Error> {
    use atomos_config::schema::update::RECOVERY;
    use atomos_config::schema::vault::{
        CARRIED, EARLY_UNIT, KEYRING_UNIT, SEALED, Unlock, WRAPPED,
    };

    use crate::fitting::SETUP_CREDENTIAL;
    let credential = format!("%d/{SETUP_CREDENTIAL}");
    // The TPM's way ends with the seal, sealed under the image's PCR public
    // key for the next start, which it starts; a passphrase's with the key
    // wrap, which needs neither.
    let (ended, kept, again) = match way {
        Unlock::Tpm => (SEALED, "seal it to the TPM", true),
        Unlock::Passphrase | Unlock::Hypervisor => {
            (WRAPPED, "wrap it under the image's key", false)
        }
    };
    let mut start = vec![
        Word::Said(SETUP_PROGRAM),
        Word::Said(if again { "tpm" } else { "passphrase" }),
        Word::Expanded(&credential),
        Word::Said(CARRIED),
        Word::Said(RECOVERY),
    ];
    if again {
        start.push(Word::Said("/run/systemd/tpm2-pcr-public-key.pem"));
    }
    start.push(Word::Said(SEALED));
    let description = format!("Stand in for atomos Setup: make the device's key and {kept} once");
    let unless = format!("!{ended}");
    let handed = atomos_test_world::JOURNAL_HANDED;
    let after: Vec<&str> = AFTER_THE_TPM_S_UNITS
        .into_iter()
        .chain(std::iter::once(handed))
        .collect();
    test_unit(&TestUnit {
        tester: Tester::SetupStandIn,
        name: SETUP_UNIT,
        description: &description,
        kind: Kind::Oneshot,
        slice: TEST_SLICE,
        early: Some(AtTheStop::GivesWay),
        wants: &[(
            handed,
            "The stop it asks for is judged from the journal the harness is handed, so the \
             hand-over listens before it begins.",
        )],
        after: &after,
        before: &[KEYRING_UNIT, EARLY_UNIT, "sysinit.target"],
        bound_to: &[],
        conditions: &[("ConditionPathExists", &unless)],
        restarts: again,
        credentials: &[SETUP_CREDENTIAL],
        start: &start,
        called: None,
        connection: false,
        output: None,
        runtime: None,
        wanted_by: Some("sysinit.target"),
    })
}

/// The stand-in for atomos Setup's definition of atomos's NV indices
/// ([`TestFitting::provisioning`], decision 0094 as amended 2026-12-26), and
/// the link that starts it with `sysinit.target`, `installed` the count of
/// the installed version's day: at every start, before the minimum is read
/// and the brake's anchor kept, `atomos-test-setup nv <installed>` defines
/// every index of atomos's as Setup does at installation -- the minimum
/// counted to `installed`, the record written under the policy of this
/// start's PCR 7, which a test machine, enrolling nothing, keeps -- where the
/// TPM holds no index at any of atomos's handles, and lays nothing on a
/// machine installed already, whatever a test took away since -- but
/// finishes a lay cut off before its end, by this unit's `SIGKILL` or
/// refused, every index there and the record never written. After every
/// unit of systemd's that measures into a PCR or makes the storage key
/// before `sysinit.target`, as the seal's stand-in, and before it: the
/// seal's success starts the machine again (`SuccessAction=reboot`), which
/// would end a definition still queued, so that Setup's start does both.
/// Stopped as the machine stops, as its slice stopped it once: left active,
/// it would hold the console, where it says what it defined, and keep
/// systemd's job lines off it to the stop's end.
///
/// # Errors
///
/// [`crate::Error::Unit`] where the unit builder refuses it.
fn provisioning_stand_in(installed: u64) -> Result<Vec<tested::Laid>, crate::Error> {
    use atomos_config::schema::update::{BRAKE_CLOCK, FLOOR};
    let installed = installed.to_string();
    test_unit(&TestUnit {
        tester: Tester::IndicesStandIn,
        name: PROVISIONING_UNIT,
        description: "Stand in for atomos Setup: define atomos's NV indices in the TPM",
        kind: Kind::Standing,
        slice: TEST_SLICE,
        early: Some(AtTheStop::GivesWay),
        wants: &[],
        after: &AFTER_THE_TPM_S_UNITS,
        before: &[FLOOR, BRAKE_CLOCK, SETUP_UNIT, "sysinit.target"],
        bound_to: &[],
        conditions: &[],
        restarts: false,
        credentials: &[],
        start: &[
            Word::Said(SETUP_PROGRAM),
            Word::Said(atomos_test_world::SETUP_NV),
            Word::Said(&installed),
        ],
        called: None,
        connection: false,
        output: None,
        runtime: None,
        wanted_by: Some("sysinit.target"),
    })
}

#[cfg(test)]
mod tests {
    use atomos_engine::deliver::{TEST_LAYER, Testable};
    use atomos_initramfs::Content;

    use super::{
        JOURNAL_COPIER, JOURNAL_DEVICE, JOURNAL_ON_THE_HARNESS_LINE, JOURNAL_SOCKET_UNIT,
        TEST_SLICE, TESTD_UNIT, entries, journal_copier, journal_on_the_harness_line,
        provisioning_stand_in, setup_stand_in, vault_opened_late,
    };
    use crate::fitting::{Fitting, Observer, TestFitting};

    /// The one unit file `laid` holds, beside its links: its path and its
    /// text.
    fn the_unit(laid: &[atomos_modules::systemd::tested::Laid]) -> (String, String) {
        use atomos_modules::systemd::tested::Rendered;
        let units: Vec<(String, String)> = laid
            .iter()
            .filter_map(|(path, rendered)| match rendered {
                Rendered::Text(text) => Some((path.clone(), text.clone())),
                Rendered::Link(_) => None,
            })
            .collect();
        assert_eq!(units.len(), 1, "{laid:?}");
        units.into_iter().next().unwrap_or_default()
    }

    /// The text of the one unit file `laid` holds, beside its links.
    fn text(laid: &[atomos_modules::systemd::tested::Laid]) -> String {
        the_unit(laid).1
    }

    /// Requirement: the unit that hands the journal onto the harness's port
    /// carries §12's baseline, each directive once, but for the one line
    /// `journalctl` cannot run under (`ProcSubset=`), and is granted the one
    /// device it writes to (the coordinator's ruling of 2026-12-27,
    /// coretech-r15 Q4); an instance for journald's connection, started by
    /// its socket alone, spared at the machine's last moment by its name,
    /// keeping the last entry it handed over in a directory of its own.
    /// Technique: one case a directive of the baseline. Oracle:
    /// `atomos_program_manifest::BASELINE`, the baseline every unit atomos
    /// writes carries.
    #[test]
    fn the_journal_s_hand_over_carries_the_baseline_but_one_line_and_one_device() {
        let laid = journal_copier().expect("rendered");
        assert_eq!(laid.len(), 1, "started by its socket alone: no link");
        let (path, unit) = the_unit(&laid);
        assert_eq!(path, format!("/etc/systemd/system/{JOURNAL_COPIER}"));
        let said = |name: &str| -> Vec<&str> {
            unit.lines()
                .filter(|line| {
                    line.split_once('=')
                        .is_some_and(|(directive, _)| directive == name)
                })
                .collect()
        };
        for (directive, value) in atomos_program_manifest::BASELINE {
            if *directive == "ProcSubset" {
                assert!(said(directive).is_empty(), "{unit}");
            } else {
                assert_eq!(said(directive), [format!("{directive}={value}")], "{unit}");
            }
        }
        assert_eq!(
            said("DeviceAllow"),
            [format!("DeviceAllow={JOURNAL_DEVICE} w")]
        );
        assert_eq!(
            said("ExecStart"),
            ["ExecStart=@/usr/lib/atomos/atomos-testd @atomos-test-journal hand-journal"]
        );
        assert_eq!(
            [
                said("RuntimeDirectory"),
                said("RuntimeDirectoryMode"),
                said("RuntimeDirectoryPreserve"),
            ],
            [
                ["RuntimeDirectory=atomos-test-journal"],
                ["RuntimeDirectoryMode=0700"],
                ["RuntimeDirectoryPreserve=yes"],
            ]
        );
        assert_eq!(said("StandardInput"), ["StandardInput=socket"]);
        assert_eq!(said("CapabilityBoundingSet"), ["CapabilityBoundingSet="]);
        assert_eq!(said("DynamicUser"), Vec::<&str>::new());
    }

    /// Whether `unit` holds the console through a stop of the machine: laid
    /// without systemd's default dependencies and never stopped by the stop
    /// (`Conflicts=shutdown.target`), left active -- a service that runs on,
    /// or a oneshot that remains after it ran -- and writing to the console
    /// or a terminal. Such a unit keeps systemd's ephemeral job lines ("A
    /// stop job is running", "Job .../stop running") off the console to the
    /// stop's end.
    fn holds_the_console_through_the_stop(unit: &str) -> bool {
        let has = |line: &str| unit.lines().any(|said| said.trim() == line);
        let lives = has("DefaultDependencies=no")
            && !unit
                .lines()
                .any(|said| said.starts_with("Conflicts=") && said.contains("shutdown.target"));
        let stays = !has("Type=oneshot") || has("RemainAfterExit=yes");
        let console = unit.lines().any(|said| {
            said.starts_with("TTYPath=")
                || ["StandardInput=", "StandardOutput=", "StandardError="]
                    .iter()
                    .any(|directive| {
                        said.strip_prefix(directive)
                            .is_some_and(|to| to.contains("console") || to.starts_with("tty"))
                    })
        });
        lives && stays && console
    }

    /// Requirement: no unit of a test image that lives through the
    /// machine's stop holds the console, so that systemd's job lines reach
    /// the harness's serial line while it stops -- a test of a stop waits
    /// on them (pools' shutdown test, natpools on 7b51f0c9407, where
    /// fe40f2065f2's slices kept the NV stand-in and the journal's
    /// hand-over alive and on the console). Technique: every unit the layer
    /// lays, the stand-ins for Setup of each way, and the hand-over; the
    /// breakers, each as it was. Oracle: systemd's manager, which leaves
    /// its ephemeral status out while a unit may touch the console.
    #[test]
    fn no_unit_that_lives_through_the_stop_holds_the_console() {
        let said = Testable {
            claims: "",
            networks: "",
            world: "",
            breakers: "",
        };
        let mut units: Vec<(String, String)> =
            entries(&TestFitting::alone(b"the daemon"), said, "the test's line")
                .expect("laid")
                .into_iter()
                .filter(|entry| entry.path.ends_with(".service"))
                .filter_map(|entry| match entry.content {
                    Content::File(bytes) => {
                        Some((entry.path, String::from_utf8_lossy(&bytes).into_owned()))
                    }
                    _ => None,
                })
                .collect();
        let copier = text(&journal_copier().expect("rendered"));
        let provisioning = text(&provisioning_stand_in(1).expect("rendered"));
        units.push(("the journal's hand-over".to_owned(), copier.clone()));
        units.push(("the NV indices' stand-in".to_owned(), provisioning.clone()));
        for way in [
            atomos_config::schema::vault::Unlock::Passphrase,
            atomos_config::schema::vault::Unlock::Tpm,
            atomos_config::schema::vault::Unlock::Hypervisor,
        ] {
            units.push((
                format!("Setup's stand-in, {way:?}"),
                text(&setup_stand_in(way).expect("rendered")),
            ));
        }
        for (name, unit) in &units {
            assert!(!holds_the_console_through_the_stop(unit), "{name}:\n{unit}");
        }
        // The breakers: the stand-in left to its slice, and the hand-over
        // on the console, as fe40f2065f2 laid them.
        let left = provisioning.replace("Conflicts=shutdown.target\n", "");
        assert!(holds_the_console_through_the_stop(&left), "{left}");
        let on_the_console =
            copier.replace("StandardError=kmsg\n", "StandardError=journal+console\n");
        assert!(
            holds_the_console_through_the_stop(&on_the_console),
            "{on_the_console}"
        );
    }

    /// Whether `unit` gives way to a stop of the machine: stopped by it
    /// (`Conflicts=shutdown.target`) and ordered before it
    /// (`Before=shutdown.target`), so that a start of it still queued as
    /// the stop begins is given up.
    fn gives_way_to_the_stop(unit: &str) -> bool {
        ["Conflicts=shutdown.target", "Before=shutdown.target"]
            .iter()
            .all(|line| unit.lines().any(|said| said.trim() == *line))
    }

    /// Requirement: every unit the test layer lays without systemd's
    /// default dependencies gives way to a stop of the machine, or says in
    /// itself why it lives through it -- the test's slices and the journal's
    /// hand-over alone, which carry the journal to the stop's end. A start
    /// queued before the stop then never runs inside it (natpools' shutdown
    /// test on 3147001b3c3: Setup's stand-in started in the stop by a job
    /// queued before it). Technique: every entry the layer lays, oneshots
    /// included, the stand-ins for Setup of each way and the NV indices';
    /// the breaker, Setup's stand-in as it was. Oracle: systemd's manager,
    /// which gives up a queued start of a unit that conflicts with the
    /// stop's target.
    #[test]
    fn every_unit_without_default_dependencies_gives_way_to_the_stop_or_says_why() {
        let said = Testable {
            claims: "",
            networks: "",
            world: "",
            breakers: "",
        };
        let mut units: Vec<(String, String)> =
            entries(&TestFitting::alone(b"the daemon"), said, "the test's line")
                .expect("laid")
                .into_iter()
                .filter_map(|entry| match entry.content {
                    Content::File(bytes) => {
                        Some((entry.path, String::from_utf8_lossy(&bytes).into_owned()))
                    }
                    _ => None,
                })
                .filter(|(_, text)| text.lines().any(|line| line == "DefaultDependencies=no"))
                .collect();
        units.push((
            "the NV indices' stand-in".to_owned(),
            text(&provisioning_stand_in(1).expect("rendered")),
        ));
        for way in [
            atomos_config::schema::vault::Unlock::Passphrase,
            atomos_config::schema::vault::Unlock::Tpm,
            atomos_config::schema::vault::Unlock::Hypervisor,
        ] {
            units.push((
                format!("Setup's stand-in, {way:?}"),
                text(&setup_stand_in(way).expect("rendered")),
            ));
        }
        let mut living: Vec<&str> = Vec::new();
        for (name, unit) in &units {
            if unit
                .lines()
                .any(|line| line.starts_with("# Lives through the stop: "))
            {
                living.push(name.as_str());
            } else {
                assert!(gives_way_to_the_stop(unit), "{name}:\n{unit}");
            }
        }
        living.sort_unstable();
        let mut expected = vec![
            format!("{TEST_LAYER}/etc/systemd/system/{JOURNAL_SOCKET_UNIT}"),
            format!("{TEST_LAYER}/etc/systemd/system/{JOURNAL_COPIER}"),
            format!("{TEST_LAYER}/etc/systemd/system/atomos.slice"),
            format!("{TEST_LAYER}/etc/systemd/system/{TEST_SLICE}"),
        ];
        expected.sort_unstable();
        assert_eq!(living, expected);
        // The breaker: Setup's stand-in as it was, its default dependencies
        // left out and nothing said of the stop.
        let was =
            text(&setup_stand_in(atomos_config::schema::vault::Unlock::Tpm).expect("rendered"))
                .replace("Conflicts=shutdown.target\nBefore=shutdown.target\n", "");
        assert!(!gives_way_to_the_stop(&was), "{was}");
    }

    /// Requirement: each of Setup's stand-ins is held to what the kernel
    /// recorded it using (measurement 0574; the review of 2026-12-31,
    /// finding 2 and the coordinator's decision 3): the seal's writes the
    /// ESP alone under `ProtectSystem=strict`, its key by the TPM's way and
    /// the passphrase's; the NV indices' asks the TPM's device's mode
    /// overridden and nothing else, and writes nothing. Technique: one case
    /// a unit and a way. Oracle: measurement 0574's records of
    /// `atomos-test-setup.service` and `atomos-test-setup-nv.service`.
    #[test]
    fn setup_s_stand_ins_are_each_held_to_what_their_own_unit_was_recorded_using() {
        use atomos_config::schema::vault::Unlock;
        let bounds = |laid: Vec<atomos_modules::systemd::tested::Laid>| -> Vec<String> {
            let (_, unit) = the_unit(&laid);
            [
                "CapabilityBoundingSet",
                "ProtectSystem",
                "ReadWritePaths",
                "DeviceAllow",
            ]
            .iter()
            .flat_map(|name| {
                unit.lines().filter(move |line| {
                    line.split_once('=')
                        .is_some_and(|(directive, _)| directive == *name)
                })
            })
            .map(str::to_owned)
            .collect()
        };
        for way in [Unlock::Tpm, Unlock::Passphrase] {
            assert_eq!(
                bounds(setup_stand_in(way).expect("rendered")),
                [
                    "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_SYS_ADMIN",
                    "ProtectSystem=strict",
                    "ReadWritePaths=/efi",
                    "DeviceAllow=/dev/tpmrm0 rw",
                    "DeviceAllow=block-sd rw",
                    "DeviceAllow=block-virtblk rw",
                    "DeviceAllow=block-blkext rw",
                ],
                "{way:?}"
            );
        }
        assert_eq!(
            bounds(provisioning_stand_in(20_461).expect("rendered")),
            [
                "CapabilityBoundingSet=CAP_DAC_OVERRIDE",
                "ProtectSystem=strict",
                "DeviceAllow=/dev/tpmrm0 rw",
            ]
        );
    }

    /// Verifies: REQ-TESTIMAGE-3. Technique: partition. Oracle: specification.
    ///
    /// The claim that a `PPPoE` session dials with its password holds the
    /// keyring back five seconds by a drop-in, so that the vault opens late
    /// (decision 0032); a test without that claim keeps the keyring's start
    /// as the image has it.
    #[test]
    fn a_test_image_holds_its_keyring_back_only_where_a_session_waits_for_its_password() {
        let dials = format!(
            "time:set\t2\n{}external\t3\n",
            atomos_config::expectations::DIALS_WITH_ITS_PASSWORD
        );
        let held = vault_opened_late(&dials)
            .expect("rendered")
            .expect("held back");
        assert_eq!(
            held.0,
            "/etc/systemd/system/atomos-keyring.service.d/95-atomos-test-world.conf"
        );
        assert!(
            held.1
                .ends_with("[Service]\nExecStartPre=/usr/bin/sleep 5\n"),
            "{}",
            held.1
        );
        assert!(
            vault_opened_late("networks:pppoe_user/external\t3\n")
                .expect("rendered")
                .is_none()
        );
        assert!(vault_opened_late("").expect("rendered").is_none());
    }

    /// Verifies: REQ-TESTIMAGE-3. Technique: partition. Oracle: specification.
    ///
    /// The layer of an image that claims a session dials with its password
    /// holds the keyring's drop-in, by its fitting, readable by all; one
    /// without the claim holds none.
    #[test]
    fn a_layer_lays_the_keyring_s_hold_back_where_its_claims_wait_for_a_password() {
        let fitting = TestFitting {
            daemon: b"the daemon",
            fixtures: Vec::new(),
            sources: None,
            breaking: false,
            exclusive_module: crate::fitting::ExclusiveModule::AsShipped,
            short_certificate_periods: false,
            vault: None,
            signers: None,
            aired: &[],
            setup: None,
            provisioning: None,
            road: Observer::Nobody,
            updates_said: false,
            journal_sizes: None,
            taken_over: None,
            session_loads: &[],
            laid: &[],
            measured: Vec::new(),
        };
        let held_back = |claims: &str| {
            let said = Testable {
                claims,
                networks: "",
                world: "",
                breakers: "",
            };
            entries(&fitting, said, "the test's line")
                .expect("laid")
                .into_iter()
                .filter(|entry| entry.fitting == Fitting::VaultOpenedLate)
                .map(|entry| (entry.path, entry.mode))
                .collect::<Vec<_>>()
        };
        let dials = format!(
            "{}external\t3\n",
            atomos_config::expectations::DIALS_WITH_ITS_PASSWORD
        );
        assert_eq!(
            held_back(&dials),
            [(
                format!(
                    "{TEST_LAYER}/etc/systemd/system/atomos-keyring.service.d/\
                     95-atomos-test-world.conf"
                ),
                0o644
            )]
        );
        assert_eq!(held_back(""), []);
    }

    /// Verifies: REQ-TESTIMAGE-3. Technique: partition. Oracle: specification.
    ///
    /// A fitting that names the certificates a version is admitted by lays
    /// them over the image's list, in the test's layer alone, readable by
    /// all, as they are handed; one that names none leaves the image's list
    /// as it ships, laying nothing there (roadmap M8.51).
    #[test]
    fn a_layer_lays_the_run_s_certificates_over_the_image_s_list_where_it_is_handed_them() {
        let laid = |signers: Option<&str>| {
            let said = Testable {
                claims: "",
                networks: "",
                world: "",
                breakers: "",
            };
            entries(
                &TestFitting {
                    signers,
                    ..TestFitting::alone(b"the daemon")
                },
                said,
                "the test's line",
            )
            .expect("laid")
            .into_iter()
            .filter(|entry| {
                entry.fitting == Fitting::Signers
                    || entry.path.ends_with(atomos_image::admission::SIGNERS)
            })
            .map(|entry| match entry.content {
                atomos_initramfs::Content::File(bytes) => {
                    (entry.fitting, entry.path, entry.mode, bytes)
                }
                other => panic!("{other:?}"),
            })
            .collect::<Vec<_>>()
        };
        let pem = "-----BEGIN CERTIFICATE-----\nthe project's\n-----END CERTIFICATE-----\n\
                   -----BEGIN CERTIFICATE-----\nthe run's\n-----END CERTIFICATE-----\n";
        assert_eq!(
            laid(Some(pem)),
            [(
                Fitting::Signers,
                format!("{TEST_LAYER}{}", atomos_image::admission::SIGNERS),
                0o644,
                pem.as_bytes().to_vec()
            )]
        );
        assert_eq!(laid(None), []);
    }

    /// Verifies: REQ-TESTIMAGE-14. Technique: partition -- a test line read
    /// on the first serial line (a virtual machine's), one read on the
    /// second. Oracle: journald.conf(5), `TTYPath=` the console it forwards
    /// to, `/dev/console` where unset; and the coordinator's ruling of
    /// 2026-12-28 on archreview-r9 §8: the machine's console stays its
    /// screen, the harness's output goes to `ttyS1` by name. Where the
    /// harness reads the first line, it is the console, and nothing is told.
    #[test]
    fn the_journal_is_forwarded_to_the_harness_s_line_by_name_where_it_is_the_second() {
        let told = |line: &str| {
            let said = Testable {
                claims: "",
                networks: "",
                world: "",
                breakers: "",
            };
            entries(&TestFitting::alone(b"the daemon"), said, line)
                .expect("laid")
                .into_iter()
                .filter(|entry| entry.path.ends_with(JOURNAL_ON_THE_HARNESS_LINE))
                .map(|entry| (entry.fitting, entry.path, entry.mode, entry.content))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            told("roothash=x console=ttyS1 console=tty0"),
            [(
                Fitting::Daemon,
                format!("{TEST_LAYER}{JOURNAL_ON_THE_HARNESS_LINE}"),
                0o644,
                atomos_initramfs::Content::File(journal_on_the_harness_line().into_bytes())
            )]
        );
        assert!(
            journal_on_the_harness_line().ends_with("[Journal]\nTTYPath=/dev/ttyS1\n"),
            "{}",
            journal_on_the_harness_line()
        );
        assert_eq!(told("roothash=x console=tty0 console=ttyS0"), []);
    }

    /// Verifies: the session road's marker (D-20261227-1526-4, roadmap
    /// M22.709). Technique: partition, the road asked and not. Oracle:
    /// specification -- one file at `atomos_image_names::ROAD`, readable
    /// by all and laid by its fitting, naming the daemon's unit in the
    /// test's slice; none unasked.
    #[test]
    fn the_road_is_laid_where_it_is_asked_and_names_the_daemon_s_unit() {
        let said = Testable {
            claims: "",
            networks: "",
            world: "",
            breakers: "",
        };
        let road = |road: Observer| {
            let fitting = TestFitting {
                road,
                ..TestFitting::alone(b"the daemon")
            };
            entries(&fitting, said, "the test's line")
                .expect("laid")
                .into_iter()
                .filter(|entry| entry.fitting == Fitting::Road)
                .map(|entry| (entry.path, entry.mode, entry.content))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            road(Observer::Agent),
            [(
                format!("{TEST_LAYER}{}", atomos_image_names::ROAD),
                0o644,
                Content::File(b"atomos-test.slice/atomos-testd.service\n".to_vec())
            )]
        );
        assert_eq!(road(Observer::Nobody), []);
        assert_eq!(
            atomos_image_names::read_road("atomos-test.slice/atomos-testd.service\n"),
            Some((atomos_test_world::TEST_SLICE, TESTD_UNIT))
        );
    }

    /// Verifies: REQ-TESTIMAGE-3, REQ-TEST-861. Technique: partition. Oracle:
    /// roadmap M3.227.
    ///
    /// The record of the copies' sources is laid by its fitting at the
    /// daemon's place, root's alone and as it was handed, where the test
    /// was handed one; and nowhere where it was not.
    #[test]
    fn a_layer_lays_the_record_of_the_copies_sources_where_it_was_handed_one() {
        let said = Testable {
            claims: "",
            networks: "",
            world: "",
            breakers: "",
        };
        let laid = |sources| {
            let fitting = TestFitting {
                sources,
                ..TestFitting::alone(b"the daemon")
            };
            entries(&fitting, said, "the test's line")
                .expect("laid")
                .into_iter()
                .filter(|entry| entry.fitting == Fitting::Sources)
                .map(|entry| (entry.path, entry.mode, entry.content))
                .collect::<Vec<_>>()
        };
        let record = "directory\t/srv/www\t\t-\t-\n";
        assert_eq!(
            laid(Some(record)),
            [(
                format!("{TEST_LAYER}{}", atomos_test_world::SOURCES),
                0o600,
                super::Content::File(record.as_bytes().to_vec())
            )]
        );
        assert_eq!(laid(None), []);
    }
}
