// SPDX-License-Identifier: Apache-2.0

//! The units of `atomos-update` (decisions 0067 and 0098) -- written by the
//! build, as the keyring's are, rather than through the unit module, which
//! offers no service of root's (§12): the receiver's socket an
//! administrator's `atomos publish` reaches and the receiver it starts, each
//! slot's socket the receiver hands a pushed version to and the writer it
//! starts, the report's socket and its reporter, the reboot, the fallback
//! and the minimum's (decision 0078), each confined by what it is written
//! with.

use atomos_config::schema::update::{
    BRAKE_CLOCK, CLOCK, CLOCK_TIMEOUT, FALLBACK, FALLBACK_TIMER, FLOOR, HARDWARE, MARKED_GOOD,
    PROGRAM, RAISE, RAISE_TIMEOUT, REBOOT, RECEIVE_ACCOUNT, RECEIVE_PORT, RECEIVER, RECEIVER_KEY,
    RECEIVER_SOCKET, REPORT_SOCKET, REPORTED_AT, REPORTER, SLOT_LINKS, SLOTS, SOCKETS,
    STILL_ON_TRIAL, TAKE_REFUSED, push_socket, pushed_at, writer,
};
use atomos_config::schema::vault::GIVE;
use atomos_hardware::inventory::RECORDED as HARDWARE_RECORDED;

use super::KEYRING_UNIT;

/// What the writer is confined by beyond the rest: alone in a PID
/// namespace of its own -- root, it could otherwise signal PID 1, which
/// stops, starts and reboots on signals, and every other root process --
/// and `/dev` read-only, so that no link udev made is replaced; a device
/// node on a read-only `/dev` opens as `DeviceAllow=` allows. PID 1 there,
/// it takes no signal it has no handler for but `SIGKILL`, which a stop
/// sends at once -- what it cuts short, a power cut could, and the next
/// push tidies -- rather than after a minute and a half; and a day is the
/// most it runs, the free slot without a version meanwhile. Not
/// `PrivateDevices=`, whose `/dev` holds neither udev's links to the
/// slots, which the writer finds the free one by, nor their partitions:
/// what else it gives the writer has -- `DevicePolicy=closed`, no
/// capability, no `@raw-io` call. A read-only bind of `/dev` rather than
/// `ReadOnlyPaths=/dev`, which the API filesystems `ProtectKernelTunables=`
/// and its kin mount leave writable (measured on systemd 257, 2026-12-14).
const WRITER_ALONE: &str = "\
PrivatePIDs=yes
BindReadOnlyPaths=/dev
KillSignal=SIGKILL
TimeoutStartSec=1d";

/// Where `atomos-init` records the root hash the system was verified
/// against (`atomos_init::slot::ROOT_HASH`, held equal to it by a test):
/// shown the writer read-only, as what the manifest of the version that
/// runs is held to (decision 0078).
const BOOTED: &str = "/run/atomos-init";

/// How the updater's units of root's but the writer -- the fallback and the
/// reboot, whose commands that reach systemd run outside the sandbox
/// (`+`), and the minimum's -- are written all the same: in a
/// PID namespace of their own, as every unit of root's written for the
/// machine is (§12b), so that a command later written without `+` signals
/// nobody either.
const ROOT_ALONE: &str = "PrivatePIDs=yes";

/// How the writer and the reporter -- root -- see `/run`: as nothing but
/// what each is given,
/// so that no socket of systemd's or chrony's is there for root in the
/// sandbox to reach. An empty `/run` of its own, rather than a list of
/// sockets taken away: a socket a later systemd adds is not there either.
/// It holds for the unit's `+` commands too (measured under QEMU,
/// 2026-12-14): what asks systemd or chrony runs in another unit.
const UNREACHED: &str = "TemporaryFileSystem=/run";

/// How the updater's services are confined beyond what each has alone:
/// the baseline of every service atomos writes (§12, the `systemd-unit`
/// module's page), which the unit module would give them were they services
/// it writes -- the writer is root's, which it offers none of, on purpose --
/// and no capability. The unit module's own test holds the two to each
/// other, line by line.
pub const UPDATE_CONFINED: &str = "\
CapabilityBoundingSet=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=disconnected
TemporaryFileSystem=/dev/shm:mode=1777
ProtectProc=invisible
ProcSubset=pid
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RemoveIPC=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
MemoryDenyWriteExecute=yes
UMask=0077
DevicePolicy=closed
";

/// The updater's units, by file name under the units' directory, and what
/// each says: the fallback's, the minimum's and the hardware's, and -- where the machine's
/// receiver runs, versions `pushed` and not taken by stick alone -- the
/// receiver's socket and the receiver, each slot's socket and writer, the
/// clock's, the reboot, the velocity brake's clock, and the report's socket
/// and reporter. Each unit that asks chrony whether it set the clock waits
/// for it where something can set it, `settable`
/// ([`atomos_config::schema::time::settable`]), and asks once where nothing
/// the machine reaches can: a wait would delay that verdict and never
/// change it.
pub(crate) fn updater_units(pushed: bool, settable: bool) -> Vec<(String, String)> {
    let mut units = Vec::new();
    if pushed {
        units.extend(receiver_units());
        units.extend(writer_units());
        units.push(clock_unit(settable));
        units.extend(reporter_units());
    }
    units.extend(fallback_units());
    units.extend(floor_units(settable));
    units.push(hardware_unit());
    units
}

/// The unit each push's writer wants and starts after ([`CLOCK`]): chrony
/// asked outside the sandbox -- whose `ProtectClock=` refuses even reading
/// the kernel's state of the clock -- for five minutes at most whether it
/// set the clock from a source that proved who it is -- once, where nothing
/// can set it (`settable`) -- the answer left where the writer reads it,
/// and nothing else. Asked again for every push: it keeps nothing once it
/// ended, but the directory it answers in.
fn clock_unit(settable: bool) -> (String, String) {
    use atomos_image::floor::{CLOCK_ASKED_EVERY, PUSH_CLOCK, PUSH_CLOCK_PATIENCE};
    let runtime = PUSH_CLOCK.trim_start_matches("/run/");
    let clock = in_unit(&atomos_image::floor::clock_commands(
        PUSH_CLOCK,
        if settable { PUSH_CLOCK_PATIENCE } else { 0 },
        CLOCK_ASKED_EVERY,
    ));
    (
        CLOCK.to_owned(),
        format!(
            "[Unit]\n\
             Description=Ask chrony whether it set the clock a pushed version is judged by\n\
             After=chrony.service\n\
             \n\
             [Service]\n\
             Type=oneshot\n\
             # Five minutes for the clock, and what is left of a minute.\n\
             TimeoutStartSec={CLOCK_TIMEOUT}s\n\
             RuntimeDirectory={runtime}\n\
             RuntimeDirectoryPreserve=yes\n\
             ExecStart=+/bin/sh -c '{clock}'\n\
             PrivateNetwork=yes\n\
             IPAddressDeny=any\n\
             RestrictAddressFamilies=AF_UNIX\n\
             {ROOT_ALONE}\n\
             {UPDATE_CONFINED}"
        ),
    )
}

/// The unit that reads the hardware the machine has and records it in
/// [`atomos_hardware::inventory::RECORDED`] for the writer, which it is
/// shown read-only, then holds it to what the version that runs needs
/// (`atomos-update hardware`, decision 0099): the writer sees neither the
/// machine's network interfaces, which its own network namespace hides,
/// nor the inventory whole. At every start -- a reader's fault, or Secure
/// Boot turned off, said at the highest priority on every machine, pushed
/// to or not -- and again before each of the writer's instances. Root's,
/// after the minimum's unit, whose record names the version that runs, and
/// confined as every unit of the updater's -- `ProcSubset=pid` kept, as the
/// processor's capabilities are read with CPUID -- with no capability and
/// no network: no address family but `AF_UNIX`, no address, in the
/// machine's network namespace, whose interfaces it lists and never opens.
/// It runs to its end, holding no socket.
fn hardware_unit() -> (String, String) {
    let runtime = HARDWARE_RECORDED.trim_start_matches("/run/");
    (
        HARDWARE.to_owned(),
        format!(
            "[Unit]\n\
             Description=Record the hardware this machine has, and hold it to the version that runs\n\
             After={FLOOR}\n\
             # Started again by every writer a push starts and by each claim\n\
             # that asks it, a oneshot that runs to its end: never held back\n\
             # by systemd's limit of five starts in ten seconds.\n\
             StartLimitIntervalSec=0\n\
             \n\
             [Service]\n\
             Type=oneshot\n\
             ExecStart={PROGRAM} hardware\n\
             RuntimeDirectory={runtime}\n\
             RuntimeDirectoryPreserve=yes\n\
             IPAddressDeny=any\n\
             RestrictAddressFamilies=AF_UNIX\n\
             {ROOT_ALONE}\n\
             {UPDATE_CONFINED}"
        ),
    )
}

/// The units that keep the minimum version in the machine's TPM (decision
/// 0078) through `tpm2-tools`, the program holding what they read:
/// [`FLOOR`] reads it, defining the counter where the TPM has none, asks
/// chrony whether it set the clock -- outside the sandbox, two minutes at
/// most ([`atomos_image::floor::CLOCK_PATIENCE`]), once where nothing can
/// set it (`settable`) -- and holds the version
/// that runs to it -- a check of `boot-complete.target`, after the TPM's
/// device, a minute of tries ([`atomos_image::floor::READ_PATIENCE`]);
/// [`RAISE`] raises it to the
/// version marked good, the clock set ([`atomos_config::schema::update::clock_wait`]),
/// five minutes of tries
/// ([`atomos_image::floor::RAISE_PATIENCE`]) -- the record of the last
/// version proven and marked good beside it first, in the TPM as well
/// ([`atomos_image::floor::proven`], decision 0094), where nothing else
/// keeps it from one start to the next. Both root's, no capability, no
/// network, the TPM's resource manager their one device -- `/dev/tpmrm0`,
/// which Debian's `tpm-udev` gives the group `tss` (0660), opened as its
/// member rather than by a capability that passes every file's mode --
/// leaving what they read in a directory of their own, shown the writer
/// read-only.
fn floor_units(settable: bool) -> [(String, String); 2] {
    use atomos_image::floor::{
        CLOCK_ASKED_EVERY, CLOCK_PATIENCE, DIRECTORY, RAISE_PATIENCE, READ_PATIENCE,
    };
    let runtime = DIRECTORY.trim_start_matches("/run/");
    let read = in_unit(&atomos_image::floor::read_commands(
        DIRECTORY,
        READ_PATIENCE,
    ));
    let clock = in_unit(&atomos_image::floor::clock_commands(
        DIRECTORY,
        if settable { CLOCK_PATIENCE } else { 0 },
        CLOCK_ASKED_EVERY,
    ));
    let clock_wait = atomos_config::schema::update::clock_wait(settable);
    let raise = in_unit(&atomos_image::floor::raise_commands(
        DIRECTORY,
        &format!("{PROGRAM} floor raise"),
        RAISE_PATIENCE,
    ));
    let record = in_unit(&atomos_image::floor::proven::record_commands(
        DIRECTORY,
        RAISE_PATIENCE,
    ));
    let confined = format!(
        "Environment=TPM2TOOLS_TCTI=device:/dev/tpmrm0\n\
         RuntimeDirectory={runtime}\n\
         RuntimeDirectoryPreserve=yes\n\
         DeviceAllow=/dev/tpmrm0 rw\n\
         SupplementaryGroups=tss\n\
         PrivateNetwork=yes\n\
         IPAddressDeny=any\n\
         RestrictAddressFamilies=AF_UNIX\n\
         {ROOT_ALONE}\n\
         {UPDATE_CONFINED}"
    );
    [
        (
            FLOOR.to_owned(),
            format!(
                "[Unit]\n\
                 Description=Read this machine's minimum version from its TPM\n\
                 Wants=tpm2.target dev-tpmrm0.device\n\
                 After=tpm2.target dev-tpmrm0.device\n\
                 Before=boot-complete.target\n\
                 \n\
                 [Service]\n\
                 Type=oneshot\n\
                 RemainAfterExit=yes\n\
                 # A minute of tries, two minutes for the clock, and what reads them.\n\
                 TimeoutStartSec=5min\n\
                 # The record of the last version proven made where the counter was\n\
                 # never counted, the counter defined where the TPM has none, counted\n\
                 # where it never was, and read, the record beside it -- what the TPM\n\
                 # refused recorded; whether chrony set the clock, asked outside the\n\
                 # sandbox, whose ProtectClock= and read-only /run keep chronyc from\n\
                 # asking; the version that runs held to it, a version on trial falling\n\
                 # back where it is not.\n\
                 ExecStart=/bin/sh -c '{read}'\n\
                 ExecStart=+/bin/sh -c '{clock}'\n\
                 ExecStart={PROGRAM} floor held\n\
                 {confined}"
            ),
        ),
        (
            RAISE.to_owned(),
            format!(
                "[Unit]\n\
                 Description=Raise this machine's minimum version to the version marked good\n\
                 # No default dependencies: multi-user.target, which wants it, would be\n\
                 # ordered after it and so after boot-complete.target -- a cycle with\n\
                 # systemd-boot-check-no-failures, after the default target, on every\n\
                 # counted start. After basic.target through the minimum's read.\n\
                 DefaultDependencies=no\n\
                 Requires={FLOOR}\n\
                 After={FLOOR} boot-complete.target systemd-bless-boot.service\n\
                 Conflicts=shutdown.target\n\
                 Before=shutdown.target\n\
                 \n\
                 [Service]\n\
                 Type=oneshot\n\
                 # Five minutes for the clock, five of tries for the record and five\n\
                 # for the counting, and five to spare.\n\
                 TimeoutStartSec={RAISE_TIMEOUT}s\n\
                 # Marked good on this boot, or never on trial: a version on trial\n\
                 # raises nothing. Outside the sandbox (+): systemd-bless-boot\n\
                 # reads the firmware's variables and the ESP. The record of the\n\
                 # last version proven raised in the TPM first, whatever the counter\n\
                 # does (decision 0094).\n\
                 ExecCondition={MARKED_GOOD}\n\
                 ExecCondition={clock_wait}\n\
                 ExecStart={PROGRAM} floor record\n\
                 ExecStart=/bin/sh -c '{record}'\n\
                 ExecStart=/bin/sh -c '{raise}'\n\
                 ExecStart={PROGRAM} floor held\n\
                 {confined}"
            ),
        ),
    ]
}

/// `commands` as a unit's command line carries them inside single quotes,
/// so that systemd hands `sh -c` exactly them as one word
/// (systemd.service(5), "Command lines"): each dollar doubled, as systemd
/// reads one it is not to expand, and each backslash and single quote
/// escaped, as systemd resolves C escapes inside quotes too -- a quote left
/// bare ends the word there, and the rest of the script became words of
/// its own: the velocity brake's "brake's" made `ledger` the shell's `$0`
/// and cut its script mid-string, so that the ledger's anchor was never
/// kept (`sh: ledger: 3: Syntax error: Unterminated quoted string`, the
/// router's console, 2026-12-22). A `%` is left as it is: the commands
/// name systemd's specifiers on purpose (`%b`, the boot).
fn in_unit(commands: &str) -> String {
    let mut out = String::with_capacity(commands.len());
    for c in commands.chars() {
        match c {
            '$' => out.push_str("$$"),
            '\\' | '\'' => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

/// The unit that starts the machine again where the version that runs is
/// on trial and its boot did not complete -- at once for a check that
/// failed for good ([`check_falls_back`]) -- and the timer that starts it
/// [`atomos_config::schema::update::TRIAL_WINDOW`] after the vault is open
/// for a boot that hangs: no default dependencies, which would order the
/// whole boot after the vault. With `atomos-init` and [`ON_TRIAL`], a
/// version that never completes a boot runs out of tries (decision 0067).
fn fallback_units() -> [(String, String); 2] {
    let keyring = KEYRING_UNIT
        .rsplit_once('/')
        .map_or(KEYRING_UNIT, |(_, name)| name);
    let window = atomos_config::schema::update::TRIAL_WINDOW;
    [
        (
            FALLBACK_TIMER.to_owned(),
            format!(
                "[Unit]\n\
                 Description=Start a version on trial again whose boot did not complete\n\
                 DefaultDependencies=no\n\
                 Requires=sysinit.target\n\
                 After=sysinit.target {keyring}\n\
                 Conflicts=shutdown.target\n\
                 Before=shutdown.target\n\
                 \n\
                 [Timer]\n\
                 OnActiveSec={window}\n\
                 AccuracySec=1min\n\
                 Unit={FALLBACK}\n\
                 \n\
                 [Install]\n\
                 WantedBy=multi-user.target\n"
            ),
        ),
        (
            FALLBACK.to_owned(),
            format!(
                "[Unit]\n\
                 Description=Start a version on trial again whose boot did not complete\n\
                 \n\
                 [Service]\n\
                 Type=oneshot\n\
                 # On trial and not marked good -- systemd-bless-boot marks it once\n\
                 # boot-complete.target is reached, which a failed unit holds back --\n\
                 # and a version's UKI keeping a try: where none does, a start again\n\
                 # starts what has no try left, for ever, and the machine stays, said.\n\
                 # Started by the timer for a boot that hangs, and at once by a check\n\
                 # of the boot's assessment that failed for good (OnFailure=).\n\
                 # Outside the sandbox (+): atomos-update reads the firmware's\n\
                 # variables and the ESP, and systemctl asks systemd; both written here\n\
                 # in full.\n\
                 ExecCondition={STILL_ON_TRIAL}\n\
                 ExecStart=+/usr/bin/systemctl reboot --no-block\n\
                 PrivateNetwork=yes\n\
                 IPAddressDeny=any\n\
                 RestrictAddressFamilies=AF_UNIX\n\
                 {ROOT_ALONE}\n\
                 {UPDATE_CONFINED}"
            ),
        ),
    ]
}

/// The drop-in under each check of the boot's assessment that starts the
/// fallback unit where it fails for good (decision 0078).
pub(crate) fn check_falls_back() -> String {
    format!(
        "# Written by atomos: updates (decision 0078).\n\
         # A check of the boot's assessment failed for good: a version on\n\
         # trial starts again at once, a try counted off.\n\
         [Unit]\n\
         OnFailure={FALLBACK}\n"
    )
}

/// What `atomos-init` lays over each unit of atomos's that stops the machine
/// when it fails -- the vault's, the early key's -- where the boot is
/// counted ([`atomos_config::schema::update::ON_TRIAL`]).
pub(crate) const ON_TRIAL: &str = "\
# A version on trial (decision 0067): a unit that stops the machine when it
# fails starts it again instead, a try counted off, until systemd-boot starts
# the version before -- the machine stops where that one fails.
[Unit]
FailureAction=reboot
";

/// What `atomos-init` lays over emergency and rescue mode where the boot is
/// counted ([`atomos_config::schema::update::RESCUED_ON_TRIAL`]): a version
/// on trial that systemd sends there is started again, a try counted off --
/// at once where the shell ends, its sign-in refused or left, and after the
/// trial window where it does not, as the fallback timer gives a boot that
/// hangs. Both units' own `ExecStart=` lead back to the default target,
/// which fails again; the timer, a unit of the target isolated away, does
/// not run there.
pub(crate) fn rescued_on_trial() -> String {
    format!(
        "# A version on trial (decision 0067) in emergency or rescue mode starts the\n\
         # machine again, a try counted off, rather than wait for a person.\n\
         [Unit]\n\
         SuccessAction=reboot\n\
         FailureAction=reboot\n\
         \n\
         [Service]\n\
         RuntimeMaxSec={}\n",
        atomos_config::schema::update::TRIAL_WINDOW
    )
}

/// How many connections the receiver takes at once, and how many from one
/// address: a push and the reports an administrator's `atomos publish`
/// asks while it waits are one connection each, one after the other, so
/// four from one address leave room for a second administrator, a client
/// whose last connection is still closing, and nothing an address alone
/// can hold the rest of (§12, a limit counted per source).
const RECEIVER_CONNECTIONS: (u32, u32) = (16, 4);

/// How each instance of the receiver is kept from the others, which run as
/// the same account: a PID namespace of its own, so that one taken over
/// before its handshake cannot signal another administrator's push away.
const RECEIVER_ALONE: &str = ROOT_ALONE;

/// The memory one instance of the receiver may take: the program, OpenSSL
/// and a piece of a file in flight are a few megabytes; a connection that
/// makes it take more is cut, and no other's is.
const RECEIVER_MEMORY: &str = "64M";

/// The tasks one instance of the receiver may run: it runs one, and starts
/// none.
const RECEIVER_TASKS: u32 = 4;

/// The receiver's socket and the receiver it starts for each connection
/// (decision 0098): on [`RECEIVE_PORT`], open on the networks
/// `updates.reachable_from` says alone (the firewall's opening), as many at
/// once as [`RECEIVER_CONNECTIONS`] says. The receiver runs as its account
/// with no capability and none to gain, in a network namespace of its own
/// -- the connection systemd accepted is the one it serves -- and a PID
/// namespace of its own, opening Unix sockets alone, the push's and the
/// report's, the one directory of `/run` it sees; given the key its
/// project made for the machine by the keyring, in memory; and for a day
/// at most, as long as a push is written.
fn receiver_units() -> [(String, String); 2] {
    let (connections, per_source) = RECEIVER_CONNECTIONS;
    let keyring = KEYRING_UNIT
        .rsplit_once('/')
        .map_or(KEYRING_UNIT, |(_, name)| name);
    [
        (
            RECEIVER_SOCKET.to_owned(),
            format!(
                "[Unit]\n\
                 Description=Where an administrator's atomos publish reaches this machine\n\
                 \n\
                 [Socket]\n\
                 ListenStream={RECEIVE_PORT}\n\
                 Accept=yes\n\
                 # So many at once, and so many from one address: no address holds\n\
                 # the receiver for everybody else.\n\
                 MaxConnections={connections}\n\
                 MaxConnectionsPerSource={per_source}\n\
                 NoDelay=yes\n\
                 KeepAlive=yes\n\
                 \n\
                 [Install]\n\
                 WantedBy=sockets.target\n"
            ),
        ),
        (
            RECEIVER.to_owned(),
            format!(
                "[Unit]\n\
                 Description=Receive what an administrator's atomos publish sends, over mutual TLS\n\
                 # The key it answers with is the vault's, which the keyring gives.\n\
                 After={keyring}\n\
                 \n\
                 [Service]\n\
                 # The connection, which it completes mutual TLS on before it reads\n\
                 # anything of it, and hands to the free slot's writer or the report.\n\
                 ExecStart={PROGRAM} receive\n\
                 StandardInput=socket\n\
                 StandardOutput=journal\n\
                 StandardError=journal\n\
                 User={RECEIVE_ACCOUNT}\n\
                 Group={RECEIVE_ACCOUNT}\n\
                 LoadCredential={RECEIVER_KEY}:{GIVE}\n\
                 RuntimeMaxSec=1d\n\
                 PrivateNetwork=yes\n\
                 IPAddressDeny=any\n\
                 RestrictAddressFamilies=AF_UNIX\n\
                 # Each connection's alone: no other instance of its account's to\n\
                 # signal, and of /run the push's and the report's sockets alone.\n\
                 {RECEIVER_ALONE}\n\
                 TemporaryFileSystem=/run\n\
                 BindReadOnlyPaths={SOCKETS}\n\
                 # One process, relaying piece by piece: what one connection may\n\
                 # take of the machine.\n\
                 MemoryMax={RECEIVER_MEMORY}\n\
                 TasksMax={RECEIVER_TASKS}\n\
                 {UPDATE_CONFINED}"
            ),
        ),
    ]
}

/// A socket of the updater's, `described`, bound at `at` for the receiver's
/// account alone, an instance of its service started for each connection,
/// `connections` at a time at most.
fn socket(described: &str, at: &str, connections: u32) -> String {
    format!(
        "[Unit]\n\
         Description={described}\n\
         \n\
         [Socket]\n\
         ListenStream={at}\n\
         Accept=yes\n\
         # The receiver's account, alone: it hands an administrator's\n\
         # connection here once it admitted it, and nothing else reaches it.\n\
         SocketUser={RECEIVE_ACCOUNT}\n\
         SocketGroup={RECEIVE_ACCOUNT}\n\
         SocketMode=0600\n\
         DirectoryMode=0755\n\
         MaxConnections={connections}\n\
         \n\
         [Install]\n\
         WantedBy=sockets.target\n"
    )
}

/// Each slot's socket a pushed version arrives on, the writer's template
/// it starts, one instance a connection, and the reboot each writer starts
/// once it ends (decision 0098). Each slot's own writer, rather than one
/// template whose instance names the slot: a socket's instances are named
/// by the connection, and each slot's are allowed its own two partitions
/// alone.
fn writer_units() -> Vec<(String, String)> {
    let floor = atomos_image::floor::DIRECTORY;
    let clock = atomos_image::floor::PUSH_CLOCK;
    let reboot = REBOOT.replace("@.", "@%p-%i.");
    let brake = atomos_brake::clock::DIRECTORY;
    let mut units = Vec::new();
    for slot in SLOTS {
        units.push((
            push_socket(slot),
            socket(
                &format!("Where a version an administrator pushes into slot {slot} arrives"),
                &pushed_at(slot),
                1,
            ),
        ));
        units.push((
            writer(slot),
            format!(
                "[Unit]\n\
                 Description=Write a version an administrator pushes into slot {slot}\n\
                 # After the version that runs, where it was on trial, is marked good:\n\
                 # the slot it would write is the one the machine falls back to. The\n\
                 # program holds it to that itself, by the UKI's name on the ESP.\n\
                 # After the minimum version is read and raised, and chrony asked\n\
                 # again whether it set the clock: what the writer judges a manifest\n\
                 # and an administrator's key by, and refuses to judge without.\n\
                 Wants={CLOCK}\n\
                 After=boot-complete.target systemd-bless-boot.service {FLOOR} {RAISE} {CLOCK}\n\
                 # The hardware the machine has, read again where it is seen and\n\
                 # recorded for the writer, which holds a version to it.\n\
                 Wants={HARDWARE}\n\
                 After={HARDWARE}\n\
                 # The boot and the TPM's clock read again before each push, for\n\
                 # the velocity brake (decision 0097): by a unit of its own, as the\n\
                 # writer reaches no TPM and nothing its + commands leave in its\n\
                 # /run outlasts them. Wanted, not required: a push without them\n\
                 # counts no time as gone, and says so.\n\
                 Wants={BRAKE_CLOCK}\n\
                 After={BRAKE_CLOCK}\n\
                 # The machine started again into what it wrote, by a unit that can\n\
                 # ask systemd -- a refusal ends {TAKE_REFUSED}, a success too, and starts nothing.\n\
                 OnSuccess={reboot}\n\
                 \n\
                 [Service]\n\
                 Type=oneshot\n\
                 # The connection the version arrives on, and what the program\n\
                 # says of it, back to the administrator's command through the\n\
                 # receiver; the slot the machine runs from refused by the program,\n\
                 # which reads it as the receiver did.\n\
                 ExecStart={PROGRAM} take {slot}\n\
                 StandardInput=socket\n\
                 StandardOutput=socket\n\
                 StandardError=journal\n\
                 SuccessExitStatus={TAKE_REFUSED}\n\
                 # The slot's two partitions -- not the other slot's, nor the disk,\n\
                 # whose table no update writes -- and no other device.\n\
                 DeviceAllow={SLOT_LINKS}/{slot} rw\n\
                 DeviceAllow={SLOT_LINKS}/{slot}-verity rw\n\
                 PrivateNetwork=yes\n\
                 IPAddressDeny=any\n\
                 RestrictAddressFamilies=AF_UNIX\n\
                 {UNREACHED}\n\
                 # What the minimum version's units read of the TPM, which the\n\
                 # writer cannot reach: nothing is written where it is not there.\n\
                 BindReadOnlyPaths=-{floor}\n\
                 # Whether chrony set the clock, as the clock's unit asked it.\n\
                 BindReadOnlyPaths=-{clock}\n\
                 # What atomos-init recorded of the system it verified: what the\n\
                 # manifest of the version that runs is held to.\n\
                 BindReadOnlyPaths=-{BOOTED}\n\
                 # The hardware the machine has, as its unit recorded it: no version\n\
                 # is written where it is not there.\n\
                 BindReadOnlyPaths=-{HARDWARE_RECORDED}\n\
                 # What the brake's clock was read as, before this pass.\n\
                 BindReadOnlyPaths=-{brake}\n\
                 ReadWritePaths=/efi\n\
                 {WRITER_ALONE}\n\
                 {UPDATE_CONFINED}"
            ),
        ));
    }
    units.push(reboot_unit());
    units.push(brake_clock_unit(brake));
    units
}

/// The reboot each writer starts once it ends (decision 0098): the machine
/// started again into what it wrote, where it wrote.
fn reboot_unit() -> (String, String) {
    (
        REBOOT.to_owned(),
        format!(
            "[Unit]\n\
             Description=Start this machine again into the version %i wrote\n\
             \n\
             [Service]\n\
             Type=oneshot\n\
             # A writer that wrote, ended 0: one that refused ended {TAKE_REFUSED}, a success\n\
             # too. What it ended with is told the command of an OnSuccess= unit\n\
             # alone -- not its conditions -- and to one of its own alone, as the\n\
             # instance named by the writer's is. Outside the sandbox (+):\n\
             # systemctl asks systemd.\n\
             ExecStart=+/bin/sh -c '[ \"$$MONITOR_EXIT_STATUS\" = 0 ] || exit 0; \
             exec /usr/bin/systemctl reboot --no-block'\n\
             PrivateNetwork=yes\n\
             IPAddressDeny=any\n\
             RestrictAddressFamilies=AF_UNIX\n\
             {ROOT_ALONE}\n\
             {UPDATE_CONFINED}"
        ),
    )
}

/// The unit that reads the boot's identifier and the TPM's clock into
/// `directory` before each writer's pass, for the velocity brake (decision
/// 0097), and keeps the ledger's anchor in the TPM
/// ([`atomos_image::floor::LEDGER_ANCHOR`]): a oneshot that does not stay
/// active, so that each writer started starts it again. Root's, no
/// capability, no network, the TPM's resource manager its one device,
/// opened as a member of `tss` as the minimum's units open it.
///
/// Its first command reads the clocks and never fails: a TPM that does not
/// answer leaves the boot's identifier alone, which the writer reads as a
/// clock of one boot. Its second, which may fail without failing the unit,
/// reads the anchor where the TPM holds one, and the record of the count it
/// was begun at beside it -- defining nothing -- asks the program what the
/// ledger wants of it (`atomos-update brake anchor`) and does that: `begin`,
/// the record reset, the counter defined and counted once, and the record
/// filled with its count; a count, the record filled where it is not yet,
/// and the counter raised to that count, one above the last, and read again;
/// `none`, nothing ([`atomos_image::floor::first`]). No TPM device leaves the
/// refusal recorded at once, rather than tried for.
fn brake_clock_unit(directory: &str) -> (String, String) {
    use atomos_image::floor::{
        ANCHOR_PATIENCE, COUNT, FAILED, PUBLIC, UNDEFINED, anchor_peek_commands,
        anchor_raise_commands, anchor_read_commands,
    };
    let sense = in_unit(&atomos_brake::clock::sense_commands(directory, "%b"));
    let anchor = atomos_brake::clock::ANCHOR;
    let read = anchor_read_commands(anchor, ANCHOR_PATIENCE);
    let raise = anchor_raise_commands(anchor, "echo \"$what\"", ANCHOR_PATIENCE);
    let anchored = in_unit(&format!(
        "mkdir -p {anchor}; \
         if [ ! -e /dev/tpmrm0 ]; then \
         rm -f {anchor}/{PUBLIC} {anchor}/{COUNT} {anchor}/{UNDEFINED}; printf \"reached\\n/dev/tpmrm0 is not there\\n\" >{anchor}/{FAILED}; \
         exit 0; fi; \
         {}; \
         what=$({PROGRAM} brake anchor) || what=none; \
         case \"$what\" in \
         none) ;; \
         begin) {read} ;; \
         *) {read}; {raise} ;; \
         esac",
        anchor_peek_commands(anchor, ANCHOR_PATIENCE)
    ));
    let runtime = directory.trim_start_matches("/run/");
    (
        BRAKE_CLOCK.to_owned(),
        format!(
            "[Unit]\n\
             Description=Read the boot and the TPM's clock, and keep the ledger's anchor, for the velocity brake\n\
             After=tpm2.target\n\
             \n\
             [Service]\n\
             Type=oneshot\n\
             ExecStart=/bin/sh -c '{sense}'\n\
             # The anchor read, begun or raised as the ledger asks; a TPM that\n\
             # refuses fails this command alone, and the writer says the anchor\n\
             # is not known.\n\
             ExecStart=-/bin/sh -c '{anchored}'\n\
             # Up to seven steps of ten seconds' tries -- the counter and the\n\
             # record peeked; read, the record read, written and read again;\n\
             # raised -- each sleeping 15 s at most, and what reads them.\n\
             TimeoutStartSec=3min\n\
             Environment=TPM2TOOLS_TCTI=device:/dev/tpmrm0\n\
             RuntimeDirectory={runtime}\n\
             RuntimeDirectoryPreserve=yes\n\
             DeviceAllow=/dev/tpmrm0 rw\n\
             SupplementaryGroups=tss\n\
             PrivateNetwork=yes\n\
             IPAddressDeny=any\n\
             RestrictAddressFamilies=AF_UNIX\n\
             {ROOT_ALONE}\n\
             {UPDATE_CONFINED}"
        ),
    )
}

/// The socket the machine's report is asked on and the reporter's template
/// it starts, one instance a connection: root, reading what the writer
/// reads -- the ESP, the minimum and what `atomos-init` recorded -- and
/// writing nothing.
fn reporter_units() -> [(String, String); 2] {
    let floor = atomos_image::floor::DIRECTORY;
    [
        (
            REPORT_SOCKET.to_owned(),
            socket("Where this machine's report is asked", REPORTED_AT, 4),
        ),
        (
            REPORTER.to_owned(),
            format!(
                "[Unit]\n\
                 Description=Say this machine's report: its version, proven or not, and its boot\n\
                 After={FLOOR}\n\
                 \n\
                 [Service]\n\
                 ExecStart={PROGRAM} report\n\
                 StandardInput=socket\n\
                 StandardOutput=socket\n\
                 StandardError=journal\n\
                 RuntimeMaxSec=1min\n\
                 PrivateNetwork=yes\n\
                 IPAddressDeny=any\n\
                 RestrictAddressFamilies=AF_UNIX\n\
                 {UNREACHED}\n\
                 BindReadOnlyPaths=-{floor}\n\
                 BindReadOnlyPaths=-{BOOTED}\n\
                 {ROOT_ALONE}\n\
                 {UPDATE_CONFINED}"
            ),
        ),
    ]
}

/// The words of the command an `ExecStart=` line's `value` runs, as
/// systemd splits it (systemd.service(5), "Command lines"): its prefixes
/// (`-`, `+`, `!`, `@`, `:`) taken away, words apart by whitespace, a quote
/// -- single or double -- taking whitespace into the word until the same
/// quote ends it, the word going on after it, and a backslash, in quotes
/// or not, taking the character after it as it is: the C escapes these
/// units write are `\\` and `\'` alone. `$$` is left as it is, as systemd
/// resolves it only when it starts the program.
#[cfg(test)]
pub(crate) fn command_words(value: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut chars = value
        .trim_start_matches(['-', '+', '!', '@', ':'])
        .chars()
        .peekable();
    loop {
        while chars.next_if(char::is_ascii_whitespace).is_some() {}
        if chars.peek().is_none() {
            return words;
        }
        let (mut word, mut quote) = (String::new(), None);
        while let Some(c) = chars.next() {
            match (c, quote) {
                ('\\', _) => word.extend(chars.next()),
                ('\'' | '"', None) => quote = Some(c),
                (c, Some(open)) if c == open => quote = None,
                (c, None) if c.is_ascii_whitespace() => break,
                (c, _) => word.push(c),
            }
        }
        words.push(word);
    }
}

#[cfg(test)]
mod tests {
    use super::{command_words, in_unit, updater_units};

    #[test]
    fn systemd_hands_every_shell_of_the_updater_s_units_its_script_as_one_word() {
        // The velocity brake's unit wrote "the velocity brake's ledger
        // anchor" inside a single-quoted script, and systemd ended the
        // word at its quote: `sh` was handed the script's first half, and
        // `ledger` as its `$0`. Each unit, pushed to and not, its clock
        // settable or not: every command run by `sh -c` is three words. And
        // no percent sign but `%b`, the boot, which the brake's commands
        // name on purpose: `in_unit` leaves a `%` to systemd's specifiers.
        for (pushed, settable) in [(true, true), (true, false), (false, true), (false, false)] {
            for (name, text) in updater_units(pushed, settable) {
                for value in text
                    .lines()
                    .filter_map(|line| line.strip_prefix("ExecStart="))
                {
                    let words = command_words(value);
                    if words.first().map(String::as_str) != Some("/bin/sh") {
                        continue;
                    }
                    assert_eq!(words.len(), 3, "{name}: {words:?}");
                    assert_eq!(words[1], "-c", "{name}: {words:?}");
                    assert!(
                        !words[2].replace("%b", "").contains('%'),
                        "{name}: a specifier systemd would replace: {}",
                        words[2]
                    );
                }
            }
        }
    }

    #[test]
    fn a_script_is_read_back_by_systemd_as_it_was_written_but_its_dollars() {
        let script = "echo \"the brake's ledger\" 'quoted' \\n; x=$(date) %b";
        let written = format!("-/bin/sh -c '{}'", in_unit(script));
        assert_eq!(
            command_words(&written),
            ["/bin/sh", "-c", &script.replace('$', "$$")]
        );
    }

    #[test]
    fn systemd_s_words_are_split_quoted_and_escaped_as_systemd_splits_them() {
        assert_eq!(
            command_words("+/bin/x  a\\ b \"c d\"e 'f\\'g' h"),
            ["/bin/x", "a b", "c de", "f'g", "h"]
        );
        assert_eq!(command_words("  "), Vec::<String>::new());
    }

    #[test]
    fn the_writer_is_shown_the_directory_atomos_init_records_the_root_hash_in() {
        assert_eq!(
            format!("{}/root-hash", super::BOOTED),
            format!("/{}", atomos_init::slot::ROOT_HASH)
        );
    }
}
