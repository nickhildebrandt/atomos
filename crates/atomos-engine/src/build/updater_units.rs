// SPDX-License-Identifier: Apache-2.0

//! The units of `atomos-update` (decision 0067), root's -- written by the
//! build, as the keyring's are, rather than through the unit module, which
//! offers no service of root's (§12): the starter, the writer and its
//! slots, the fetcher, the fallback, the reboot and the minimum's
//! (decision 0078), each confined by what it is written with.

use atomos_config::schema::update::{
    CLOCK_WAIT, FALLBACK, FALLBACK_TIMER, FETCHER, FETCHING_AT, FLOOR, MARKED_GOOD, PROGRAM, RAISE,
    RAISE_TIMEOUT, REBOOT, SLOT_LINKS, SLOTS, SOCKET, STARTER, STILL_ON_TRIAL, TIMER, WRITER,
};

use super::KEYRING_UNIT;

/// What the writer is confined by beyond the starter: alone in a PID
/// namespace of its own -- root, it could otherwise signal PID 1, which
/// stops, starts and reboots on signals, and every other root process --
/// and `/dev` read-only, so that no link udev made is replaced; a device
/// node on a read-only `/dev` opens as `DeviceAllow=` allows. PID 1 there,
/// it takes no signal it has no handler for but `SIGKILL`, which a stop
/// sends at once -- what it cuts short, a power cut could, and the next
/// pass tidies -- rather than after a minute and a half; and a day is the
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

/// How the updater's units of root's but the writer -- the starter, the
/// fallback and the reboot, whose commands that reach systemd run outside
/// the sandbox (`+`), and the minimum's -- are written all the same: in a
/// PID namespace of their own, as every unit of root's written for the
/// machine is (§12b), so that a command later written without `+` signals
/// nobody either.
const ROOT_ALONE: &str = "PrivatePIDs=yes";

/// How the writer -- root -- sees `/run`: as nothing but what it is given,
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
/// each says: the timer, the unit it starts, the writer's template and each
/// slot's instance's devices, the socket and the fetcher.
pub(crate) fn updater_units() -> Vec<(String, String)> {
    let instances: Vec<String> = SLOTS.into_iter().map(writer_instance).collect();
    let instances = instances.join(" ");
    let mut units = vec![
        (
            TIMER.to_owned(),
            format!(
                "[Unit]\n\
                 Description=Ask for a newer version of this machine\n\
                 \n\
                 [Timer]\n\
                 OnBootSec=15min\n\
                 OnUnitInactiveSec=6h\n\
                 RandomizedDelaySec=30min\n\
                 Unit={STARTER}\n\
                 \n\
                 [Install]\n\
                 WantedBy=timers.target\n"
            ),
        ),
        (
            STARTER.to_owned(),
            format!(
                "[Unit]\n\
                 Description=Start the writer of a newer version for this machine's free slot\n\
                 After=boot-complete.target systemd-bless-boot.service {RAISE}\n\
                 \n\
                 [Service]\n\
                 Type=oneshot\n\
                 # The clock set by a source that proved who it is, five minutes at\n\
                 # most, or the pass skipped and said: the writers cannot ask chrony.\n\
                 ExecCondition={CLOCK_WAIT}\n\
                 # Both slots' writers: systemd runs the free slot's alone, as each\n\
                 # instance's first condition refuses the slot the machine runs from.\n\
                 ExecStart=+/usr/bin/systemctl start --no-block {instances}\n\
                 PrivateNetwork=yes\n\
                 IPAddressDeny=any\n\
                 RestrictAddressFamilies=AF_UNIX\n\
                 {ROOT_ALONE}\n\
                 {UPDATE_CONFINED}"
            ),
        ),
    ];
    units.extend(writer_units());
    units.extend(fetcher_units());
    units.extend(fallback_units());
    units.extend(floor_units());
    units
}

/// The units that keep the minimum version in the machine's TPM (decision
/// 0078) through `tpm2-tools`, the program holding what they read:
/// [`FLOOR`] reads it, defining the counter where the TPM has none, asks
/// chrony whether it set the clock -- outside the sandbox, two minutes at
/// most ([`atomos_image::floor::CLOCK_PATIENCE`]) -- and holds the version
/// that runs to it -- a check of `boot-complete.target`, after the TPM's
/// device, a minute of tries ([`atomos_image::floor::READ_PATIENCE`]);
/// [`RAISE`] raises it to the
/// version marked good, the clock set, five minutes of tries
/// ([`atomos_image::floor::RAISE_PATIENCE`]) -- the record of the last
/// version proven and marked good beside it first, in the TPM as well
/// ([`atomos_image::floor::proven`], decision 0094), where nothing else
/// keeps it from one start to the next. Both root's, no capability, no
/// network, the TPM's resource manager their one device -- `/dev/tpmrm0`,
/// which Debian's `tpm-udev` gives the group `tss` (0660), opened as its
/// member rather than by a capability that passes every file's mode --
/// leaving what they read in a directory of their own, shown the writer
/// read-only.
fn floor_units() -> [(String, String); 2] {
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
        CLOCK_PATIENCE,
        CLOCK_ASKED_EVERY,
    ));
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
                 ExecCondition={CLOCK_WAIT}\n\
                 ExecStart={PROGRAM} floor record\n\
                 ExecStart=/bin/sh -c '{record}'\n\
                 ExecStart=/bin/sh -c '{raise}'\n\
                 ExecStart={PROGRAM} floor held\n\
                 {confined}"
            ),
        ),
    ]
}

/// `commands` as a unit's command line carries them inside single quotes:
/// each dollar doubled, as systemd reads one it is not to expand.
fn in_unit(commands: &str) -> String {
    commands.replace('$', "$$")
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

/// The writer's template, and each slot's instance's devices: its own
/// slot's two partitions.
fn writer_units() -> Vec<(String, String)> {
    // The directory of the fetcher's socket: what the writer sees of /run.
    let fetching = FETCHING_AT
        .rsplit_once('/')
        .map_or(FETCHING_AT, |(directory, _)| directory);
    let floor = atomos_image::floor::DIRECTORY;
    let reboot = REBOOT.replace("@.", "@%i.");
    let mut units = vec![(
        WRITER.to_owned(),
        format!(
            "[Unit]\n\
                 Description=Write a newer version of this machine into its slot %i\n\
                 # After the version that runs, where it was on trial, is marked good:\n\
                 # the slot it would write is the one the machine falls back to. The\n\
                 # program holds it to that itself, by the UKI's name on the ESP --\n\
                 # and a version marked good is written over a unit that failed\n\
                 # since, which a later version may mend.\n\
                 # After the minimum version is read and raised: what the writer\n\
                 # judges a manifest by.\n\
                 After=boot-complete.target systemd-bless-boot.service {FLOOR} {RAISE} {SOCKET}\n\
                 Wants={SOCKET}\n\
                 # The machine started again into what it wrote, by a unit that can\n\
                 # ask systemd -- started after a skipped pass too, it asks first.\n\
                 OnSuccess={reboot}\n\
                 \n\
                 [Service]\n\
                 Type=oneshot\n\
                 # Started for the free slot alone: the instance for the slot the\n\
                 # machine runs from is refused here, before anything runs. A\n\
                 # version's UKI names its root hash and no slot, so no condition\n\
                 # on the command line tells the two apart; the program reads which\n\
                 # slot the machine runs from as the writer does, and refuses it again.\n\
                 ExecCondition={PROGRAM} free %i\n\
                 ExecCondition={PROGRAM} newer\n\
                 ExecStart={PROGRAM} write %i\n\
                 # Its own slot's two partitions, which each instance's drop-in\n\
                 # allows, and no other device.\n\
                 PrivateNetwork=yes\n\
                 IPAddressDeny=any\n\
                 RestrictAddressFamilies=AF_UNIX\n\
                 {UNREACHED}\n\
                 BindPaths={fetching}\n\
                 # What the minimum version's units read of the TPM, which the\n\
                 # writer cannot reach: nothing is written where it is not there.\n\
                 BindReadOnlyPaths=-{floor}\n\
                 # What atomos-init recorded of the system it verified: what the\n\
                 # manifest of the version that runs is held to.\n\
                 BindReadOnlyPaths=-{BOOTED}\n\
                 ReadWritePaths=/efi\n\
                 {WRITER_ALONE}\n\
                 {UPDATE_CONFINED}"
        ),
    )];
    units.push((
        REBOOT.to_owned(),
        format!(
            "[Unit]\n\
             Description=Start this machine again into the version written into slot %i\n\
             \n\
             [Service]\n\
             Type=oneshot\n\
             # A slot's writer -- no other instance, a claim's -- wrote, not skipped.\n\
             ExecCondition=+/bin/sh -c 'case %i in {slots}) ;; *) exit 1;; esac; \
             [ \"$$(/usr/bin/systemctl show -P Result {writer}@%i.service)\" = success ]'\n\
             ExecStart=+/usr/bin/systemctl reboot --no-block\n\
             PrivateNetwork=yes\n\
             IPAddressDeny=any\n\
             RestrictAddressFamilies=AF_UNIX\n\
             {ROOT_ALONE}\n\
             {UPDATE_CONFINED}",
            writer = WRITER.trim_end_matches("@.service"),
            slots = SLOTS.join("|"),
        ),
    ));
    for slot in SLOTS {
        units.push((
            format!("{}.d/50-slot.conf", writer_instance(slot)),
            format!(
                "# Slot {slot}'s writer: the slot's two partitions -- not the other\n\
                 # slot's, nor the disk, whose table no update writes.\n\
                 [Service]\n\
                 DeviceAllow={SLOT_LINKS}/{slot} rw\n\
                 DeviceAllow={SLOT_LINKS}/{slot}-verity rw\n"
            ),
        ));
    }
    units
}

/// The writer's instance for the slot `slot`.
fn writer_instance(slot: &str) -> String {
    WRITER.replace("@.", &format!("@{slot}."))
}

/// The fetcher's socket and its template, one instance a connection.
fn fetcher_units() -> [(String, String); 2] {
    [
        (
            SOCKET.to_owned(),
            format!(
                "[Unit]\n\
                 Description=Where the writer of an update asks for its files\n\
                 \n\
                 [Socket]\n\
                 ListenStream={FETCHING_AT}\n\
                 Accept=yes\n\
                 SocketMode=0600\n\
                 DirectoryMode=0700\n\
                 MaxConnections=4\n"
            ),
        ),
        (
            FETCHER.to_owned(),
            format!(
                "[Unit]\n\
                 Description=Fetch a file of an update over HTTPS for {WRITER}\n\
                 \n\
                 [Service]\n\
                 ExecStart={PROGRAM} fetch\n\
                 StandardInput=socket\n\
                 StandardOutput=socket\n\
                 StandardError=journal\n\
                 DynamicUser=yes\n\
                 PrivateDevices=yes\n\
                 RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n\
                 # A day: a system of eight gibibytes over a link of a megabit;\n\
                 # one ended sooner is handed over in part, and tried again.\n\
                 RuntimeMaxSec=1d\n\
                 {UPDATE_CONFINED}"
            ),
        ),
    ]
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_writer_is_shown_the_directory_atomos_init_records_the_root_hash_in() {
        assert_eq!(
            format!("{}/root-hash", super::BOOTED),
            format!("/{}", atomos_init::slot::ROOT_HASH)
        );
    }
}
