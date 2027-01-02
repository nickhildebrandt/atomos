// SPDX-License-Identifier: Apache-2.0

//! The claim families whose command is a script -- `sh -c`, `bash -c` or
//! `awk` -- each as it stood at the owner's word of 2026-12-27 15:26
//! (D-20261227-1526-3: "those that exist may stand on the dated list for now
//! ... New ones are not allowed"), those written after it that the
//! coordinator's rulings put here as debts under the owner's
//! D-20261231-1857-3, no grant -- the seven of his ruling on finding
//! ordersheld-r12-1 (2027-01-01 04:0x) and the eleven of his ruling on this
//! fence's review (2027-01-01 06:3x) --, fourteen written after it that are
//! breaches of it, no debts and no grant, which 02-shellninetyped types --
//! nine by 2027-01-15 (D-20270101-1950-2), five cut 10 laid by 2027-01-09
//! (D-20270102-0310-2) --, each member's documentation saying which with
//! its commit, and a person's own tests (Q-186): a closed set,
//! one member each family, the only place a claim's script is written.
//!
//! A family is its claim's id with its variable part taken out --
//! `dns:threats/{}` of `dns:threats/rpz` -- so that [`Scripted::claim`]
//! makes the id with the command, and a member cannot lend its script to a
//! claim of another id. Each member's documentation names the block that
//! types its claims; that block removes the member with the last of its
//! scripts, and the count the test holds falls with it. A member no claim
//! uses is named by the compiler, whose `dead_code` the clippy stage denies:
//! only the tests list every member. The file stands on
//! `ci/temporary-code.tsv` until 2027-03-31 (the coordinator's
//! D-20261223-1500-2 as he amended it on 2027-01-01, roadmap M17.44), after
//! which no claim runs a script; no release goes out while one is left
//! (D-20261223-0745).

use super::Argv;
use crate::schema::units::Program;

/// The block that types a family's claims and removes its member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Carrier {
    /// 03-claimsrunner2: a claim that calls `bash` or `awk`.
    ClaimsRunner2,
    /// 03-claimsrunner3: the remaining command claims.
    ClaimsRunner3,
    /// 02-shellninetyped: the claims written after the owner's word of 2026-12-27
    /// (D-20261227-1526-3), breaches of it -- the nine typed by 2027-01-15 (D-20270101-1950-2)
    /// and the five cut 10 laid, typed by 2027-01-09 (D-20270102-0310-2). That block deletes this
    /// variant with its members.
    ShellNinetyTyped,
    /// 10-netaround: a claim that asks NetworkManager by `nmcli`.
    NetAround,
    /// 06-resourceexpect: a claim of a resource's kind -- a unit, a file, a
    /// kernel setting, an account, a kernel module, a tmpfiles line.
    ResourceExpect,
}

/// What may stand in the place of a family's `{}`, which [`Scripted::claim`]
/// holds the variable it is given to: so that a family writes the claims it
/// wrote when it stood, and no claim of an id it never had.
#[derive(Debug, Clone, Copy)]
enum Variable {
    /// Nothing: the family is one claim, its id its pattern.
    None,
    /// A word of the configuration's or of several, joined as the family
    /// joins them: not empty, and no white space.
    Given,
    /// A path inside the image, from `/`, as a mount's or a place's id ends
    /// with it: `storage:owned/data`.
    Path,
    /// One of these words alone.
    Among(&'static [&'static str]),
}

impl Variable {
    /// Whether `variable` may stand in the family's `{}`.
    fn admits(self, variable: &str) -> bool {
        match self {
            Self::None => variable.is_empty(),
            Self::Given => !variable.is_empty() && !variable.contains(char::is_whitespace),
            Self::Path => variable.starts_with('/') && !variable.contains(char::is_whitespace),
            Self::Among(words) => words.contains(&variable),
        }
    }
}

/// A claim family whose command is a script, as it stood at the owner's
/// word (the module's documentation): one member each, its id's pattern and
/// the block that types it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scripted {
    /// `backup:append_only/{}`: the receive account is refused a rollback, holds its powers
    /// exactly, and the parent is read-only. 03-claimsrunner3 types it.
    BackupAppendOnly,
    /// `backup:bounded/{}`: the source's part has a quota below the pool's size. 03-claimsrunner3
    /// types it.
    BackupBounded,
    /// `backup:current/{}`: every listed dataset's newest backup is younger than its interval and a
    /// day. 03-claimsrunner2 types it: it calls `bash` or `awk`.
    BackupCurrent,
    /// `backup:endpoint`: the endpoint runs as its account with no capability, listens on its port
    /// and got its host key. 03-claimsrunner3 types it.
    BackupEndpoint,
    /// `backup:headroom/{}`: each dataset the hub receives into has a quota that leaves the pool
    /// its headroom free. A breach of the owner's stopgap word of 2026-12-27 (D-20261227-1526-3):
    /// written after it (7be12c2fc37a, 2026-12-31 03:11) as a script its claim runs by `sh -c`, it
    /// came onto the line by 1e482aeb1c7 (2026-12-31 23:01) through its entry's stage 1 and stage 2
    /// and its cut, none of which judges a claim's command, this fence not yet on a line.
    /// 02-shellninetyped types it by 2027-01-15 (D-20270101-1950-2); no grant.
    BackupHeadroom,
    /// `backup:moment/{}`: the backups fetched back are of the marked moment. 03-claimsrunner2
    /// types it: it calls `bash` or `awk`.
    BackupMoment,
    /// `backup:pulled/{}`: a fresh pull run succeeds and says so. 03-claimsrunner3 types it.
    BackupPulled,
    /// `backup:raw_only/{}`: the endpoint's account sends raw streams alone, its delegations exact.
    /// 03-claimsrunner3 types it.
    BackupRawOnly,
    /// `backup:restorable/{}`: the backups fetched back from the hub are read whole by the check.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    BackupRestorable,
    /// `backup:scheduled/{}`: the snapshot timer is active with its schedule. 06-resourceexpect
    /// types it, a resource's kind.
    BackupScheduled,
    /// `backup:snapshotted/{}`: a fresh run snapshots, bookmarks and signs every listed dataset.
    /// 03-claimsrunner3 types it.
    BackupSnapshotted,
    /// `backup:thinned/{}`: a thinning run removes what is past keeping and keeps the newest and
    /// the undated. 03-claimsrunner3 types it.
    BackupThinned,
    /// `desktop:screen/console`: no frame-buffer console is bound to draw on the screen.
    /// 03-claimsrunner3 types it.
    DesktopScreenConsole,
    /// `dns:answers_its_own_name`: the machine's own name is answered with an address.
    /// 03-claimsrunner3 types it.
    DnsAnswersItsOwnName,
    /// `dns:nothing_in_the_clear`: nothing leaves for port 53 across a restart of the resolver.
    /// 03-claimsrunner3 types it.
    DnsNothingInTheClear,
    /// `dns:refuses_forgeries`: a forged name is refused, though it arrives when checking is off.
    /// 03-claimsrunner3 types it.
    DnsRefusesForgeries,
    /// `dns:refuses_rebinding`: a rebinding name comes back without its private address.
    /// 03-claimsrunner3 types it.
    DnsRefusesRebinding,
    /// `dns:refuses_the_world_at_once`: a name of the world is refused at once. 03-claimsrunner3
    /// types it.
    DnsRefusesTheWorldAtOnce,
    /// `dns:the_machine_asks_nobody`: `/etc/resolv.conf` names no server. 06-resourceexpect types
    /// it, a resource's kind.
    DnsTheMachineAsksNobody,
    /// `dns:threats/{}`: a feed's canary is refused and the refusal logged. 03-claimsrunner3 types
    /// it.
    DnsThreats,
    /// `dns:threats/off`: no file of the resolver's opens a response policy zone. 06-resourceexpect
    /// types it, a resource's kind.
    DnsThreatsOff,
    /// `dns:threats/retried`: the fetcher's unit restarts on its own status, as systemd loaded it.
    /// 06-resourceexpect types it, a resource's kind.
    DnsThreatsRetried,
    /// `dns:threats/{}/version`: the versions zone answers a feed's record. 03-claimsrunner3 types
    /// it.
    DnsThreatsVersion,
    /// `dns:validates`: answers carry the authenticated-data flag. 03-claimsrunner3 types it.
    DnsValidates,
    /// `dyndns:learns/{}`: the program says it learned the interface's global address.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    DyndnsLearns,
    /// `exhaustion:{}`: an attack of the catalogue meets its bound while the base serves.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    Exhaustion,
    /// `exhaustion:disk_fill`: the pool filled from above leaves the journal's reserve and the
    /// base's writes. 03-claimsrunner2 types it: it calls `bash` or `awk`.
    ExhaustionDiskFill,
    /// `exhaustion:file_descriptors`: the attacker runs out of files it may open before the base is
    /// hurt. 03-claimsrunner2 types it: it calls `bash` or `awk`.
    ExhaustionFileDescriptors,
    /// `exhaustion:log_flood`: the base's lines reach the journal while it is flooded.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    ExhaustionLogFlood,
    /// `exhaustion:realtime_grant_beside_fork_bomb`: the realtime grant holds while a fork bomb
    /// runs beside it. A breach of the owner's stopgap word of 2026-12-27 (D-20261227-1526-3):
    /// written after it (36359991ef1e, 2026-12-29 08:07) as a script its claim runs by `bash`, it
    /// came onto the line by 1e482aeb1c7 (2026-12-31 23:01) through its entry's stage 1 and stage 2
    /// and its cut, none of which judges a claim's command, this fence not yet on a line.
    /// 02-shellninetyped types it by 2027-01-15 (D-20270101-1950-2); no grant.
    ExhaustionRealtimeGrantBesideForkBomb,
    /// `firewall:before_the_network`: the network's unit requires and follows the ruleset's.
    /// 06-resourceexpect types it, a resource's kind.
    FirewallBeforeTheNetwork,
    /// `firewall:blocked/{}/dropped`: the forward chain holds a feed's counted drop rule.
    /// 03-claimsrunner3 types it.
    FirewallBlockedDropped,
    /// `firewall:blocked/off`: no rule drops by a feed's set where no feed is taken.
    /// 03-claimsrunner3 types it.
    FirewallBlockedOff,
    /// `firewall:connection_table`: the connection table's size and buckets are the derived ones.
    /// 06-resourceexpect types it, a resource's kind.
    FirewallConnectionTable,
    /// `firewall:countries/{}`: a service's country set is loaded and narrower than the internet.
    /// 03-claimsrunner3 types it.
    FirewallCountries,
    /// `firewall:countries/{}/floor`: the owner's table declares the set, never the whole internet.
    /// 03-claimsrunner3 types it.
    FirewallCountriesFloor,
    /// `firewall:countries/{}/narrowed`: the early chain drops what comes from outside the country
    /// set. 03-claimsrunner3 types it.
    FirewallCountriesNarrowed,
    /// `firewall:handshake_thresholds`: each proxied limit holds the derived rate of handshakes.
    /// 03-claimsrunner3 types it.
    FirewallHandshakeThresholds,
    /// `firewall:limit/{}`: an opening's limit for each source is in the loaded ruleset.
    /// 03-claimsrunner3 types it.
    FirewallLimit,
    /// `firewall:resolver_walled`: the wall rule stands in the output chain and counts nothing
    /// while names are asked. 03-claimsrunner3 types it.
    FirewallResolverWalled,
    /// `firewall:reverse_path/{}`: a tunnel is filtered loosely and left out of the strict rule.
    /// 03-claimsrunner3 types it.
    FirewallReversePath,
    /// `firewall:tracking/accounted`: the tracker's accounting settings are on. 06-resourceexpect
    /// types it, a resource's kind.
    FirewallTrackingAccounted,
    /// `firewall:tracking/translated`: the translated connections' timeout object is set in the
    /// translation chain. 03-claimsrunner3 types it.
    FirewallTrackingTranslated,
    /// `hardening:apparmor/attached/{}`: the unit's process runs confined by its enforced profile.
    /// A breach of the owner's stopgap word of 2026-12-27 (D-20261227-1526-3): written after it
    /// (f174dbd696d8, 2027-01-01 02:47) as a script its claim runs by `sh -c`, it came onto the
    /// line by b9511ece0e5 (2027-01-01 10:00) through its entry's stage 1 and stage 2 and its cut,
    /// none of which judges a claim's command, this fence not yet on a line. 02-shellninetyped
    /// types it by 2027-01-15 (D-20270101-1950-2); no grant.
    HardeningApparmorAttached,
    /// `hardening:apparmor/enforced/{}`: the kernel holds the profile in enforce mode. A breach of
    /// the owner's stopgap word of 2026-12-27 (D-20261227-1526-3): written after it (f174dbd696d8,
    /// 2027-01-01 02:47) as a script its claim runs by `sh -c`, it came onto the line by
    /// b9511ece0e5 (2027-01-01 10:00) through its entry's stage 1 and stage 2 and its cut, none of
    /// which judges a claim's command, this fence not yet on a line. 02-shellninetyped types it by
    /// 2027-01-15 (D-20270101-1950-2); no grant.
    HardeningApparmorEnforced,
    /// `hardening:apparmor/every_process_profiled`: every process of every running service is
    /// confined by a profile in force, or a debt. 03-claimsrunner3 types it.
    HardeningApparmorEveryProcessProfiled,
    /// `hardening:apparmor/loaded_before/{}`: the unit wants the profile loader and starts after
    /// it. A breach of the owner's stopgap word of 2026-12-27 (D-20261227-1526-3): written after it
    /// (f174dbd696d8, 2027-01-01 02:47) as a script its claim runs by `sh -c`, it came onto the
    /// line by b9511ece0e5 (2027-01-01 10:00) through its entry's stage 1 and stage 2 and its cut,
    /// none of which judges a claim's command, this fence not yet on a line. 02-shellninetyped
    /// types it by 2027-01-15 (D-20270101-1950-2); no grant.
    HardeningApparmorLoadedBefore,
    /// `hardening:apparmor/parser_run_by_loaders_alone`: no unit but a profile loader names the
    /// `apparmor_parser`. 03-claimsrunner3 types it. Written after the owner's word (00934858733,
    /// 2026-12-29 23:04), beyond the seven the ruling on ordersheld-r12-1 counts: a debt by its
    /// reason (D-20261231-1857-3), confirmed by the coordinator (2027-01-01, his ruling on this
    /// fence's review), no grant.
    HardeningApparmorParserRunByLoadersAlone,
    /// `hardening:blocked/not_squashfs`: no modprobe configuration blocks or replaces squashfs.
    /// 06-resourceexpect types it, a resource's kind.
    HardeningBlockedNotSquashfs,
    /// `hardening:confined/{}`: `systemd-analyze security` scores a unit within the ceiling it
    /// states. 03-claimsrunner3 types it. Its script written after the owner's word (281f19696bd,
    /// 2026-12-28 22:12; a plain `systemd-analyze security` before it), beyond the seven the ruling
    /// on ordersheld-r12-1 counts: a debt by its reason (D-20261231-1857-3), confirmed by the
    /// coordinator (2027-01-01, his ruling on this fence's review), no grant.
    HardeningConfined,
    /// `hardening:confinement/{}`: the kernel gives a transient unit of a dynamic user its Landlock
    /// and seccomp walls. 03-claimsrunner3 types it.
    HardeningConfinement,
    /// `hardening:exposure/every_unit_held`: every running or atomos unit scores within its
    /// ceiling, or is held elsewhere. 03-claimsrunner3 types it.
    HardeningExposureEveryUnitHeld,
    /// `hardening:kernel/command_line`: each hardening word is the last of its name on the kernel's
    /// command line. 03-claimsrunner3 types it.
    HardeningKernelCommandLine,
    /// `hardening:kernel/ia32`: the kernel refuses to run a 32-bit program. 03-claimsrunner2 types
    /// it: it calls `bash` or `awk`.
    HardeningKernelIa32,
    /// `hardening:kernel/proc_mem`: a forced write through `/proc/<pid>/mem` into a read-only page
    /// fails. 03-claimsrunner3 types it.
    HardeningKernelProcMem,
    /// `hardening:modules/needs_met`: every module's dependencies are in the tree or built in.
    /// 03-claimsrunner3 types it.
    HardeningModulesNeedsMet,
    /// `hardening:no_snakeoil`: no snakeoil key, certificate or link to one. 06-resourceexpect
    /// types it, a resource's kind.
    HardeningNoSnakeoil,
    /// `hardening:not_periodic/{}`: a package tool's timer is not found or disabled.
    /// 06-resourceexpect types it, a resource's kind.
    HardeningNotPeriodic,
    /// `hardening:not_shipped/{}`: a category's kernel module is absent and unknown to modprobe.
    /// 06-resourceexpect types it, a resource's kind.
    HardeningNotShipped,
    /// `hardening:not_shipped/unbound_control`: none of Debian's control program of Unbound,
    /// its certificates' script or munin's plugin is on the machine. 03-claimsrunner3 types it.
    /// It stood at the owner's word (c6f9b6720384, 2026-12-26 22:27) on a line the fence's base
    /// did not hold, so it enters as the brief's item 4 says.
    HardeningNotShippedUnboundControl,
    /// `hardening:own_unit/{}`: the resolver runs from atomos's own unit, as its account, with no
    /// unpacked package paths left. 06-resourceexpect types it, a resource's kind.
    HardeningOwnUnit,
    /// `hardening:root_in_its_own_pids`: every unit of root's in `/etc` runs in its own process
    /// namespace or says why not. 03-claimsrunner3 types it.
    HardeningRootInItsOwnPids,
    /// `hardening:stops_reach_their_services`: every unit in its own process namespace is stopped
    /// by a kill or says it answers a stop. 03-claimsrunner3 types it.
    HardeningStopsReachTheirServices,
    /// `health:crash_records_journalled`: the crash store's records go to the journal and are
    /// unlinked. 03-claimsrunner3 types it.
    HealthCrashRecordsJournalled,
    /// `health:crash_records_read`: no crash record is left unread. 03-claimsrunner3 types it.
    HealthCrashRecordsRead,
    /// `health:crash_room`: the firmware's variables have room for a crash record. 03-claimsrunner3
    /// types it.
    HealthCrashRoom,
    /// `health:crash_store`: the crash store's backend is the firmware's, live, and mounted.
    /// 03-claimsrunner3 types it.
    HealthCrashStore,
    /// `health:disks_healthy`: no disk says it is failing. 03-claimsrunner3 types it.
    HealthDisksHealthy,
    /// `health:disks_watched`: smartd watches every disk, where there is one to watch.
    /// 03-claimsrunner3 types it.
    HealthDisksWatched,
    /// `health:watchdog`: the manager's watchdog is set and pinged where there is one.
    /// 03-claimsrunner3 types it.
    HealthWatchdog,
    /// `identity:greeting_version`: the greeting's last line names the image's version as
    /// os-release says it. 06-resourceexpect types it, a resource's kind. Written after the owner's
    /// word (067f918dee5, 2026-12-30 11:51): a debt by the coordinator's ruling on
    /// ordersheld-r12-1, no grant.
    IdentityGreetingVersion,
    /// `identity:named`: os-release names atomos and its release. 06-resourceexpect types it, a
    /// resource's kind.
    IdentityNamed,
    /// `image:receiver_only_on_named_networks`: the update receiver listens on the named
    /// networks' interfaces alone, as the kernel lists its bindings. 03-claimsrunner2 types it:
    /// it calls `bash`. It stood at the owner's word (d73aa358e742, 2026-12-25 16:52) on a line
    /// the fence's base did not hold, so it enters as the brief's item 4 says.
    ImageReceiverOnlyOnNamedNetworks,
    /// `journal:boot_kept`: a line said now is found in the kept journal. 03-claimsrunner3 types
    /// it.
    JournalBootKept,
    /// `journal:compressed`: journald compresses, as it reads its settings. 03-claimsrunner3 types
    /// it.
    JournalCompressed,
    /// `journal:dataset`: the journal's directory is the pool's dataset. 03-claimsrunner3 types it.
    JournalDataset,
    /// `journal:files_at_most`: journald's largest file is the derived size. 03-claimsrunner3 types
    /// it.
    JournalFilesAtMost,
    /// `journal:in_memory_at_most`: journald's use of memory is the derived size. 03-claimsrunner3
    /// types it.
    JournalInMemoryAtMost,
    /// `journal:keep`: journald keeps everything and the retention's run says it is kept.
    /// 03-claimsrunner3 types it.
    JournalKeep,
    /// `journal:noexec`: the journal's directory is mounted without execution. 03-claimsrunner3
    /// types it.
    JournalNoexec,
    /// `journal:not_forwarded`: journald forwards nothing to a syslog. 03-claimsrunner3 types it.
    JournalNotForwarded,
    /// `journal:read_by_whom`: the administrator reads every line, a person only their own.
    /// 03-claimsrunner3 types it.
    JournalReadByWhom,
    /// `journal:synchronised_at_stop`: the flush unit's stop synchronises and lets go, the
    /// package's unchanged. 03-claimsrunner3 types it. Written after the owner's word (c628c948899,
    /// 2026-12-30 10:09), beyond the seven the ruling on ordersheld-r12-1 counts: a debt by its
    /// reason (D-20261231-1857-3), confirmed by the coordinator (2027-01-01, his ruling on this
    /// fence's review), no grant.
    JournalSynchronisedAtStop,
    /// `k3s:apart_from_the_start`: the boot does not wait for k3s. 03-claimsrunner2 types it: it
    /// calls `bash` or `awk`. Written after the owner's word (087bbb19b93, 2026-12-27 17:58): a
    /// debt by the coordinator's ruling on ordersheld-r12-1, no grant.
    K3sApartFromTheStart,
    /// `k3s:below_the_base`: k3s and its pods stand in the workload's slice, the base serving while
    /// k3s is frozen and killed. 03-claimsrunner3 types it.
    K3sBelowTheBase,
    /// `k3s:controllers`: the kubelet's controllers are those k3s is delegated, and the kubelet is
    /// ready. 03-claimsrunner3 types it.
    K3sControllers,
    /// `k3s:granted_devices`: a device granted to a container keeps working through a reload and
    /// restarts. 03-claimsrunner2 types it: it calls `bash` or `awk`.
    K3sGrantedDevices,
    /// `k3s:node`: this member's node is ready. 03-claimsrunner3 types it.
    K3sNode,
    /// `k3s:node_pods`: a node's user is refused a mirror pod of its own by the API server's
    /// admission policy, an administrator's admitted. A breach of the owner's stopgap word of
    /// 2026-12-27 (D-20261227-1526-3): written after it (02ad8838fc0d, 2027-01-01 20:00) as a
    /// script its claim runs by `sh -c`, it came onto cut 10's line in lj-cut10-g6 through its
    /// entry's stage 1 and stage 2, none of which judges a claim's command, this fence not yet on a
    /// line; none of the nine of D-20270101-1950-2. 02-shellninetyped types it by 2027-01-09
    /// (D-20270102-0310-2, on foldtrainb70's ask fence-c10-five); no grant.
    K3sNodePods,
    /// `k3s:pod_security_labels`: the Pod Security labels' policy refuses privileged namespaces and
    /// pods. 03-claimsrunner3 types it.
    K3sPodSecurityLabels,
    /// `k3s:pod_sources`: the firewall's set holds exactly the node's pod network. 03-claimsrunner3
    /// types it.
    K3sPodSources,
    /// `k3s:pods_resolver`: the kubelet reads atomos's resolver file, which names the member's own
    /// resolver. 03-claimsrunner3 types it.
    K3sPodsResolver,
    /// `k3s:ready`: the API server answers that it is ready. 03-claimsrunner3 types it.
    K3sReady,
    /// `k3s:started`: the journal says how k3s started. 03-claimsrunner3 types it.
    K3sStarted,
    /// `k3s:tls/{}`: a listener speaks TLS 1.3 alone, in the hybrid groups, under its authority.
    /// 03-claimsrunner3 types it.
    K3sTls,
    /// `k3s:voters`: every member is a voter of etcd. 03-claimsrunner3 types it.
    K3sVoters,
    /// `k3s:with_its_authorities`: the authorities' unit ran once, is required by k3s and started
    /// before it. 06-resourceexpect types it, a resource's kind. Written after the owner's word
    /// (087bbb19b93, 2026-12-27 17:58): a debt by the coordinator's ruling on ordersheld-r12-1, no
    /// grant.
    K3sWithItsAuthorities,
    /// `k3s:workload_bounds`: the applier's autoscaler holds its deployment within its bounds.
    /// 03-claimsrunner3 types it. Written after the owner's word (5ae74658297, 2026-12-28 15:08),
    /// beyond the seven the ruling on ordersheld-r12-1 counts: a debt by its reason
    /// (D-20261231-1857-3), confirmed by the coordinator (2027-01-01, his ruling on this fence's
    /// review), no grant.
    K3sWorkloadBounds,
    /// `k3s:workload_objects`: an administrator's writes into a workload's namespace are refused,
    /// the applier's admitted. 03-claimsrunner3 types it.
    K3sWorkloadObjects,
    /// `kiosk:administrator-key`: the compositor is started with the administrator's key.
    /// 03-claimsrunner3 types it.
    KioskAdministratorKey,
    /// `kiosk:apart`: the program is its unit's main process, in a process namespace of its own.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    KioskApart,
    /// `kiosk:as`: each kiosk unit runs as its account. 06-resourceexpect types it, a resource's
    /// kind.
    KioskAs,
    /// `kiosk:blank-after`: the compositor is started with its blanking time. 03-claimsrunner3
    /// types it.
    KioskBlankAfter,
    /// `kiosk:cards`: the compositor, with its own credentials, is refused every card's primary
    /// node. 03-claimsrunner2 types it: it calls `bash` or `awk`. Written after the owner's word
    /// (2e3cc3abb56, 2026-12-28 16:40), beyond the seven the ruling on ordersheld-r12-1 counts: a
    /// debt by its reason (D-20261231-1857-3), confirmed by the coordinator (2027-01-01, his ruling
    /// on this fence's review), no grant.
    KioskCards,
    /// `kiosk:devices`: the kiosk's namespace has no block device, no memory and no kernel log.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    KioskDevices,
    /// `kiosk:display`: the compositor runs as a kiosk, or the program holds the first console.
    /// 03-claimsrunner3 types it.
    KioskDisplay,
    /// `kiosk:hardened`: systemd shows the kiosk units' baseline properties exactly.
    /// 06-resourceexpect types it, a resource's kind.
    KioskHardened,
    /// `kiosk:kept`: the kiosk's state is a memory file system of its share of the memory.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    KioskKept,
    /// `kiosk:shows`: a process of the account runs the program with its page or command.
    /// 03-claimsrunner3 types it.
    KioskShows,
    /// `layers:floor`: the base's protected memory and processor weight are what the machine works
    /// out. 03-claimsrunner2 types it: it calls `bash` or `awk`.
    LayersFloor,
    /// `layers:killed_in_order`: the kernel's pick when memory runs out takes the workload's
    /// stand-in and nothing of the base. 03-claimsrunner2 types it: it calls `bash` or `awk`.
    /// Written after the owner's word (c66f8019a65, 2026-12-28 03:04), beyond the seven the ruling
    /// on ordersheld-r12-1 counts: a debt by its reason (D-20261231-1857-3), confirmed by the
    /// coordinator (2027-01-01, his ruling on this fence's review), no grant.
    LayersKilledInOrder,
    /// `layers:lower_layers_serve`: the base serves while the workload is frozen, killed and
    /// stopped. 03-claimsrunner2 types it: it calls `bash` or `awk`.
    LayersLowerLayersServe,
    /// `layers:manager_share`: the manager's processor weight is its share. 03-claimsrunner2 types
    /// it: it calls `bash` or `awk`. Written after the owner's word (4bfbc002db9, 2026-12-28
    /// 14:36), beyond the seven the ruling on ordersheld-r12-1 counts: a debt by its reason
    /// (D-20261231-1857-3), confirmed by the coordinator (2027-01-01, his ruling on this fence's
    /// review), no grant.
    LayersManagerShare,
    /// `layers:tasks_from_the_start`: the kernel took its bound of tasks from its command line.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    LayersTasksFromTheStart,
    /// `layers:workload_bounded`: the workload's bounds are what the machine works out.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    LayersWorkloadBounded,
    /// `layers:workload_unpressed`: the workload was not killed for memory outside an attack.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`. Written after the owner's word
    /// (c66f8019a65, 2026-12-28 03:04), beyond the seven the ruling on ordersheld-r12-1 counts: a
    /// debt by its reason (D-20261231-1857-3), confirmed by the coordinator (2027-01-01, his ruling
    /// on this fence's review), no grant.
    LayersWorkloadUnpressed,
    /// `media:sound/realtime_limited/{}`: the sound unit's realtime limit is 0, soft and hard. A
    /// breach of the owner's stopgap word of 2026-12-27 (D-20261227-1526-3): written after it
    /// (d7265c9e84ce, 2026-12-31 08:06) as a script its claim runs by `sh -c`, it came onto the
    /// line by 1e482aeb1c7 (2026-12-31 23:01) through its entry's stage 1 and stage 2 and its cut,
    /// none of which judges a claim's command, this fence not yet on a line. 02-shellninetyped
    /// types it by 2027-01-15 (D-20270101-1950-2); no grant.
    MediaSoundRealtimeLimited,
    /// `memory:logins/{}`: a login's session stands in its scope and bounds. 03-claimsrunner2 types
    /// it: it calls `bash` or `awk`.
    MemoryLogins,
    /// `memory:seat/{}`: the seat account's slice holds its shares. 03-claimsrunner2 types it: it
    /// calls `bash` or `awk`.
    MemorySeat,
    /// `memory:services/guaranteed`: the system slice's protected memory is the guaranteed share.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    MemoryServicesGuaranteed,
    /// `memory:services/survivors`: each running survivor's protected memory is its guarantee.
    /// 03-claimsrunner3 types it.
    MemoryServicesSurvivors,
    /// `memory:upper`: the root's writable layer is its share of the memory. 03-claimsrunner2 types
    /// it: it calls `bash` or `awk`.
    MemoryUpper,
    /// `memory:zram/half`: the compressed swap is half the memory. 03-claimsrunner2 types it: it
    /// calls `bash` or `awk`.
    MemoryZramHalf,
    /// `memory:zram/swap`: the kernel swaps to the compressed device. 03-claimsrunner3 types it.
    MemoryZramSwap,
    /// `networks:aggregated/{}`: the aggregator holds every port and a partner. 06-resourceexpect
    /// types it, a resource's kind.
    NetworksAggregated,
    /// `networks:asks_again/{}`: the profile asks for an address again however long its server is
    /// gone. 10-netaround types it: it asks `nmcli`.
    NetworksAsksAgain,
    /// `networks:bonded/{}`: the bond shows its mode, its ports and their links up.
    /// 06-resourceexpect types it, a resource's kind.
    NetworksBonded,
    /// `networks:named/{}`: a network's resolver answers the name with an address of the machine's.
    /// 03-claimsrunner3 types it.
    NetworksNamed,
    /// `networks:pppoe_authentication/{}`: the session admits the methods written, and no others.
    /// 10-netaround types it: it asks `nmcli`.
    NetworksPppoeAuthentication,
    /// `networks:pppoe_dials_with_its_password/{}`: the session dials once the keyring gave its
    /// password, and is up. 03-claimsrunner2 types it: it calls `bash` or `awk`.
    NetworksPppoeDialsWithItsPassword,
    /// `networks:pppoe_keepalive/{}`: the session is asked after every ten seconds and dialled
    /// again for ever. 10-netaround types it: it asks `nmcli`.
    NetworksPppoeKeepalive,
    /// `networks:pppoe_runs_over/{}`: the device the session runs over is up with no address.
    /// 03-claimsrunner3 types it.
    NetworksPppoeRunsOver,
    /// `networks:pppoe_session/{}`: a point-to-point link holds a global address. 03-claimsrunner3
    /// types it.
    NetworksPppoeSession,
    /// `networks:pppoe_user/{}`: the profile's user name is the written one, whole. 10-netaround
    /// types it: it asks `nmcli`.
    NetworksPppoeUser,
    /// `networks:pppoe_weak_methods_refused/{}`: the session refuses EAP and MS-CHAP. 10-netaround
    /// types it: it asks `nmcli`.
    NetworksPppoeWeakMethodsRefused,
    /// `networks:root_only`: NetworkManager grants nobody but root. 10-netaround types it: it asks
    /// `nmcli`.
    NetworksRootOnly,
    /// `networks:serves_nothing/{}`: Kea holds no socket on a network the machine only joins.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    NetworksServesNothing,
    /// `networks:up/{}`: a network's link carries its carrier and its address. 03-claimsrunner3
    /// types it.
    NetworksUp,
    /// `networks:wifi/{}`: the profile's network name is the written one, whole. 10-netaround types
    /// it: it asks `nmcli`.
    NetworksWifi,
    /// `networks:wifi_sae/{}`: the profile takes SAE alone, with protected management frames
    /// required. 10-netaround types it: it asks `nmcli`.
    NetworksWifiSae,
    /// `networks:wifi_sae_agreed/{}`: the supplicant says it authenticated by SAE. 03-claimsrunner3
    /// types it.
    NetworksWifiSaeAgreed,
    /// `networks:wifi_secret_not_in_image/{}`: no profile holds a passphrase. 06-resourceexpect
    /// types it, a resource's kind.
    NetworksWifiSecretNotInImage,
    /// `tests:{}`: a person's own test (Q-186). Its command, where the test names one, is the
    /// person's and stays theirs (decision 0277): run as written, whatever program it names, never
    /// refused and never typed, and written by [`Scripted::persons_test`] alone. The scripts atomos
    /// writes for the test's kinds -- `process`, `setting`, `package`, `link` and `port`, a
    /// turned-round `mount`, `user` or `group`, and the `sh` that turns a person's command round --
    /// 03-claimsrunner2 types: they call `awk`.
    OperatorsTests,
    /// `packages:tooling_absent`: no package tool is there but one the list names.
    /// 06-resourceexpect types it, a resource's kind.
    PackagesToolingAbsent,
    /// `services:capabilities/{}`: the service's unit is bounded to the capabilities the project
    /// grants it. A breach of the owner's stopgap word of 2026-12-27 (D-20261227-1526-3): written
    /// after it (59c209d7d611, 2026-12-29 18:38) as a script its claim runs by `sh -c`, it came
    /// onto cut 10's line in lj-cut10-g4 through its entry's stage 1 and stage 2, none of which
    /// judges a claim's command, this fence not yet on a line; none of the nine of
    /// D-20270101-1950-2. 02-shellninetyped types it by 2027-01-09 (D-20270102-0310-2, on
    /// foldtrainb70's ask fence-c10-five); no grant.
    ServicesCapabilities,
    /// `services:confined/{}`: `systemd-analyze security` scores a service's unit within its
    /// ceiling. 03-claimsrunner3 types it. Its script written after the owner's word (281f19696bd,
    /// 2026-12-28 22:12; a plain `systemd-analyze security` before it), beyond the seven the ruling
    /// on ordersheld-r12-1 counts: a debt by its reason (D-20261231-1857-3), confirmed by the
    /// coordinator (2027-01-01, his ruling on this fence's review), no grant.
    ServicesConfined,
    /// `services:enabled/{}`: a service's unit is enabled. 06-resourceexpect types it, a resource's
    /// kind.
    ServicesEnabled,
    /// `services:executes/{}`: the service's unit runs code from the image's trees alone. A breach
    /// of the owner's stopgap word of 2026-12-27 (D-20261227-1526-3): written after it
    /// (59c209d7d611, 2026-12-29 18:38) as a script its claim runs by `sh -c`, it came onto cut
    /// 10's line in lj-cut10-g4 through its entry's stage 1 and stage 2, none of which judges a
    /// claim's command, this fence not yet on a line; none of the nine of D-20270101-1950-2.
    /// 02-shellninetyped types it by 2027-01-09 (D-20270102-0310-2, on foldtrainb70's ask
    /// fence-c10-five); no grant.
    ServicesExecutes,
    /// `services:family/{}`: the service's unit may open sockets of each address family granted to
    /// it. A breach of the owner's stopgap word of 2026-12-27 (D-20261227-1526-3): written after it
    /// (59c209d7d611, 2026-12-29 18:38) as a script its claim runs by `sh -c`, it came onto cut
    /// 10's line in lj-cut10-g4 through its entry's stage 1 and stage 2, none of which judges a
    /// claim's command, this fence not yet on a line; none of the nine of D-20270101-1950-2.
    /// 02-shellninetyped types it by 2027-01-09 (D-20270102-0310-2, on foldtrainb70's ask
    /// fence-c10-five); no grant.
    ServicesFamily,
    /// `services:kept_in/{}`: the service's unit keeps its state in each directory the project
    /// names. A breach of the owner's stopgap word of 2026-12-27 (D-20261227-1526-3): written after
    /// it (59c209d7d611, 2026-12-29 18:38) as a script its claim runs by `sh -c`, it came onto cut
    /// 10's line in lj-cut10-g4 through its entry's stage 1 and stage 2, none of which judges a
    /// claim's command, this fence not yet on a line; none of the nine of D-20270101-1950-2.
    /// 02-shellninetyped types it by 2027-01-09 (D-20270102-0310-2, on foldtrainb70's ask
    /// fence-c10-five); no grant.
    ServicesKeptIn,
    /// `services:reads/{}`: a service's unit reads a path it is given. 06-resourceexpect types it,
    /// a resource's kind.
    ServicesReads,
    /// `services:requires/{}`: a service's unit requires a service it needs. 06-resourceexpect
    /// types it, a resource's kind.
    ServicesRequires,
    /// `ssh:allowed/{}`: sshd admits the account, and it alone. 03-claimsrunner3 types it.
    SshAllowed,
    /// `ssh:denied/{}`: sshd admits no account by that name. 03-claimsrunner3 types it.
    SshDenied,
    /// `ssh:host_certified`: the machine's own client takes the host by its certificate.
    /// 03-claimsrunner3 types it.
    SshHostCertified,
    /// `ssh:host_key_agent`: sshd signs with the key the agent holds. 03-claimsrunner2 types it: it
    /// calls `bash` or `awk`.
    SshHostKeyAgent,
    /// `ssh:host_key_ed25519`: sshd has one host key, an Ed25519 one, and the agent's socket.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    SshHostKeyEd25519,
    /// `ssh:host_key_kept`: the agent's credential is there and no host key is left under `/run`.
    /// 06-resourceexpect types it, a resource's kind.
    SshHostKeyKept,
    /// `ssh:host_key_sealed`: this boot's host key is the one the TPM sealed. 03-claimsrunner3
    /// types it.
    SshHostKeySealed,
    /// `ssh:host_key_withheld`: sshd is given no credential and holds no private key.
    /// 03-claimsrunner3 types it.
    SshHostKeyWithheld,
    /// `ssh:host_uncertified_refused`: the client refuses the host's key without its certificate.
    /// 03-claimsrunner3 types it.
    SshHostUncertifiedRefused,
    /// `ssh:hosts_revoked`: each revoked key is revoked. 03-claimsrunner3 types it.
    SshHostsRevoked,
    /// `ssh:policy`: sshd reads every line of the policy and the port. 03-claimsrunner3 types it.
    SshPolicy,
    /// `ssh:root_by_key_only`: sshd lets root in by a key alone. 03-claimsrunner3 types it.
    SshRootByKeyOnly,
    /// `ssh:root_refused`: sshd refuses root. 03-claimsrunner3 types it.
    SshRootRefused,
    /// `ssh:sealed_moment_closed`: the barrier after the seal halts, and the register the seal is
    /// bound to is measured past it. 03-claimsrunner3 types it.
    SshSealedMomentClosed,
    /// `ssh:security_key/{}`: sshd takes a person's security key with a touch. 03-claimsrunner3
    /// types it.
    SshSecurityKey,
    /// `state:in_memory{}`: nothing is mounted at a place kept in memory. 03-claimsrunner3 types
    /// it.
    StateInMemory,
    /// `state:outlived{}`: a kept place's witness outlived the last boot. 03-claimsrunner2 types
    /// it: it calls `bash` or `awk`.
    StateOutlived,
    /// `storage:aligned/{}`: every top device's shift covers its leaves' physical block size.
    /// 03-claimsrunner3 types it.
    StorageAligned,
    /// `storage:block_cloning_off`: a copy on a scratch pool clones no block. 03-claimsrunner3
    /// types it.
    StorageBlockCloningOff,
    /// `storage:carried/{}`: the pool's record says it is the machine's. 03-claimsrunner3 types it.
    StorageCarried,
    /// `storage:compatibility`: a scratch pool made with a compatibility holds it. 03-claimsrunner3
    /// types it.
    StorageCompatibility,
    /// `storage:dataset{}`: the source at a mount is the declared dataset. 03-claimsrunner3 types
    /// it.
    StorageDataset,
    /// `storage:direct_io_off`: a direct write goes through the adaptive cache, and the parameter
    /// is off. 03-claimsrunner2 types it: it calls `bash` or `awk`. Written after the owner's word
    /// (841d64376e4, 2026-12-30 22:24): a debt by the coordinator's ruling on ordersheld-r12-1, no
    /// grant.
    StorageDirectIoOff,
    /// `storage:disks/{}`: the pool spans the declared number of disks at least. 03-claimsrunner3
    /// types it.
    StorageDisks,
    /// `storage:early_encrypted/{}`: each early dataset is its own encryption root, its key loaded.
    /// 03-claimsrunner3 types it.
    StorageEarlyEncrypted,
    /// `storage:early_key_prompted/{}`: the early keys are prompted for, and no early credential is
    /// left. 03-claimsrunner3 types it.
    StorageEarlyKeyPrompted,
    /// `storage:early_order/{}`: the keys were opened in their order. 03-claimsrunner3 types it.
    StorageEarlyOrder,
    /// `storage:encrypted/{}`: the mounted datasets are encrypted with their keys loaded, the rest
    /// not. 03-claimsrunner3 types it.
    StorageEncrypted,
    /// `storage:hostid`: the host identifier is the machine identifier's. 03-claimsrunner3 types
    /// it.
    StorageHostid,
    /// `storage:imported/{}`: the pool is imported and its identifier is the kept one.
    /// 03-claimsrunner3 types it.
    StorageImported,
    /// `storage:key_not_on_disk/{}`: every key is prompted for and the key's unit holds no
    /// credential. 03-claimsrunner3 types it.
    StorageKeyNotOnDisk,
    /// `storage:mounted{}`: the file system at a mount is ZFS. 03-claimsrunner3 types it.
    StorageMounted,
    /// `storage:owned{}`: the dataset's root has its owner and mode. 03-claimsrunner3 types it.
    StorageOwned,
    /// `storage:status_scripts`: the pool's status runs OpenZFS's own script. 03-claimsrunner3
    /// types it.
    StorageStatusScripts,
    /// `storage:zed_runtime`: zed's process file names its main process and its state is there.
    /// 03-claimsrunner3 types it.
    StorageZedRuntime,
    /// `system:caches/accounts_made`: the accounts are all made. 03-claimsrunner3 types it.
    SystemCachesAccountsMade,
    /// `system:caches/linker`: the loader finds the C library through its cache. 03-claimsrunner3
    /// types it.
    SystemCachesLinker,
    /// `system:caches/not_remade_at_start`: no unit remade a cache at the start. 06-resourceexpect
    /// types it, a resource's kind.
    SystemCachesNotRemadeAtStart,
    /// `system:fqdn`: the machine's full name is its name in its domain. 03-claimsrunner3 types it.
    SystemFqdn,
    /// `system:hostname/file`: the name file holds the class's name and the machine's digits.
    /// 03-claimsrunner3 types it.
    SystemHostnameFile,
    /// `system:hostname/live`: the kernel's host name is the machine's. 03-claimsrunner3 types it.
    SystemHostnameLive,
    /// `system:keyboard/compiled_once`: no keyboard cache is newer than the build. 03-claimsrunner3
    /// types it.
    SystemKeyboardCompiledOnce,
    /// `system:locale/live`: the daemon's language is the configured one. 03-claimsrunner3 types
    /// it.
    SystemLocaleLive,
    /// `system:openssl-policy`: OpenSSL agrees only on the policy's suites and groups.
    /// 03-claimsrunner3 types it.
    SystemOpensslPolicy,
    /// `system:services/no_start_policy`: no start policy of the package tools is left.
    /// 06-resourceexpect types it, a resource's kind.
    SystemServicesNoStartPolicy,
    /// `target:root/{}`: the root's verity: verified, its hash, its parity, its slot, its driver.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    TargetRoot,
    /// `target:vm/partition/{}`: the pool's partition is the image's size. 03-claimsrunner3 types
    /// it.
    TargetVmPartition,
    /// `tests:{}`: a project's test, asked from this machine. 03-claimsrunner2 types it: it calls
    /// `bash` or `awk`.
    TestsAsked,
    /// `time:hypervisor_clock`: on KVM the hypervisor's clock is a source that answers.
    /// 03-claimsrunner3 types it.
    TimeHypervisorClock,
    /// `time:kept`: the time service answers. 03-claimsrunner3 types it.
    TimeKept,
    /// `time:router_reached/{}`: the router's clock is a source that answers. 03-claimsrunner2
    /// types it: it calls `bash` or `awk`.
    TimeRouterReached,
    /// `time:server_unprivileged`: the time server holds no capability. 03-claimsrunner2 types it:
    /// it calls `bash` or `awk`.
    TimeServerUnprivileged,
    /// `time:steerer_alone`: the steerer holds the one capability to set the clock.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    TimeSteererAlone,
    /// `time:sync_target`: the synchronisation's target is reached after its waiter.
    /// 06-resourceexpect types it, a resource's kind.
    TimeSyncTarget,
    /// `time:synchronised`: the time service says it is synchronised. 03-claimsrunner3 types it.
    TimeSynchronised,
    /// `time:synchronised_target`: the synchronised target is active and its path unit running.
    /// 06-resourceexpect types it, a resource's kind.
    TimeSynchronisedTarget,
    /// `time:synchroniser_unprivileged`: the synchroniser holds no capability. 03-claimsrunner2
    /// types it: it calls `bash` or `awk`.
    TimeSynchroniserUnprivileged,
    /// `updates:blessed`: the booted version is marked good and its entry and image are on the
    /// system partition. 03-claimsrunner2 types it: it calls `bash` or `awk`.
    UpdatesBlessed,
    /// `updates:by_stick_alone`: no push socket, receiver or report unit is there, nor their
    /// account. 03-claimsrunner2 types it: it calls `bash` or `awk`.
    UpdatesByStickAlone,
    /// `updates:checks_fall_back`: every check of the boot falls back when it fails.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    UpdatesChecksFallBack,
    /// `updates:checks_ordered`: the boot's completion waits for every check it requires.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    UpdatesChecksOrdered,
    /// `updates:clock_wait_unprivileged`: no process of the updater holds a capability while the
    /// raise waits for the clock. 03-claimsrunner2 types it: it calls `bash` or `awk`.
    UpdatesClockWaitUnprivileged,
    /// `updates:floor`: the TPM's floor is the running version's day. 03-claimsrunner2 types it: it
    /// calls `bash` or `awk`.
    UpdatesFloor,
    /// `updates:floor_passed`: the boot's completion asserts the floor check's pass.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`. Written after the owner's word
    /// (8d392056b61, 2026-12-29 04:57): a debt by the coordinator's ruling on ordersheld-r12-1, no
    /// grant.
    UpdatesFloorPassed,
    /// `updates:hardware_confined`: the hardware unit is confined as written. 03-claimsrunner2
    /// types it: it calls `bash` or `awk`.
    UpdatesHardwareConfined,
    /// `updates:quorum_uncredentialed`: a site server's etcd quorum stands where the renewal's
    /// credentials are missing. A breach of the owner's stopgap word of 2026-12-27
    /// (D-20261227-1526-3): written after it (f812e67100e3, 2026-12-28 05:54) as a script its claim
    /// runs by `bash -c`, it came onto the line by 1e482aeb1c7 (2026-12-31 23:01) through its
    /// entry's stage 1 and stage 2 and its cut, none of which judges a claim's command, this fence
    /// not yet on a line. 02-shellninetyped types it by 2027-01-15 (D-20270101-1950-2); no grant.
    UpdatesQuorumUncredentialed,
    /// `updates:raise_proves_marked`: with a boot on trial, the floor is neither recorded nor
    /// raised. 03-claimsrunner2 types it: it calls `bash` or `awk`. Written after the owner's word
    /// (8d392056b61, 2026-12-29 04:57): a debt by the coordinator's ruling on ordersheld-r12-1, no
    /// grant.
    UpdatesRaiseProvesMarked,
    /// `updates:receive_reached`: each push socket is the receiver's alone. 03-claimsrunner2 types
    /// it: it calls `bash` or `awk`.
    UpdatesReceiveReached,
    /// `updates:receiver`: the receiver's instance is confined as written. 03-claimsrunner2 types
    /// it: it calls `bash` or `awk`.
    UpdatesReceiver,
    /// `updates:receiver_powerless`: the receiver holds no capability. 03-claimsrunner2 types it:
    /// it calls `bash` or `awk`.
    UpdatesReceiverPowerless,
    /// `updates:receiver_sees_its_sockets`: the receiver sees its own sockets alone.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    UpdatesReceiverSeesItsSockets,
    /// `updates:receiver_unix_alone`: the receiver is refused every socket but a local one.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    UpdatesReceiverUnixAlone,
    /// `updates:receiver_unnetworked`: the receiver's namespace has the loopback alone.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    UpdatesReceiverUnnetworked,
    /// `updates:recorded`: the record of the last good version is the running version's day.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    UpdatesRecorded,
    /// `updates:slot`: the entry booted names the version, and the root is the system partition.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    UpdatesSlot,
    /// `updates:trial_restarts_by_its_reason`: a boot on trial restarts by the reason it fell back
    /// for. 03-claimsrunner2 types it: it calls `bash` or `awk`. Written after the owner's word
    /// (8d392056b61, 2026-12-29 04:57): a debt by the coordinator's ruling on ordersheld-r12-1, no
    /// grant.
    UpdatesTrialRestartsByItsReason,
    /// `updates:units`: every updater unit and every unit it needs is loaded, and the clock set.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    UpdatesUnits,
    /// `updates:unpinned`: nothing pins an entry over the newest version. 03-claimsrunner2 types
    /// it: it calls `bash` or `awk`.
    UpdatesUnpinned,
    /// `updates:writer`: the writer's instance is confined as written. 03-claimsrunner2 types it:
    /// it calls `bash` or `awk`.
    UpdatesWriter,
    /// `updates:writer_alone`: the writer is the first process of its own namespace.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    UpdatesWriterAlone,
    /// `updates:writer_clock`: the writer hears the clock's status. 03-claimsrunner2 types it: it
    /// calls `bash` or `awk`.
    UpdatesWriterClock,
    /// `updates:writer_dev_read_only`: the devices are read-only to the writer. 03-claimsrunner2
    /// types it: it calls `bash` or `awk`.
    UpdatesWriterDevReadOnly,
    /// `updates:writer_unreached`: the writer reaches no socket and no manager. 03-claimsrunner2
    /// types it: it calls `bash` or `awk`.
    UpdatesWriterUnreached,
    /// `users:disks_refused/{}`: an account is refused every fixed disk. 03-claimsrunner3 types it.
    /// Written after the owner's word (012d181dca2, 2026-12-29 00:24), beyond the seven the ruling
    /// on ordersheld-r12-1 counts: a debt by its reason (D-20261231-1857-3), confirmed by the
    /// coordinator (2027-01-01, his ruling on this fence's review), no grant.
    UsersDisksRefused,
    /// `users:group/{}`: an account's process is in its group. 03-claimsrunner3 types it.
    UsersGroup,
    /// `users:id/{}`: an account's number is the written one. 06-resourceexpect types it, a
    /// resource's kind.
    UsersId,
    /// `users:mask/{}`: a program of the person's, started in a login, runs with the mask 0077. A
    /// breach of the owner's stopgap word of 2026-12-27 (D-20261227-1526-3): written after it
    /// (d99c6e1d4cac, 2027-01-01 12:38) as a script its claim runs by `sh -c` in a login by
    /// `runuser`, it came onto the line by 43dd2b21407 (2027-01-01 13:54) through its entry's stage
    /// 1 and stage 2 and its cut, none of which judges a claim's command, this fence not yet on a
    /// line. 02-shellninetyped types it by 2027-01-15 (D-20270101-1950-2); no grant.
    UsersMask,
    /// `users:runs_as/{}`: a process run as the account is the account's. 03-claimsrunner3 types
    /// it.
    UsersRunsAs,
    /// `users:service_id/{}`: a service's account has a number of the system's range.
    /// 03-claimsrunner2 types it: it calls `bash` or `awk`.
    UsersServiceId,
    /// `vault:asked_on_the_serial_line/{}`: the serial line's agent waits, or is skipped where
    /// there is no line. 06-resourceexpect types it, a resource's kind. Written after the owner's
    /// word (e1544d9ff00, 2026-12-29 11:33), beyond the seven the ruling on ordersheld-r12-1
    /// counts: a debt by its reason (D-20261231-1857-3), confirmed by the coordinator (2027-01-01,
    /// his ruling on this fence's review), no grant.
    VaultAskedOnTheSerialLine,
    /// `vault:closed_before_the_pools`: the barrier that ends the seal's moment is measured, halts
    /// the machine where it fails, and stands before every pool's creation and import. A breach of
    /// the owner's stopgap word of 2026-12-27 (D-20261227-1526-3): written after it (63da226763f0,
    /// 2026-12-31 13:36) as a script its claim runs by `sh -c`, it came onto the line by
    /// 1e482aeb1c7 (2026-12-31 23:01) through its entry's stage 1 and stage 2 and its cut, none of
    /// which judges a claim's command, this fence not yet on a line. 02-shellninetyped types it by
    /// 2027-01-15 (D-20270101-1950-2); no grant.
    VaultClosedBeforeThePools,
    /// `vault:device_vault_dataset`: the device vault's source is its dataset on the pool.
    /// 03-claimsrunner3 types it.
    VaultDeviceVaultDataset,
    /// `vault:device_vault_on_pool`: the device vault is a ZFS file system. 03-claimsrunner3 types
    /// it.
    VaultDeviceVaultOnPool,
    /// `vault:holds_only`: the carried vault holds exactly the wanted entries. 06-resourceexpect
    /// types it, a resource's kind.
    VaultHoldsOnly,
    /// `vault:network_never_waits/{}`: the keyring orders no network unit after it.
    /// 06-resourceexpect types it, a resource's kind.
    VaultNetworkNeverWaits,
    /// `vault:not_opened_falls_back/{}`: the gate's unit falls back when the vault does not open.
    /// 06-resourceexpect types it, a resource's kind.
    VaultNotOpenedFallsBack,
    /// `vault:not_opened_stops_itself/{}`: the keyring's unit does not end the machine when it
    /// fails. 06-resourceexpect types it, a resource's kind.
    VaultNotOpenedStopsItself,
    /// `vault:sealed_moment_closed`: the barrier after the seal halts, and the register the seal is
    /// bound to is measured past it. 03-claimsrunner3 types it.
    VaultSealedMomentClosed,
    /// `wireguard:up/{}`: a tunnel's link is up with the machine's address alone. 03-claimsrunner3
    /// types it.
    WireguardUp,
}

impl Scripted {
    /// The claim's id -- the family's pattern, with `variable` in the place
    /// of its `{}`, where it has one, and `variable` empty where it has none
    /// -- and its command, `words`: the script as the family writes it, run
    /// with the interpreter and the runners it names.
    ///
    /// # Panics
    ///
    /// Where `variable` is none the family's `{}` takes ([`Variable`]): a
    /// claim of an id the family never wrote is a new script claim, a
    /// programming error (D-20261227-1526-3).
    #[track_caller]
    pub(crate) fn claim<W: Into<String>>(
        self,
        variable: &str,
        words: impl IntoIterator<Item = W>,
    ) -> (String, Argv) {
        let id = self.id(variable);
        let argv = Argv::scripted(words.into_iter().map(Into::into).collect());
        (id, argv)
    }

    /// The claim of a person's own test `test` (Q-186) that runs their
    /// command, `program`, limited to `seconds` by `timeout`: its id, the
    /// [`Scripted::OperatorsTests`] family's, and the command, run as written
    /// whatever program it names -- a person's command stays theirs
    /// (decision 0277), never refused and never typed. The one way to run a
    /// command as it is given, so that it is this family's alone.
    ///
    /// # Panics
    ///
    /// Where `test` is no name the family takes ([`Variable::Given`]).
    #[track_caller]
    pub(crate) fn persons_test(test: &str, program: &Program, seconds: u32) -> (String, Argv) {
        (
            Self::OperatorsTests.id(test),
            Argv::persons(program, seconds),
        )
    }

    /// The id of the family's claim of `variable`, its pattern with the
    /// variable in place of its `{}`.
    ///
    /// # Panics
    ///
    /// Where `variable` is none the family's `{}` takes ([`Variable`]).
    #[track_caller]
    fn id(self, variable: &str) -> String {
        let (pattern, _, taken) = self.row();
        assert!(
            taken.admits(variable),
            "{self:?} writes no claim of `{variable}`: a new script claim is not written \
             (D-20261227-1526-3, \"New ones are not allowed\")"
        );
        match pattern.split_once("{}") {
            Some((before, after)) => format!("{before}{variable}{after}"),
            None => pattern.to_owned(),
        }
    }

    /// The claim of `variable` whose command is `sh -c script`, as
    /// [`Scripted::claim`] writes it: its id and its command.
    #[track_caller]
    pub(crate) fn sh(self, variable: &str, script: impl Into<String>) -> (String, Argv) {
        self.claim(variable, ["sh".to_owned(), "-c".to_owned(), script.into()])
    }

    /// The family's id, its variable part `{}`, the block that types its
    /// claims, and what may stand in its variable part.
    #[expect(
        clippy::too_many_lines,
        reason = "a table of the 251 families, one arm each, which only shrinks"
    )]
    fn row(self) -> (&'static str, Carrier, Variable) {
        match self {
            Self::BackupAppendOnly => (
                "backup:append_only/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::BackupBounded => ("backup:bounded/{}", Carrier::ClaimsRunner3, Variable::Given),
            Self::BackupCurrent => ("backup:current/{}", Carrier::ClaimsRunner2, Variable::Given),
            Self::BackupEndpoint => ("backup:endpoint", Carrier::ClaimsRunner3, Variable::None),
            Self::BackupHeadroom => (
                "backup:headroom/{}",
                Carrier::ShellNinetyTyped,
                Variable::Given,
            ),
            Self::BackupMoment => ("backup:moment/{}", Carrier::ClaimsRunner2, Variable::Given),
            Self::BackupPulled => ("backup:pulled/{}", Carrier::ClaimsRunner3, Variable::Given),
            Self::BackupRawOnly => (
                "backup:raw_only/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::BackupRestorable => (
                "backup:restorable/{}",
                Carrier::ClaimsRunner2,
                Variable::Given,
            ),
            Self::BackupScheduled => (
                "backup:scheduled/{}",
                Carrier::ResourceExpect,
                Variable::Given,
            ),
            Self::BackupSnapshotted => (
                "backup:snapshotted/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::BackupThinned => ("backup:thinned/{}", Carrier::ClaimsRunner3, Variable::Given),
            Self::DesktopScreenConsole => (
                "desktop:screen/console",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::DnsAnswersItsOwnName => (
                "dns:answers_its_own_name",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::DnsNothingInTheClear => (
                "dns:nothing_in_the_clear",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::DnsRefusesForgeries => (
                "dns:refuses_forgeries",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::DnsRefusesRebinding => (
                "dns:refuses_rebinding",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::DnsRefusesTheWorldAtOnce => (
                "dns:refuses_the_world_at_once",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::DnsTheMachineAsksNobody => (
                "dns:the_machine_asks_nobody",
                Carrier::ResourceExpect,
                Variable::None,
            ),
            Self::DnsThreats => ("dns:threats/{}", Carrier::ClaimsRunner3, Variable::Given),
            Self::DnsThreatsOff => ("dns:threats/off", Carrier::ResourceExpect, Variable::None),
            Self::DnsThreatsRetried => (
                "dns:threats/retried",
                Carrier::ResourceExpect,
                Variable::None,
            ),
            Self::DnsThreatsVersion => (
                "dns:threats/{}/version",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::DnsValidates => ("dns:validates", Carrier::ClaimsRunner3, Variable::None),
            Self::DyndnsLearns => ("dyndns:learns/{}", Carrier::ClaimsRunner2, Variable::Given),
            Self::Exhaustion => (
                "exhaustion:{}",
                Carrier::ClaimsRunner2,
                Variable::Among(&super::super::exhaustion::ATTACKS),
            ),
            Self::ExhaustionDiskFill => (
                "exhaustion:disk_fill",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::ExhaustionFileDescriptors => (
                "exhaustion:file_descriptors",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::ExhaustionLogFlood => (
                "exhaustion:log_flood",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::ExhaustionRealtimeGrantBesideForkBomb => (
                "exhaustion:realtime_grant_beside_fork_bomb",
                Carrier::ShellNinetyTyped,
                Variable::None,
            ),
            Self::FirewallBeforeTheNetwork => (
                "firewall:before_the_network",
                Carrier::ResourceExpect,
                Variable::None,
            ),
            Self::FirewallBlockedDropped => (
                "firewall:blocked/{}/dropped",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::FirewallBlockedOff => (
                "firewall:blocked/off",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::FirewallConnectionTable => (
                "firewall:connection_table",
                Carrier::ResourceExpect,
                Variable::None,
            ),
            Self::FirewallCountries => (
                "firewall:countries/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::FirewallCountriesFloor => (
                "firewall:countries/{}/floor",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::FirewallCountriesNarrowed => (
                "firewall:countries/{}/narrowed",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::FirewallHandshakeThresholds => (
                "firewall:handshake_thresholds",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::FirewallLimit => ("firewall:limit/{}", Carrier::ClaimsRunner3, Variable::Given),
            Self::FirewallResolverWalled => (
                "firewall:resolver_walled",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::FirewallReversePath => (
                "firewall:reverse_path/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::FirewallTrackingAccounted => (
                "firewall:tracking/accounted",
                Carrier::ResourceExpect,
                Variable::None,
            ),
            Self::FirewallTrackingTranslated => (
                "firewall:tracking/translated",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::HardeningApparmorAttached => (
                "hardening:apparmor/attached/{}",
                Carrier::ShellNinetyTyped,
                Variable::Given,
            ),
            Self::HardeningApparmorEnforced => (
                "hardening:apparmor/enforced/{}",
                Carrier::ShellNinetyTyped,
                Variable::Given,
            ),
            Self::HardeningApparmorEveryProcessProfiled => (
                "hardening:apparmor/every_process_profiled",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::HardeningApparmorLoadedBefore => (
                "hardening:apparmor/loaded_before/{}",
                Carrier::ShellNinetyTyped,
                Variable::Given,
            ),
            Self::HardeningApparmorParserRunByLoadersAlone => (
                crate::expectations::PARSER_RUN_BY_THE_LOADER_ALONE,
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::HardeningBlockedNotSquashfs => (
                "hardening:blocked/not_squashfs",
                Carrier::ResourceExpect,
                Variable::None,
            ),
            Self::HardeningConfined => (
                "hardening:confined/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::HardeningConfinement => (
                "hardening:confinement/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::HardeningExposureEveryUnitHeld => (
                "hardening:exposure/every_unit_held",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::HardeningKernelCommandLine => (
                "hardening:kernel/command_line",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::HardeningKernelIa32 => (
                "hardening:kernel/ia32",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::HardeningKernelProcMem => (
                "hardening:kernel/proc_mem",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::HardeningModulesNeedsMet => (
                "hardening:modules/needs_met",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::HardeningNoSnakeoil => (
                "hardening:no_snakeoil",
                Carrier::ResourceExpect,
                Variable::None,
            ),
            Self::HardeningNotPeriodic => (
                "hardening:not_periodic/{}",
                Carrier::ResourceExpect,
                Variable::Given,
            ),
            Self::HardeningNotShipped => (
                "hardening:not_shipped/{}",
                Carrier::ResourceExpect,
                Variable::Given,
            ),
            Self::HardeningNotShippedUnboundControl => (
                "hardening:not_shipped/unbound_control",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::HardeningOwnUnit => (
                "hardening:own_unit/{}",
                Carrier::ResourceExpect,
                Variable::Given,
            ),
            Self::HardeningRootInItsOwnPids => (
                "hardening:root_in_its_own_pids",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::HardeningStopsReachTheirServices => (
                "hardening:stops_reach_their_services",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::HealthCrashRecordsJournalled => (
                "health:crash_records_journalled",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::HealthCrashRecordsRead => (
                "health:crash_records_read",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::HealthCrashRoom => ("health:crash_room", Carrier::ClaimsRunner3, Variable::None),
            Self::HealthCrashStore => {
                ("health:crash_store", Carrier::ClaimsRunner3, Variable::None)
            }
            Self::HealthDisksHealthy => (
                "health:disks_healthy",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::HealthDisksWatched => (
                "health:disks_watched",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::HealthWatchdog => ("health:watchdog", Carrier::ClaimsRunner3, Variable::None),
            Self::IdentityGreetingVersion => (
                "identity:greeting_version",
                Carrier::ResourceExpect,
                Variable::None,
            ),
            Self::IdentityNamed => ("identity:named", Carrier::ResourceExpect, Variable::None),
            Self::ImageReceiverOnlyOnNamedNetworks => (
                "image:receiver_only_on_named_networks",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::JournalBootKept => ("journal:boot_kept", Carrier::ClaimsRunner3, Variable::None),
            Self::JournalCompressed => {
                ("journal:compressed", Carrier::ClaimsRunner3, Variable::None)
            }
            Self::JournalDataset => ("journal:dataset", Carrier::ClaimsRunner3, Variable::None),
            Self::JournalFilesAtMost => (
                "journal:files_at_most",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::JournalInMemoryAtMost => (
                "journal:in_memory_at_most",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::JournalKeep => ("journal:keep", Carrier::ClaimsRunner3, Variable::None),
            Self::JournalNoexec => ("journal:noexec", Carrier::ClaimsRunner3, Variable::None),
            Self::JournalNotForwarded => (
                "journal:not_forwarded",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::JournalReadByWhom => (
                "journal:read_by_whom",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::JournalSynchronisedAtStop => (
                "journal:synchronised_at_stop",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::K3sApartFromTheStart => (
                "k3s:apart_from_the_start",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::K3sBelowTheBase => ("k3s:below_the_base", Carrier::ClaimsRunner3, Variable::None),
            Self::K3sControllers => ("k3s:controllers", Carrier::ClaimsRunner3, Variable::None),
            Self::K3sGrantedDevices => (
                "k3s:granted_devices",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::K3sNode => ("k3s:node", Carrier::ClaimsRunner3, Variable::None),
            Self::K3sNodePods => ("k3s:node_pods", Carrier::ShellNinetyTyped, Variable::None),
            Self::K3sPodSecurityLabels => (
                "k3s:pod_security_labels",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::K3sPodSources => ("k3s:pod_sources", Carrier::ClaimsRunner3, Variable::None),
            Self::K3sPodsResolver => ("k3s:pods_resolver", Carrier::ClaimsRunner3, Variable::None),
            Self::K3sReady => ("k3s:ready", Carrier::ClaimsRunner3, Variable::None),
            Self::K3sStarted => ("k3s:started", Carrier::ClaimsRunner3, Variable::None),
            Self::K3sTls => ("k3s:tls/{}", Carrier::ClaimsRunner3, Variable::Given),
            Self::K3sVoters => ("k3s:voters", Carrier::ClaimsRunner3, Variable::None),
            Self::K3sWithItsAuthorities => (
                "k3s:with_its_authorities",
                Carrier::ResourceExpect,
                Variable::None,
            ),
            Self::K3sWorkloadBounds => (
                "k3s:workload_bounds",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::K3sWorkloadObjects => (
                "k3s:workload_objects",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::KioskAdministratorKey => (
                "kiosk:administrator-key",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::KioskApart => ("kiosk:apart", Carrier::ClaimsRunner2, Variable::None),
            Self::KioskAs => ("kiosk:as", Carrier::ResourceExpect, Variable::None),
            Self::KioskBlankAfter => ("kiosk:blank-after", Carrier::ClaimsRunner3, Variable::None),
            Self::KioskCards => ("kiosk:cards", Carrier::ClaimsRunner2, Variable::None),
            Self::KioskDevices => ("kiosk:devices", Carrier::ClaimsRunner2, Variable::None),
            Self::KioskDisplay => ("kiosk:display", Carrier::ClaimsRunner3, Variable::None),
            Self::KioskHardened => ("kiosk:hardened", Carrier::ResourceExpect, Variable::None),
            Self::KioskKept => ("kiosk:kept", Carrier::ClaimsRunner2, Variable::None),
            Self::KioskShows => ("kiosk:shows", Carrier::ClaimsRunner3, Variable::None),
            Self::LayersFloor => ("layers:floor", Carrier::ClaimsRunner2, Variable::None),
            Self::LayersKilledInOrder => (
                "layers:killed_in_order",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::LayersLowerLayersServe => (
                "layers:lower_layers_serve",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::LayersManagerShare => (
                "layers:manager_share",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::LayersTasksFromTheStart => (
                "layers:tasks_from_the_start",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::LayersWorkloadBounded => (
                "layers:workload_bounded",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::LayersWorkloadUnpressed => (
                "layers:workload_unpressed",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::MediaSoundRealtimeLimited => (
                "media:sound/realtime_limited/{}",
                Carrier::ShellNinetyTyped,
                Variable::Given,
            ),
            Self::MemoryLogins => ("memory:logins/{}", Carrier::ClaimsRunner2, Variable::Given),
            Self::MemorySeat => ("memory:seat/{}", Carrier::ClaimsRunner2, Variable::Given),
            Self::MemoryServicesGuaranteed => (
                "memory:services/guaranteed",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::MemoryServicesSurvivors => (
                "memory:services/survivors",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::MemoryUpper => ("memory:upper", Carrier::ClaimsRunner2, Variable::None),
            Self::MemoryZramHalf => ("memory:zram/half", Carrier::ClaimsRunner2, Variable::None),
            Self::MemoryZramSwap => ("memory:zram/swap", Carrier::ClaimsRunner3, Variable::None),
            Self::NetworksAggregated => (
                "networks:aggregated/{}",
                Carrier::ResourceExpect,
                Variable::Given,
            ),
            Self::NetworksAsksAgain => (
                "networks:asks_again/{}",
                Carrier::NetAround,
                Variable::Given,
            ),
            Self::NetworksBonded => (
                "networks:bonded/{}",
                Carrier::ResourceExpect,
                Variable::Given,
            ),
            Self::NetworksNamed => ("networks:named/{}", Carrier::ClaimsRunner3, Variable::Given),
            Self::NetworksPppoeAuthentication => (
                "networks:pppoe_authentication/{}",
                Carrier::NetAround,
                Variable::Given,
            ),
            Self::NetworksPppoeDialsWithItsPassword => (
                "networks:pppoe_dials_with_its_password/{}",
                Carrier::ClaimsRunner2,
                Variable::Given,
            ),
            Self::NetworksPppoeKeepalive => (
                "networks:pppoe_keepalive/{}",
                Carrier::NetAround,
                Variable::Given,
            ),
            Self::NetworksPppoeRunsOver => (
                "networks:pppoe_runs_over/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::NetworksPppoeSession => (
                "networks:pppoe_session/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::NetworksPppoeUser => (
                "networks:pppoe_user/{}",
                Carrier::NetAround,
                Variable::Given,
            ),
            Self::NetworksPppoeWeakMethodsRefused => (
                "networks:pppoe_weak_methods_refused/{}",
                Carrier::NetAround,
                Variable::Given,
            ),
            Self::NetworksRootOnly => ("networks:root_only", Carrier::NetAround, Variable::None),
            Self::NetworksServesNothing => (
                "networks:serves_nothing/{}",
                Carrier::ClaimsRunner2,
                Variable::Given,
            ),
            Self::NetworksUp => ("networks:up/{}", Carrier::ClaimsRunner3, Variable::Given),
            Self::NetworksWifi => ("networks:wifi/{}", Carrier::NetAround, Variable::Given),
            Self::NetworksWifiSae => ("networks:wifi_sae/{}", Carrier::NetAround, Variable::Given),
            Self::NetworksWifiSaeAgreed => (
                "networks:wifi_sae_agreed/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::NetworksWifiSecretNotInImage => (
                "networks:wifi_secret_not_in_image/{}",
                Carrier::ResourceExpect,
                Variable::Given,
            ),
            Self::OperatorsTests | Self::TestsAsked => {
                ("tests:{}", Carrier::ClaimsRunner2, Variable::Given)
            }
            Self::PackagesToolingAbsent => (
                "packages:tooling_absent",
                Carrier::ResourceExpect,
                Variable::None,
            ),
            Self::ServicesCapabilities => (
                "services:capabilities/{}",
                Carrier::ShellNinetyTyped,
                Variable::Given,
            ),
            Self::ServicesConfined => (
                "services:confined/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::ServicesEnabled => (
                "services:enabled/{}",
                Carrier::ResourceExpect,
                Variable::Given,
            ),
            Self::ServicesExecutes => (
                "services:executes/{}",
                Carrier::ShellNinetyTyped,
                Variable::Given,
            ),
            Self::ServicesFamily => (
                "services:family/{}",
                Carrier::ShellNinetyTyped,
                Variable::Given,
            ),
            Self::ServicesKeptIn => (
                "services:kept_in/{}",
                Carrier::ShellNinetyTyped,
                Variable::Given,
            ),
            Self::ServicesReads => (
                "services:reads/{}",
                Carrier::ResourceExpect,
                Variable::Given,
            ),
            Self::ServicesRequires => (
                "services:requires/{}",
                Carrier::ResourceExpect,
                Variable::Given,
            ),
            Self::SshAllowed => ("ssh:allowed/{}", Carrier::ClaimsRunner3, Variable::Given),
            Self::SshDenied => ("ssh:denied/{}", Carrier::ClaimsRunner3, Variable::Given),
            Self::SshHostCertified => {
                ("ssh:host_certified", Carrier::ClaimsRunner3, Variable::None)
            }
            Self::SshHostKeyAgent => ("ssh:host_key_agent", Carrier::ClaimsRunner2, Variable::None),
            Self::SshHostKeyEd25519 => (
                "ssh:host_key_ed25519",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::SshHostKeyKept => ("ssh:host_key_kept", Carrier::ResourceExpect, Variable::None),
            Self::SshHostKeySealed => (
                "ssh:host_key_sealed",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::SshHostKeyWithheld => (
                "ssh:host_key_withheld",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::SshHostUncertifiedRefused => (
                "ssh:host_uncertified_refused",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::SshHostsRevoked => ("ssh:hosts_revoked", Carrier::ClaimsRunner3, Variable::None),
            Self::SshPolicy => ("ssh:policy", Carrier::ClaimsRunner3, Variable::None),
            Self::SshRootByKeyOnly => (
                "ssh:root_by_key_only",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::SshRootRefused => ("ssh:root_refused", Carrier::ClaimsRunner3, Variable::None),
            Self::SshSealedMomentClosed => (
                "ssh:sealed_moment_closed",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::SshSecurityKey => (
                "ssh:security_key/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::StateInMemory => ("state:in_memory{}", Carrier::ClaimsRunner3, Variable::Path),
            Self::StateOutlived => ("state:outlived{}", Carrier::ClaimsRunner2, Variable::Path),
            Self::StorageAligned => (
                "storage:aligned/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::StorageBlockCloningOff => (
                "storage:block_cloning_off",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::StorageCarried => (
                "storage:carried/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::StorageCompatibility => (
                "storage:compatibility",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::StorageDataset => ("storage:dataset{}", Carrier::ClaimsRunner3, Variable::Path),
            Self::StorageDirectIoOff => (
                "storage:direct_io_off",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::StorageDisks => ("storage:disks/{}", Carrier::ClaimsRunner3, Variable::Given),
            Self::StorageEarlyEncrypted => (
                "storage:early_encrypted/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::StorageEarlyKeyPrompted => (
                "storage:early_key_prompted/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::StorageEarlyOrder => (
                "storage:early_order/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::StorageEncrypted => (
                "storage:encrypted/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::StorageHostid => ("storage:hostid", Carrier::ClaimsRunner3, Variable::None),
            Self::StorageImported => (
                "storage:imported/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::StorageKeyNotOnDisk => (
                "storage:key_not_on_disk/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::StorageMounted => ("storage:mounted{}", Carrier::ClaimsRunner3, Variable::Path),
            Self::StorageOwned => ("storage:owned{}", Carrier::ClaimsRunner3, Variable::Path),
            Self::StorageStatusScripts => (
                "storage:status_scripts",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::StorageZedRuntime => (
                "storage:zed_runtime",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::SystemCachesAccountsMade => (
                "system:caches/accounts_made",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::SystemCachesLinker => (
                "system:caches/linker",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::SystemCachesNotRemadeAtStart => (
                "system:caches/not_remade_at_start",
                Carrier::ResourceExpect,
                Variable::None,
            ),
            Self::SystemFqdn => ("system:fqdn", Carrier::ClaimsRunner3, Variable::None),
            Self::SystemHostnameFile => (
                "system:hostname/file",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::SystemHostnameLive => (
                "system:hostname/live",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::SystemKeyboardCompiledOnce => (
                "system:keyboard/compiled_once",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::SystemLocaleLive => {
                ("system:locale/live", Carrier::ClaimsRunner3, Variable::None)
            }
            Self::SystemOpensslPolicy => (
                "system:openssl-policy",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::SystemServicesNoStartPolicy => (
                "system:services/no_start_policy",
                Carrier::ResourceExpect,
                Variable::None,
            ),
            Self::TargetRoot => ("target:root/{}", Carrier::ClaimsRunner2, Variable::Given),
            Self::TargetVmPartition => (
                "target:vm/partition/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::TimeHypervisorClock => (
                "time:hypervisor_clock",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::TimeKept => ("time:kept", Carrier::ClaimsRunner3, Variable::None),
            Self::TimeRouterReached => (
                "time:router_reached/{}",
                Carrier::ClaimsRunner2,
                Variable::Given,
            ),
            Self::TimeServerUnprivileged => (
                "time:server_unprivileged",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::TimeSteererAlone => {
                ("time:steerer_alone", Carrier::ClaimsRunner2, Variable::None)
            }
            Self::TimeSyncTarget => ("time:sync_target", Carrier::ResourceExpect, Variable::None),
            Self::TimeSynchronised => ("time:synchronised", Carrier::ClaimsRunner3, Variable::None),
            Self::TimeSynchronisedTarget => (
                "time:synchronised_target",
                Carrier::ResourceExpect,
                Variable::None,
            ),
            Self::TimeSynchroniserUnprivileged => (
                "time:synchroniser_unprivileged",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesBlessed => ("updates:blessed", Carrier::ClaimsRunner2, Variable::None),
            Self::UpdatesByStickAlone => (
                "updates:by_stick_alone",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesChecksFallBack => (
                "updates:checks_fall_back",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesChecksOrdered => (
                "updates:checks_ordered",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesClockWaitUnprivileged => (
                "updates:clock_wait_unprivileged",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesFloor => (
                crate::schema::update::FLOOR_CLAIM,
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesFloorPassed => (
                "updates:floor_passed",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesHardwareConfined => (
                "updates:hardware_confined",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesQuorumUncredentialed => (
                "updates:quorum_uncredentialed",
                Carrier::ShellNinetyTyped,
                Variable::None,
            ),
            Self::UpdatesRaiseProvesMarked => (
                "updates:raise_proves_marked",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesReceiveReached => (
                "updates:receive_reached",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesReceiver => ("updates:receiver", Carrier::ClaimsRunner2, Variable::None),
            Self::UpdatesReceiverPowerless => (
                "updates:receiver_powerless",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesReceiverSeesItsSockets => (
                "updates:receiver_sees_its_sockets",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesReceiverUnixAlone => (
                "updates:receiver_unix_alone",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesReceiverUnnetworked => (
                "updates:receiver_unnetworked",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesRecorded => ("updates:recorded", Carrier::ClaimsRunner2, Variable::None),
            Self::UpdatesSlot => ("updates:slot", Carrier::ClaimsRunner2, Variable::None),
            Self::UpdatesTrialRestartsByItsReason => (
                "updates:trial_restarts_by_its_reason",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesUnits => ("updates:units", Carrier::ClaimsRunner2, Variable::None),
            Self::UpdatesUnpinned => ("updates:unpinned", Carrier::ClaimsRunner2, Variable::None),
            Self::UpdatesWriter => ("updates:writer", Carrier::ClaimsRunner2, Variable::None),
            Self::UpdatesWriterAlone => (
                "updates:writer_alone",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesWriterClock => (
                "updates:writer_clock",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesWriterDevReadOnly => (
                "updates:writer_dev_read_only",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UpdatesWriterUnreached => (
                "updates:writer_unreached",
                Carrier::ClaimsRunner2,
                Variable::None,
            ),
            Self::UsersDisksRefused => (
                "users:disks_refused/{}",
                Carrier::ClaimsRunner3,
                Variable::Given,
            ),
            Self::UsersGroup => ("users:group/{}", Carrier::ClaimsRunner3, Variable::Given),
            Self::UsersId => ("users:id/{}", Carrier::ResourceExpect, Variable::Given),
            Self::UsersMask => ("users:mask/{}", Carrier::ShellNinetyTyped, Variable::Given),
            Self::UsersRunsAs => ("users:runs_as/{}", Carrier::ClaimsRunner3, Variable::Given),
            Self::UsersServiceId => (
                "users:service_id/{}",
                Carrier::ClaimsRunner2,
                Variable::Given,
            ),
            Self::VaultAskedOnTheSerialLine => (
                "vault:asked_on_the_serial_line/{}",
                Carrier::ResourceExpect,
                Variable::Given,
            ),
            Self::VaultClosedBeforeThePools => (
                "vault:closed_before_the_pools",
                Carrier::ShellNinetyTyped,
                Variable::None,
            ),
            Self::VaultDeviceVaultDataset => (
                "vault:device_vault_dataset",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::VaultDeviceVaultOnPool => (
                "vault:device_vault_on_pool",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::VaultHoldsOnly => ("vault:holds_only", Carrier::ResourceExpect, Variable::None),
            Self::VaultNetworkNeverWaits => (
                "vault:network_never_waits/{}",
                Carrier::ResourceExpect,
                Variable::Given,
            ),
            Self::VaultNotOpenedFallsBack => (
                "vault:not_opened_falls_back/{}",
                Carrier::ResourceExpect,
                Variable::Given,
            ),
            Self::VaultNotOpenedStopsItself => (
                "vault:not_opened_stops_itself/{}",
                Carrier::ResourceExpect,
                Variable::Given,
            ),
            Self::VaultSealedMomentClosed => (
                "vault:sealed_moment_closed",
                Carrier::ClaimsRunner3,
                Variable::None,
            ),
            Self::WireguardUp => ("wireguard:up/{}", Carrier::ClaimsRunner3, Variable::Given),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Carrier, Scripted, Variable};
    use crate::schema::units::Program;

    /// The members when the fence was built, 2027-01-01 (finding
    /// ordersheld-r12-1): the families whose claims were scripts at the
    /// owner's word of 2026-12-27 15:26, those written after it that the
    /// coordinator's ruling puts here as debts, and the fourteen written after
    /// it that are breaches of it (D-20270101-1950-2, D-20270102-0310-2);
    /// laid on cut 10's top. It only falls: a block that types a family's
    /// claims removes its member and lowers it.
    const MEMBERS: usize = 251;

    /// Every member, in the order the enum declares them.
    const ALL: [Scripted; MEMBERS] = [
        Scripted::BackupAppendOnly,
        Scripted::BackupBounded,
        Scripted::BackupCurrent,
        Scripted::BackupEndpoint,
        Scripted::BackupHeadroom,
        Scripted::BackupMoment,
        Scripted::BackupPulled,
        Scripted::BackupRawOnly,
        Scripted::BackupRestorable,
        Scripted::BackupScheduled,
        Scripted::BackupSnapshotted,
        Scripted::BackupThinned,
        Scripted::DesktopScreenConsole,
        Scripted::DnsAnswersItsOwnName,
        Scripted::DnsNothingInTheClear,
        Scripted::DnsRefusesForgeries,
        Scripted::DnsRefusesRebinding,
        Scripted::DnsRefusesTheWorldAtOnce,
        Scripted::DnsTheMachineAsksNobody,
        Scripted::DnsThreats,
        Scripted::DnsThreatsOff,
        Scripted::DnsThreatsRetried,
        Scripted::DnsThreatsVersion,
        Scripted::DnsValidates,
        Scripted::DyndnsLearns,
        Scripted::Exhaustion,
        Scripted::ExhaustionDiskFill,
        Scripted::ExhaustionFileDescriptors,
        Scripted::ExhaustionLogFlood,
        Scripted::ExhaustionRealtimeGrantBesideForkBomb,
        Scripted::FirewallBeforeTheNetwork,
        Scripted::FirewallBlockedDropped,
        Scripted::FirewallBlockedOff,
        Scripted::FirewallConnectionTable,
        Scripted::FirewallCountries,
        Scripted::FirewallCountriesFloor,
        Scripted::FirewallCountriesNarrowed,
        Scripted::FirewallHandshakeThresholds,
        Scripted::FirewallLimit,
        Scripted::FirewallResolverWalled,
        Scripted::FirewallReversePath,
        Scripted::FirewallTrackingAccounted,
        Scripted::FirewallTrackingTranslated,
        Scripted::HardeningApparmorAttached,
        Scripted::HardeningApparmorEnforced,
        Scripted::HardeningApparmorEveryProcessProfiled,
        Scripted::HardeningApparmorLoadedBefore,
        Scripted::HardeningApparmorParserRunByLoadersAlone,
        Scripted::HardeningBlockedNotSquashfs,
        Scripted::HardeningConfined,
        Scripted::HardeningConfinement,
        Scripted::HardeningExposureEveryUnitHeld,
        Scripted::HardeningKernelCommandLine,
        Scripted::HardeningKernelIa32,
        Scripted::HardeningKernelProcMem,
        Scripted::HardeningModulesNeedsMet,
        Scripted::HardeningNoSnakeoil,
        Scripted::HardeningNotPeriodic,
        Scripted::HardeningNotShipped,
        Scripted::HardeningNotShippedUnboundControl,
        Scripted::HardeningOwnUnit,
        Scripted::HardeningRootInItsOwnPids,
        Scripted::HardeningStopsReachTheirServices,
        Scripted::HealthCrashRecordsJournalled,
        Scripted::HealthCrashRecordsRead,
        Scripted::HealthCrashRoom,
        Scripted::HealthCrashStore,
        Scripted::HealthDisksHealthy,
        Scripted::HealthDisksWatched,
        Scripted::HealthWatchdog,
        Scripted::IdentityGreetingVersion,
        Scripted::IdentityNamed,
        Scripted::ImageReceiverOnlyOnNamedNetworks,
        Scripted::JournalBootKept,
        Scripted::JournalCompressed,
        Scripted::JournalDataset,
        Scripted::JournalFilesAtMost,
        Scripted::JournalInMemoryAtMost,
        Scripted::JournalKeep,
        Scripted::JournalNoexec,
        Scripted::JournalNotForwarded,
        Scripted::JournalReadByWhom,
        Scripted::JournalSynchronisedAtStop,
        Scripted::K3sApartFromTheStart,
        Scripted::K3sBelowTheBase,
        Scripted::K3sControllers,
        Scripted::K3sGrantedDevices,
        Scripted::K3sNode,
        Scripted::K3sNodePods,
        Scripted::K3sPodSecurityLabels,
        Scripted::K3sPodSources,
        Scripted::K3sPodsResolver,
        Scripted::K3sReady,
        Scripted::K3sStarted,
        Scripted::K3sTls,
        Scripted::K3sVoters,
        Scripted::K3sWithItsAuthorities,
        Scripted::K3sWorkloadBounds,
        Scripted::K3sWorkloadObjects,
        Scripted::KioskAdministratorKey,
        Scripted::KioskApart,
        Scripted::KioskAs,
        Scripted::KioskBlankAfter,
        Scripted::KioskCards,
        Scripted::KioskDevices,
        Scripted::KioskDisplay,
        Scripted::KioskHardened,
        Scripted::KioskKept,
        Scripted::KioskShows,
        Scripted::LayersFloor,
        Scripted::LayersKilledInOrder,
        Scripted::LayersLowerLayersServe,
        Scripted::LayersManagerShare,
        Scripted::LayersTasksFromTheStart,
        Scripted::LayersWorkloadBounded,
        Scripted::LayersWorkloadUnpressed,
        Scripted::MediaSoundRealtimeLimited,
        Scripted::MemoryLogins,
        Scripted::MemorySeat,
        Scripted::MemoryServicesGuaranteed,
        Scripted::MemoryServicesSurvivors,
        Scripted::MemoryUpper,
        Scripted::MemoryZramHalf,
        Scripted::MemoryZramSwap,
        Scripted::NetworksAggregated,
        Scripted::NetworksAsksAgain,
        Scripted::NetworksBonded,
        Scripted::NetworksNamed,
        Scripted::NetworksPppoeAuthentication,
        Scripted::NetworksPppoeDialsWithItsPassword,
        Scripted::NetworksPppoeKeepalive,
        Scripted::NetworksPppoeRunsOver,
        Scripted::NetworksPppoeSession,
        Scripted::NetworksPppoeUser,
        Scripted::NetworksPppoeWeakMethodsRefused,
        Scripted::NetworksRootOnly,
        Scripted::NetworksServesNothing,
        Scripted::NetworksUp,
        Scripted::NetworksWifi,
        Scripted::NetworksWifiSae,
        Scripted::NetworksWifiSaeAgreed,
        Scripted::NetworksWifiSecretNotInImage,
        Scripted::OperatorsTests,
        Scripted::PackagesToolingAbsent,
        Scripted::ServicesCapabilities,
        Scripted::ServicesConfined,
        Scripted::ServicesEnabled,
        Scripted::ServicesExecutes,
        Scripted::ServicesFamily,
        Scripted::ServicesKeptIn,
        Scripted::ServicesReads,
        Scripted::ServicesRequires,
        Scripted::SshAllowed,
        Scripted::SshDenied,
        Scripted::SshHostCertified,
        Scripted::SshHostKeyAgent,
        Scripted::SshHostKeyEd25519,
        Scripted::SshHostKeyKept,
        Scripted::SshHostKeySealed,
        Scripted::SshHostKeyWithheld,
        Scripted::SshHostUncertifiedRefused,
        Scripted::SshHostsRevoked,
        Scripted::SshPolicy,
        Scripted::SshRootByKeyOnly,
        Scripted::SshRootRefused,
        Scripted::SshSealedMomentClosed,
        Scripted::SshSecurityKey,
        Scripted::StateInMemory,
        Scripted::StateOutlived,
        Scripted::StorageAligned,
        Scripted::StorageBlockCloningOff,
        Scripted::StorageCarried,
        Scripted::StorageCompatibility,
        Scripted::StorageDataset,
        Scripted::StorageDirectIoOff,
        Scripted::StorageDisks,
        Scripted::StorageEarlyEncrypted,
        Scripted::StorageEarlyKeyPrompted,
        Scripted::StorageEarlyOrder,
        Scripted::StorageEncrypted,
        Scripted::StorageHostid,
        Scripted::StorageImported,
        Scripted::StorageKeyNotOnDisk,
        Scripted::StorageMounted,
        Scripted::StorageOwned,
        Scripted::StorageStatusScripts,
        Scripted::StorageZedRuntime,
        Scripted::SystemCachesAccountsMade,
        Scripted::SystemCachesLinker,
        Scripted::SystemCachesNotRemadeAtStart,
        Scripted::SystemFqdn,
        Scripted::SystemHostnameFile,
        Scripted::SystemHostnameLive,
        Scripted::SystemKeyboardCompiledOnce,
        Scripted::SystemLocaleLive,
        Scripted::SystemOpensslPolicy,
        Scripted::SystemServicesNoStartPolicy,
        Scripted::TargetRoot,
        Scripted::TargetVmPartition,
        Scripted::TestsAsked,
        Scripted::TimeHypervisorClock,
        Scripted::TimeKept,
        Scripted::TimeRouterReached,
        Scripted::TimeServerUnprivileged,
        Scripted::TimeSteererAlone,
        Scripted::TimeSyncTarget,
        Scripted::TimeSynchronised,
        Scripted::TimeSynchronisedTarget,
        Scripted::TimeSynchroniserUnprivileged,
        Scripted::UpdatesBlessed,
        Scripted::UpdatesByStickAlone,
        Scripted::UpdatesChecksFallBack,
        Scripted::UpdatesChecksOrdered,
        Scripted::UpdatesClockWaitUnprivileged,
        Scripted::UpdatesFloor,
        Scripted::UpdatesFloorPassed,
        Scripted::UpdatesHardwareConfined,
        Scripted::UpdatesQuorumUncredentialed,
        Scripted::UpdatesRaiseProvesMarked,
        Scripted::UpdatesReceiveReached,
        Scripted::UpdatesReceiver,
        Scripted::UpdatesReceiverPowerless,
        Scripted::UpdatesReceiverSeesItsSockets,
        Scripted::UpdatesReceiverUnixAlone,
        Scripted::UpdatesReceiverUnnetworked,
        Scripted::UpdatesRecorded,
        Scripted::UpdatesSlot,
        Scripted::UpdatesTrialRestartsByItsReason,
        Scripted::UpdatesUnits,
        Scripted::UpdatesUnpinned,
        Scripted::UpdatesWriter,
        Scripted::UpdatesWriterAlone,
        Scripted::UpdatesWriterClock,
        Scripted::UpdatesWriterDevReadOnly,
        Scripted::UpdatesWriterUnreached,
        Scripted::UsersDisksRefused,
        Scripted::UsersGroup,
        Scripted::UsersId,
        Scripted::UsersMask,
        Scripted::UsersRunsAs,
        Scripted::UsersServiceId,
        Scripted::VaultAskedOnTheSerialLine,
        Scripted::VaultClosedBeforeThePools,
        Scripted::VaultDeviceVaultDataset,
        Scripted::VaultDeviceVaultOnPool,
        Scripted::VaultHoldsOnly,
        Scripted::VaultNetworkNeverWaits,
        Scripted::VaultNotOpenedFallsBack,
        Scripted::VaultNotOpenedStopsItself,
        Scripted::VaultSealedMomentClosed,
        Scripted::WireguardUp,
    ];

    /// Each member's place in [`ALL`], matched with no wildcard: a member
    /// added to the enum -- a new script claim, which the owner's word
    /// refuses (D-20261227-1526-3, "New ones are not allowed") -- does not
    /// compile here until it is written into this list, [`ALL`] and
    /// [`MEMBERS`], the count that only falls.
    #[expect(
        clippy::too_many_lines,
        reason = "every family by name, one arm each, no wildcard"
    )]
    fn place(member: Scripted) -> usize {
        match member {
            Scripted::BackupAppendOnly => 0,
            Scripted::BackupBounded => 1,
            Scripted::BackupCurrent => 2,
            Scripted::BackupEndpoint => 3,
            Scripted::BackupHeadroom => 4,
            Scripted::BackupMoment => 5,
            Scripted::BackupPulled => 6,
            Scripted::BackupRawOnly => 7,
            Scripted::BackupRestorable => 8,
            Scripted::BackupScheduled => 9,
            Scripted::BackupSnapshotted => 10,
            Scripted::BackupThinned => 11,
            Scripted::DesktopScreenConsole => 12,
            Scripted::DnsAnswersItsOwnName => 13,
            Scripted::DnsNothingInTheClear => 14,
            Scripted::DnsRefusesForgeries => 15,
            Scripted::DnsRefusesRebinding => 16,
            Scripted::DnsRefusesTheWorldAtOnce => 17,
            Scripted::DnsTheMachineAsksNobody => 18,
            Scripted::DnsThreats => 19,
            Scripted::DnsThreatsOff => 20,
            Scripted::DnsThreatsRetried => 21,
            Scripted::DnsThreatsVersion => 22,
            Scripted::DnsValidates => 23,
            Scripted::DyndnsLearns => 24,
            Scripted::Exhaustion => 25,
            Scripted::ExhaustionDiskFill => 26,
            Scripted::ExhaustionFileDescriptors => 27,
            Scripted::ExhaustionLogFlood => 28,
            Scripted::ExhaustionRealtimeGrantBesideForkBomb => 29,
            Scripted::FirewallBeforeTheNetwork => 30,
            Scripted::FirewallBlockedDropped => 31,
            Scripted::FirewallBlockedOff => 32,
            Scripted::FirewallConnectionTable => 33,
            Scripted::FirewallCountries => 34,
            Scripted::FirewallCountriesFloor => 35,
            Scripted::FirewallCountriesNarrowed => 36,
            Scripted::FirewallHandshakeThresholds => 37,
            Scripted::FirewallLimit => 38,
            Scripted::FirewallResolverWalled => 39,
            Scripted::FirewallReversePath => 40,
            Scripted::FirewallTrackingAccounted => 41,
            Scripted::FirewallTrackingTranslated => 42,
            Scripted::HardeningApparmorAttached => 43,
            Scripted::HardeningApparmorEnforced => 44,
            Scripted::HardeningApparmorEveryProcessProfiled => 45,
            Scripted::HardeningApparmorLoadedBefore => 46,
            Scripted::HardeningApparmorParserRunByLoadersAlone => 47,
            Scripted::HardeningBlockedNotSquashfs => 48,
            Scripted::HardeningConfined => 49,
            Scripted::HardeningConfinement => 50,
            Scripted::HardeningExposureEveryUnitHeld => 51,
            Scripted::HardeningKernelCommandLine => 52,
            Scripted::HardeningKernelIa32 => 53,
            Scripted::HardeningKernelProcMem => 54,
            Scripted::HardeningModulesNeedsMet => 55,
            Scripted::HardeningNoSnakeoil => 56,
            Scripted::HardeningNotPeriodic => 57,
            Scripted::HardeningNotShipped => 58,
            Scripted::HardeningNotShippedUnboundControl => 59,
            Scripted::HardeningOwnUnit => 60,
            Scripted::HardeningRootInItsOwnPids => 61,
            Scripted::HardeningStopsReachTheirServices => 62,
            Scripted::HealthCrashRecordsJournalled => 63,
            Scripted::HealthCrashRecordsRead => 64,
            Scripted::HealthCrashRoom => 65,
            Scripted::HealthCrashStore => 66,
            Scripted::HealthDisksHealthy => 67,
            Scripted::HealthDisksWatched => 68,
            Scripted::HealthWatchdog => 69,
            Scripted::IdentityGreetingVersion => 70,
            Scripted::IdentityNamed => 71,
            Scripted::ImageReceiverOnlyOnNamedNetworks => 72,
            Scripted::JournalBootKept => 73,
            Scripted::JournalCompressed => 74,
            Scripted::JournalDataset => 75,
            Scripted::JournalFilesAtMost => 76,
            Scripted::JournalInMemoryAtMost => 77,
            Scripted::JournalKeep => 78,
            Scripted::JournalNoexec => 79,
            Scripted::JournalNotForwarded => 80,
            Scripted::JournalReadByWhom => 81,
            Scripted::JournalSynchronisedAtStop => 82,
            Scripted::K3sApartFromTheStart => 83,
            Scripted::K3sBelowTheBase => 84,
            Scripted::K3sControllers => 85,
            Scripted::K3sGrantedDevices => 86,
            Scripted::K3sNode => 87,
            Scripted::K3sNodePods => 88,
            Scripted::K3sPodSecurityLabels => 89,
            Scripted::K3sPodSources => 90,
            Scripted::K3sPodsResolver => 91,
            Scripted::K3sReady => 92,
            Scripted::K3sStarted => 93,
            Scripted::K3sTls => 94,
            Scripted::K3sVoters => 95,
            Scripted::K3sWithItsAuthorities => 96,
            Scripted::K3sWorkloadBounds => 97,
            Scripted::K3sWorkloadObjects => 98,
            Scripted::KioskAdministratorKey => 99,
            Scripted::KioskApart => 100,
            Scripted::KioskAs => 101,
            Scripted::KioskBlankAfter => 102,
            Scripted::KioskCards => 103,
            Scripted::KioskDevices => 104,
            Scripted::KioskDisplay => 105,
            Scripted::KioskHardened => 106,
            Scripted::KioskKept => 107,
            Scripted::KioskShows => 108,
            Scripted::LayersFloor => 109,
            Scripted::LayersKilledInOrder => 110,
            Scripted::LayersLowerLayersServe => 111,
            Scripted::LayersManagerShare => 112,
            Scripted::LayersTasksFromTheStart => 113,
            Scripted::LayersWorkloadBounded => 114,
            Scripted::LayersWorkloadUnpressed => 115,
            Scripted::MediaSoundRealtimeLimited => 116,
            Scripted::MemoryLogins => 117,
            Scripted::MemorySeat => 118,
            Scripted::MemoryServicesGuaranteed => 119,
            Scripted::MemoryServicesSurvivors => 120,
            Scripted::MemoryUpper => 121,
            Scripted::MemoryZramHalf => 122,
            Scripted::MemoryZramSwap => 123,
            Scripted::NetworksAggregated => 124,
            Scripted::NetworksAsksAgain => 125,
            Scripted::NetworksBonded => 126,
            Scripted::NetworksNamed => 127,
            Scripted::NetworksPppoeAuthentication => 128,
            Scripted::NetworksPppoeDialsWithItsPassword => 129,
            Scripted::NetworksPppoeKeepalive => 130,
            Scripted::NetworksPppoeRunsOver => 131,
            Scripted::NetworksPppoeSession => 132,
            Scripted::NetworksPppoeUser => 133,
            Scripted::NetworksPppoeWeakMethodsRefused => 134,
            Scripted::NetworksRootOnly => 135,
            Scripted::NetworksServesNothing => 136,
            Scripted::NetworksUp => 137,
            Scripted::NetworksWifi => 138,
            Scripted::NetworksWifiSae => 139,
            Scripted::NetworksWifiSaeAgreed => 140,
            Scripted::NetworksWifiSecretNotInImage => 141,
            Scripted::OperatorsTests => 142,
            Scripted::PackagesToolingAbsent => 143,
            Scripted::ServicesCapabilities => 144,
            Scripted::ServicesConfined => 145,
            Scripted::ServicesEnabled => 146,
            Scripted::ServicesExecutes => 147,
            Scripted::ServicesFamily => 148,
            Scripted::ServicesKeptIn => 149,
            Scripted::ServicesReads => 150,
            Scripted::ServicesRequires => 151,
            Scripted::SshAllowed => 152,
            Scripted::SshDenied => 153,
            Scripted::SshHostCertified => 154,
            Scripted::SshHostKeyAgent => 155,
            Scripted::SshHostKeyEd25519 => 156,
            Scripted::SshHostKeyKept => 157,
            Scripted::SshHostKeySealed => 158,
            Scripted::SshHostKeyWithheld => 159,
            Scripted::SshHostUncertifiedRefused => 160,
            Scripted::SshHostsRevoked => 161,
            Scripted::SshPolicy => 162,
            Scripted::SshRootByKeyOnly => 163,
            Scripted::SshRootRefused => 164,
            Scripted::SshSealedMomentClosed => 165,
            Scripted::SshSecurityKey => 166,
            Scripted::StateInMemory => 167,
            Scripted::StateOutlived => 168,
            Scripted::StorageAligned => 169,
            Scripted::StorageBlockCloningOff => 170,
            Scripted::StorageCarried => 171,
            Scripted::StorageCompatibility => 172,
            Scripted::StorageDataset => 173,
            Scripted::StorageDirectIoOff => 174,
            Scripted::StorageDisks => 175,
            Scripted::StorageEarlyEncrypted => 176,
            Scripted::StorageEarlyKeyPrompted => 177,
            Scripted::StorageEarlyOrder => 178,
            Scripted::StorageEncrypted => 179,
            Scripted::StorageHostid => 180,
            Scripted::StorageImported => 181,
            Scripted::StorageKeyNotOnDisk => 182,
            Scripted::StorageMounted => 183,
            Scripted::StorageOwned => 184,
            Scripted::StorageStatusScripts => 185,
            Scripted::StorageZedRuntime => 186,
            Scripted::SystemCachesAccountsMade => 187,
            Scripted::SystemCachesLinker => 188,
            Scripted::SystemCachesNotRemadeAtStart => 189,
            Scripted::SystemFqdn => 190,
            Scripted::SystemHostnameFile => 191,
            Scripted::SystemHostnameLive => 192,
            Scripted::SystemKeyboardCompiledOnce => 193,
            Scripted::SystemLocaleLive => 194,
            Scripted::SystemOpensslPolicy => 195,
            Scripted::SystemServicesNoStartPolicy => 196,
            Scripted::TargetRoot => 197,
            Scripted::TargetVmPartition => 198,
            Scripted::TestsAsked => 199,
            Scripted::TimeHypervisorClock => 200,
            Scripted::TimeKept => 201,
            Scripted::TimeRouterReached => 202,
            Scripted::TimeServerUnprivileged => 203,
            Scripted::TimeSteererAlone => 204,
            Scripted::TimeSyncTarget => 205,
            Scripted::TimeSynchronised => 206,
            Scripted::TimeSynchronisedTarget => 207,
            Scripted::TimeSynchroniserUnprivileged => 208,
            Scripted::UpdatesBlessed => 209,
            Scripted::UpdatesByStickAlone => 210,
            Scripted::UpdatesChecksFallBack => 211,
            Scripted::UpdatesChecksOrdered => 212,
            Scripted::UpdatesClockWaitUnprivileged => 213,
            Scripted::UpdatesFloor => 214,
            Scripted::UpdatesFloorPassed => 215,
            Scripted::UpdatesHardwareConfined => 216,
            Scripted::UpdatesQuorumUncredentialed => 217,
            Scripted::UpdatesRaiseProvesMarked => 218,
            Scripted::UpdatesReceiveReached => 219,
            Scripted::UpdatesReceiver => 220,
            Scripted::UpdatesReceiverPowerless => 221,
            Scripted::UpdatesReceiverSeesItsSockets => 222,
            Scripted::UpdatesReceiverUnixAlone => 223,
            Scripted::UpdatesReceiverUnnetworked => 224,
            Scripted::UpdatesRecorded => 225,
            Scripted::UpdatesSlot => 226,
            Scripted::UpdatesTrialRestartsByItsReason => 227,
            Scripted::UpdatesUnits => 228,
            Scripted::UpdatesUnpinned => 229,
            Scripted::UpdatesWriter => 230,
            Scripted::UpdatesWriterAlone => 231,
            Scripted::UpdatesWriterClock => 232,
            Scripted::UpdatesWriterDevReadOnly => 233,
            Scripted::UpdatesWriterUnreached => 234,
            Scripted::UsersDisksRefused => 235,
            Scripted::UsersGroup => 236,
            Scripted::UsersId => 237,
            Scripted::UsersMask => 238,
            Scripted::UsersRunsAs => 239,
            Scripted::UsersServiceId => 240,
            Scripted::VaultAskedOnTheSerialLine => 241,
            Scripted::VaultClosedBeforeThePools => 242,
            Scripted::VaultDeviceVaultDataset => 243,
            Scripted::VaultDeviceVaultOnPool => 244,
            Scripted::VaultHoldsOnly => 245,
            Scripted::VaultNetworkNeverWaits => 246,
            Scripted::VaultNotOpenedFallsBack => 247,
            Scripted::VaultNotOpenedStopsItself => 248,
            Scripted::VaultSealedMomentClosed => 249,
            Scripted::WireguardUp => 250,
        }
    }

    #[test]
    fn every_member_is_listed_once_at_its_place_and_the_count_is_theirs() {
        for (at, member) in ALL.into_iter().enumerate() {
            assert_eq!(place(member), at, "{member:?}");
            assert_eq!(member as usize, at, "{member:?}");
        }
        assert_eq!(ALL.map(place).into_iter().max(), Some(MEMBERS - 1));
    }

    #[test]
    fn every_pattern_is_an_area_and_a_facet_with_at_most_one_variable_part() {
        for member in ALL {
            let (pattern, _, _) = member.row();
            let (area, facet) = pattern.split_once(':').unwrap_or_default();
            assert!(
                !area.is_empty()
                    && area
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte == b'3'),
                "{member:?}: {pattern}"
            );
            assert!(!facet.is_empty(), "{member:?}: {pattern}");
            assert!(pattern.matches("{}").count() <= 1, "{member:?}: {pattern}");
            let (_, _, taken) = member.row();
            assert_eq!(
                pattern.contains("{}"),
                !matches!(taken, Variable::None),
                "{member:?}: {pattern}"
            );
        }
    }

    #[test]
    fn each_pattern_is_one_members_but_the_tests_a_person_and_a_project_write() {
        // A person's own tests and a project's tests asked from a machine
        // share the id `tests:<name>`, their names one namespace.
        for (at, member) in ALL.into_iter().enumerate() {
            for other in &ALL[at + 1..] {
                let shared = [member, *other] == [Scripted::OperatorsTests, Scripted::TestsAsked];
                assert!(
                    member.row().0 != other.row().0 || shared,
                    "{member:?} and {other:?}"
                );
            }
        }
    }

    #[test]
    fn a_claim_of_a_family_is_its_pattern_with_the_variable_in_place_and_its_words() {
        let (id, argv) = Scripted::DnsThreats.claim("rpz", ["sh", "-c", "true"]);
        assert_eq!(id, "dns:threats/rpz");
        assert_eq!(argv, ["sh", "-c", "true"]);
        let (id, _) = Scripted::FirewallCountriesFloor.claim("web", ["sh", "-c", "true"]);
        assert_eq!(id, "firewall:countries/web/floor");
        let (id, _) = Scripted::StorageOwned.claim("/data", ["sh", "-c", "true"]);
        assert_eq!(id, "storage:owned/data");
        let (id, _) = Scripted::Exhaustion.claim("fork_bomb", ["bash", "-c", "true"]);
        assert_eq!(id, "exhaustion:fork_bomb");
        let (id, argv) = Scripted::StorageDirectIoOff.claim("", ["sh", "-c", "true"]);
        assert_eq!(id, "storage:direct_io_off");
        assert_eq!(argv, ["sh", "-c", "true"]);
    }

    #[test]
    fn each_kind_of_variable_admits_what_its_families_write_and_nothing_else() {
        for (taken, admitted, refused) in [
            (Variable::None, &[""][..], &["x"][..]),
            (
                Variable::Given,
                &["rpz", "lan/tcp/22", "a@.service"],
                &["", "a b", "a\tb"],
            ),
            (
                Variable::Path,
                &["/", "/data/builds"],
                &["", "data", "/a b"],
            ),
            (
                Variable::Among(&["one", "two"]),
                &["one", "two"],
                &["", "three", "one "],
            ),
        ] {
            for variable in admitted {
                assert!(taken.admits(variable), "{taken:?} {variable:?}");
            }
            for variable in refused {
                assert!(!taken.admits(variable), "{taken:?} {variable:?}");
            }
        }
    }

    #[test]
    #[should_panic(expected = "D-20261227-1526-3")]
    fn a_family_of_one_claim_writes_no_other() {
        let _ = Scripted::StorageDirectIoOff.claim("again", ["sh", "-c", "true"]);
    }

    #[test]
    #[should_panic(expected = "Exhaustion writes no claim of `no_such_attack`")]
    fn a_family_of_named_claims_writes_no_claim_of_a_name_it_never_had() {
        let _ = Scripted::Exhaustion.claim("no_such_attack", ["bash", "-c", "true"]);
    }

    #[test]
    #[should_panic(expected = "DnsThreats writes no claim of ``")]
    fn a_family_of_a_variable_part_writes_no_claim_of_none() {
        let _ = Scripted::DnsThreats.claim("", ["sh", "-c", "true"]);
    }

    #[test]
    fn a_persons_test_runs_their_command_as_written_under_the_tests_id_and_its_timeout() {
        let program = Program::from_words(vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "test -d /srv".to_owned(),
        ])
        .expect("a program by its absolute path");
        let (id, argv) = Scripted::persons_test("site", &program, 30);
        assert_eq!(id, crate::expectations::operators_test("site"));
        assert_eq!(argv, ["timeout", "30", "/bin/sh", "-c", "test -d /srv"]);
    }

    #[test]
    #[should_panic(expected = "OperatorsTests writes no claim of ``")]
    fn a_persons_test_of_no_name_is_refused() {
        let program = Program::from_words(vec!["/bin/true".to_owned()]).expect("a program");
        let _ = Scripted::persons_test("", &program, 5);
    }

    #[test]
    fn every_carrier_types_some_member_and_netaround_those_that_ask_networkmanager() {
        for carrier in [
            Carrier::ClaimsRunner2,
            Carrier::ClaimsRunner3,
            Carrier::ShellNinetyTyped,
            Carrier::NetAround,
            Carrier::ResourceExpect,
        ] {
            assert!(
                ALL.into_iter().any(|member| member.row().1 == carrier),
                "{carrier:?}"
            );
        }
        for member in ALL {
            let (pattern, carrier, _) = member.row();
            if carrier == Carrier::NetAround {
                assert!(pattern.starts_with("networks:"), "{member:?}");
            }
        }
        assert_eq!(Scripted::OperatorsTests.row().1, Carrier::ClaimsRunner2);
        assert_eq!(Scripted::Exhaustion.row().1, Carrier::ClaimsRunner2);
        // The breaches of D-20261227-1526-3: the nine of D-20270101-1950-2
        // and the five cut 10 laid (D-20270102-0310-2), and only fewer as
        // 02-shellninetyped types them.
        let breaches = ALL
            .into_iter()
            .filter(|member| member.row().1 == Carrier::ShellNinetyTyped)
            .count();
        assert_eq!(breaches, 14);
    }

    #[test]
    fn a_pattern_other_code_names_by_its_own_words_is_those_words() {
        let words = ["sh", "-c", "true"];
        assert_eq!(
            Scripted::OperatorsTests.claim("smoke", words).0,
            crate::expectations::operators_test("smoke")
        );
        assert_eq!(
            Scripted::NetworksPppoeDialsWithItsPassword
                .claim("wan", words)
                .0,
            format!("{}wan", crate::expectations::DIALS_WITH_ITS_PASSWORD)
        );
        assert_eq!(
            Scripted::BackupPulled.claim("files", words).0,
            crate::schema::backup::pulled_claim("files")
        );
        for attack in super::super::super::exhaustion::ATTACKS {
            assert_eq!(
                Scripted::Exhaustion.claim(attack, words).0,
                format!("exhaustion:{attack}")
            );
        }
    }
}
