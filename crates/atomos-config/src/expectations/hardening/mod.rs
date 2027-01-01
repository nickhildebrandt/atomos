// SPDX-License-Identifier: Apache-2.0

//! Kernel hardening, claimed rather than assumed.
//!
//! None of this is configurable — §12 says hardening is the default and not
//! switchable, so there is no field here to derive from. What there is, is a
//! set of promises the project makes about every image, and an unchecked
//! promise is a sentence in a document.
//!
//! Two of them depend on what the configuration contains. **Forwarding is on
//! only when this machine runs a network of its own**: a consumer-only
//! machine that forwards is a router nobody asked for, and the negative half
//! of that claim is the one that catches it. And **Yama's ptrace scope is 1
//! where a desktop session is configured, 2 everywhere else**
//! ([`PtraceScope`], Q-577), with the word of the kernel's command line that
//! goes with it: a process of the person's traces what it starts, and
//! nothing else.
//!
//! Two are not settings at all. **Nothing periodic tries to administer this
//! machine**: Debian's presets enable a daily `apt` upgrade and a daily backup
//! of the package database, and an image that updates by being replaced can do
//! neither — so they are off, and the machine is asked whether they are.
//!
//! And **no image carries private key material.**
//! It used to be asked only of an image with a generated key, which is the one
//! case somebody would have thought of — but a key in an image is the same
//! fault whoever put it there, and a machine that has to look for it is worth
//! more than a rule that says nobody should.

mod command_line;
mod consoles;
mod enforced;
mod helpers;
mod io_uring;
mod media;
mod memory_overwrite;
mod unbound_control;
mod write_xor_execute;

use atomos_ingress_definition::attachment::Protection;
use atomos_ingress_definition::units;

use super::kernel_settings::{ALWAYS, KernelSetting, PtraceScope};
use super::{
    AddedUnit, Breaker, Check, Expectation, Level, Origin, Outcome, Section, Why, dropped_in,
    kernel_setting, quoted,
};
use crate::accounts::{MACHINE_PIDS, STOP_ANSWERED};
use crate::machine::Subsystem;
use crate::schema::Config;
use crate::schema::desktop::{CONSOLES_HALTED_UNIT, SCAND_UNIT};
use crate::schema::dns::RESOLVER_UNIT;
use crate::schema::hardware::SUPPLICANT_UNIT;
use crate::schema::networks::{BACKEND_UNIT, Served};
use command_line::command_line;
use consoles::consoles;
use enforced::enforced_profiles;
use helpers::{confined_helpers, helper_layers};
use io_uring::io_uring_refused;
use unbound_control::unbound_control_not_shipped;
use write_xor_execute::{
    write_xor_execute_held, write_xor_execute_held_by_the_host_spawn,
    write_xor_execute_in_every_unit,
};

pub use consoles::{
    CONSOLE_HOLDER_RUNS, CONSOLE_SESSIONS, CONSOLES, CONSOLES_LOGIND, CONSOLES_LOGIND_SAYS,
    Console, ConsoleSession, EMERGENCY_RUNS, GREETER_SESSION_CLASS, GREETER_SESSION_RUNS,
    LOGIN_PROMPTS, MESSAGE_DROP_IN, RESCUE_RUNS, SERIAL_PASSWORD_AGENT, SERIAL_PASSWORD_AGENT_RUNS,
    SessionKind, console_session,
};
pub use enforced::PARSER_RUN_BY_THE_LOADER_ALONE;
pub use media::{
    GRAPHICS_DEVICE_RULES, POLKIT_PACKAGE, UDF_SIGNATURES, UDISKS_BESIDE_POLKIT,
    UDISKS_MOUNT_OPTIONS, UDISKS_PACKAGE, UNDRIVEN_GRAPHICS_RULES, graphics_device_rules,
    udisks_declared, udisks_mount_options, undriven_graphics_rules,
};
pub use unbound_control::RESOLVER_CONTROL_NOT_UNPACKED;
pub use write_xor_execute::A_PERSON_S_HOST_SPAWN;

/// What the kernel's command line hardens on every image, word by word: the
/// three that decide which modules load (§12) -- only a signed one, and of
/// those none the blocklist names -- of the rest the Kernel Self-Protection
/// Project recommends, what an atomos machine can afford (measurement 0063),
/// and systemd's own switch that binds `sshd` to no socket the `ssh` block
/// did not declare. Read only through [`kernel_command_line`], which adds
/// the one word the image's ptrace scope decides: the delivery step writes
/// that into the image, and a claim asks the running kernel whether it took
/// each word -- so that no caller holds a line without that word.
///
/// Five are Debian's defaults already, written out as the writable layer's
/// share is: a value somebody can read in the image they hold is worth more
/// than one they have to look up, and a Debian kernel whose default moved
/// does not move the image.
const KERNEL_COMMAND_LINE: &[&str] = &[
    // Only a signed module loads (§12, Q-064): the kernel's own policy for
    // it, and the one place it reports that back.
    "lockdown=integrity",
    "module.sig_enforce=1",
    // And of the signed ones, none the blocklist names: refused by the
    // kernel, by name, however it is asked to load one (Q-064; the
    // blocklist's page says how the kernel reads the word).
    super::blocklist::WORD,
    // Memory is wiped as it is handed out and as it is given back: what a
    // freed page held is not there for whoever is given it next. Debian
    // wipes it as it is handed out already. The early unit's keys rest on
    // the wipe as it is given back: stopped where the keyring it held them
    // for never ran, it ends by `SIGTERM`'s default action and wipes
    // nothing itself (`atomos-early-ended.target`) -- so neither word is
    // taken off for speed.
    "init_on_alloc=1",
    "init_on_free=1",
    // Every kind of object in a cache of its own: an overflow in one cannot
    // reach another that only happened to be the same size.
    "slab_nomerge",
    // Free pages handed out in an order nobody can predict.
    "page_alloc.shuffle=1",
    // Debian's defaults that the kernel reports nowhere, so that no claim
    // asks: a system call's stack starts at an offset of its own each time,
    // and what is copied between a program and the kernel is checked against
    // the bounds of the object it is copied from or to.
    "randomize_kstack_offset=on",
    "hardened_usercopy=1",
    // No page of code at the same address in every process; Debian's default.
    "vsyscall=none",
    // What a device reads and writes goes through the IOMMU, and a mapping
    // taken back is gone at once rather than at the next batch
    // (REQ-PERIPHERAL-101): a device that reaches memory by DMA -- one on
    // a Thunderbolt or USB4 port of a machine taken asleep, with every key
    // in memory -- reaches only what a driver mapped for it, for as long.
    "iommu.passthrough=0",
    "iommu.strict=1",
    // Intel's integrated GPU too: Debian's kernel enables Intel's IOMMU for
    // every device but it (`CONFIG_INTEL_IOMMU_DEFAULT_ON_INTGPU_OFF`),
    // which it leaves in a one-to-one domain `iommu.passthrough=0` does not
    // reach; `on` translates it as every other device (`intel_iommu_setup`
    // sets `dmar_map_intgpu`, Linux 6.12). Read by Intel's driver alone.
    "intel_iommu=on",
    // Memory encrypted on an AMD processor with Secure Memory Encryption
    // (roadmap M4.202): a reset into a thief's program, or a module taken
    // out, then reads ciphertext. The kernel's EFI stub reads the word
    // (`efi_parse_options`) and hands it on in the boot parameters
    // (`XLF_MEM_ENCRYPTION`), and `sme_enable` switches SME on where the
    // processor has it and the firmware allows it -- on no other processor,
    // and in no virtual machine, does it change anything (Linux 7.3.10,
    // `arch/x86/boot/startup/sme.c`:540-556). The kernel proper has no
    // parameter of the name, so it hands the word to the first program's
    // environment, as every unknown word with a value. With SME on, AMD's
    // IOMMU gives no device the one-to-one domain (an integrated Radeon
    // among them), and amdgpu refuses Raven's graphics, a finding of the
    // hardware's (`graphics-refused-by-memory-encryption`).
    "mem_encrypt=on",
    // And before the IOMMU is on: the kernel's EFI stub clears the bus
    // master bit of every PCI bridge as it leaves the firmware's boot
    // services, which take down whatever protection the firmware gave, so
    // that no device behind one reaches memory by DMA until the kernel
    // set the IOMMU up and its driver let it again. Debian's kernel leaves
    // it to the word (`CONFIG_EFI_DISABLE_PCI_DMA` is not set); the stub
    // reads it and says nothing, and the kernel never reads it.
    "efi=disable_early_pci_dma",
    // A sample of allocations watched for a write past their end and a use
    // after they were freed, cheaply enough for a machine in use -- and
    // taken when the processor is awake anyway: the kernel's own timer for
    // it, every tenth of a second, woke an idle one ten times a second, the
    // most of anything on an idle router (the long run at ea0d39c0). Idle,
    // the kernel allocates little, and little goes unwatched.
    "kfence.sample_interval=100",
    "kfence.deferrable=1",
    // No 32-bit program runs, nor any 32-bit system call (Q-267): a second
    // way into the kernel nothing an atomos image ships uses.
    "ia32_emulation=0",
];

/// The words of the kernel's command line that harden an image whose
/// ptrace scope is `ptrace` ([`PtraceScope::of`]): the words every image's
/// line carries, and last the one its scope decides, who may force a write
/// through `/proc/<pid>/mem` ([`PtraceScope::forced_writes`]). What the
/// delivery step writes into the UKI, and what the claims ask the running
/// kernel about.
#[must_use]
pub fn kernel_command_line(ptrace: PtraceScope) -> Vec<&'static str> {
    let mut words = KERNEL_COMMAND_LINE.to_vec();
    words.push(ptrace.forced_writes());
    words
}

/// A program of the 32-bit x86 kind as small as one is -- its header, one
/// segment, and `exit(0)` through `int 0x80` -- as `printf` writes it: what
/// the kernel refuses to start where `ia32_emulation=0` holds.
const A_32_BIT_PROGRAM: &str = "\\177\\105\\114\\106\\001\\001\\001\\000\\000\\000\\000\\000\\000\\000\\000\\000\
\\002\\000\\003\\000\\001\\000\\000\\000\\124\\200\\004\\010\\064\\000\\000\\000\\000\\000\\000\\000\
\\000\\000\\000\\000\\064\\000\\040\\000\\001\\000\\000\\000\\000\\000\\000\\000\\001\\000\\000\\000\
\\000\\000\\000\\000\\000\\200\\004\\010\\000\\200\\004\\010\\135\\000\\000\\000\\135\\000\\000\\000\
\\005\\000\\000\\000\\000\\020\\000\\000\\270\\001\\000\\000\\000\\061\\333\\315\\200";

/// Where [`RESOLVER_UNIT`] is written: the one unit of Unbound's in an
/// image (Q-091, the owner, 2026-12-23 07:20).
#[must_use]
pub fn resolver_unit_file() -> String {
    format!("{ATOMOS_UNITS}/{RESOLVER_UNIT}")
}

/// What of Unbound's package an image does not carry, as dpkg is told to
/// leave it out (`path-exclude`) where atomos runs Unbound under a unit of
/// its own: Debian's unit; the one other unit, which hands the resolver to a
/// `resolvconf` no machine has; the helper both ran as root around every
/// start -- to copy the root's keys into a file Unbound would track by RFC
/// 5011, register the resolver with `resolvconf` and set a chroot up, none of
/// which a machine wants (Q-151, Q-053); and the System V script, which ran
/// the same helper, with the ordering it gives `insserv`.
pub const RESOLVER_NOT_UNPACKED: [&str; 5] = [
    "/usr/lib/systemd/system/unbound.service",
    "/usr/lib/systemd/system/unbound-resolvconf.service",
    "/usr/libexec/unbound-helper",
    "/etc/init.d/unbound",
    "/etc/insserv.conf.d/unbound",
];

/// The service that tells the resolver the names of the leases, where a
/// network this machine serves has a pool: the name its unit is written
/// under, by the `kea` module.
pub const NAMING: &str = "atomos-lease-names";

/// The unit of the journal's retention (decision 0295).
fn retention_unit() -> String {
    format!("{}.service", crate::schema::journal::RETENTION)
}

/// The unit of the grant of realtime scheduling (decision 0253), which the
/// desktop module lays on every machine with a desktop session.
pub const REALTIME_UNIT: &str = "atomos-realtime.service";

/// The authority's unit (decision 0297 point 4), which the authority module
/// lays on every machine.
pub const AUTHORITY_UNIT: &str = super::authority::AUTHORITY_UNIT;

/// The unit that finds what a desktop machine draws with before each start
/// of its person's session (the coordinator's ruling of 2026-12-24), which
/// the desktop module lays wherever a desktop opens a session: ready once
/// it decided, it holds the render node it opened until the compositor has
/// the card, and exits.
pub const DRAWING_UNIT: &str = "atomos-drawing.service";

/// The login screen's compositor's unit (roadmap M22.366, Q-652), which
/// the desktop module lays wherever a desktop opens a session: installed,
/// started by the wiring's boot to the login screen.
pub const GREETER_SESSION_UNIT: &str = "atomos-greeter-session.service";

/// The login screen's unit (roadmap M22.366, Q-652), which the desktop
/// module lays beside its compositor's.
pub const GREETER_UNIT: &str = "atomos-greeter.service";

/// The clipboard history's unit (D-20261224-1413-13, roadmap M22.161),
/// which the desktop module lays in the person's session beside the
/// shell's parts.
pub const CLIPBOARD_HISTORY_UNIT: &str = "atomos-clipboard-history.service";

/// The power service's unit (decision 0202), which the sleep module lays
/// on every machine, whatever its image (Q-631, roadmap M12.104), and which
/// starts at boot.
pub const POWER_UNIT: &str = "atomos-power.service";

/// The unit of a desktop's session manager (decision 0209), which the
/// desktop module lays for the person its session opens for, run as them in
/// their session slice.
pub const SESSION_MANAGER_UNIT: &str = "atomos-session-manager.service";

/// The key a unit atomos writes, or a drop-in it lays over a package's
/// unit, says its exposure ceiling under, as `systemd-analyze security`
/// prints a score -- `X-AtomosExposure=1.2`: the score the unit's walls
/// earn, derived by the unit builder from what it writes and never kept by
/// hand (the architecture review's round 4, F-B4). A key systemd reads past,
/// as every key that starts `X-` (systemd.unit(5)); the running machine reads
/// it (`hardening:exposure/every_unit_held`, `hardening:confined/<unit>`).
pub const CEILING: &str = "X-AtomosExposure";

/// The system services whose `AppArmor` profile is enforced (roadmap M4.9;
/// decision 0323 as amended 2026-12-29) -- the ARC's sizing and the host
/// ID's writer, the device vault's two units (D-20261225-0413-3), the
/// observer of overlaps, the barrier before the pools (decision 0065 as
/// amended 2026-12-29), the shipper of the security events (decision 0356),
/// atomos's own authority, units that came after the rule that a new unit
/// brings its own profile (D-20261230-0038-3), the status agent every
/// machine runs (decision 0302; the coordinator's ruling of 2026-12-30: no
/// debt row, a profile of its own), the atomos Network Manager, which holds
/// `CAP_NET_ADMIN` and reads what strangers send, where it owns the links
/// (decision 0338; the coordinator's ruling of 2026-12-30 that it gets no
/// debt row), the watch of a cluster member's pods' tasks (decision
/// 0152 as amended 2026-12-28; the coordinator's note of 2026-12-30
/// 05:32), the updater's wait for the moment a machine starts again
/// (M9.63), which reads logind on the system bus, wherever an
/// administrator signs versions (the coordinator's ruling of 2027-01-01
/// that it gets its own profile and no debt row), the holder of the way
/// to sleep and back, a new unit too (decision 0400), the unit of the
/// founding's answers on a cluster's member, which came after the same
/// rule, the unit that puts a desktop's consoles back on its screen as a
/// failure halts it (decision 0269 point 3), with which a shutdown waits
/// for the loader (decision 0152 point 2 as amended 2026-12-30), and the
/// resolver's front of DNS over TLS, which reads what strangers send on
/// port 853, where the machine serves it (Q-634; its profile built before
/// D-20270101-0213, which keeps it): each runs under its profile,
/// loaded into the kernel before it starts by the one loader of every
/// enforced profile of the machine ([`profiles_loader_unit`]) and attached
/// by `AppArmorProfile=` without `-`, so that it never runs unconfined. A
/// name that joins the list is measured first by the paired boots of the
/// pooled fixture with the whole list (D-20261230-1133; measurement 0558,
/// whose reproduction is `atomos-cli`'s QEMU test
/// `what_loading_the_enforced_profiles_costs_the_start_is_measured_in_pairs`)
/// -- each
/// from its manifest's `Enforcement`, which the unit builder writes, and
/// which atomos-modules' tests hold to this list on every example. No row
/// of [`UNPROFILED`] names one: its processes are profiled, and
/// `hardening:apparmor/every_process_profiled` finds them enforced.
pub const ENFORCED: &[&str] = &[
    crate::schema::storage::ARC_UNIT,
    crate::schema::storage::HOSTID_UNIT,
    crate::schema::vault::RECORD_UNIT,
    crate::schema::vault::KEPT_UNIT,
    crate::schema::networks::OVERLAP_UNIT,
    crate::schema::vault::BARRIER_UNIT,
    crate::machine::NETWORK_MANAGER_UNIT,
    crate::project::POD_TASKS_UNIT,
    crate::schema::update::RESTARTER,
    super::SLEEP_RESIDENT_UNIT,
    crate::project::FOUNDING_UNIT,
    CONSOLES_HALTED_UNIT,
    crate::schema::telemetry::SECURITY_UNIT,
    crate::schema::dns::SERVED_UNIT,
    crate::schema::telemetry::STATUS_UNIT,
    AUTHORITY_UNIT,
];

/// The units of [`ENFORCED`] a machine of `config` runs, in the order
/// `confined_daemons` lists them: of the parts of that list an enforced unit
/// comes from -- atomos's own authority, the device vault's, the holder of the
/// way to sleep, the status agent every machine runs, the shipper of the
/// security events, the observer of overlaps, the watch of the pods' tasks,
/// what owns the links, the consoles' unit of a halting desktop, the resolver's
/// front over TLS, the units that give the kernel a parameter and the restart's
/// wait -- and not the whole list, which every machine's claims and its
/// hardening module's packages ask this of. On a cluster's member, also the
/// unit of the founding's answers, started by a connection k3s's unit makes,
/// which no daemon's claim asks.
#[must_use]
pub fn enforced_on(config: &Config) -> Vec<String> {
    // atomos's own authority, on every machine (decision 0297 point 4).
    let mut units = vec![AUTHORITY_UNIT.to_owned()];
    units.extend(device_vault(config));
    units.extend(resident(config));
    units.push(crate::schema::telemetry::STATUS_UNIT.to_owned());
    units.extend(shippers(config).into_iter().map(str::to_owned));
    units.extend(overlap_observer(config));
    units.extend(pod_tasks_watch(config));
    units.extend(links_owner(config));
    units.extend(consoles_halted(config));
    units.extend(resolver_front(config));
    units.extend(kernel_parameters(config));
    units.extend(restart_wait(config));
    let mut enforced = enforced_among(&units);
    if config.cluster.is_some() {
        enforced.push(crate::project::FOUNDING_UNIT.to_owned());
    }
    enforced
}

/// Whether `AppArmor`'s parser is in the image of `config`'s machine: where
/// a unit's profile is enforced ([`enforced_on`]), for the profiles' loader, and on
/// every member of a cluster, pooled or not, for k3s's containerd, which
/// confines every container under its own profile only where the parser is
/// on the node, and starts no pod that asks for `RuntimeDefault` where it
/// is not (measurement 0400; the coordinator, 2026-12-30: no two members
/// differ in it, and REQ-SEC-150 wants the pods confined).
#[must_use]
pub fn parser_on(config: &Config) -> bool {
    config.cluster.is_some() || !enforced_on(config).is_empty()
}

/// The units of [`ENFORCED`] among `daemons`.
fn enforced_among(daemons: &[String]) -> Vec<String> {
    daemons
        .iter()
        .filter(|unit| ENFORCED.contains(&unit.as_str()))
        .cloned()
        .collect()
}

/// The unit that loads every enforced profile of a machine, the one loader
/// ([`atomos_program_manifest::facts::PROFILES_LOADER`]), as systemd names
/// it: on a machine where any unit of [`ENFORCED`] runs ([`enforced_on`]).
#[must_use]
pub fn profiles_loader_unit() -> String {
    format!(
        "{}.service",
        atomos_program_manifest::facts::PROFILES_LOADER
    )
}

/// The name of the drop-in that confines a package's unit, beside the
/// unit, for a daemon of the machine's or a person's alike: after the unit
/// module's conditions (`10-atomos`), so that it is read last.
pub const HARDENING_DROP_IN: &str = "90-atomos-hardening.conf";

/// The version of Debian's `systemd` and `udev` the lists of decision 0337
/// were read at, as the program behaviour catalogue
/// (`data/program-behaviour.tab`) names it: [`MASKED_GENERATORS`],
/// [`MASKED_UNITS`], [`CREDENTIAL_IMPORTS`] and [`VARLINK_FOR_ROOT`], and the
/// blocklist's iSCSI category. Each claim asks a name, so a unit that comes
/// with a newer systemd and imports credentials, or a mitigation a fixed
/// systemd no longer needs, holds as green as ever; a test holds the
/// catalogue's `systemd` and `udev` to this version instead, and fails at the
/// first that is another, naming the lists to read again.
pub const SYSTEMD_READ_AT: &str = "257.13-1~deb13u1";

/// Where systemd looks for a generator of the machine's own
/// (`systemd.generator(7)`), before its own under
/// `/usr/lib/systemd/system-generators`: a generator of atomos's is linked
/// here, and one of systemd's no machine runs is masked here by a link to
/// `/dev/null`, as `systemd.generator(7)` says a generator is disabled.
pub const GENERATORS: &str = "/etc/systemd/system-generators";

/// systemd's generators no atomos machine runs, each with why: masked on
/// every image ([`GENERATORS`]), the images the tests boot among them.
///
/// `systemd-ssh-generator` binds `sshd` -- wherever a configuration's `ssh`
/// block, or a package, installed it -- to sockets of its own: `AF_VSOCK`
/// port 22 in a virtual machine, `/run/ssh-unix-local/socket` always, and
/// whatever `systemd.ssh_listen=` or the `ssh.listen` credential names. Each
/// is a way in by SSH that the `ssh` block did not declare, past the
/// firewall's rules for `reachable_from`; and in a virtual machine without
/// vsock it fails at every boot (`Failed to query local AF_VSOCK CID`). atomos
/// uses none of them: SSH is the `ssh` block's, on the networks it names.
///
/// `systemd-debug-generator` and `systemd-fstab-generator` read what the
/// machine is handed from outside its image: the credentials systemd 257
/// imports from the firmware's SMBIOS table (type 11) and QEMU's firmware
/// configuration device -- set by a hypervisor, or written into a physical
/// machine's firmware -- and the kernel's command line, which `atomos-init`
/// holds to the image's own (decision 0102). The first writes any unit,
/// and any drop-in over one, that a `systemd.extra-unit.*` or
/// `systemd.unit-dropin.*` credential carries, and masks and starts units by
/// `systemd.mask=`, `systemd.wants=` and `systemd.debug_shell`; the second
/// mounts whatever the `fstab.extra` credential names, wherever it says, on
/// machines that have no `/etc/fstab` of their own (master prompt D-30).
/// Either is a unit of the credential's run as root at the next boot of a
/// signed image whose sealed secrets open (decision 0337).
///
/// `systemd-getty-generator` starts a login on the serial line `console=`
/// names, on each line the `getty.ttys.serial` credential names, on a
/// hypervisor's console, and in a container: no image starts a text login on
/// any console (D-20261226-1715), and the units it would start are not
/// unpacked ([`CONSOLES`]).
pub const MASKED_GENERATORS: &[(&str, &str)] = &[
    (
        "systemd-ssh-generator",
        "binds sshd to vsock and local sockets the ssh block does not declare; atomos has the \
         ssh block's sshd instead, on the networks it names",
    ),
    (
        "systemd-debug-generator",
        "writes the units and drop-ins the systemd.extra-unit.* and systemd.unit-dropin.* \
         credentials carry, which the firmware or a hypervisor hands the machine; atomos has the \
         image's own units instead",
    ),
    (
        "systemd-fstab-generator",
        "mounts what the fstab.extra credential names, where no image has an /etc/fstab; \
         atomos has the image's mount units instead",
    ),
    (
        "systemd-getty-generator",
        "starts a text login on the serial console, a hypervisor's console, each line the \
         getty.ttys.serial credential names and in a container; no atomos machine has a text \
         login on any console, and is administered by SSH (D-20261226-1715)",
    ),
];

/// systemd's units no atomos machine starts, each with why: masked on every
/// image, as `systemctl mask` masks one.
///
/// `debug-shell.service` is a root shell on `tty9` without a password. A
/// storage device udev reads can ask for it in systemd before 261: the
/// words a SCSI disk gives of itself reach `SYSTEMD_WANTS` unchecked
/// (GHSA-m8q3-73v4-wvg7, decision 0337). With the debug generator masked
/// nothing of atomos's asks for it either. dpkg leaves the unit's file out
/// (`atomos_modules::apt`), and the mask stays as a second wall: a mask
/// holds without the file, and `systemctl unmask` breaks it all the same.
pub const MASKED_UNITS: &[(&str, &str)] = &[(
    "debug-shell.service",
    "a root shell on tty9 without a password, which a crafted storage device could start \
     through udev before systemd 261",
)];

/// A unit of systemd's that imports credentials the machine was handed at
/// boot -- with what one would take -- and imports none on an atomos
/// machine: a drop-in of the image's, [`CREDENTIALS_DROP_IN`], resets its
/// `ImportCredential=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialImport {
    /// The unit, as systemd 257's units name it: `systemd-journald.service`.
    pub unit: &'static str,
    /// What a credential it imported would take of the machine.
    pub takes: &'static str,
}

/// Every unit of Debian's `systemd` and `udev` packages of 257.13 that
/// imports a credential by itself (`ImportCredential=` in its units, read at
/// v257.13), each closed on every image -- but networkd's and its
/// generator's, which would take `network.*`, and which dpkg leaves out of
/// every image with networkd itself (`atomos_modules::apt`; the owner,
/// D-20261226-1707) -- a unit of another package that
/// does, `systemd-resolved`'s, `systemd-homed`'s or a unit
/// `systemd-cryptsetup-generator` writes, is a row here before an image
/// carries it: atomos hands its programs what they need by `LoadCredential=` from
/// its own files and the vault, and takes one credential from outside the
/// image, `atomos.vault`, for the keyring alone (decision 0031). Read
/// again at every systemd version the image takes ([`SYSTEMD_READ_AT`],
/// decision 0337).
pub const CREDENTIAL_IMPORTS: &[CredentialImport] = &[
    CredentialImport {
        unit: "systemd-tmpfiles-setup.service",
        takes: "tmpfiles.extra: any file written as root; ssh.authorized_keys.root: root's key",
    },
    CredentialImport {
        unit: "systemd-tmpfiles-setup-dev-early.service",
        takes: "tmpfiles.extra: any file written as root, before the machine's own",
    },
    CredentialImport {
        unit: "systemd-tmpfiles-setup-dev.service",
        takes: "tmpfiles.extra: any file written as root",
    },
    CredentialImport {
        unit: "systemd-tmpfiles-clean.service",
        takes: "tmpfiles.extra: any file removed as root",
    },
    CredentialImport {
        unit: "systemd-sysusers.service",
        takes: "sysusers.extra and passwd.*: accounts, and root's password",
    },
    CredentialImport {
        unit: "systemd-sysctl.service",
        takes: "sysctl.extra: every kernel setting, the hardening's and kernel.modprobe among them",
    },
    CredentialImport {
        unit: "systemd-udev-load-credentials.service",
        takes: "udev.rules.*: rules whose RUN runs a program as root",
    },
    CredentialImport {
        unit: "systemd-journald.service",
        takes: "journal.forward_to_socket: the journal sent to a socket of the credential's",
    },
];

/// The units of systemd 257.13 that would import credentials by
/// themselves and that no image carries, each with what it would take:
/// dpkg leaves them out with the rest of networkd (`atomos_modules::apt`;
/// the owner, D-20261226-1707), so a credential handed to the machine finds
/// neither to take it. That absence is the security property, claimed on
/// the running machine (decision 0337, its note of 2026-12-26).
pub const CREDENTIAL_IMPORTS_NOT_SHIPPED: &[AbsentImporter] = &[
    AbsentImporter {
        unit: "systemd-network-generator.service",
        takes: "network.*: networkd's links, devices and networks, beside the image's own",
    },
    AbsentImporter {
        unit: "systemd-networkd.service",
        takes: "network.wireguard.*: the private key of a WireGuard device of networkd's",
    },
];

/// A unit of systemd's that would import credentials the machine was
/// handed at boot -- with what one would take -- and that no image
/// carries: claimed absent on the running machine, not closed
/// ([`CREDENTIAL_IMPORTS_NOT_SHIPPED`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbsentImporter {
    /// The unit, as systemd 257's units name it: `systemd-networkd.service`.
    pub unit: &'static str,
    /// What a credential it imported would take of the machine.
    pub takes: &'static str,
}

/// The drop-in, without `.conf`, that resets a [`CredentialImport`]'s
/// `ImportCredential=`: read after the unit's file, and before any drop-in
/// of the hardening's.
pub const CREDENTIALS_DROP_IN: &str = "15-atomos-credentials";

/// A Varlink socket of systemd's that every account may open and that
/// root's alone opens on an atomos machine, until systemd 261: its
/// JSON parser, sd-json, takes a message of any size and depth, and a 16
/// MiB message costs the service 640 MiB (GHSA-5rm9-cc37-35gq, whose own
/// workaround this is; decision 0337).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VarlinkSocket {
    /// The socket unit, as systemd's package names it.
    pub unit: &'static str,
    /// Where it listens.
    pub path: &'static str,
    /// Who loses what: nobody on an atomos machine, said for each.
    pub given_up: &'static str,
}

/// The Varlink sockets of systemd 257's, as Debian's package enables them,
/// that only root opens: mode `0600` by a drop-in of the image's,
/// [`VARLINK_DROP_IN`]. The rest of the advisory stays open until the image
/// takes systemd 261 or later: PID 1's own `io.systemd.ManagedOOM` and
/// `userdb/io.systemd.DynamicUser`, the second of which every account's name
/// lookups ask.
pub const VARLINK_FOR_ROOT: &[VarlinkSocket] = &[
    VarlinkSocket {
        unit: "systemd-creds.socket",
        path: "/run/systemd/io.systemd.Credentials",
        given_up: "an account's own encryption with systemd-creds, which nothing of atomos's uses",
    },
    VarlinkSocket {
        unit: "systemd-hostnamed.socket",
        path: "/run/systemd/io.systemd.Hostname",
        given_up: "the host name over Varlink; hostnamectl and the desktop ask over D-Bus",
    },
];

/// The drop-in, without `.conf`, that makes a [`VarlinkSocket`] root's.
pub const VARLINK_DROP_IN: &str = "15-atomos-varlink";

/// The drop-in, without `.conf`, by which a package's unit that starts
/// early, without systemd's default dependencies, is stopped by the
/// machine's stop as a unit of atomos's own early start is: its start, where
/// it is still to come as the stop begins, cancelled rather than made with
/// the machine half stopped (docs/boot/testd.md, "Its stops"; roadmap
/// M0.605). Laid in `/etc/systemd/system` by the module that owns the unit.
pub const STOPPED_DROP_IN: &str = "15-atomos-stopped";

/// What [`STOPPED_DROP_IN`]'s unit section says, after the lines of why:
/// the pair `Conflicts=` and `Before=shutdown.target` that systemd's
/// default dependencies give a unit, and atomos's own early units are
/// given.
pub const STOPPED_SAYS: &str = "Conflicts=shutdown.target\nBefore=shutdown.target\n";

/// The units of systemd's package, as Debian enables them, that the
/// hardening module stops with the machine ([`STOPPED_DROP_IN`]), each with
/// why: a reboot asked while the first start still ran made both sockets'
/// starts, queued before the stop, with the machine half stopped
/// (shutdownjudged, 2026-12-29).
pub const STOPPED_WITH_THE_MACHINE: [(&str, &str); 2] = [
    (
        "systemd-bootctl.socket",
        "bootctl's Varlink socket, which nothing asks once the machine stops.",
    ),
    (
        "systemd-sysext.socket",
        "systemd-sysext's Varlink socket, which nothing asks once the machine stops.",
    ),
];

/// That `unit` is stopped with the machine: its [`STOPPED_DROP_IN`] says
/// [`STOPPED_SAYS`], as the module that owns it wrote it. That systemd holds
/// to it is shown by every acceptance test's judgement of the machine's
/// stops, in which no start queued before a stop may be made.
#[must_use]
pub fn stopped_with_the_machine(id: String, unit: &str, origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::OfItsKind,
        id,
        level: Level::One,
        origin,
        check: Check::FileContains {
            path: format!("/etc/systemd/system/{unit}.d/{STOPPED_DROP_IN}.conf"),
            needle: STOPPED_SAYS.to_owned(),
        },
    }
}

/// Where the image's own units of every person's service manager are, and
/// its drop-ins over a package's: under `/usr`, the image's own tree. What
/// an image ships is the vendor's; `/etc` is for what a machine says of
/// itself (decision 0219, amended 2026-12-22; decision 0239 point 5 for
/// the apps' units). A privileged caller's unit
/// is judged installed only from under `/usr` (decision 0219 point 3): a
/// unit of the person's own manager read from anywhere else -- the home,
/// the runtime directory, `/etc` -- is refused.
pub const PERSON_UNITS: &str = "/usr/lib/systemd/user";

/// The services that run as their packages ship them, each with why (Q-091).
///
/// Every other service running on a machine is confined: by the baseline, when
/// atomos wrote its unit, or by a drop-in laid over the package's. These are
/// the ones that are not, as `case` patterns, and the running machine is held
/// to the list -- a daemon a new package starts fails it until somebody
/// confines it or writes down here why not. A oneshot is not among them and
/// needs no entry: it has finished before anything could reach it.
pub const AS_SHIPPED: &[(&str, &str)] = &[
    (
        crate::schema::SSH_UNIT,
        "sshd starts every login session, and a session is a child of what confines it: a \
         drop-in on sshd would confine every shell a user logs in to. It starts as root to \
         become whoever logs in, and separates its own privileges per connection",
    ),
    (
        super::bus::BUS,
        "the bus every daemon talks over: reachable from no network, and what it lets through \
         is its policy, per name and per user",
    ),
    (
        "systemd-*.service",
        "systemd's own, confined by systemd as far as each can be: the journal, logind and the \
         services that set the hostname, the locale and the time ship sandboxed, and udev has \
         to reach every device it sets up",
    ),
    (
        "nm-priv-helper.service",
        "ships confined by NetworkManager: no network, and no capability but reading what \
         root reads",
    ),
    (
        "user@*.service",
        "the service manager logind starts beside every session that can hold the screen -- \
         the kiosk's: it runs as that account, with that account's rights, and nothing is \
         installed to run in it",
    ),
];

/// What the confinement of a packaged daemon was decided from -- under its
/// ceiling, or run as its package ships it ([`AS_SHIPPED`]): the module
/// page whose "Cut to atomos" section reads the package's sources
/// (CONTRIBUTING §12e), the day that research was last checked, and the day
/// it is due again, half a year on (§12e's recheck of 183 days). This
/// crate's tests hold each row to its page's own **Checked:** date; the
/// upstream watch opens the page's date item before the day due.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Researched {
    /// The unit, or a `case` pattern of units, as [`AS_SHIPPED`] names it.
    pub unit: &'static str,
    /// The module page that holds the research, from the repository's root.
    pub page: &'static str,
    /// The day its sources were last read, `YYYY-MM-DD`: the page's own.
    pub checked: &'static str,
    /// The day it is due again: `checked` and 183 days.
    pub until: &'static str,
}

/// The dated research of every packaged daemon atomos runs, one row each:
/// every [`AS_SHIPPED`] pattern, and every unit under a ceiling whose
/// program a package ships.
///
/// Verifies: STD-SEC-34 (a packaged daemon's row cites its dated research,
/// the recheck its last day), class P.
pub const RESEARCHED: &[Researched] = &[
    Researched {
        unit: crate::schema::SSH_UNIT,
        page: "docs/modules/ssh.md",
        checked: "2026-10-17",
        until: "2027-04-18",
    },
    Researched {
        unit: super::bus::BUS,
        page: "docs/modules/hardening.md",
        checked: "2026-10-23",
        until: "2027-04-24",
    },
    Researched {
        unit: "systemd-*.service",
        page: "docs/modules/hardening.md",
        checked: "2026-10-23",
        until: "2027-04-24",
    },
    Researched {
        unit: "nm-priv-helper.service",
        page: "docs/modules/networkmanager.md",
        checked: "2026-10-17",
        until: "2027-04-18",
    },
    Researched {
        unit: "user@*.service",
        page: "docs/modules/kiosk.md",
        checked: "2026-10-17",
        until: "2027-04-18",
    },
    Researched {
        unit: "smartmontools.service",
        page: "docs/modules/health.md",
        checked: "2026-11-02",
        until: "2027-05-04",
    },
    Researched {
        unit: BACKEND_UNIT,
        page: "docs/modules/networkmanager.md",
        checked: "2026-10-17",
        until: "2027-04-18",
    },
    Researched {
        unit: SUPPLICANT_UNIT,
        page: "docs/modules/drivers.md",
        checked: "2026-12-23",
        until: "2027-06-24",
    },
    Researched {
        unit: RESOLVER_UNIT,
        page: "docs/modules/unbound.md",
        checked: "2026-12-14",
        until: "2027-06-15",
    },
    Researched {
        unit: "atomos-kea@*.service",
        page: "docs/modules/kea.md",
        checked: "2026-12-20",
        until: "2027-06-21",
    },
    Researched {
        unit: "zfs-zed.service",
        page: "docs/modules/storage.md",
        checked: "2026-12-12",
        until: "2027-06-13",
    }, // The sound stack's units, each person's instance of a program
    // Debian's `pipewire` and `wireplumber` ship (decision 0220).
    Researched {
        unit: "pipewire@*.service",
        page: "docs/modules/media.md",
        checked: "2026-12-21",
        until: "2027-06-22",
    },
    Researched {
        unit: "wireplumber@*.service",
        page: "docs/modules/media.md",
        checked: "2026-12-21",
        until: "2027-06-22",
    },
    Researched {
        unit: "pipewire-pulse@*.service",
        page: "docs/modules/media.md",
        checked: "2026-12-21",
        until: "2027-06-22",
    },
];

/// The row of [`RESEARCHED`] that holds `unit`, the first whose pattern
/// matches it.
#[must_use]
pub fn researched(unit: &str) -> Option<&'static Researched> {
    RESEARCHED
        .iter()
        .find(|row| pattern_matches(row.unit, unit))
}

/// What the machine takes from outside its image, asked of the running
/// machine (decision 0337): each of [`MASKED_GENERATORS`] masked, each of
/// [`MASKED_UNITS`] masked as systemd loads it, each of
/// [`CREDENTIAL_IMPORTS`] importing nothing as systemd loads it, each of
/// [`CREDENTIAL_IMPORTS_NOT_SHIPPED`] unknown to systemd, and each of
/// [`VARLINK_FOR_ROOT`] root's alone. That a credential handed to the machine
/// changes nothing is the QEMU acceptance's, which hands the machine one of
/// each.
fn from_outside() -> Vec<Expectation> {
    // What the ssh generator's mask is for, asked of its effect: whatever
    // the machine is handed -- an `ssh.listen` credential, a
    // `systemd.ssh_listen=` word -- no socket of `sshd`'s exists but the
    // `ssh` block's, which is no socket unit of the generator's names.
    let effect = Expectation {
        breaker: Breaker::Unbreakable(
            Why::Elsewhere,
            "no socket of sshd's but the ssh block's is shown able to fail by the QEMU \
             acceptance, which starts the machine handed an ssh.listen credential",
        ),
        id: "hardening:ssh_declared_only".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandOutputExcludes {
            argv: [
                "systemctl",
                "list-units",
                "--all",
                "--plain",
                "--no-legend",
                "--type=socket",
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "sshd-".to_owned(),
        },
    };
    let generators = MASKED_GENERATORS.iter().map(|(generator, _)| Expectation {
        breaker: Breaker::OfItsKind,
        id: format!("hardening:generator_masked/{generator}"),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::SymlinkTargetEndsWith {
            path: format!("{GENERATORS}/{generator}"),
            suffix: "/dev/null".to_owned(),
        },
    });
    let units = MASKED_UNITS.iter().map(|(unit, _)| {
        let named = quoted(unit);
        Expectation {
            // Unmasked, as `systemctl unmask` takes the image's link away,
            // and masked again.
            breaker: Breaker::Commands {
                breaks: format!("systemctl unmask --quiet {named}"),
                mends: format!("systemctl mask --quiet {named}"),
                outcome: Outcome::Otherwise,
            },
            id: format!("hardening:unit_masked/{unit}"),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandOutputContains {
                argv: ["systemctl", "show", "--property=LoadState", unit]
                    .map(str::to_owned)
                    .to_vec(),
                needle: "LoadState=masked".to_owned(),
            },
        }
    });
    let imports = CREDENTIAL_IMPORTS.iter().map(|import| Expectation {
        // One glob imported again, by a drop-in read after the image's.
        breaker: dropped_in(
            import.unit,
            Section::Service,
            "ImportCredential=atomos.broken.*",
        ),
        id: format!("hardening:credentials_refused/{}", import.unit),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        // systemctl says a property it is asked for by name even where it is
        // empty, and of a unit it has no file of too: `ImportCredential=` on
        // a line of its own is "none", every glob, renamed or not, would
        // follow the `=`; and `LoadState=loaded` after it is a unit there,
        // where a name mistyped or gone from its package is `not-found`.
        // systemd 257 says the two in this order, whatever order they are
        // asked in -- the service's properties before the unit's -- and
        // [`SYSTEMD_READ_AT`] is the version that is so.
        check: Check::CommandOutputContains {
            argv: [
                "systemctl",
                "show",
                "--property=ImportCredential",
                "--property=LoadState",
                "--",
                import.unit,
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "ImportCredential=\nLoadState=loaded\n".to_owned(),
        },
    });
    let sockets = VARLINK_FOR_ROOT.iter().map(|socket| Expectation {
        breaker: Breaker::OfItsKind,
        id: format!("hardening:varlink_for_root/{}", socket.unit),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::FileMode {
            path: socket.path.to_owned(),
            bits: 0o600,
        },
    });
    generators
        .chain(std::iter::once(effect))
        .chain(units)
        .chain(imports)
        .chain(importers_absent())
        .chain(sockets)
        .collect()
}

/// Each of [`CREDENTIAL_IMPORTS_NOT_SHIPPED`] unknown to systemd on the
/// running machine: no file of it anywhere systemd reads units.
///
/// Verifies: REQ-SEC-243. Class S: the absence is the property -- a
/// credential handed to the machine finds no unit to import it, which no
/// reading of the units the image carries can show, since the unit is not
/// among them.
fn importers_absent() -> impl Iterator<Item = Expectation> {
    CREDENTIAL_IMPORTS_NOT_SHIPPED
        .iter()
        .map(|&AbsentImporter { unit, .. }| {
            // A unit of its name that imports what it would, added where systemd
            // reads units before the image's places, and taken away again.
            let added = AddedUnit::new(unit);
            Expectation {
                breaker: Breaker::Commands {
                    breaks: format!(
                        "{} && systemctl daemon-reload",
                        added.laid(&[(Section::Service, "ImportCredential=network.*")])
                    ),
                    mends: format!("rm {} && systemctl daemon-reload", added.file()),
                    outcome: Outcome::Otherwise,
                },
                id: format!("hardening:importer_not_shipped/{unit}"),
                level: Level::Two,
                origin: Origin::defaulted("hardening"),
                // `LoadState=not-found` is what `show` says of a unit no file of
                // which is anywhere systemd reads units.
                check: Check::CommandOutputContains {
                    argv: ["systemctl", "show", "--property=LoadState", unit]
                        .map(str::to_owned)
                        .to_vec(),
                    needle: "LoadState=not-found".to_owned(),
                },
            }
        })
}

/// No snakeoil pair on the machine (the cryptography standard of
/// 2026-12-13): neither ssl-cert's key nor its certificate, nor a link that
/// names the certificate by its hash. The build takes out what ssl-cert's
/// script made in the sandbox, and nothing makes it again on the machine
/// (atomos-modules' catalogue of what a package makes for one machine):
/// nothing atomos configures reads it, and a self-signed RSA-2048
/// certificate is below the standard. Asked on every image, ssl-cert or not.
fn no_snakeoil() -> Expectation {
    Expectation {
        // A certificate where ssl-cert's would be, and taken away.
        breaker: Breaker::Commands {
            breaks: format!("touch {SNAKEOIL_CERTIFICATE}"),
            mends: format!("rm -f {SNAKEOIL_CERTIFICATE}"),
            outcome: Outcome::Otherwise,
        },
        id: "hardening:no_snakeoil".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                NO_SNAKEOIL.to_owned(),
                "sh".to_owned(),
                "/".to_owned(),
            ],
        },
    }
}

/// Where ssl-cert's snakeoil certificate would be, which the breaker of
/// [`no_snakeoil`] puts one at.
const SNAKEOIL_CERTIFICATE: &str = "/etc/ssl/certs/ssl-cert-snakeoil.pem";

/// What [`no_snakeoil`] runs, under the root its first argument names --
/// `/` on the machine, a tree of its own in a test: the key and the
/// certificate, each found whatever it is -- a file, a link, a dangling one
/// -- and every link beside the certificates to it, by its name or its
/// whole path. A search that fails fails the claim, saying so: what could
/// not be looked at was not seen to be absent. A machine without
/// `/etc/ssl/certs` at all has no link there to look for.
const NO_SNAKEOIL: &str = "ssl=\"${1%/}/etc/ssl\"; \
     for each in \"$ssl/private/ssl-cert-snakeoil.key\" \"$ssl/certs/ssl-cert-snakeoil.pem\"; do \
     if [ -e \"$each\" ] || [ -L \"$each\" ]; then \
     echo \"a snakeoil pair, which nothing makes: $each\"; exit 1; fi; done; \
     [ -e \"$ssl/certs\" ] || [ -L \"$ssl/certs\" ] || exit 0; \
     linked=$(find \"$ssl/certs/\" -maxdepth 1 \\( -lname ssl-cert-snakeoil.pem \
     -o -lname '*/ssl-cert-snakeoil.pem' \\)) || { echo \"$ssl/certs could not be searched\"; \
     exit 1; }; \
     [ -z \"$linked\" ] || { echo \"a snakeoil pair, which nothing makes: $linked\"; exit 1; }";

/// A unit that a standard of the image's hardening does not hold yet: debt
/// (decision 0279 §5, proposed; CONTRIBUTING §7's temporary exceptions'
/// form), named with what ends it. The running machine lets it through and
/// says so (`hardening:exposure/every_unit_held`,
/// `hardening:apparmor/every_process_profiled`); every field is held by
/// this crate's tests: the roadmap row exists and is not built,
/// and `until` is no more than 92 days ahead and has not passed, so that
/// the row cannot be forgotten -- once the day has passed, that test fails,
/// in every run of this crate's tests, until the unit is held or the owner
/// extends the day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Debt {
    /// The unit; one unit for each name the machine's configuration gives
    /// the named hole it holds, `atomos-scrub-<pool>.service`; or a
    /// template's instances, `atomos-kea@*.service` -- each a `case`
    /// pattern once [`unprofiled_on`] filled its hole.
    pub unit: &'static str,
    /// Why the standard does not hold it yet.
    pub reason: &'static str,
    /// The decision, question or review finding that settles it.
    pub decision: &'static str,
    /// The roadmap row whose work ends the debt: `M4.9`.
    pub row: &'static str,
    /// Its last day, `YYYY-MM-DD`.
    pub until: &'static str,
    /// The owner's grant it cites, `Q-<n>`, where one admitted it: a row
    /// [`UNPROFILED`]'s list (`ci/hardening-unprofiled.tsv`) gains against
    /// the change's base stands by nothing else (C-LISTS-2).
    pub granted: Option<&'static str>,
}

/// How a service unit's exposure is held on a machine ([`holding`]):
/// every way but a grant's and a package's own is the ceiling the unit
/// itself says ([`CEILING`]), which the unit builder derived from its walls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitHolding {
    /// Under the ceiling its unit says, by a claim of its own, beside the
    /// claim that it runs (`hardening:confined/<unit>`,
    /// `services:confined/<name>`).
    Claimed,
    /// Under the ceiling its unit says, by the claim that holds every unit
    /// of the machine (`hardening:exposure/every_unit_held`), which fails
    /// one that says none.
    Written,
    /// Run as its package ships it, for the reason [`AS_SHIPPED`] gives
    /// (Q-091).
    AsShipped(&'static str),
    /// Excepted from the baseline whole by a grant of CONTRIBUTING §15
    /// ([`Excepted`]).
    Excepted(Excepted),
}

/// A unit whose confinement a grant of CONTRIBUTING §15 lifts whole, so
/// that no exposure ceiling would hold anything of it: every directive
/// `systemd-analyze security` counts is one the grant lifts. One case for
/// each grant, and the unit it names its own -- never a row a table may
/// add -- held on the running machine to being the unit as atomos wrote
/// it (`hardening:exposure/every_unit_held`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Excepted {
    /// k3s's unit on a member of a site's cluster, the container host
    /// (CONTRIBUTING §15.17, granted by the owner under Q-550 on
    /// 2026-12-21; decision 0148): root on the network, its confinement
    /// the containers' own, each held to Kubernetes's restricted pod
    /// security standard. The `k3s` module writes it by the one case of
    /// the unit builder's that lifts the baseline whole
    /// (`Exception::ContainerHost`).
    ContainerHost,
}

impl Excepted {
    /// Every grant there is.
    pub const ALL: [Self; 1] = [Self::ContainerHost];

    /// The unit the grant names.
    #[must_use]
    pub const fn unit(self) -> &'static str {
        match self {
            Self::ContainerHost => crate::project::K3S_UNIT,
        }
    }

    /// The grant, in the words a claim says it in.
    #[must_use]
    pub const fn grant(self) -> &'static str {
        match self {
            Self::ContainerHost => "the container host's exception",
        }
    }

    /// The grants a machine of `config` runs a unit under: the container
    /// host on a member of a site's cluster, none elsewhere.
    #[must_use]
    pub fn on(config: &Config) -> Vec<Self> {
        if config.cluster.is_some() {
            vec![Self::ContainerHost]
        } else {
            Vec::new()
        }
    }
}

/// Every unit a machine of `config` holds under the ceiling it says by a
/// claim of its own: the daemons atomos confines (`hardening:confined/<unit>`) and the
/// services the configuration declares (`services:confined/<name>`).
#[must_use]
pub fn claimed(config: &Config) -> Vec<String> {
    let mut out = confined(config);
    out.extend(
        config
            .services
            .iter()
            .map(crate::schema::services::Service::unit),
    );
    out
}

/// How `unit` is held on a machine of `config`: by its own claim, by a
/// grant that lifts its baseline whole, as its package ships it -- each in
/// that order, as the running machine asks
/// (`hardening:exposure/every_unit_held`) -- or by the ceiling it says.
#[must_use]
pub fn holding(config: &Config, unit: &str) -> UnitHolding {
    if claimed(config).iter().any(|held| held == unit) {
        return UnitHolding::Claimed;
    }
    if let Some(case) = Excepted::on(config)
        .into_iter()
        .find(|case| case.unit() == unit)
    {
        return UnitHolding::Excepted(case);
    }
    AS_SHIPPED
        .iter()
        .find(|(pattern, _)| pattern_matches(pattern, unit))
        .map_or(UnitHolding::Written, |(_, why)| UnitHolding::AsShipped(why))
}

/// Whether `unit` is matched by `pattern`, a `case` pattern -- the
/// patterns of [`AS_SHIPPED`] and [`UNPROFILED`], which the running machine
/// reads as `sh` does: `fnmatch(3)` with no flags, the one matcher's
/// (`atomos_fnmatch`).
#[must_use]
pub fn pattern_matches(pattern: &str, unit: &str) -> bool {
    atomos_fnmatch::matches(pattern, unit, atomos_fnmatch::Flags::NONE)
}

/// Every service unit of the machine held under the exposure ceiling it
/// says, or run as its package ships it for a reason written down: asked
/// of systemd on the running machine, and every unit that is neither, or
/// scores above the ceiling it says, named in the answer with its score.
///
/// Which units: every service `systemctl` lists as running -- a daemon,
/// whoever's unit it is -- and every unit atomos wrote, under
/// `/etc/systemd/system`, where nothing else may write, running or not: a
/// oneshot of atomos's runs under the same baseline. A template is asked by
/// its instances, which run. A oneshot of a package's that has ended is not
/// asked: it ran before anything could reach it, as Debian wrote it. Nor
/// is a unit of the test's own, which a test image adds in the test's slice
/// (`atomos_test_world::TEST_SLICE`) and a shipped image never carries: the
/// daemon that asks the claims and runs their breakers, as root, and the
/// access points it stands for. Nor one held by a claim of its own
/// ([`claimed`]), which asks the same of it beside whether it runs. A unit
/// a grant of CONTRIBUTING §15 lifts the baseline of whole ([`Excepted`])
/// is not scored, which would measure the grant: it is held to running
/// from the file atomos wrote under `/etc/systemd/system`, no link, with no
/// drop-in beside it -- the unit the grant was given for, and nothing laid
/// over it.
///
/// What the score counts: `systemd-analyze security`'s exposure, from 0.0
/// to 10.0, the weighted sum of about eighty settings of the unit that
/// leave the process more than it needs -- its user, its capabilities,
/// its namespaces, the system calls, address families and devices it may
/// use, what of the file system it sees -- as systemd 257 weighs them. It
/// measures the confinement systemd lays around the process, not the
/// program: `sshd`'s own separation of privileges and an `AppArmor` profile
/// count for nothing in it. The ceiling is what the unit says under
/// [`CEILING`], in its own file or the drop-in atomos laid over a
/// package's: the score its walls earned as the build wrote them, derived
/// by the unit builder -- so that a wall gone on the machine, a drop-in laid
/// over it, is a score above it.
///
/// A machine whose units systemd cannot list, or cannot say the slice of,
/// fails it: what could not be asked was not seen to be held.
///
/// Verifies: STD-SEC-32, STD-SEC-34 (CONTRIBUTING §12b, §12e). Class P: every
/// unit of the machine, read from systemd, classified -- held by a claim of
/// its own, under the ceiling it says, or run as shipped for a reason -- and
/// none left over.
fn every_unit_held(config: &Config, out: &mut Vec<Expectation>) {
    let held = claimed(config).join(" ");
    let shipped = AS_SHIPPED
        .iter()
        .map(|(pattern, _)| *pattern)
        .collect::<Vec<_>>()
        .join("|");
    let excepted = Excepted::on(config)
        .into_iter()
        .map(Excepted::unit)
        .collect::<Vec<_>>()
        .join(" ");
    let script = format!(
        "{TENTHS_OF}\n\
         held=' {held} '\n\
         excepted=' {excepted} '\n\
         listed=$(systemctl list-units --type=service --state=running --no-legend --plain) \
         || exit 2\n\
         units=$( {{ printf '%s\\n' \"$listed\" | cut -d' ' -f1; for file in \"$0\"/*.service; do \
         [ -f \"$file\" ] && [ ! -L \"$file\" ] || continue; \
         case \"${{file##*/}}\" in *@.service) continue ;; esac; echo \"${{file##*/}}\"; \
         done; }} | sort -u)\n\
         asked=''\n\
         altered=''\n\
         for unit in $units; do\n\
         \x20 case \"$held\" in *\" $unit \"*) continue ;; esac\n\
         \x20 case \"$excepted\" in *\" $unit \"*)\n\
         \x20   fragment=$(systemctl show --property=FragmentPath --value \"$unit\") || exit 2\n\
         \x20   dropins=$(systemctl show --property=DropInPaths --value \"$unit\") || exit 2\n\
         \x20   [ \"$fragment\" = \"$0/$unit\" ] && [ ! -L \"$fragment\" ] && [ -z \"$dropins\" ] \
         || altered=\"$altered $unit(${{fragment:-no file}}${{dropins:+, drop-ins $dropins}})\"\n\
         \x20   continue ;;\n\
         \x20 esac\n\
         \x20 case \"$unit\" in {shipped}) continue ;; esac\n\
         \x20 slice=$(systemctl show --property=Slice --value \"$unit\") || exit 2\n\
         \x20 [ \"$slice\" = {test_slice} ] && continue\n\
         \x20 asked=\"$asked $unit\"\n\
         done\n\
         scores=''\n\
         [ -z \"$asked\" ] || scores=$(systemd-analyze security --no-pager $asked 2>&1 \
         | sed -n 's/.*Overall exposure level for \\(.*\\): \\([0-9][0-9.]*\\) .*/\\1=\\2/p')\n\
         unheld=''; over=''\n\
         for unit in $asked; do\n\
         \x20 score=unscored\n\
         \x20 for pair in $scores; do\n\
         \x20   [ \"${{pair%=*}}\" = \"$unit\" ] && score=${{pair##*=}}\n\
         \x20 done\n\
         \x20 ceiling=$(systemctl cat -- \"$unit\" 2>/dev/null | sed -n 's/^{CEILING}=//p' \
         | tail -n 1)\n\
         \x20 if [ -z \"$ceiling\" ]; then unheld=\"$unheld $unit=$score\"; continue; fi\n\
         \x20 [ \"$score\" != unscored ] && [ \"$(tenths \"$score\")\" -le \
         \"$(tenths \"$ceiling\")\" ] || over=\"$over $unit=$score/$ceiling\"\n\
         done\n\
         test -z \"$unheld\" || echo \"held by no exposure ceiling and named nowhere:$unheld\"\n\
         test -z \"$over\" || echo \"scored above the ceiling its unit says, score/ceiling:$over\"\n\
         test -z \"$altered\" || echo \"excepted from the baseline by a grant of CONTRIBUTING \
         §15, but not run from the file atomos wrote alone:$altered\"\n\
         test -z \"$unheld\" && test -z \"$over\" && test -z \"$altered\"\n",
        test_slice = atomos_test_world::TEST_SLICE,
    );
    out.push(Expectation {
        // A daemon of nobody's: a transient unit, held by nothing.
        breaker: Breaker::Commands {
            breaks: "systemd-run --quiet --unit=atomos-broken sleep 600".to_owned(),
            mends: "systemctl stop atomos-broken.service".to_owned(),
            outcome: Outcome::Otherwise,
        },
        id: "hardening:exposure/every_unit_held".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                script,
                ATOMOS_UNITS.to_owned(),
            ],
        },
    });
}

/// A function of `sh` that writes a score or a ceiling as
/// `systemd-analyze security` prints it, `1.2`, in the tenths its
/// `--threshold=` takes, `12`: the point gone, and a leading zero with it,
/// which `sh`'s arithmetic would read as octal -- `0.8` is `8`.
pub(super) const TENTHS_OF: &str =
    "tenths() { printf '%s\\n' \"$1\" | sed 's/\\.//; s/^0*\\(.\\)/\\1/'; }";

/// Where atomos writes the units of its own, and nothing else may write:
/// the directory [`every_unit_held`] reads each unit of, as `$0`.
const ATOMOS_UNITS: &str = "/etc/systemd/system";

/// Why a unit of [`UNPROFILED`] runs without a profile, and what ends it.
const NO_PROFILE_YET: &str = "atomos lays an AppArmor profile for each system service with a \
                              manifest and loads one only for the units it enforces, by its one \
                              loader; no new one is built (D-20270101-0213): SELinux confines the \
                              unit by the domain its description gives, once \
                              07-selinuxmanifest1 lays the policy and 09-selinuxenforce \
                              enforces it; and Debian's profiles name programs an atomos server \
                              image does not run";

/// The roadmap row whose profiles end every row of [`UNPROFILED`].
const PROFILES_ROW: &str = "M4.9";

/// The decision that every service runs under a profile.
const PROFILES_DECIDED: &str = "the owner, D-20261229-2247 (SELinux enforcing on every image; \
                                until it enforces, the AppArmor protection in force stays) and \
                                2026-12-20 (classes S and T, Q-576 to Q-579)";

/// A debt row of [`UNPROFILED`]: `unit`, ended by roadmap M4.9's profiles.
const fn unprofiled(unit: &'static str) -> Debt {
    Debt {
        unit,
        reason: NO_PROFILE_YET,
        decision: PROFILES_DECIDED,
        row: PROFILES_ROW,
        until: "2027-03-22",
        granted: None,
    }
}

/// The debt rows of `hardening:apparmor/every_process_profiled`, one for
/// each unit a server image runs whose processes `AppArmor` does not
/// confine yet: every unit seen running on the flagship (2026-12-22), every
/// daemon a claim of its own holds under its ceiling in any configuration,
/// atomos's units of a server image's storage, backup, SSH, time, health,
/// vault, updates and Setup, systemd's that the claims' own questions start
/// over the bus, systemd's password agents, its `.path` units start
/// wherever a passphrase is asked (the wall's and the console's; the serial
/// line's is `atomos-ask-password-serial.service`), and
/// `systemd-userdbd.service`, systemd's user database on every image
/// (decision 0317 point 6), a daemon run from its package's own unit with
/// no profile of its own until `SELinux` confines it (the owner's
/// D-20261231-1857-3, the answer to uap-1, as Q-740). A unit that is none
/// of them fails the claim, named; this crate's tests hold every unit
/// [`holding`] knows to a row here.
///
/// The rows are the owner's (D-20270101-0213), and they only go: this
/// crate's test writes them into `ci/hardening-unprofiled.tsv`, which the
/// lists' rule C-LISTS-2 holds against the change's base and never pairs as
/// renamed -- a row added, or one exchanged for another, stands only by the
/// owner's grant, which its row cites ([`Debt::granted`]). A new unit
/// without a profile of its own enters it only by a settled question that
/// cites D-20261231-1857-3, with its `SELinux` carrier. A row names one
/// unit; one unit for each name the machine's configuration gives the named
/// hole it holds (`<pool>`, `<machine>` or `<person>`, which
/// [`unprofiled_on`] fills; never `*`), so that a new unit of a pool's is a
/// row added; or a template's instances (`@*`). Roadmap M0.779 expanded the
/// prefixes of units there were, under which a new unit entered without a
/// row.
pub const UNPROFILED: &[Debt] = &[
    unprofiled(KEYRING),
    unprofiled("atomos-feeds.service"),
    unprofiled("atomos-feeds-load.service"),
    unprofiled("atomos-feeds-sets.service"),
    unprofiled("atomos-ingress.service"),
    unprofiled("atomos-ingress@*.service"),
    unprofiled("atomos-ingress-card@*.service"),
    unprofiled("atomos-ingress-clients.service"),
    unprofiled(crate::schema::dyndns::UNIT),
    unprofiled(crate::schema::telemetry::UNIT),
    unprofiled("atomos-node-metrics.service"),
    unprofiled("atomos-brake-metrics@*.service"),
    unprofiled("atomos-feeds-metrics@*.service"),
    unprofiled(crate::schema::networks::OBSERVER_UNIT),
    unprofiled("atomos-lease-names.service"),
    unprofiled("atomos-kea@*.service"),
    unprofiled("atomos-reflect@*.service"),
    unprofiled(crate::schema::time::SYNCHRONISER_UNIT),
    unprofiled(crate::schema::time::STEERER_UNIT),
    unprofiled(crate::schema::time::WAITER_UNIT),
    unprofiled("atomos-time-retain-journal.service"),
    unprofiled(REALTIME_UNIT),
    unprofiled(SCAND_UNIT),
    unprofiled(DRAWING_UNIT),
    unprofiled(SESSION_MANAGER_UNIT),
    unprofiled(GREETER_SESSION_UNIT),
    unprofiled(GREETER_UNIT),
    unprofiled(CLIPBOARD_HISTORY_UNIT),
    unprofiled("atomos-session-places-<person>.service"),
    unprofiled(POWER_UNIT),
    unprofiled(crate::schema::time::SERVER_UNIT),
    unprofiled(crate::project::K3S_UNIT),
    unprofiled(crate::project::AUTHORITIES_UNIT),
    unprofiled("smartmontools.service"),
    unprofiled(BACKEND_UNIT),
    unprofiled("nm-priv-helper.service"),
    unprofiled(SUPPLICANT_UNIT),
    unprofiled(RESOLVER_UNIT),
    unprofiled("zfs-zed.service"),
    unprofiled(crate::schema::firewall::TABLE_UNIT),
    unprofiled(crate::schema::SSH_UNIT),
    unprofiled(super::bus::BUS),
    unprofiled("systemd-journald.service"),
    // journald's instance of the diagnostic record's namespace, on a
    // machine whose image raises detail (decision 0352): the program of the
    // row above, granted by Q-746.
    Debt {
        granted: Some("Q-746"),
        ..unprofiled("systemd-journald@atomos-record.service")
    },
    unprofiled("systemd-logind.service"),
    unprofiled("systemd-udevd.service"),
    unprofiled("systemd-hostnamed.service"),
    unprofiled("systemd-localed.service"),
    unprofiled("systemd-timedated.service"),
    // systemd's user database on every image (decision 0317 point 6): a
    // daemon run from its package's own unit, with no profile of its own
    // until SELinux confines it (D-20261231-1857-3), granted by Q-740.
    Debt {
        granted: Some("Q-740"),
        ..unprofiled("systemd-userdbd.service")
    },
    unprofiled("systemd-ask-password-wall.service"),
    unprofiled("systemd-ask-password-console.service"),
    unprofiled("atomos-pool-create-<pool>.service"),
    unprofiled("atomos-pool-import-<pool>.service"),
    unprofiled("atomos-pool-key-<pool>.service"),
    unprofiled("atomos-pool-lost-<pool>.service"),
    unprofiled("atomos-pool-reserve-<pool>.service"),
    unprofiled("atomos-pool-room-<pool>.service"),
    unprofiled("atomos-scrub-<pool>.service"),
    unprofiled("atomos-trim-<pool>.service"),
    unprofiled("atomos-device-errors-<pool>.service"),
    unprofiled("atomos-early-key.service"),
    // journald written to the pool again once the journal's mount is back
    // (ESC-57): built after D-20270101-0213, so with no profile of its own
    // until SELinux confines it (07-selinuxmanifest1, 09-selinuxenforce).
    Debt {
        granted: Some("Q-748"),
        ..unprofiled(crate::schema::journal::BACK)
    },
    // The next to profit from a profile's rule for what no mount of its
    // namespace holds (atomos_program_manifest::Disconnected): its seal's
    // systemd-creds is refused so as it ends, as the barrier before the
    // pools' varlinkctl was; enforced after 02-oneprofileloader (the
    // coordinator's ruling of 2026-12-30 14:55).
    unprofiled("atomos-ssh-host-key-agent.service"),
    unprofiled("atomos-ssh-host-key-directory.service"),
    unprofiled("atomos-ssh-host-key-open.service"),
    unprofiled("atomos-ssh-host-key-seal.service"),
    unprofiled(crate::schema::backup::DELEGATION_UNIT),
    unprofiled(crate::schema::backup::ENDPOINT_UNIT),
    unprofiled("atomos-backup-mark-<pool>.service"),
    unprofiled("atomos-backup-snapshot-<pool>.service"),
    unprofiled("atomos-backup-pull-<machine>.service"),
    unprofiled(crate::schema::backup::THIN_UNIT),
    unprofiled("atomos-restore-fetch-<pool>.service"),
    unprofiled("atomos-restore-check-<pool>.service"),
    unprofiled("atomos-restore-release-<pool>.service"),
    unprofiled("atomos-restore-order-fetch-<pool>.service"),
    unprofiled("atomos-restore-order-check-<pool>.service"),
    unprofiled("atomos-restore-order-restart-<pool>.service"),
    unprofiled("atomos-restore-<pool>.service"),
    unprofiled("atomos-ingress-assessment.service"),
    unprofiled("atomos-node-health.service"),
    unprofiled("atomos-ptp-kvm.service"),
    unprofiled("atomos-early-unlock.service"),
    unprofiled(crate::schema::vault::OPENED_UNIT),
    unprofiled("atomos-ask-password-serial.service"),
    unprofiled(crate::schema::update::FLOOR),
    unprofiled(crate::schema::update::NETWORKS),
    unprofiled(crate::schema::update::HARDWARE),
    unprofiled(crate::schema::update::RAISE),
    unprofiled(crate::schema::update::FALLBACK),
    unprofiled(crate::schema::update::BRAKE_CLOCK),
    unprofiled(crate::schema::update::BRAKE_KEEP),
    unprofiled(crate::schema::update::REBOOT),
    unprofiled(crate::schema::update::ADMISSION),
    unprofiled(crate::schema::update::REJOIN),
    unprofiled(crate::schema::update::RENEWAL),
    unprofiled("atomos-update-push-a@*.service"),
    unprofiled("atomos-update-push-b@*.service"),
    unprofiled("atomos-update-receive@*.service"),
    unprofiled("atomos-update-report@*.service"),
    unprofiled("atomos-setup.service"),
    unprofiled("atomos-setup-restart.service"),
];

/// The debt row of the configuration's own services, each by its name: the
/// profiles M4.9 generates are generated for them as for every unit. One
/// pattern over every service a configuration declares, and no unit, it
/// stands outside [`UNPROFILED`]'s list.
pub const UNPROFILED_SERVICES: Debt = unprofiled("<name>.service");

/// Every unit whose processes run without a profile on a machine of
/// `config` as debt, as `case` patterns, each with its row: [`UNPROFILED`]'s,
/// a row of a named hole (`<pool>`, `<machine>`, `<person>`) once for each
/// name the machine's configuration gives it and never where it gives none,
/// and each of the configuration's services.
#[must_use]
pub fn unprofiled_on(config: &Config) -> Vec<(String, &'static Debt)> {
    let names = hole_names(config);
    UNPROFILED
        .iter()
        .flat_map(|row| {
            filled(row.unit, &names)
                .into_iter()
                .map(move |unit| (unit, row))
        })
        .chain(
            config
                .services
                .iter()
                .map(|service| (service.unit(), &UNPROFILED_SERVICES)),
        )
        .collect()
}

/// The named holes a row of [`UNPROFILED`] may hold, each a part of a
/// unit's name that is a name the machine's configuration gives: a pool's
/// (`pools.name`), a machine's its hub pulls (`backup`'s sources), and a
/// person's whose home's places a unit makes. A row holds one at most,
/// which [`unprofiled_on`] fills with each such name ([`hole_names`], in
/// this order), as it fills [`UNPROFILED_SERVICES`]' `<name>` with each
/// service's: never `*`, and never a name of one machine's written in,
/// which a machine whose pool is named otherwise would not match.
const HOLES: [&str; 3] = ["<pool>", "<machine>", "<person>"];

/// The names a machine of `config` gives each of [`HOLES`], in their
/// order: its pools'; the machines its hub pulls; and the persons whose
/// home's places a unit makes -- each desktop person and each person the
/// sound stack runs for, each once, as the storage module lays their units.
fn hole_names(config: &Config) -> [Vec<String>; 3] {
    let pools: Vec<String> = config
        .pools
        .iter()
        .map(|pool| pool.name.value.clone())
        .collect();
    let machines: Vec<String> = config
        .backup
        .iter()
        .filter_map(|backup| backup.holding.as_ref())
        .flat_map(|holding| holding.sources.iter().map(|source| source.name.clone()))
        .collect();
    let mut persons: Vec<String> = config
        .desktop
        .iter()
        .flat_map(|desktop| desktop.value.users.iter())
        .map(|person| person.value.clone())
        .collect();
    for (person, _) in crate::media::sound_persons(config) {
        if !persons.contains(&person) {
            persons.push(person);
        }
    }
    [pools, machines, persons]
}

/// `unit`, a row of [`UNPROFILED`], as the units it names on a machine
/// whose holes `names` fill ([`hole_names`]): itself where it holds none
/// of [`HOLES`]; one unit for each name of the hole it holds, and none
/// where the machine gives that hole no name.
fn filled(unit: &str, names: &[Vec<String>; 3]) -> Vec<String> {
    HOLES
        .into_iter()
        .zip(names)
        .find(|(hole, _)| unit.contains(*hole))
        .map_or_else(
            || vec![unit.to_owned()],
            |(hole, names)| names.iter().map(|name| unit.replace(hole, name)).collect(),
        )
}

/// That no process of a server image runs outside an enforcing `AppArmor`
/// profile -- but a unit's whose profile is debt ([`UNPROFILED`]): every
/// process of every running service, by its control group, its label as
/// the kernel reports it (`/proc/<pid>/attr/apparmor/current`), which ends
/// ` (enforce)` for a process an enforcing profile confines; a kernel
/// without `AppArmor` reports none, and its processes are as unconfined. A
/// process that ended while it was asked is not asked, nor a unit that
/// stopped; a running unit without a control group, a process whose
/// program cannot be read, and a machine whose units cannot be listed fail
/// it -- what could not be asked was not seen to be confined. Each process
/// let through is said, with its program; any other fails the claim, said
/// with its label. A unit of the test's own, in the test's slice, is passed
/// over, as [`every_unit_held`] passes it over. An instance of a journald
/// namespace, which its socket starts and which ends once idle, is started
/// first wherever its socket listens, so that it is asked while it runs and
/// never passed over for having ended (the coordinator's ruling of
/// 2027-01-01 on diagnosticdetail). Services are asked, not a
/// login's session scope or PID 1's own: a person's processes are the
/// desktop's half. A desktop's or a kiosk's image is not asked: a kiosk
/// runs a person's session too -- a browser under a compositor -- and its
/// half, the trusted session services' profiles and the apps' backstop,
/// waits for the desktop's confinement question (open since 2026-12-20).
///
/// Verifies: STD-SEC-38 (the server half). Class P: what confines each
/// process, read from the kernel.
fn every_process_profiled(config: &Config) -> Expectation {
    // One arm for each debt row's unit.
    let debt = unprofiled_on(config)
        .into_iter()
        .fold(String::new(), |mut arms, (unit, _)| {
            arms.push_str("\x20   ");
            arms.push_str(&unit);
            arms.push_str(") debt=\"$debt $unit:$program\"; continue ;;\n");
            arms
        });
    let script = format!(
        "for socket in $(systemctl list-units --type=socket --state=listening --no-legend \
         --plain 'systemd-journald@*.socket' | cut -d' ' -f1); do\n\
         \x20 systemctl start \"${{socket%.socket}}.service\" || exit 2\n\
         done\n\
         listed=$(systemctl list-units --type=service --state=running --no-legend --plain) \
         || exit 2\n\
         unprofiled=''; debt=''\n\
         for unit in $(printf '%s\\n' \"$listed\" | cut -d' ' -f1); do\n\
         \x20 group=$(systemctl show --property=ControlGroup --value \"$unit\")\n\
         \x20 case \"$group\" in */{test_slice}/*) continue ;; esac\n\
         \x20 if [ -z \"$group\" ] || [ ! -d \"$0$group\" ]; then\n\
         \x20   systemctl is-active --quiet \"$unit\" \
         && unprofiled=\"$unprofiled $unit(no control group)\"\n\
         \x20   continue\n\
         \x20 fi\n\
         \x20 for pid in $(find \"$0$group\" -name cgroup.procs -exec cat {{}} +); do\n\
         \x20   program=$(readlink /proc/$pid/exe 2>/dev/null) \
         || {{ [ -e /proc/$pid ] || continue; program='(unreadable)'; }}\n\
         \x20   label=$(cat /proc/$pid/attr/apparmor/current 2>/dev/null) \
         || label='no AppArmor label'\n\
         \x20   case \"$label\" in *' (enforce)') continue ;; esac\n\
         \x20   case \"$unit\" in\n\
         {debt}\
         \x20   esac\n\
         \x20   unprofiled=\"$unprofiled $unit:$program($label)\"\n\
         \x20 done\n\
         done\n\
         test -z \"$unprofiled\" || echo \"confined by no AppArmor profile and named \
         nowhere:$unprofiled\"\n\
         test -z \"$debt\" || echo \"confined by no AppArmor profile yet, each a debt row of \
         UNPROFILED ({row}):$debt\"\n\
         test -z \"$unprofiled\"\n",
        row = PROFILES_ROW,
        test_slice = atomos_test_world::TEST_SLICE,
    );
    Expectation {
        // A daemon of nobody's: a transient unit, which no profile confines
        // and nothing names.
        breaker: Breaker::Commands {
            breaks: "systemd-run --quiet --unit=atomos-broken-profile sleep 600".to_owned(),
            mends: "systemctl stop atomos-broken-profile.service".to_owned(),
            outcome: Outcome::Otherwise,
        },
        id: "hardening:apparmor/every_process_profiled".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                script,
                CONTROL_GROUPS.to_owned(),
            ],
        },
    }
}

/// Where the kernel's control groups are, which [`every_process_profiled`]
/// reads each unit's processes from, as `$0`.
const CONTROL_GROUPS: &str = super::CONTROL_GROUP_HIERARCHY;

/// That no enforcer refused anything in this boot -- `AppArmor`, a unit's
/// system-call filter, a Landlock domain, the service manager starting a
/// unit's program, a mediator of atomos's -- and that the kernel lost none
/// of its audit records ([`Check::NothingRefused`]; D-20261227-1526-6,
/// roadmap M4.97, M4.283): read by the test daemon from the kernel's own
/// records and the manager's and the mediators' own entries in the journal
/// -- a line a process wrote that only looks like one is named as forged
/// and counts for nothing -- each refusal named by its enforcer, wall,
/// object, program and unit, and the refusals a breaker declared excused
/// while it was broken. A refusal is a wall that blocks what a program
/// needs -- which the owner rules out, "never in the way"
/// (D-20261227-1526-6) -- or an attack it stopped, and either is something
/// a test must not pass over. Asked on every image, desktop or not:
/// whatever wall refused, the test that saw it fails.
///
/// Verifies: STD-SEC-38 (any denial in a VM test fails it). Class S: the
/// absence of a refusal is the property -- a machine whose walls refuse
/// nothing it runs, which no positive reading of the walls can show.
fn nothing_refused() -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::Said,
            "a refusal is said in this boot's journal, which keeps it until the machine starts \
             again",
        ),
        id: NOTHING_REFUSED.to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::NothingRefused,
    }
}

/// The claim that no enforcer refused anything in this boot, which a test
/// harness asks once more at the end of its run.
pub const NOTHING_REFUSED: &str = "hardening:nothing_refused";

/// The unit of root's a breaker adds for the machine that runs in the
/// machine's PID namespace, and takes away again: among the administrator's
/// units, which the claim asks of.
const SHARING: AddedUnit<'static> = AddedUnit::new("atomos-broken-pids.service");

/// Every service unit written for the machine that runs as root runs each
/// process the first of a PID namespace of its own (§12b), or says why it
/// needs the machine's -- a reason of at least one character that is no
/// space -- asked of systemd on the running machine, every one that does
/// neither named; and no unit written for the machine both runs in a PID
/// namespace of its own and says why it needs the machine's, which
/// contradicts itself (the coordinator, 2027-01-01, on block tracereds):
/// each such unit named too. Whether a reason is true is its reviewer's to
/// read.
fn root_in_its_own_pids(out: &mut Vec<Expectation>) {
    let script = format!(
        "shared=''; both=''\n\
         for file in /etc/systemd/system/*.service; do\n\
         \x20 [ -f \"$file\" ] && [ ! -L \"$file\" ] || continue\n\
         \x20 unit=${{file##*/}}\n\
         \x20 case \"$unit\" in *@.service) continue ;; esac\n\
         \x20 own=''; [ \"$(systemctl show -P PrivatePIDs \"$unit\")\" = yes ] && own=yes\n\
         \x20 said=''; grep -q '^{MACHINE_PIDS}=[[:space:]]*[^[:space:]]' \"$file\" && said=yes\n\
         \x20 if [ -n \"$own\" ] && [ -n \"$said\" ]; then both=\"$both $unit\"; continue; fi\n\
         \x20 [ \"$(systemctl show -P DynamicUser \"$unit\")\" = yes ] && continue\n\
         \x20 case \"$(systemctl show -P User \"$unit\")\" in ''|root|0) ;; *) continue ;; esac\n\
         \x20 [ -n \"$own\" ] || [ -n \"$said\" ] && continue\n\
         \x20 shared=\"$shared $unit\"\n\
         done\n\
         test -z \"$shared\" || echo \"root in the machine's PID namespace:$shared\"\n\
         test -z \"$both\" || echo \"in a PID namespace of its own and saying why it needs the \
         machine's, {MACHINE_PIDS}=:$both\"\n\
         test -z \"$shared$both\"\n"
    );
    out.push(Expectation {
        // A unit of root's that says nothing of PID namespaces.
        breaker: Breaker::Commands {
            breaks: format!(
                "{} && systemctl daemon-reload",
                SHARING.laid(&[(Section::Service, "Type=oneshot\nExecStart=/bin/true")])
            ),
            mends: format!("rm -f {} && systemctl daemon-reload", SHARING.file()),
            outcome: Outcome::Otherwise,
        },
        id: "hardening:root_in_its_own_pids".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), script],
        },
    });
}

/// Where a breaker writes a unit in a PID namespace of its own that is
/// stopped by `SIGTERM`, and takes it away again.
const UNREACHED: &str = "/etc/systemd/system/atomos-broken-stop.service";

/// Every service unit systemd knows on the running machine whose commands
/// each run the first process of a PID namespace of its own is stopped by
/// `SIGKILL`, the one signal the kernel gives such a process from outside
/// unasked, or says why its program answers `SIGTERM` (measurement 0358):
/// the build's audit asks it of the units the image holds; this asks
/// systemd, with every drop-in it reads -- `/run`'s, an instance's, a
/// credential's -- every unit, loaded or only installed, that does neither
/// named. A template is no unit of its own: its instances are, as systemd
/// lists them. systemd says a unit's `KillSignal=` as its number.
fn stops_reach_their_services(out: &mut Vec<Expectation>) {
    let script = format!(
        "held=''\n\
         for unit in $(systemctl list-units --type=service --all --plain --no-legend --full | \
         while read -r unit rest; do echo \"$unit\"; done) \
         $(systemctl list-unit-files --type=service --no-legend --full | \
         while read -r unit rest; do echo \"$unit\"; done); do\n\
         \x20 case \"$unit\" in *@.service) continue ;; esac\n\
         \x20 case \" $held \" in *\" $unit \"*) continue ;; esac\n\
         \x20 [ \"$(systemctl show -P PrivatePIDs \"$unit\")\" = yes ] || continue\n\
         \x20 [ \"$(systemctl show -P KillSignal \"$unit\")\" = 9 ] && continue\n\
         \x20 systemctl cat \"$unit\" 2>/dev/null | grep -q '^{STOP_ANSWERED}=.*[^[:space:]]' && continue\n\
         \x20 held=\"$held $unit\"\n\
         done\n\
         test -z \"$held\" || {{ echo \"stopped by a signal its PID namespace drops:$held\"; exit 1; }}\n"
    );
    out.push(Expectation {
        // A unit in a PID namespace of its own, stopped by SIGTERM.
        breaker: Breaker::Commands {
            breaks: format!(
                "printf '[Service]\\nType=oneshot\\nExecStart=/bin/true\\nPrivatePIDs=yes\\n' > \
                 {UNREACHED} && systemctl daemon-reload"
            ),
            mends: format!("rm -f {UNREACHED} && systemctl daemon-reload"),
            outcome: Outcome::Otherwise,
        },
        id: "hardening:stops_reach_their_services".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), script],
        },
    });
}

/// Where a breaker writes a unit of root's for the machine that may open a
/// local socket and sees the machine's `/run`, and takes it away again.
const REACHING: &str = "/etc/systemd/system/atomos-broken-manager.service";

/// No unit of root's written for the machine that may open a local socket
/// reaches systemd's manager (decision 0327): none of its sockets -- the
/// private one, its Varlink services, any a later systemd adds -- by its
/// path or through another process's root, and the system bus, where
/// systemd takes root for an administrator as well, only where its unit
/// says why it acts on the manager over it
/// ([`crate::accounts::MANAGER_BY_BUS`]). Asked from inside each such unit's
/// own confinement by the daemon (`manager-out-of-reach`), every one that
/// reaches it named. A security invariant (class S): an absence, because
/// the absence is the property -- a process of root's that reaches the
/// manager starts what it likes outside every confinement. The unit a
/// grant of CONTRIBUTING §15 lifts whole on `config`'s machine ([`Excepted`])
/// is named to the daemon with its grant, and said not judged: it holds
/// every capability and the machine's `/proc`, and reaches PID 1 whatever
/// is hidden from it (decision 0327's table).
fn manager_out_of_reach(config: &Config) -> Expectation {
    let mut argv = vec![
        super::reading::TESTD.to_owned(),
        "manager-out-of-reach".to_owned(),
    ];
    argv.extend(
        Excepted::on(config)
            .into_iter()
            .map(|excepted| format!("{}={}", excepted.unit(), excepted.grant())),
    );
    Expectation {
        // A unit of root's that may open a local socket and sees the
        // machine's /run, running.
        breaker: Breaker::Commands {
            breaks: format!(
                "printf '[Service]\\nExecStart=/bin/sleep 600\\nRestrictAddressFamilies=AF_UNIX\\n' \
                 > {REACHING} && systemctl daemon-reload && systemctl start atomos-broken-manager"
            ),
            mends: format!(
                "systemctl stop atomos-broken-manager; rm -f {REACHING} && systemctl daemon-reload"
            ),
            outcome: Outcome::Otherwise,
        },
        id: "hardening:manager_out_of_reach".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds { argv },
    }
}

/// Debian's daemons, run under the drop-in that confines them or a unit of
/// atomos's own in its place: systemd's own
/// measure of what each unit may do, held under its ceiling on the running
/// machine -- and running, which a measure of a unit nothing started would not
/// say (Q-091); or, for one its socket starts, its socket listening, which
/// starts it at the first connection.
fn confinement(config: &Config) -> Vec<Expectation> {
    confinement_of(confined(config), &sound(config))
}

/// What is claimed of each of `units`, a unit and its ceiling, as
/// [`confinement`] has it; of those `logged_in` runs, which run while a
/// person is logged in, no running.
fn confinement_of(units: Vec<String>, logged_in: &[String]) -> Vec<Expectation> {
    let mut out = Vec::new();
    for unit in units {
        let unit = unit.as_str();
        out.push(Expectation {
            breaker: dropped_in(unit, Section::Service, UNCONFINED),
            id: format!("hardening:confined/{unit}"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: under_its_ceiling(unit),
        });
        // smartd runs on real hardware alone, which its own claim knows, and
        // bluetoothd only once a controller has appeared, which a machine
        // without one never sees -- the acceptance test gives one a virtual
        // controller and asks it running there; a service that runs once
        // and ends is not running after, and what it did is its own claims'
        // (`dns:threats/`, `ingress:`); the grant of realtime scheduling is
        // started by the bus for its name's first call, whenever that comes,
        // and serves the calls its own tests make, and so is the authority,
        // whose claim asks it over the bus (`authority:answers`); the time
        // service's
        // steerer starts once a boot, by its socket, which a stop would end
        // for the boot -- whether it runs is `time:steerer_alone`'s; the
        // login screen and its compositor are laid, and started only by
        // the boot to the login screen, which is the wiring's (M22.16);
        // the sound stack of a person runs while the person is logged in,
        // which the media stack's QEMU test asks; and the consoles' unit a
        // halting unit's failure starts runs only as such a failure halts
        // the machine, so no running claim of it exists.
        if unit == super::health::UNIT
            || unit == BLUETOOTH
            || unit == REALTIME_UNIT
            || unit == AUTHORITY_UNIT
            || once(unit)
            || unit == crate::schema::time::STEERER_UNIT
            || unit == GREETER_SESSION_UNIT
            || unit == GREETER_UNIT
            || logged_in.iter().any(|sound| sound == unit)
            || unit == CONSOLES_HALTED_UNIT
        {
            continue;
        }
        if let Some(starting) = super::socket_started::started_by(unit) {
            out.extend(super::socket_started::listening(&starting));
            continue;
        }
        out.push(Expectation {
            breaker: if unit == KEYRING {
                Breaker::Unbreakable(
                    Why::StoodOn,
                    "the keyring holding the vault open: stopped to break the claim, it would \
                     want the vault's passphrase again to start, and nothing on the machine has \
                     it",
                )
            } else {
                // Held stopped while it is asked, as every unit a breaker
                // stops: the supplicant, started by the bus whenever its name
                // is called, NetworkManager asks for again as soon as it
                // finds it gone -- a start that can replace the stop still
                // running, which the daemon then asks again (atomos-testd's
                // `held`).
                super::stopped(unit, Outcome::Otherwise)
            },
            id: format!("hardening:running/{unit}"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: Check::unit_active(unit),
        });
    }
    out
}

/// That the resolver, where one is served, runs under atomos's own unit and
/// no other: systemd reads it from [`resolver_unit_file`], as the `unbound`
/// account, reloaded by atomos's own program (`atomos-unbound-reload`,
/// decision 0313) and with nothing run around its
/// start; and nothing of [`RESOLVER_NOT_UNPACKED`] is on the machine (Q-091,
/// measurement 0225). Asked of the running machine, as systemd reads the
/// unit -- so that a package's unit a filter missed, which atomos's own would
/// shadow and every other claim pass over, is found. Broken by a command
/// run before its start, laid over the unit by a drop-in.
///
/// Verifies: STD-SEC-32 (the resolver held by the one unit its ceiling is
/// measured on, `hardening:exposure/every_unit_held` holding the rest).
/// Class P: the unit systemd reads, its account, what runs around its start
/// and its reload, and each path of [`RESOLVER_NOT_UNPACKED`] absent.
fn resolver_s_own_unit(config: &Config) -> Option<Expectation> {
    if !config.resolves_for_a_network() {
        return None;
    }
    let shown = |property: &str| format!("$(systemctl show -P {property} {RESOLVER_UNIT})");
    let gone: Vec<String> = RESOLVER_NOT_UNPACKED
        .iter()
        .map(|path| format!("test ! -e {path}"))
        .collect();
    Some(Expectation {
        breaker: dropped_in(
            RESOLVER_UNIT,
            Section::Service,
            "ExecStartPre=/usr/bin/true\n",
        ),
        id: format!("hardening:own_unit/{RESOLVER_UNIT}"),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "test \"{}\" = {} && test \"{}\" = unbound && test -z \"{}{}\" && \
                     case \"{}\" in *'argv[]={reload} ;'*) ;; *) exit 1 ;; esac && {}",
                    shown("FragmentPath"),
                    resolver_unit_file(),
                    shown("User"),
                    shown("ExecStartPre"),
                    shown("ExecStopPost"),
                    shown("ExecReload"),
                    gone.join(" && "),
                    reload = atomos_programs::UNBOUND_RELOAD.path,
                ),
            ],
        },
    })
}

/// That `unit` is held under the ceiling it says ([`CEILING`]): its own
/// file's, or that of the drop-in atomos laid over a package's, as systemd
/// reads them (`systemctl cat`), and `systemd-analyze security`'s score of
/// it on the running machine no higher. A unit that says none fails it.
#[must_use]
pub fn under_its_ceiling(unit: &str) -> Check {
    Check::CommandSucceeds {
        argv: vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "{TENTHS_OF}\n\
                 ceiling=$(systemctl cat -- \"$0\" | sed -n 's/^{CEILING}=//p' | tail -n 1)\n\
                 [ -n \"$ceiling\" ] || {{ echo \"$0 says no exposure ceiling\"; exit 1; }}\n\
                 exec systemd-analyze security --no-pager --threshold=\"$(tenths \"$ceiling\")\" \"$0\"\n"
            ),
            unit.to_owned(),
        ],
    }
}

/// The keyring's unit, which runs where there is a vault.
const KEYRING: &str = crate::schema::vault::KEYRING_UNIT;

/// Bluetooth's daemon's unit, which runs where a controller is.
const BLUETOOTH: &str = "bluetooth.service";

/// The units held under a ceiling that run once and end: the fetcher of the
/// threat feeds, started by its timer, and its loaders, the resolver's and
/// the firewall's, by the files the fetcher touches.
const ONCE: [&str; 4] = [
    "atomos-feeds.service",
    "atomos-feeds-load.service",
    "atomos-feeds-sets.service",
    DRAWING_UNIT,
];

/// Whether `unit` runs once and ends: one of [`ONCE`], or a unit of the
/// XDP ingress program's that loads or attaches it -- for a network or on a
/// card of a bond -- and is done (decision 0086), which
/// `ingress:privilege_unheld` holds to having no process left; or the
/// journal's retention, which its timer starts every hour; or the unit that
/// lays a cluster's authorities down before k3s starts, which k3s requires:
/// stopped, it would stop k3s with it; or the device vault's two units,
/// which ask the keyring once a boot and whose verdict is the vault's claim
/// (`vault:device_vault_kept`); or the loader of the enforced profiles,
/// which runs once before the units it loads for, whose work is each unit's
/// claim (`hardening:apparmor/enforced/<profile>`); or the updater's wait
/// for the moment the machine starts again, which runs from a version
/// written to that moment alone (M9.63), whose work is the restart's
/// claims'.
fn once(unit: &str) -> bool {
    ONCE.contains(&unit)
        || unit == profiles_loader_unit()
        || unit == crate::schema::update::RESTARTER
        || unit == crate::schema::vault::RECORD_UNIT
        || unit == crate::schema::vault::KEPT_UNIT
        || unit == crate::project::AUTHORITIES_UNIT
        || unit == retention_unit()
        || unit == units::UNIT
        || unit.starts_with("atomos-ingress@")
        || unit.starts_with("atomos-ingress-card@")
}

/// The time service's units on a machine of `config` and their ceilings
/// (decision 0207): its steerer and synchronising process, and the journal's
/// retention by the clock it set (decision 0295), everywhere; its wait where
/// anything can set the clock, no unit elsewhere; its server where the
/// machine serves time.
fn timekeeping(config: &Config) -> Vec<String> {
    use crate::schema::time::{SERVER_UNIT, STEERER_UNIT, SYNCHRONISER_UNIT, WAITER_UNIT};
    let mut units = vec![
        STEERER_UNIT.to_owned(),
        SYNCHRONISER_UNIT.to_owned(),
        retention_unit(),
    ];
    if crate::schema::time::settable(config) {
        units.push(WAITER_UNIT.to_owned());
    }
    if crate::schema::time::serves(config) {
        units.push(SERVER_UNIT.to_owned());
    }
    units
}

/// The units of the XDP program and the ceiling each is held under, where
/// there is an interface to attach it to (decision 0086): the one that
/// loads it, each network's that attaches it, each card's of a bond that
/// judges the bond's networks on it, and the one that tells it the clients
/// that hold a lease, where DHCP is limited.
fn ingress(config: &Config) -> Vec<String> {
    let attachments = crate::ingress::attachments(config);
    let mut held = Vec::new();
    if !attachments.is_empty() {
        held.push(units::UNIT.to_owned());
        held.extend(
            attachments
                .iter()
                .map(|attachment| units::instance(&attachment.interface)),
        );
        held.extend(
            crate::ingress::cards(config)
                .iter()
                .filter_map(|socket| units::card_name(&attachments, socket))
                .map(|name| units::card_instance(&name)),
        );
    }
    if attachments
        .iter()
        .any(|attachment| attachment.protections.contains(&Protection::Dhcp))
    {
        held.push(units::CLIENTS.to_owned());
    }
    held
}

/// The units of atomos-node a machine runs (roadmap M7.5, M7.55): the
/// journal's shipper where the journal is shipped, and beside it the unit
/// that sends the security events where the project names a security
/// receiver -- the same program, under the same hardening.
fn shippers(config: &Config) -> Vec<&'static str> {
    let mut out = Vec::new();
    if config.ships_its_journal() {
        out.push(crate::schema::telemetry::UNIT);
        if config
            .telemetry
            .as_ref()
            .is_some_and(|telemetry| telemetry.value.security.is_some())
        {
            out.push(crate::schema::telemetry::SECURITY_UNIT);
        }
    }
    out
}

/// The daemons of Debian's this image runs under a drop-in of atomos's, and
/// the ceiling each is held under (Q-091): the clock on every machine --
/// the time service's units ([`timekeeping`]) --, the disks' watch and the
/// power service on every machine too, the network backend where there are
/// networks, the resolver where one is served.
fn confined(config: &Config) -> Vec<String> {
    let mut daemons = confined_daemons(config);
    // And the one loader of the enforced profiles, which runs to its end
    // before the services it loads for (roadmap M4.9): where any runs,
    // the founding's unit on a cluster's member among them, which is
    // no daemon of this list.
    if !enforced_on(config).is_empty() {
        daemons.push(profiles_loader_unit());
    }
    daemons
}

/// [`confined`]'s daemons but the loaders of their profiles.
fn confined_daemons(config: &Config) -> Vec<String> {
    let mut daemons = timekeeping(config);
    // atomos's own polkit, on every machine (decision 0297 point 4).
    daemons.push(AUTHORITY_UNIT.to_owned());
    daemons.push(super::health::UNIT.to_owned());
    // The power service, on every machine as the sleep module lays it
    // (Q-631, roadmap M12.104).
    daemons.push(POWER_UNIT.to_owned());
    // The keyring runs where it opens the vault at boot.
    if config.vault_opened_at_boot().is_some() {
        daemons.push(KEYRING.to_owned());
    }
    daemons.extend(device_vault(config));
    // And the fetcher of the threat feeds, where it fetches any; the
    // resolver's loader, where the resolver asks the internet (decision
    // 0089); and the firewall's, where its sets are filled (decision 0092).
    if crate::threats::fetched(config).is_some() {
        daemons.push(ONCE[0].to_owned());
        if crate::threats::of(config).is_some() {
            daemons.push(ONCE[1].to_owned());
        }
    }
    if crate::threats::fills_sets(config) {
        daemons.push(ONCE[2].to_owned());
    }
    daemons.extend(ingress(config));
    // And the reflector's two instances, where anything is reflected (roadmap M5.68).
    if !crate::reflection::pairs(config).is_empty() {
        daemons.push(crate::reflection::MDNS_UNIT.to_owned());
        daemons.push(crate::reflection::SSDP_UNIT.to_owned());
    }
    // And the program that keeps the domain, where one is kept.
    if config.keeps_its_domain() {
        daemons.push(crate::schema::dyndns::UNIT.to_owned());
    }
    daemons.extend(resident(config));
    daemons.extend(shipping(config));
    // And the observer of the networks kept apart it is a client of,
    // where there is one (roadmap M5.74).
    if !config.observed_apart().is_empty() {
        daemons.push(crate::schema::networks::OBSERVER_UNIT.to_owned());
    }
    daemons.extend(overlap_observer(config));
    // And the grant of realtime scheduling and the session manager of the
    // person the session opens for, wherever a desktop opens a person's
    // session, as the desktop module lays them there.
    if let Some(desktop) = &config.desktop {
        daemons.push(REALTIME_UNIT.to_owned());
        daemons.push(DRAWING_UNIT.to_owned());
        daemons.push(SESSION_MANAGER_UNIT.to_owned());
        // And the login screen and its compositor, laid there and started
        // by the boot to the login screen (M22.366).
        daemons.push(GREETER_SESSION_UNIT.to_owned());
        daemons.push(GREETER_UNIT.to_owned());
        // And the consoles' unit a unit whose failure halts the machine
        // starts (decision 0269 point 3 as amended 2026-12-28).
        daemons.extend(consoles_halted(config));
        // And the clipboard history, a unit of the person's session.
        daemons.push(CLIPBOARD_HISTORY_UNIT.to_owned());
        // And each desktop person's unit that makes the places of their
        // home the session sees, as the storage module lays it.
        daemons.extend(
            desktop
                .value
                .users
                .iter()
                .map(|person| crate::schema::desktop::places_unit(&person.value)),
        );
    }
    // And the unit that lays the cluster's authorities down, and the watch
    // of the pods' tasks, on a member of a site's cluster; k3s's own is
    // held by its grant ([`Excepted`]).
    if config.cluster.is_some() {
        daemons.push(crate::project::AUTHORITIES_UNIT.to_owned());
        daemons.extend(pod_tasks_watch(config));
    }
    daemons.extend(links_owner(config));
    daemons.extend(radios(config));
    // The resolver, wherever the machine runs one: for the networks it
    // serves, or to ask what its `dns` block names (Q-053).
    if matches!(
        config.resolution(),
        crate::schema::dns::Resolution::Local(_)
    ) {
        daemons.push(RESOLVER_UNIT.to_owned());
    }
    daemons.extend(resolver_front(config));
    // And the DHCP server of each network it serves with a pool, one Kea
    // each (decision 0086).
    let pooled: Vec<&str> = config
        .networks
        .iter()
        .filter(|network| network.serves(Served::Dhcp))
        .map(|network| network.name.value.as_str())
        .collect();
    for network in &pooled {
        daemons.push(super::kea_unit(network));
    }
    // And what names the leases, where the resolver it tells serves one of
    // those networks (roadmap M3.172).
    if config
        .networks
        .iter()
        .any(|network| network.serves(Served::Dhcp) && network.serves(Served::Dns))
    {
        daemons.push(format!("{NAMING}.service"));
    }
    // And ZFS's event daemon, where there is a pool (decision 0054).
    if config.is_persistent() {
        daemons.push(crate::schema::storage::ZED.to_owned());
    }
    daemons.extend(kernel_parameters(config));
    // And the updater's wait for the moment the machine starts again,
    // wherever versions are signed for it (M9.63), under its profile,
    // enforced.
    daemons.extend(restart_wait(config));
    // And the scan service, where the machine runs it (decision 0224).
    daemons.extend(scan_service(crate::schema::desktop::scans(config)));
    // And the sound stack of each person it runs for (decision 0220), a
    // unit of the system's manager each (D-20261223-0822).
    daemons.extend(sound(config));
    // And the unit that makes the sound stack's places of the home of each
    // person it runs for, where the desktop's persons above have not named
    // it already: the storage module lays one for each.
    for (person, _) in crate::media::sound_persons(config) {
        let places = crate::schema::desktop::places_unit(&person);
        if !daemons.contains(&places) {
            daemons.push(places);
        }
    }
    daemons
}

/// The device vault's gate, where a pool keeps it, which asks the keyring
/// over its socket, confined as it is, the unit that reads its pool's
/// record and tells the keyring (D-20261225-0413-3), and the barrier before
/// its pools (decision 0065 as amended 2026-12-29), each with its ceiling.
fn device_vault(config: &Config) -> Vec<String> {
    if config.device_vault_pool().is_some() {
        vec![
            crate::schema::vault::KEPT_UNIT.to_owned(),
            crate::schema::vault::RECORD_UNIT.to_owned(),
            // And the barrier before its pools, which ends the vault's
            // moment whichever way the vault opens (decision 0065 as
            // amended 2026-12-29).
            crate::schema::vault::BARRIER_UNIT.to_owned(),
        ]
    } else {
        Vec::new()
    }
}

/// The holder of the way to sleep and back, where it is held: a machine of
/// hardware that may sleep (decision 0400).
fn resident(config: &Config) -> Option<String> {
    config
        .holds_the_way_to_sleep()
        .then(|| super::SLEEP_RESIDENT_UNIT.to_owned())
}

/// The unit that puts a desktop's consoles back on its screen as a failure
/// halts the machine, where a desktop is laid (decision 0269 point 3 as
/// amended 2026-12-28), with its ceiling.
fn consoles_halted(config: &Config) -> Option<String> {
    config
        .desktop
        .is_some()
        .then(|| CONSOLES_HALTED_UNIT.to_owned())
}

/// The observer of its leased ways out, where one may be numbered into
/// what a tunnel carries (attack-r7-1), with its ceiling.
fn overlap_observer(config: &Config) -> Option<String> {
    config
        .observed_for_overlap()
        .map(|_| crate::schema::networks::OVERLAP_UNIT.to_owned())
}

/// The watch of the pods' tasks, on a member of a site's cluster
/// (decision 0152 as amended 2026-12-28).
fn pod_tasks_watch(config: &Config) -> Option<String> {
    config
        .cluster
        .is_some()
        .then(|| crate::project::POD_TASKS_UNIT.to_owned())
}

/// What owns the machine's links, where it has networks (decision 0338):
/// NetworkManager, or the atomos Network Manager on an image of the test
/// world's preview, with its ceiling.
fn links_owner(config: &Config) -> Option<String> {
    (!config.networks.is_empty()).then(|| Subsystem::of(config).unit().to_owned())
}

/// The updater's wait for the moment the machine starts again, where an
/// administrator signs versions for it (M9.63): the updates module lays
/// it on every such machine, started by a write's success alone, with
/// its ceiling.
fn restart_wait(config: &Config) -> Option<String> {
    config
        .published
        .is_some()
        .then(|| crate::schema::update::RESTARTER.to_owned())
}

/// The resolver's service of DNS over TLS, where the machine serves the DNS
/// of networks it runs under certified names (Q-634,
/// [`crate::schema::dns::served_names`]), with its ceiling.
fn resolver_front(config: &Config) -> Option<String> {
    crate::schema::dns::served_names(config).map(|_| crate::schema::dns::SERVED_UNIT.to_owned())
}

/// The units of the sound stack of each person it runs for
/// ([`crate::media::sound_persons`]), each held under the exposure its
/// unit says ([`CEILING`]).
fn sound(config: &Config) -> Vec<String> {
    crate::media::sound_persons(config)
        .into_iter()
        .flat_map(|(_, uid)| crate::media::sound_units(uid))
        .collect()
}

/// The scan service's unit and its ceiling, where the machine `runs` it
/// ([`crate::schema::desktop::scans`]).
fn scan_service(runs: bool) -> Option<String> {
    runs.then(|| SCAND_UNIT.to_owned())
}

/// The daemons of the radios `config` declares, each with its ceiling: the
/// supplicant, which a Wi-Fi radio brings and Debian starts on every boot, a
/// WLAN to join or not, and Bluetooth's daemon, which starts when a
/// controller appears.
fn radios(config: &Config) -> Vec<String> {
    use crate::schema::hardware::Hardware;

    let declared = |radio: Hardware| config.hardware.iter().any(|driver| driver.value == radio);
    let mut daemons = Vec::new();
    if declared(Hardware::Wifi) {
        daemons.push(SUPPLICANT_UNIT.to_owned());
    }
    if declared(Hardware::Bluetooth) {
        daemons.push(BLUETOOTH.to_owned());
    }
    daemons
}

/// The status agent every machine runs (decision 0302), the shipper of the
/// journal, where it is shipped, of the security events ([`shippers`]), and
/// of the metrics of atomos's own programs, where one reports them, each
/// with its ceiling.
fn shipping(config: &Config) -> Vec<String> {
    // The status agent, on every machine (decision 0302).
    let mut daemons = vec![crate::schema::telemetry::STATUS_UNIT.to_owned()];
    daemons.extend(shippers(config).into_iter().map(str::to_owned));
    if config.ships_its_journal() && !crate::schema::telemetry::providers(config).is_empty() {
        daemons.push(crate::schema::telemetry::METRICS_UNIT.to_owned());
    }
    daemons
}

/// The units that give the kernel at every start a parameter only the
/// running machine knows: the ARC's most and the host ID where there is a
/// pool (decision 0054), the connection table where the machine carries
/// other machines' connections (measurement 0097).
fn kernel_parameters(config: &Config) -> Vec<String> {
    let mut units = Vec::new();
    if config.is_persistent() {
        units.push(crate::schema::storage::ARC_UNIT.to_owned());
        units.push(crate::schema::storage::HOSTID_UNIT.to_owned());
    }
    if crate::filtering::connection_share(config).is_some() {
        units.push(crate::schema::firewall::TABLE_UNIT.to_owned());
    }
    units
}

/// The claims of one kernel setting: what the running kernel says of it,
/// each broken by another value and mended by its own.
fn setting_claimed(setting: KernelSetting, origin: &Origin) -> Vec<Expectation> {
    let held = |facet: &str, key: &str, value: &str| Expectation {
        breaker: set(key),
        id: format!("hardening:{facet}"),
        level: Level::Three,
        origin: origin.clone(),
        check: kernel_setting(key, value),
    };
    match setting {
        KernelSetting::Held { facet, key, value } => vec![held(facet, key, value)],
        KernelSetting::OffEverywhere { facet, switch } => vec![
            held(facet, &format!("net.ipv4.conf.all.{switch}"), "0"),
            // And on every interface, not only `all`: the interfaces that
            // exist at boot were made before any setting was read. `lo` is
            // always one of them, so the name matches a setting on every
            // machine; broken as its kind is, on the last interface it
            // matches.
            Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("hardening:{facet}/everywhere"),
                level: Level::Three,
                origin: origin.clone(),
                check: kernel_setting(&format!("net.ipv4.conf.*.{switch}"), "0"),
            },
        ],
    }
}

/// The standing promises, plus those that follow from what the
/// configuration contains: forwarding, the ptrace scope and a member's
/// kubelet keys.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let standing = Origin::defaulted("hardening");
    let mut out: Vec<Expectation> = ALWAYS
        .iter()
        .flat_map(|&setting| setting_claimed(setting, &standing))
        .collect();

    // Not settings either: the periodic jobs a machine built rather than
    // administered cannot use. Asked of the machine, because a link removed
    // from a `.wants` directory is exactly what `systemctl is-enabled` reads
    // -- and gone with their packages, the package tooling, from an image
    // that carries none (Q-402), which systemd says as a unit not found.
    out.extend(
        [
            "apt-daily.timer",
            "apt-daily-upgrade.timer",
            "dpkg-db-backup.timer",
        ]
        .map(not_periodic),
    );

    // Not a setting: a promise. A private key in the image is the same key on
    // every machine built from one configuration, whether a module left it
    // there, a package shipped it as an example, or somebody copied it in with
    // `files`. The machine looks, which is the only way any of those is found
    // -- passing over what is no part of the image: a cluster member's k3s
    // data on its pool, where the cluster's authorities from the vault and
    // the keys k3s makes of them at its start are kept, root's alone
    // (decision 0148).
    out.push(Expectation {
        breaker: Breaker::OfItsKind,
        id: "hardening:no_private_keys".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::NoPrivateKeyMaterial {
            root: "/".to_owned(),
            own: config
                .cluster
                .as_ref()
                .map(|_| crate::project::CLUSTER_DATA.to_owned())
                .into_iter()
                .collect(),
        },
    });

    out.push(no_snakeoil());

    // What the machine takes from outside its image, and the advisories of
    // systemd 257's mitigated until 261 (decision 0337).
    out.extend(from_outside());

    // The early units of systemd's package stopped with the machine
    // (roadmap M0.605).
    out.extend(STOPPED_WITH_THE_MACHINE.iter().map(|(unit, _)| {
        stopped_with_the_machine(
            format!("hardening:stopped_with_the_machine/{unit}"),
            unit,
            Origin::defaulted("hardening"),
        )
    }));

    // No text login on any console (D-20261226-1715).
    out.extend(consoles());

    // The kernel's: which modules load, what its command line made of it,
    // and the layers a helper confines itself with -- under a unit's walls
    // that let it, as well -- io_uring, refused to every process by its
    // switch, and write-xor-execute held by a unit's walls, as the kernel
    // answers each way past it.
    out.extend(
        [
            modules(),
            command_line(config),
            helper_layers(),
            confined_helpers(),
            io_uring_refused(),
            write_xor_execute_held(),
        ]
        .concat(),
    );
    // And the firmware's overwrite of memory after every reset, which
    // atomos-init asks for at every start.
    out.push(memory_overwrite::memory_overwrite_requested());

    out.extend(write_xor_execute_held_by_the_host_spawn(config));
    out.push(write_xor_execute_in_every_unit(
        &confined(config),
        POWER_UNIT,
    ));
    out.extend(udisks_udf_read_only(config));
    out.extend(confinement(config));
    out.extend(resolver_s_own_unit(config));
    out.extend(unbound_control_not_shipped(config));
    every_unit_held(config, &mut out);
    out.push(nothing_refused());
    out.extend(enforced_profiles(config));
    if config.desktop.is_none() && config.kiosk.is_none() {
        out.push(every_process_profiled(config));
    }
    root_in_its_own_pids(&mut out);
    stops_reach_their_services(&mut out);
    out.push(manager_out_of_reach(config));

    forwarding(config, &mut out);
    out.extend(setting_claimed(
        PtraceScope::of(config).setting(),
        &of_the_scope(config),
    ));
    kubelet(config, &mut out);

    out
}

/// Where what the ptrace scope decides -- the scope itself and the word of
/// the kernel's command line that goes with it -- comes from: the `desktop`
/// block that asked for scope 1, or the default nobody wrote (Q-577).
fn of_the_scope(config: &Config) -> Origin {
    config.desktop.as_ref().map_or_else(
        || Origin::defaulted("hardening"),
        |desktop| Origin::placed("desktop", desktop),
    )
}

/// That the periodic job `unit`, a timer of apt's or dpkg's, does not run
/// (Q-402): systemd knows no such unit, or it is disabled. Broken by the
/// timer enabled: the package's, or one put where there is none, and taken
/// away again.
fn not_periodic(unit: &str) -> Expectation {
    let named = quoted(unit);
    // Enabled from the administrator's directory, where `systemctl enable`
    // links what it enables from.
    let added = AddedUnit::new(unit);
    let timer = added.laid(&[
        (Section::Timer, "OnCalendar=daily"),
        (Section::Install, "WantedBy=timers.target"),
    ]);
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "{{ test \"$(systemctl show -P LoadState {named})\" != not-found || \
                 {timer}; }} && systemctl daemon-reload && systemctl enable --quiet {named}"
            ),
            mends: format!(
                "systemctl disable --quiet {named} && rm -f {} && systemctl daemon-reload",
                added.file()
            ),
            outcome: Outcome::Otherwise,
        },
        id: format!("hardening:not_periodic/{unit}"),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "test \"$(systemctl show -P LoadState {named})\" = not-found || test \
                     \"$(systemctl is-enabled {named})\" = disabled"
                ),
            ],
        },
    }
}

/// Where the running kernel says which modules it refuses by name: the
/// value of `module_blacklist=` it was booted with, root's alone to read.
const MODULE_BLACKLIST: &str = "/sys/module/kernel/parameters/module_blacklist";

/// Whether the machine forwards: the one setting the configuration decides,
/// and it decides it without a field -- a machine that runs a network of
/// its own is a router, and one that does not is not; a member of a
/// cluster forwards too, between its pods, their tunnel and the cluster's
/// network (decision 0148), said of its site's block.
fn forwarding(config: &Config, out: &mut Vec<Expectation>) {
    let router = config.first_provided_network();
    out.extend(setting_claimed(
        super::kernel_settings::forwarding(config.forwards()),
        &match (&config.cluster, router) {
            (Some(cluster), None) => Origin::in_the_project("sites.cluster", Some(cluster.entered)),
            _ => Origin::written(
                "networks.role",
                router.map(|network| crate::schema::at(&network.role)),
            ),
        },
    ));
}

/// What the kubelet holds the kernel to, on a member of a cluster (decision
/// 0148), and no huge page there (roadmap M5.180): each setting a claim of
/// its own, the value the whole of what `sysctl` answers -- a count of huge
/// pages of 10 holds a 0 too.
fn kubelet(config: &Config, out: &mut Vec<Expectation>) {
    for (key, value) in config.cluster_sysctls() {
        out.push(Expectation {
            // A panic for a container out of memory, the one other value,
            // would stop the machine with the first that ran out while it
            // was broken.
            breaker: if *key == "vm.panic_on_oom" {
                Breaker::Unbreakable(
                    Why::StoodOn,
                    "its other values make the kernel panic where a container runs out of \
                     memory, which stops the machine and every service on it",
                )
            } else {
                set(key)
            },
            id: format!("hardening:{key}"),
            level: Level::Three,
            origin: Origin::in_the_project(
                "sites.cluster",
                config.cluster.as_ref().map(|cluster| cluster.entered),
            ),
            check: kernel_setting(key, value),
        });
    }
}

/// The running kernel's module tree, as a shell names it.
const MODULE_TREE: &str = "/usr/lib/modules/$(uname -r)";

/// Whether every module of the running kernel's tree finds every module it
/// needs: the names `modinfo` reads from each one's `depends`, each a module
/// file of the tree or one `modules.builtin` lists, a `-` and a `_` one
/// character. What is missing is said.
const NEEDS_MET: &str = "cd /usr/lib/modules/$(uname -r) && \
    have=$({ find . -name '*.ko*' | sed 's,.*/,,; s/[.]ko.*//'; \
    sed 's,.*/,,; s/[.]ko$//' modules.builtin; } | tr - _ | sort -u) && \
    need=$(find . -name '*.ko*' -exec /usr/sbin/modinfo -F depends {} + \
    | tr , '\\n' | grep . | tr - _ | sort -u) && \
    missing=$(printf '%s\\n' \"$need\" | grep -vxF \"$have\") ; \
    [ -n \"$have\" ] && [ -z \"$missing\" ] || { echo \"needed and missing: $missing\"; exit 1; }";

/// Where a breaker blocks the one module that must stay loadable.
const SQUASHFS_BLOCKED: &str = "/etc/modprobe.d/zz-atomos-broken.conf";

/// Where a breaker blocks UDF again, for a moment.
const UDF_BLOCKED: &str = "/etc/modprobe.d/zz-atomos-broken-udf.conf";

/// The drop-in that takes a confined daemon's confinement away, for a moment
/// (Q-230): everything the baseline and Debian's own unit set, set back to
/// systemd's defaults, in its `[Service]` section.
pub(super) const UNCONFINED: &str = "ProtectSystem=no\nProtectHome=no\nPrivateDevices=no\n\
    PrivateTmp=no\nPrivateUsers=no\nNoNewPrivileges=no\nCapabilityBoundingSet=~\n\
    SystemCallFilter=\nRestrictAddressFamilies=\nRestrictNamespaces=no\n\
    ProtectKernelTunables=no\nProtectKernelModules=no\nProtectKernelLogs=no\n\
    ProtectControlGroups=no\nProtectClock=no\nProtectHostname=no\nLockPersonality=no\n\
    MemoryDenyWriteExecute=no\nRestrictRealtime=no\nRestrictSUIDSGID=no\nIPAddressDeny=\n";

/// The kernel settings that latch: set as they are, they cannot be cleared
/// again but by a reboot.
const LATCHES: &[&str] = &[
    "kernel.kexec_load_disabled",
    "kernel.unprivileged_bpf_disabled",
];

/// The breaker of a kernel setting's claim: its kind's, another value and
/// back (Q-230) -- or none for a setting that latches.
fn set(key: &str) -> Breaker {
    if LATCHES.contains(&key) {
        return Breaker::Unbreakable(
            Why::OneWay,
            "a latch the kernel keeps once set: cleared to break the claim, it would not set \
             again without a reboot",
        );
    }
    Breaker::OfItsKind
}

/// Which kernel modules may load, asked of the kernel.
///
/// Module loading is open, deliberately (§12, Q-064), and what replaces the
/// lock is what the running kernel can be asked about: it refuses anything
/// unsigned, and of what is signed, every module the blocklist names -- the
/// whole list, as the kernel took it from its command line.
///
/// And the one that must stay loadable, because the owner said so and because
/// the image is one: `squashfs`.
///
/// Verifies: STD-SEC-37 (`lockdown=integrity` and `module.sig_enforce=1` read
/// back from the running kernel), class P.
fn modules() -> Vec<Expectation> {
    let mut out = vec![
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::OneWay,
                "the kernel enforces signatures from the boot on, and nothing turns that off \
                 while it runs",
            ),
            id: "hardening:modules/signed_only".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::FileContains {
                path: "/sys/module/module/parameters/sig_enforce".to_owned(),
                needle: "Y".to_owned(),
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::OneWay,
                "lockdown only rises: raised to break the claim, it could not be lowered again \
                 without a reboot",
            ),
            id: "hardening:modules/lockdown".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::FileContains {
                path: "/sys/kernel/security/lockdown".to_owned(),
                // The kernel lists every mode and brackets the active one.
                needle: "[integrity]".to_owned(),
            },
        },
    ];

    // Every module the blocklist names, refused by the kernel by its name
    // (the blocklist's page): what the kernel says it was booted with, the
    // whole list, which `load_module()` compares every name with.
    out.push(Expectation {
        breaker: Breaker::Unbreakable(
            Why::SetAtStart,
            "a word of the kernel's command line, read once as it boots into a parameter \
             nobody may write: only another boot changes it, which the testkit's guest boots \
             without the word to show",
        ),
        id: "hardening:modules/blocked".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: reports(MODULE_BLACKLIST, super::blocklist::LISTED),
    });

    // The kernel's own list leaves squashfs out (the claim above holds the
    // list whole); this one asks that no modprobe configuration a package
    // brings refuses it either. Not `modprobe --dry-run`: for a module
    // already loaded it prints nothing at all, and the root filesystem is a
    // squashfs, so it always is. What modprobe is configured to do is asked
    // instead, which a loaded module does not hide.
    out.push(Expectation {
        breaker: Breaker::Commands {
            breaks: format!("echo 'blacklist squashfs' > {SQUASHFS_BLOCKED}"),
            mends: format!("rm {SQUASHFS_BLOCKED}"),
            outcome: Outcome::Otherwise,
        },
        id: "hardening:blocked/not_squashfs".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "configured=$(/usr/sbin/modprobe --showconfig) && ! printf '%s\\n' \"$configured\" \
                 | grep -qE '^(install|blacklist) squashfs( |$)'"
                    .to_owned(),
            ],
        },
    });
    out.extend(module_tree());
    out.push(udf_read_only());
    out.push(graphics_device());
    out.push(undriven_graphics());
    out
}

/// The graphics cards' primary nodes granted to no person (decision 0293,
/// rule 1): udev's rule laid as it is written, the claim the machine is
/// held to; that a person's process is then refused the card is the
/// desktop machine's QEMU test's to show, where a person is in front.
fn graphics_device() -> Expectation {
    Expectation {
        breaker: Breaker::OfItsKind,
        id: "hardening:graphics_device/cards_for_no_person".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::FileEquals {
            path: GRAPHICS_DEVICE_RULES.to_owned(),
            content: graphics_device_rules().trim().to_owned(),
        },
    }
}

/// An NVIDIA card left to the kernel's runtime power management as it is
/// added (decision 0407): udev's rule laid as it is written, the claim
/// every machine is held to. That the card's slot then sleeps is a claim
/// on a machine with one (the hardware harness's `undriven_graphics`): no
/// machine the tests boot has an NVIDIA card, and QEMU makes no PCI
/// function of NVIDIA's.
fn undriven_graphics() -> Expectation {
    Expectation {
        breaker: Breaker::OfItsKind,
        id: "hardening:graphics_device/nvidia_left_to_sleep".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::FileEquals {
            path: UNDRIVEN_GRAPHICS_RULES.to_owned(),
            content: undriven_graphics_rules().trim().to_owned(),
        },
    }
}

/// UDF, which no machine blocks, mounted read-only alone (Q-636): by the
/// kernel, which refuses a read-only medium read and written. udisks, where
/// a machine has it, is told so too ([`udisks_udf_read_only`]).
fn udf_read_only() -> Expectation {
    Expectation {
        // UDF refused for a moment, and the driver the claim's own mount
        // loaded taken out: by a `blacklist` line of the breaker's own,
        // since the kernel's list is read only as it boots. The mount
        // asks the kernel for `fs-udf`, an alias, which kmod resolves to
        // no module while the line stands -- no program runs for it.
        breaker: Breaker::Commands {
            breaks: format!(
                "printf 'blacklist udf\\n' > {UDF_BLOCKED} && \
                 {{ /usr/sbin/rmmod udf 2>/dev/null || true; }}"
            ),
            mends: format!("rm {UDF_BLOCKED}"),
            outcome: Outcome::Otherwise,
        },
        id: "hardening:filesystems/udf_read_only".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::UdfMountedReadOnly {
            directory: "/run".to_owned(),
        },
    }
}

/// udisks told to mount UDF read-only alone, where the configuration
/// installs it ([`udisks_declared`]): the whole file, so that a line allowing `rw`
/// again anywhere in it fails the claim.
fn udisks_udf_read_only(config: &Config) -> Option<Expectation> {
    udisks_declared(config).map(|package| Expectation {
        breaker: Breaker::OfItsKind,
        id: "hardening:filesystems/udisks_udf_read_only".to_owned(),
        level: Level::Two,
        origin: Origin::placed("packages", package),
        check: Check::FileEquals {
            path: UDISKS_MOUNT_OPTIONS.to_owned(),
            content: udisks_mount_options().trim().to_owned(),
        },
    })
}

/// What the running kernel's module tree holds, asked of the machine: no
/// blocked module, and every need of every module that stayed met.
fn module_tree() -> Vec<Expectation> {
    let mut out = Vec::new();
    // And not shipped at all (the owner, 2026-12-20): one module per
    // category, absent from the running kernel's tree and unknown to
    // `modprobe` read with no configuration -- "not found", never
    // "refused". Not `--ignore-install` beside the configuration: kmod
    // takes a name an `install` line names for a module that exists, says
    // nothing and succeeds, which a stage-3 boot showed. Each name is spelt
    // as Debian's file is (`firewire-core.ko.xz`), since `find` compares
    // the letters; the build's own proof takes either spelling.
    for (category, module) in [
        ("protocols", "dccp"),
        ("firewire", "firewire-core"),
        ("filesystems", "hfsplus"),
        ("test_drivers", "vivid"),
        ("iscsi", "iscsi_tcp"),
        ("nvidia", "nouveau"),
        ("hid_bridges", "hid-cp2112"),
    ] {
        out.push(Expectation {
            // A file of its name put into the tree, and taken away again.
            breaker: Breaker::Commands {
                breaks: format!("touch {MODULE_TREE}/kernel/{module}.ko"),
                mends: format!("rm {MODULE_TREE}/kernel/{module}.ko"),
                outcome: Outcome::Otherwise,
            },
            id: format!("hardening:not_shipped/{category}"),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "! find {MODULE_TREE} -name '{module}.ko*' | grep -q . && \
                         /usr/sbin/modprobe --config=/dev/null --show-depends {module} 2>&1 \
                         | grep -q 'not found'"
                    ),
                ],
            },
        });
    }

    // And what stayed lost nothing: every module the tree holds finds every
    // module it names in its `.modinfo` as one it needs, in the tree or
    // built into the kernel -- what the build proved of the image, asked of
    // the machine.
    out.push(Expectation {
        // A module two others need, moved aside, and back.
        breaker: Breaker::Commands {
            breaks: format!(
                "mv {MODULE_TREE}/kernel/net/llc/llc.ko.xz /run/atomos-broken-llc.ko.xz"
            ),
            mends: format!(
                "mv /run/atomos-broken-llc.ko.xz {MODULE_TREE}/kernel/net/llc/llc.ko.xz"
            ),
            outcome: Outcome::Otherwise,
        },
        id: "hardening:modules/needs_met".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), NEEDS_MET.to_owned()],
        },
    });

    out
}

/// That the file `path` the kernel reports holds `content`.
fn reports(path: &str, content: &str) -> Check {
    Check::FileEquals {
        path: path.to_owned(),
        content: content.to_owned(),
    }
}

#[cfg(test)]
mod tests;
