// SPDX-License-Identifier: Apache-2.0

//! `time` — the clock, which nobody should have to configure.
//!
//! Every machine keeps time, and a machine that serves a network serves time
//! on it. Neither is a field: the master prompt says time is configured
//! without the user having to do anything for it, and a network told where its
//! clock comes from by DHCP ([`crate::kea`]) has to find something there.
//!
//! ## Why it matters more than it sounds
//!
//! A network of machines that disagree about the time is a network where every
//! certificate is arguable, every log is unorderable and every token expires
//! at a time nobody agrees on. It is the kind of fault that produces a dozen
//! symptoms and no obvious cause.
//!
//! ## What this module decides, and no caller can
//!
//! - **The clock comes from servers that prove who they are** (Q-150): over
//!   NTS (RFC 8915), from two servers each of PTB's and Netnod's, which keep
//!   Germany's and Sweden's legal time, or from those `time.servers` names --
//!   never over plain NTP (Q-243). And
//!   **nothing that has not proven who it is sets the clock**, whoever adds
//!   it: `authselectmode require` makes chrony refuse to select such a source.
//! - **A virtual machine reads its hypervisor's clock, where that is KVM**
//!   (round 16, M5.7): the host keeps the guest's clock in its hands anyway,
//!   so PTP-KVM is chrony's reference clock, preferred and not trusted -- the
//!   NTS servers still vote, and outvote a host clock far from them. Only the
//!   running machine knows its hypervisor: a unit started where it is KVM
//!   links the line in once udev has named the clock, and anywhere else --
//!   the same image on VMware or Hyper-V -- chrony starts without it, as a
//!   reference clock it cannot open is one it refuses to start over.
//!   `authselectmode require` holds for NTP sources alone, so the
//!   hypervisor's clock stays selectable.
//! - **The whole of `chrony.conf` is this module's.** Debian's names its pool
//!   over plain NTP, and the servers each network names by DHCP, over plain NTP
//!   too, from the directory its NetworkManager script fills: a fragment beside
//!   it could only add servers, never take those away, and §12a makes a
//!   configuration file ours to rewrite where that makes the machine smaller
//!   and more closed. The script still runs, and fills a directory nothing
//!   reads. The server a network names is asked over NTS once something does
//!   that at every change of network ([Q-243](../../../docs/QUESTIONS.md)).
//! - **A machine serves time on every network it runs**, as it serves names
//!   there. Where it hands out addresses, the DHCP option says "the clock is
//!   here", so here is where the clock has to be; where it does not, a client
//!   with an address of its own is told the same thing by whoever configured
//!   it. `allow` is per served network and names no interface, so it needs
//!   nothing the hardware has not told us yet
//!   ([Q-034](../../../docs/QUESTIONS.md)).
//! - **Nothing else may ask.** A machine that serves no network answers no
//!   query about the time, because `allow` is what opens it and it is written
//!   once per served network and nowhere else.
//! - **Cut to atomos** (§12e, the module's page): chronyd opens no command
//!   port -- `chronyc` reaches it over its Unix socket, which root and
//!   `_chrony` alone can open -- and where it serves, it answers each address
//!   at chrony's own rate limit.
//! - **Whatever waits for the clock waits until chrony has set it.** Debian's
//!   `chrony-wait.service` runs `chronyc waitsync`, orders itself before
//!   `time-sync.target` and pulls it in; enabled, it is what makes the target
//!   mean "the clock is synchronised" -- what the sealed journal begins on
//!   (decision 0255). Its packaged command asks chrony over the UDP command
//!   port, which this machine closes, as a dynamic account that may not open
//!   chrony's Unix socket: a drop-in has it ask over the socket as `_chrony`,
//!   who may. It waits three minutes at most, as Debian's unit does; a machine
//!   that finds no server in that time goes on on the clock it has. It goes
//!   with chrony, when atomos's own time service provides the target itself.
//! - **What a test adds is read last**, from `/etc/chrony/conf.d`, empty on a
//!   machine that ships: the authority the test's world signs its clock with,
//!   which a test image alone trusts.

use std::fmt::Write as _;

use atomos_config::choices::TIME_SERVERS;
use atomos_config::schema::Config;
use atomos_config::schema::networks::{Role, subnet};
use atomos_config::schema::time::{HYPERVISOR_CLOCK, HYPERVISOR_CLOCK_UNIT};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd;
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "time";

/// What keeps the clock, and serves it.
const PACKAGE: &str = "chrony";

/// The authorities a server's certificate is checked against, which NTS's
/// handshake needs and chrony does not depend on.
const AUTHORITIES: &str = "ca-certificates";

/// The unit that comes with the package.
const UNIT: &str = "chrony.service";

/// The other name chrony's unit asks `systemctl enable` for (`Alias=`), which
/// the package's script made and the package facility takes back (Q-398):
/// [`WAITING`] requires chrony by it.
const ALIAS: &str = "chronyd.service";

/// The unit that comes with the package, enabled here, that waits for chrony
/// to set the clock before `time-sync.target`.
const WAITING: &str = "chrony-wait.service";

/// What it asks chrony, over chrony's Unix socket rather than the UDP port the
/// package's unit names: whether the clock is set and its remaining correction
/// under a tenth of a second, once a second, for as long as the unit's own
/// three minutes let it.
const WAIT: &[&str] = &["/usr/bin/chronyc", "-n", "waitsync", "0", "0.1", "0.0", "1"];

/// What the waiting unit can live with: a socket of the machine's own to ask
/// chrony over, and the directory chronyc binds its end of it in.
const WAITING_HARDENED: systemd::Daemon<'static> = systemd::Daemon {
    unit: WAITING,
    because: &[
        "chrony-wait asks chrony whether the clock is set, over chrony's Unix socket as",
        "_chrony: it binds its own end in /run/chrony, and opens nothing else.",
    ],
    families: &["AF_UNIX"],
    capabilities: &[],
    writes: &["/run/chrony"],
    runtime: None,
    state: None,
    configuration_mode: None,
    devices: &[],
    system_calls: &[],
    lifted: &[],
};

/// What chrony can live with (Q-091). Debian's unit confines it already --
/// `systemd-analyze security` scores it 3.5 -- and the drop-in takes it the
/// rest of the way to the baseline: what it keeps is setting the clock and
/// answering for it.
pub(crate) const HARDENED: systemd::Daemon<'static> = systemd::Daemon {
    unit: UNIT,
    because: &[
        "chrony keeps the clock, and answers for it on the networks this machine serves.",
        "It starts as root, binds port 123, then becomes _chrony and keeps CAP_SYS_TIME,",
        "which setting the clock is; the real-time clock is the one device it opens. As",
        "root it writes its pid file into /run/chrony, which belongs to _chrony: a boot",
        "test found that takes CAP_DAC_OVERRIDE. Debian's unit lets it open netlink",
        "sockets for sendmail, which this unit does not let it start.",
    ],
    families: &["AF_UNIX", "AF_INET", "AF_INET6"],
    capabilities: &[
        systemd::Capability::SetClock,
        systemd::Capability::BindPrivilegedPort,
        systemd::Capability::SwitchUser,
        systemd::Capability::ChangeOwner,
        systemd::Capability::OverridePermissions,
    ],
    writes: &[],
    runtime: None,
    state: None,
    configuration_mode: None,
    devices: &["char-rtc rw"],
    system_calls: &["@clock"],
    lifted: &[("ProtectClock", "setting the clock is what chrony is for")],
};

/// The same, on a virtual machine whose hypervisor is KVM: chrony reads the
/// hypervisor's clock too, a PTP clock it opens to read and nothing more.
pub(crate) const HARDENED_AS_A_GUEST: systemd::Daemon<'static> = systemd::Daemon {
    because: &[
        "chrony keeps the clock, and answers for it on the networks this machine serves.",
        "It starts as root, binds port 123, then becomes _chrony and keeps CAP_SYS_TIME,",
        "which setting the clock is. It opens two devices: the real-time clock, and on a",
        "virtual machine whose hypervisor is KVM the hypervisor's clock, /dev/ptp_kvm, a",
        "PTP clock it reads alone. As root it writes its pid file into /run/chrony, which",
        "belongs to _chrony: a boot test found that takes CAP_DAC_OVERRIDE. Debian's unit",
        "lets it open netlink sockets for sendmail, which this unit does not let it start.",
    ],
    devices: &["char-rtc rw", "char-ptp r"],
    ..HARDENED
};

/// The step's input that says the machine is a virtual one, and which
/// hypervisor's clock it is made to read: a virtual machine's step is not
/// served a real machine's, as the kernel's is not.
const HYPERVISOR: &str = "hypervisor";

/// What that input says: KVM, whose clock a guest reads as a PTP clock
/// (round 16, M5.7) -- where it runs under KVM, which only the machine
/// running finds out.
const KVM: &str = "kvm";

/// What loads the kernel's driver for the hypervisor's clock: systemd's own
/// unit for one module, which ignores a module that will not load. On KVM the
/// driver makes the PTP clock udev names `/dev/ptp_kvm`; anywhere else it
/// refuses to load (`EOPNOTSUPP`), which in `/etc/modules-load.d` would be
/// `systemd-modules-load.service` failed at every boot -- so the unit is
/// asked only where the hypervisor is KVM.
const PTP_KVM: &str = "modprobe@ptp_kvm.service";

/// The line that reads the hypervisor's clock, as the image carries it:
/// chrony reads it only through the link the unit makes.
const REFERENCE_CLOCK: &str = "/etc/chrony/atomos-ptp-kvm.conf";

/// What that file says: the reference clock, and why it is preferred and not
/// trusted.
const READ_FROM_THE_HYPERVISOR: &str = "\
# The host keeps this machine's clock in its hands anyway -- it pauses it,
# moves it to another host and starts it again -- so its clock is the one
# to follow. Read four times a second, filtered into a sample every four
# seconds, and preferred: the NTS servers in chrony.conf still vote, so a
# host clock far from them is outvoted rather than trusted blindly.
refclock PHC /dev/ptp_kvm poll 2 dpoll -2 prefer
";

/// The unit's runtime directory, under `/run`, which [`HYPERVISOR_CLOCK`]
/// is in.
const LINKED_IN: &str = "atomos-ptp-kvm";

/// What chrony's file includes: [`HYPERVISOR_CLOCK`], with a wildcard in its
/// directory's name. chrony refuses to start over an `include` whose
/// directory is missing, and reads nothing, quietly, where a wildcard matches
/// nothing -- as on a machine whose hypervisor is not KVM, where the unit
/// that makes the directory does not run.
const INCLUDED: &str = "/run/atomos-ptp-kvm*/refclock.conf";

/// How long the unit waits for udev to name the hypervisor's clock, in
/// tenths of a second: ten seconds, where udev takes milliseconds once the
/// driver has loaded.
const PATIENCE: u32 = 100;

/// Where what this project decides goes: the whole of it (the module's
/// documentation says why).
const CONFIGURATION: &str = "/etc/chrony/chrony.conf";

/// The module.
#[derive(Debug)]
pub struct Time;

impl Module for Time {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    /// chrony's units, which this module enables itself.
    fn package_units(&self) -> &'static [&'static str] {
        &[UNIT, WAITING]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // The networks this machine serves, as the subnets they are: what a
        // time server opens is a range of addresses, not an interface.
        let served: Vec<String> = config
            .networks
            .iter()
            .filter(|network| network.role.value == Role::Provider)
            .filter_map(|network| subnet(&network.address.value))
            .collect();

        let time = config.time.as_ref().map(|time| &time.value);
        // The project's servers; none where it names none, and no machine
        // of it reaches the internet (decision 0100).
        let servers: Vec<&str> = time
            .iter()
            .flat_map(|time| &time.servers)
            .map(|server| server.value.as_str())
            .collect();
        let summary = if served.is_empty() {
            "Configure time synchronisation over NTS (chrony)".to_owned()
        } else {
            format!(
                "Configure time synchronisation over NTS (chrony), serving {}",
                served.join(", ")
            )
        };
        // The names it serves NTS under, where there is a CA to vouch for
        // them (Q-263).
        let nts = atomos_config::schema::time::served_names(config).unwrap_or_default();
        // The clock of the machine that runs a network this one is on, asked
        // first, where it serves NTS (Q-243).
        let routers = atomos_config::schema::time::routers(config);
        let step = apt::installing(
            Step::new(ID, summary, crate::limits::INSTALLS),
            [PACKAGE, AUTHORITIES],
        )
        .with("served", served.join(" "))
        .with("servers", servers.join(" "))
        .with("routers", routers.join(" "))
        .with("nts", nts.join(","));
        // A virtual machine reads its hypervisor's clock, where that is KVM.
        Ok(vec![
            if atomos_config::schema::time::reads_the_hypervisor_clock(config) {
                step.with(HYPERVISOR, KVM)
            } else {
                step
            },
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let (Some(served), Some(servers)) = (step.inputs.get("served"), step.inputs.get("servers"))
        else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step without its served networks or its servers -- not even no \
                          served network, which is what the planner produces for a machine \
                          that serves nothing"
                    .to_owned(),
            });
        };

        apt::install(build, &Request::of([PACKAGE, AUTHORITIES])?)?;
        systemd::enable(build.image, UNIT, "multi-user.target")?;
        // The clock every certificate, signature and update is judged by
        // (Q-383).
        systemd::boot_critical(build.image, UNIT)?;
        let guest = step.inputs.get(HYPERVISOR).is_some_and(|word| word == KVM);
        let hardened = if guest {
            &HARDENED_AS_A_GUEST
        } else {
            &HARDENED
        };
        systemd::harden(build.image, hardened)?;
        waiting(build.image)?;

        let routers = step.inputs.get("routers").map_or("", String::as_str);
        let mut contents = if guest {
            hypervisor_clock(build.image)?
        } else {
            String::new()
        };
        contents.push_str(&sources(routers, servers));
        // A machine that serves nothing says so: "this machine answers
        // nothing about the time" is worth reading, and no line at all is a
        // question about whether anything was decided.
        contents.push('\n');
        if served.trim().is_empty() {
            contents.push_str("# This machine keeps its own clock and answers nobody about it.\n");
        } else {
            contents.push_str("# The networks this machine runs are told the clock is here.\n");
        }
        for subnet in served.split(' ').filter(|subnet| !subnet.is_empty()) {
            let _ = writeln!(contents, "allow {subnet}");
        }
        if !served.trim().is_empty() {
            // Per address: on average one answer every eight seconds, bursts
            // of eight, which a client that keeps time needs nowhere near; a
            // broken or hostile one is answered less.
            contents
                .push_str("\n# Each client is answered at chrony's own rate limit.\nratelimit\n");
        }
        // NTS for the clients that speak it, plain NTP beside it for the
        // devices that do not (Q-263): its keys agreed over TLS, with a
        // certificate the keyring issues at every start for this machine's
        // names, from the instance's CA.
        let nts = step.inputs.get("nts").map_or("", String::as_str);
        if !nts.is_empty() {
            let _ = write!(
                contents,
                "\n# Clients that speak NTS agree its keys with this machine over TLS (Q-263), with\n\
                 # a certificate for {} the keyring issued at this start\n\
                 # from the instance's CA; the devices that speak none are answered plain NTP.\n\
                 ntsserverkey {CREDENTIALS}/{NTS_KEY}\n\
                 ntsservercert {CREDENTIALS}/{NTS_CERTIFICATE}\n",
                nts.replace(',', ", ")
            );
            served_over_nts(build.image, nts)?;
        }
        // The UDP command port on the loopback lets every account on the
        // machine drive chronyd; `chronyc` as root goes through the Unix
        // socket, which nothing else can open, and needs no port.
        contents.push_str(
            "\n# chronyc reaches chronyd over its Unix socket, as root; no UDP command port.\n\
             cmdport 0\n",
        );
        contents.push_str(
            "\n# Read last, and empty on a machine that ships: where a test image adds the\n\
             # authority its world's clock is signed by.\n\
             confdir /etc/chrony/conf.d\n",
        );

        systemfile::install(
            build.image,
            &SystemFile {
                path: CONFIGURATION.to_owned(),
                contents,
                because: "the clock, from servers that prove who they are (time, Q-150), and \
                          served where networks.role says this machine runs a network"
                    .to_owned(),
            },
        )
    }
}

/// Where systemd puts the credentials chrony is given as it starts it.
const CREDENTIALS: &str = "/run/credentials/chrony.service";

/// The credential chrony's NTS certificate is, the chain a client is handed.
const NTS_CERTIFICATE: &str = "nts.pem";

/// The credential its key is.
const NTS_KEY: &str = "nts.key";

/// The keyring's table, that chrony may be issued them.
const TABLE: &str = "/etc/atomos/credentials.d/chrony";

/// What `GnuTLS`, which chrony speaks TLS with, reads in place of the machine's
/// own system-wide file, for chrony alone: in chrony's own directory, which
/// its packaged confinement lets it read.
const GNUTLS: &str = "/etc/chrony/atomos-gnutls.conf";

/// What chrony's `GnuTLS` is told (Q-249): `ffdhe2048`, which its default
/// takes, refused -- 112 bits, where every other step the machine chooses
/// holds 128. chrony has no word of its own for the groups it agrees keys in.
const GNUTLS_OVERRIDES: &str = "# Written by atomos: the groups chrony's NTS port agrees keys in, held to 128\n\
     # bits as every TLS server of this machine's is (Q-249).\n\
     [overrides]\n\
     tls-disabled-group = GROUP-FFDHE2048\n";

/// chrony given what it serves NTS with (Q-263): systemd asks the keyring
/// for the certificate it issued at this start for `names`, and its key,
/// into chrony's own credential directory, which belongs to `_chrony` -- whom
/// chronyd reads them as, once it has dropped root. And the keyring's table
/// lets it; and chrony's `GnuTLS` refuses the one group under 128 bits it
/// would take.
fn served_over_nts(image: &mut atomos_modulekit::rootfs::Rootfs, names: &str) -> Result<(), Error> {
    use atomos_config::schema::vault::GIVE;
    let table = format!(
        "# Written by atomos: chrony is issued a certificate for this machine's names, and\n\
         # its key, from the instance's CA at every start, to serve NTS with (Q-263).\n\
         issue\t{UNIT}\t{NTS_CERTIFICATE}\t{NTS_KEY}\t{names}\n"
    );
    let written = image.write(TABLE, table.as_bytes(), 0o600);
    written.map_err(|error| Error::tree(ID, "the table of the clock's certificate", error))?;
    let written = image.write(GNUTLS, GNUTLS_OVERRIDES.as_bytes(), 0o644);
    written.map_err(|error| Error::tree(ID, "what chrony's GnuTLS refuses", error))?;
    systemd::change(
        image,
        &systemd::Changed {
            unit: UNIT,
            name: "20-atomos-nts",
            because: &[
                "The clock served over NTS (Q-263): systemd asks the keyring for the certificate",
                "it issued at this start for this machine's names, from the instance's CA, and",
                "its key, into chrony's own credential directory, when chrony starts. Its",
                "GnuTLS reads what it refuses from a file of chrony's own (Q-249).",
            ],
            description: None,
            requires: &["atomos-keyring.service"],
            after: &["atomos-keyring.service"],
            start: &[],
            then: &[],
            credentials: &[(NTS_CERTIFICATE, GIVE), (NTS_KEY, GIVE)],
            environment: &[("GNUTLS_SYSTEM_PRIORITY_FILE", GNUTLS)],
            groups: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            reloaded: &[],
            account: None,
        },
    )
}

/// chrony's unit that waits for the clock, enabled, asking over the socket
/// this machine's chrony answers on, and confined to it.
fn waiting(image: &mut atomos_modulekit::rootfs::Rootfs) -> Result<(), Error> {
    systemd::alias(image, UNIT, ALIAS)?;
    systemd::enable(image, WAITING, "multi-user.target")?;
    systemd::change(
        image,
        &systemd::Changed {
            unit: WAITING,
            name: "20-atomos-socket",
            because: &[
                "Whatever orders itself after time-sync.target waits for chrony to set the",
                "clock (decision 0255). chronyd opens no command port here (cmdport 0), and",
                "its Unix socket is root's and _chrony's alone: the wait asks over the",
                "socket, as _chrony.",
            ],
            description: None,
            requires: &[],
            after: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            start: WAIT,
            then: &[],
            credentials: &[],
            environment: &[],
            groups: &[],
            reloaded: &[],
            account: Some("_chrony"),
        },
    )?;
    systemd::harden(image, &WAITING_HARDENED)
}

/// The hypervisor's clock, on a virtual machine (round 16, M5.7), and what
/// chrony's file says of it first: the driver loaded where the hypervisor is
/// KVM; the line that reads the clock; and the unit that links that line where chrony's
/// file includes it, before chrony starts -- where the hypervisor is KVM, and
/// once udev has named the clock. Anywhere else nothing is linked, and chrony
/// starts as on a real machine: a reference clock it cannot open is one it
/// refuses to start over.
fn hypervisor_clock(image: &mut atomos_modulekit::rootfs::Rootfs) -> Result<String, Error> {
    use systemd::{Kind, Restart, Service};
    systemd::condition(
        image,
        &systemd::Conditions {
            unit: PTP_KVM,
            because: &[
                "The hypervisor's clock, which chrony reads on a virtual machine (time):",
                "its driver loads where the hypervisor is KVM, and is not asked anywhere else,",
                "where it refuses to load.",
            ],
            asked: &[
                ("ConditionCapability", "CAP_SYS_MODULE"),
                ("ConditionVirtualization", KVM),
            ],
        },
    )?;
    systemfile::install(
        image,
        &SystemFile {
            path: REFERENCE_CLOCK.to_owned(),
            contents: READ_FROM_THE_HYPERVISOR.to_owned(),
            because: "the hypervisor's clock, as chrony reads it where the hypervisor is KVM \
                      (time)"
                .to_owned(),
        },
    )?;
    let mut service = Service::new(
        HYPERVISOR_CLOCK_UNIT.trim_end_matches(".service"),
        "Hand chrony the hypervisor's clock, where the hypervisor is KVM",
    )
    .running(&[
        "/bin/sh",
        "-c",
        &format!(
            "tenth=0; while [ $tenth -lt {PATIENCE} ]; do \
             [ -e /dev/ptp_kvm ] && exec ln -s {REFERENCE_CLOCK} {HYPERVISOR_CLOCK}; \
             sleep 0.1; tenth=$((tenth + 1)); done; \
             echo 'udev named no /dev/ptp_kvm in time: chrony keeps the clock without the \
             hypervisor' >&2; exit 1"
        ),
    ])
    .wanted_by(UNIT);
    // The driver loaded first, where the hypervisor is KVM.
    service.wants = vec![PTP_KVM.to_owned()];
    service.after = vec![PTP_KVM.to_owned()];
    service.kind = Kind::Standing;
    service.restart = Restart::Never;
    service.conditions = vec![(
        "ConditionVirtualization".to_owned(),
        systemd::Checked::Literal(KVM.to_owned()),
    )];
    service.before = vec![UNIT.to_owned()];
    service.directories.runtime = vec![LINKED_IN.to_owned()];
    systemd::install(image, &service)?;
    Ok(format!(
        "# The hypervisor's clock first, where there is one to read: on KVM a unit links\n\
         # its line here before chrony starts, once udev has named it; on any other\n\
         # hypervisor, and on a real machine, this includes nothing.\n\
         include {INCLUDED}\n\n"
    ))
}

/// Where the clock comes from and how, and what chrony keeps of it.
fn sources(routers: &str, servers: &str) -> String {
    let mut out = String::new();
    for router in routers.split(' ').filter(|router| !router.is_empty()) {
        let _ = writeln!(
            out,
            "# The clock of the machine that runs a network this one is on, asked first\n\
             # over NTS (Q-243): its name there, which its resolver answers. One network\n\
             # away, it is asked from every sixteen seconds on: a router booted beside\n\
             # this machine answers unsynchronised at first, and is followed as soon as\n\
             # it is not.\n\
             server {router} iburst nts prefer minpoll 4"
        );
    }
    out.push_str(if servers.is_empty() {
        "# No server of the internet: no machine of the project takes its time from\n\
         # there, so its project writes none (time.servers).\n"
    } else if servers == TIME_SERVERS.join(" ") {
        "# PTB keeps Germany's legal time and Netnod Sweden's: two servers of each, so that\n\
         # one that lies is outvoted, and an operator whose servers both lie finds no\n\
         # majority. Each proves who it is with NTS.\n"
    } else {
        "# The servers time.servers names, each proving who it is with NTS.\n"
    });
    for server in servers.split(' ').filter(|server| !server.is_empty()) {
        let _ = writeln!(out, "server {server} iburst nts");
    }
    out.push_str(
        "\n# Nothing that has not proven who it is sets the clock, whoever adds it.\n\
         authselectmode require\n\
         # The first update checks each server's certificate in full but its dates: a\n\
         # clock far behind at boot finds every certificate not valid yet, and would\n\
         # never be set. Every update after it is checked whole (Q-244).\n\
         nocerttimecheck 1\n",
    );
    out.push_str(
        "\n# Kept from one start to the next: the cookies NTS agreed on, so that a restart\n\
         # asks for none again, and how fast this machine's clock runs.\n\
         ntsdumpdir /var/lib/chrony\n\
         driftfile /var/lib/chrony/chrony.drift\n\
         # A measurement of the drift this uncertain, in parts per million, is not used.\n\
         maxupdateskew 100.0\n\
         # A clock more than a second off is set at once in the first three updates, and\n\
         # slewed after that.\n\
         makestep 1 3\n\
         # The real-time clock follows every eleven minutes, so that the next boot starts\n\
         # close to the time.\n\
         rtcsync\n\
         leapseclist /usr/share/zoneinfo/leap-seconds.list\n",
    );
    out
}
