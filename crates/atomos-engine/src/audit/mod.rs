// SPDX-License-Identifier: Apache-2.0

//! What a finished image must not contain.
//!
//! Asked of the tree, once, after every step has run and before anything is
//! packed — which is the only place the question can be answered at all. A
//! module sees the part of the image it wrote; the assertion daemon sees a
//! *running* machine, where the same file may be something the machine made for
//! itself. In between there is exactly one moment at which "this is what will
//! ship" is a true statement, and this is it.
//!
//! But for one stage: the image's caches are made last, once the package
//! tooling is out (roadmap M15.102, CONTRIBUTING §15.18), and a rule here
//! reads dpkg's database, which goes with the tooling. So what that stage
//! changes is asked, as it is laid, the rules a path answers by itself --
//! written to by anybody, a machine's identity, a private key, a privilege
//! raised, an owner the image does not define ([`laid_after_fits`]).
//!
//! ## The rules
//!
//! **Private key material.** A private key inside the image is the same private key on
//! every machine built from that configuration, which is the fault the package
//! facility's catalogue of what a package's script makes for one machine
//! takes out again after every install to avoid -- the SSH host keys, the
//! snakeoil key -- which
//! `keys: [generate]` hands to the operator instead of writing down
//! ([decision 0013](../../../../docs/decisions/0013-generated-key-material.md)),
//! and which the vault exists so that nobody has to commit.
//!
//! Each of those is a rule somebody has to keep. This is the one place that
//! notices when one of them was not kept — including by a package that ships an
//! example key, or by a `files:` copy that was never meant to be in a build.
//! A key is what the one judgement of one takes for a key
//! ([`atomos_secret_patterns::private_key()`]): an armour whose label ends
//! `PRIVATE KEY`, OpenPGP's secret key, an age identity, `PuTTY`'s key file.
//!
//! **A machine's identity.** `/etc/machine-id` is emptied after every package
//! run, because a maintainer script that ran `systemd-machine-id-setup` made one
//! for a sandbox — and D-Bus keeps the same thing in a second file that no
//! package owns, which is how a fleet of machines came to agree about something
//! each of them is supposed to decide for itself. Both are handled in the
//! `identity` module; this is what notices when a third file turns up.
//!
//! **Anything anybody may write to.** A file or directory with the world-write
//! bit is a file any account on the machine can replace — a configuration
//! somebody else decides, or a binary somebody else provides. The three places
//! where it is correct are the shared temporary directories, and they say so
//! with the sticky bit: `/tmp`, `/var/tmp` and `/dev/shm` are `1777`, which
//! means anybody may create and only the owner may remove. Without the sticky
//! bit there is no such argument.
//!
//! **A unit in a packaged unit's place.** A unit file in `/etc/systemd/system`
//! takes the place of the unit of the same name a package shipped under
//! `/usr/lib/systemd/system`, or of the name a packaged unit is known by as an
//! alias -- and what the package meant to start quietly stops being started. A
//! module can only ask about the packages installed before it; the package
//! that ships the unit may come later. Here every package is in.
//!
//! **A log of its own.** Everything an atomos machine runs logs to the journal
//! (the owner's rule, 2026-10-17): no log daemon beside it and nothing that
//! rotates log files nobody should be writing. Neither is in Debian's minimal
//! system, so one that is here came with a package somebody asked for --
//! which is named, since that is the line to change. Debian says what a log
//! daemon is: every one provides `system-log-daemon`.
//!
//! **A stream no journal reads** (STD-DIAG-04). What a service says on its
//! standard output and its standard error reaches the journal (CONTRIBUTING
//! section 12d) -- a copy in the kernel's log buffer or on the console
//! beside it or not -- unless the stream is the one its standard input is,
//! a conversation: a program a person types into, at a terminal, or one a
//! peer speaks with, over the connection systemd hands it. Nowhere, a file
//! of its own, and a terminal or a connection its input is not are none of
//! those; the journal's own daemon, whose words cannot go through itself,
//! sends them nowhere and says them to the kernel's log buffer it reads
//! back. Every service unit of the image, the machine's manager's and a
//! person's, of any writer's, a template among them, with every drop-in
//! over it, is read as systemd reads it, with the defaults its manager's
//! configuration gives what the unit leaves unsaid (`units::Streams`): a
//! package that changes `DefaultStandardOutput=` changes every unit that
//! says nothing. A unit of atomos's, or of a package one of its modules or
//! Debian's base brings, is refused; one of a package the person alone
//! added is the person's own choice, told as a warning that names the
//! lines and the drop-in that mends it, and never mended behind their back
//! (CONTRIBUTING section 12d, amended 2026-12-25). The build asks it
//! beside [`fit_to_ship`], which knows nothing of who asked for what
//! ([`every_service_logs_to_the_journal`]).
//!
//! **A service that starts what the image does not have.** A unit written for
//! this machine starts a program by its path, and a path nothing in the tree
//! is at -- a package nobody asked for, a file never copied in -- is a service
//! that fails every time it is started, said by nothing until the machine
//! boots. A module writes its unit before every package is in, and a `files:`
//! copy may bring the program after it; here everything is in. The same of a
//! package's service the image enables -- by its preset, a link written for
//! this machine naming it: a program dpkg did not unpack, or one the package
//! tooling went with (Q-402), is not there either.
//!
//! **An owner the image does not define** (M15.6). Every file belongs to root
//! or to an account and a group `/etc/passwd` and `/etc/group` define: an id
//! nobody has is given to whoever is made with it later, an account a package
//! adds in an update among them. The build sandbox gives files the owners
//! its programs give them (decision 0055), and this is the check that each is
//! one the image knows.
//!
//! **A user of the moment that leaves something behind** (§12b). systemd
//! hands the uid of a unit that runs as one (`DynamicUser=yes`) to the next
//! such unit that starts once it stopped, so whatever it left -- a file
//! beside the directories systemd makes for it, a dataset it made, whose
//! root ZFS gives to whoever makes it -- is that unit's. A service unit, of
//! any writer's -- the unit module's, the engine's own, a package's, with
//! every drop-in over it -- that runs as one and may write a path beside its
//! own state, cache, log and runtime directories (`ReadWritePaths=`,
//! `BindPaths=`), or open `/dev/zfs` (`DeviceAllow=`), is refused unless it
//! says why it makes nothing that outlasts it (`X-AtomosLeavesNothing=`).
//! The unit module refuses it as it writes one; this is where the units
//! nobody wrote through it are asked too.
//!
//! **Root asking the keyring.** The keyring gives a unit's credential to a
//! process of root's in that unit, and takes it for systemd setting the
//! unit's credentials up: a unit's own program is never root and able to
//! reach its socket. So a unit given a credential by the keyring that runs
//! as root may open no socket of the family `AF_UNIX`.
//!
//! **Root in the machine's PID namespace.** `kill(2)` lets a process signal
//! every one whose uid is its own, capability or none: from root, the
//! keyring, journald and PID 1, which reboots on `SIGINT`. A service unit
//! written for the machine that runs as root runs each process the first of
//! a PID namespace of its own (`PrivatePIDs=yes`), where `kill(-1)` reaches
//! nothing, or says why it needs the machine's process numbers
//! (`X-AtomosMachinePIDs=`): the keyring, which reads who asks it from
//! `/proc/<pid>`, and a password agent, which asks whether the process
//! behind a question is still there.
//!
//! **A place on the ESP spelt otherwise** (the `EROFS` of
//! `atomos-pool-create-data` on d28b778dd4c). The kernel's FAT driver finds
//! atomos's directory on the ESP in any case, but names it -- in
//! the kernel's mount table and to `AppArmor` -- as PID 1 looked it up, by its
//! one spelling ([`atomos_init::esp::DIRECTORY`]); systemd compares a unit's
//! `ReadWritePaths=` with that name byte for byte and leaves a place spelt
//! otherwise read-only. So no unit file or drop-in in systemd's directories
//! and no `AppArmor` profile -- of any writer's -- names the directory in
//! another case ([`every_esp_place_is_spelt_as_its_owner`]).
//!
//! **State nobody said where it is kept** (decision 0094). The writable
//! layer is memory, so a unit's `StateDirectory=` is lost at every start
//! unless the state model keeps it: every state directory a service unit
//! names -- of any writer's, with every drop-in over it -- is one the model
//! knows, kept on the pool where the machine has one, kept nowhere with
//! why, or a gap named ([`atomos_config::state::class`]) -- a service the
//! operator declares its own directory, by the mark its unit carries
//! ([`atomos_config::state::class_in`]). One it does not
//! know is a place a service believes kept and the machine forgets. And the
//! unit of each place keeps it as the model writes it -- names it, runs as
//! its user and group, makes it of its mode -- which the place's dataset is
//! held to on a running machine, and which was read from Debian's unit: a
//! package that changes it is caught here, not on a machine.
//!
//! **The kiosk's login beside a session for people** (the owner,
//! 2026-12-22). The kiosk's unit logs its account in at boot, on the first
//! console, with no password: whoever walks past is given what it shows. A
//! machine with a session for people -- a desktop's, a greeter's -- must
//! never carry it, so an image whose kiosk unit is there carries no other
//! unit that opens a login session on a console (`PAMName=` with
//! `TTYPath=`), whoever wrote it. The check of the file refuses a kiosk
//! beside a desktop session first; this is where an image is held to it,
//! whatever wrote its units.
//! **A credential asked for before anything answers** (STD-SEC-77). A unit
//! given a credential by a keyring -- `LoadCredential=` naming the keyring's
//! socket, or the early keyring's -- is refused it when it starts before the
//! keyring answers, and fails: closed, but by a race rather than by design.
//! Every such service unit, of any writer's, a template among them, with
//! every drop-in over it, says `After=` the keyring's unit. A unit file is
//! the same on every machine, so this is asked here, once, of the file --
//! not of each running machine, where a template is only ever its instances.
//!
//! **A credential taken by its name** (roadmap M5.244, decision 0337).
//! systemd looks a credential a unit takes by its name -- an
//! `ImportCredential=`, or a `LoadCredential=` with no absolute path --
//! up first in what the machine was handed at its start: a hypervisor's,
//! a firmware's, a container manager's (systemd.exec(5)). A credential of
//! that name handed from outside then stands in for the image's own, and a
//! pattern takes whatever is handed under a name it matches. So every
//! service unit, of any writer's, loads each credential from an absolute
//! path once every drop-in over it is read -- the image's drop-ins that
//! reset systemd's own imports
//! (`atomos_config::expectations::CREDENTIAL_IMPORTS`) read as systemd
//! reads them -- and the one credential an image takes from outside,
//! `atomos.vault`, the keyring's (decision 0031), alone by its name.
//!
//! **A file that raises a privilege** (decision 0325). A set-user-ID or
//! set-group-ID file runs as its owner or its group, whoever starts it, and
//! a file with capabilities with those: a way from an account to more than
//! the account, which nothing on an atomos machine needs -- elevation is
//! `run0` for the project's administrators (Q-364), and a password is
//! verified by the login daemon alone (decision 0270). The build lays no
//! component's file with either (the engine's `unprivileged` rule), and the files
//! module refuses a mode with the bits at its line; this is where a file
//! that has one anyway is refused, whoever put it there. A security
//! invariant of class S (decision 0279), with no exception: one would be a
//! decision of the owner's, recorded with its reason. A directory's
//! set-group-ID bit, which hands its group to what is made in it, raises
//! nothing.
//!
//! **A bus's service systemd does not start** (decision 0325; decision
//! 0228, amended 2026-12-26). D-Bus starts a service of the system bus by
//! its unit, through systemd, where its file names one (`SystemdService=`),
//! and otherwise through a set-user-ID helper -- which no image carries;
//! a person's bus, atomos's own broker, starts a name as the person's
//! instance of the unit its file names, a unit of the system's manager,
//! and nothing else. So every such file, of either bus, is read by the one
//! reader the buses read it by (`atomos_dbus::service`) and names its
//! unit, but systemd's own: the bus waits for systemd to connect rather
//! than starting it; and a person's bus's file names a unit a person's
//! instance can be made of (`atomos_peer::unit::person_instance`, for the
//! longest user ID). One check, for both buses' directories.
//!
//! **A bus's policy that does not compile** (roadmap M22.37). The system
//! bus and every session bus read their policy -- who may own a name, send
//! and receive -- from D-Bus's XML files under `/usr/share/dbus-1` and
//! `/etc/dbus-1`, which atomos's own bus compiles as it starts -- its
//! launcher, before the broker -- and where one file does not compile, the
//! bus does not start: `at_console`, an include out of the policy's
//! directories, a file that does not read. One compiler at two moments:
//! the build runs the same one over the image's own files -- never the
//! build machine's -- with the image's own accounts, so a file a package
//! or a module ships that the bus would refuse is refused here first, the
//! file, its line and why named.
//!
//! **A part of sshd's configuration atomos did not write** (the
//! coordinator's ruling, 2026-12-24, on the block rsaout). The `ssh` module
//! writes `/etc/ssh/sshd_config` whole, and it includes OpenSSH's own
//! directory, `/etc/ssh/sshd_config.d`, first -- where the claims' breakers
//! lay what they break -- and `sshd` takes the first value it reads. So a
//! file there, a package's or a copy's, overrides the policy: an RSA key, a
//! password, a weaker cipher. atomos writes nothing there, and every file
//! the finished image has there is refused, the package that ships it
//! named.
//!
//! **A boot that waits for the network** (decision 0061; the brief
//! trialnetwork). A target the boot's assessment waits for --
//! `multi-user.target`, `graphical.target`, `boot-complete.target` -- that
//! waits, through any chain of units, for `network-online.target` holds the
//! boot until a network answers, and fails a version's trial where none
//! does. The unit module refuses the direct form as it writes a unit; here
//! the chain is followed through every writer's units, a package's and a
//! drop-in's among them, as systemd orders them (systemd.target(5)).
//!
//! **A program's last lines without its unit** (decision 0256 as amended
//! 2026-12-26). journald learns a datagram's unit from its sender's `/proc`
//! as it reads it, which a process that has ended no longer has, and
//! `journalctl -u` does not find such a line; a stream's unit it knows as
//! the stream is opened. A program of atomos's says its entries by the
//! datagram where systemd names its standard error the journal's stream
//! (`JOURNAL_STREAM`), and by the stream where not. So every service unit,
//! of any writer's, a template among them, with every drop-in over it, that
//! runs a program of atomos's in a process that ends by itself -- the
//! program of a oneshot, of an instance for one connection or of a service
//! a timer starts, and every command beside a unit's program -- withholds
//! the variable (`UnsetEnvironment=JOURNAL_STREAM`). The unit module writes
//! it for every such unit it writes; this is where every unit is held to
//! it, whoever wrote it.
//!
//! **A boot that waits for a card** (decision 0086: a missing card fails no
//! boot). Every later unit of the boot waits for `basic.target` and the
//! targets before it, and every network for `network-pre.target`. A unit
//! ordered before one of them that waits for the device of
//! a network's interface -- after it, bound to it, or a socket listening on
//! it, itself or through the units it waits for -- holds the whole boot for
//! the device's job to time out where the card is not there, a minute and a
//! half before the machine serves its other networks. No such service or
//! socket, of any writer's, with every drop-in over it, is in an image.
//!
//! **A card up before the firewall.** The services that listen on a card
//! are ordered after no firewall, and need not be: a card stays down until
//! something brings it up, and what does -- NetworkManager, a hotspot's
//! hostapd -- requires the firewall's unit and starts after it, so that a
//! ruleset that fails to load leaves every card down (measurement 0043).
//! So every service or socket the image starts -- of any writer's, by a
//! link, a dependency, a trigger, a bus or `systemctl` -- that runs what
//! brings a card up (a manager of links, a DHCP client, hostapd, a command
//! that sets a link up) is ordered so, with every drop-in over it; the
//! firewall's unit fails where its ruleset does, and is done only once it
//! is loaded; and no bus's own program and no udev rule, which no unit
//! orders, runs such a command.
//!
//! **A firmware file nobody laid** (roadmap M24.15; the addendum of
//! archreview-r33: one closure, laid and claimed from the same list). Every
//! file and link under `/usr/lib/firmware` has one owner: the kernel step,
//! which names it with the SHA-256 of what it reaches in its record
//! ([`atomos_config::expectations::FIRMWARE_RECORD`]), whose claim
//! `base:firmware` the running machine is held to; or a package, by dpkg's
//! list of its files or, for a link `update-alternatives` makes
//! (`wireless-regdb`'s `regulatory.db`), dpkg's alternatives. A file of
//! neither is one no claim holds the machine to; one of both, or one the
//! record names with other bytes, is a file a package laid over the
//! record's. A link that reaches a directory of the firmware's holds no
//! bytes and is answered by the files below it; one that reaches out of it
//! is one of neither. Asked here, once every package is in,
//! since a package after the kernel's step may write there.
//!
//! **State set again at every start** (D-20261226-1659, D-20261226-1701).
//! `systemd-tmpfiles` applies every line of a `tmpfiles.d` file at every
//! start: on a place in memory that is how the place comes to be, and on a
//! place that outlives the start -- a dataset, a filesystem of `mounts`, the
//! ESP -- it puts back an owner or a mode a person changed, and makes a
//! place again that was deleted or lost with its dataset, without a word:
//! the repair of a departure atomos never makes by itself
//! (D-20261223-0423-2). Every file systemd reads is read, by its grammar
//! ([`crate::tmpfiles`]), and every command whose program is directly one
//! that changes a place's state of a service a package brings that runs
//! -- enabled by a link of the machine's or of the packages' own, with the
//! packages' drop-ins -- or of a person's `services:`; atomos's own units
//! are its modules' decisions, held by their tests. A line, of its kind
//! but `C` and the recursive `Z`, `A`, `T`, `H` and `K`, acts at its path's
//! own mount: systemd's cleaning and removal skip every other one. A line or a
//! command that reaches a persistent place of the machine is refused,
//! naming the file, the line and the place, unless the closed list
//! [`atomos_config::repairs::RepairDebt`] still names it -- or it is a
//! person's own, `files:` or `services:`, which the build says. A security
//! invariant of class S (decision 0279): a package's file is not written
//! through atomos's one writer, which writes a line for a place in memory
//! alone. Which places are persistent is the configuration's, so the build
//! asks it with them
//! ([`crate::tmpfiles::set_again::nothing_set_again_at_start`]).
//!
//! **It refuses rather than warns.** §12: an image that carries a secret is not
//! an image to ship with a note attached. What is the person's own -- a
//! package the project alone adds -- is told instead, as the journal's
//! rule tells it.

mod cards;

use atomos_accounts::{Database, passwd};
use atomos_config::accounts::{LEAVES_NOTHING, MACHINE_PIDS, STOP_ANSWERED, WHOLE_PROC};
use atomos_config::expectations::{
    CONSOLES, FIRMWARE_RECORD, GREETER_SESSION_CLASS, GREETER_SESSION_RUNS, SessionKind,
    console_session,
};
use atomos_config::schema::Config;
use atomos_config::schema::firewall::RULESET_UNIT as RULESET;
use atomos_config::schema::vault::{EARLY_GIVE, EARLY_UNIT, GIVE, OPENED_UNIT};
use atomos_config::warnings::{self, Warning};
use atomos_dbus::service::{self, Activation};
use atomos_debian::status;
use atomos_modulekit::rootfs::{Content, LastComponent, Owner, Rootfs};

use crate::plan::Plan;
use crate::tmpfiles;
use crate::units::{Input, Loaded, Manager, Output, SHIPPED, WRITTEN, services, services_of};

pub use cards::{every_card_waits_for_the_firewall, no_boot_target_waits_for_a_card};

/// Whether a file holds a private key in a text form keys are kept in, by
/// the one judgement of it ([`atomos_secret_patterns::private_key_in_file`]),
/// which the test daemon asks the running machine by: a leaf both sides of a
/// build reach (§5d rule 28), so that what the build refuses and what the
/// machine reports are one rule, and a check that depended on the daemon
/// being installed would not be a check on a shipped image. A text file is
/// read whole, because the key in a bundle comes after the certificates; a
/// binary by its beginning alone, as a library that reads keys carries the
/// same words as a constant.
fn holds_a_private_key(contents: &[u8]) -> bool {
    atomos_secret_patterns::private_key_in_file(contents).is_some()
}

/// Where a machine writes down who it is.
///
/// Neither may travel. The first is systemd's and is emptied after every
/// package run; the second is D-Bus's, belongs to no package, and is made by a
/// maintainer script — in the sandbox, once, for every machine built from that
/// configuration. A link is fine: it carries no identity, and what it points at
/// is written on the first boot.
const AN_IDENTITY: &[&str] = &["etc/machine-id", "var/lib/dbus/machine-id"];

/// What a log daemon provides, as Debian names it: every one provides both.
const A_LOG_DAEMON: &[&str] = &["system-log-daemon", "linux-kernel-log-daemon"];

/// The program that rotates log files.
const ROTATES_LOGS: &str = "logrotate";

atomos_error::error! {
    /// The image carries something it must not.
    #[derive(Debug)]
    pub enum Carries {
        /// A private key.
        #[error(
            "{path:?} in the finished image looks like private key material, and an image that \
             carries one carries it to every machine built from this configuration. If a package's \
             script made it as the package was installed, the package is missing from the catalogue \
             of what a package makes for one machine, which takes such material out after every \
             install: report the package to atomos, so that it is added (docs/modules/apt.md, \
             \"What a package makes for one machine\"); if a package ships it as a file, that \
             package does not belong in `packages`; if `files` copies it, take it out of `files`; if \
             it is a secret this machine needs, it belongs in the vault; if it is somebody's own key, \
             `keys: [generate]` hands the private half to the operator instead"
        )]
        Secret {
            /// The path, as the image keys it.
            path: String,
        },

        /// A path anybody on the machine may write to.
        #[error(
            "{path:?} in the finished image is writable by anybody ({mode:o}), so any account on \
             the machine can replace it. A shared temporary directory says so with the sticky bit \
             -- 1777, where anybody may create and only the owner may remove -- and everything \
             else with this bit is a file somebody other than this configuration decides"
        )]
        Writable {
            /// The path, as the image keys it.
            path: String,
            /// The mode it has.
            mode: u32,
        },

        /// A unit written in place of one a package shipped.
        #[error(
            "{path:?} in the finished image takes the place of the {unit} a package installed, \
             which would quietly stop being started. Give the service a name of its own"
        )]
        InPlaceOf {
            /// The unit written, as the image keys it.
            path: String,
            /// The packaged unit, or the alias, it takes the place of.
            unit: String,
        },

        /// A log daemon, or log rotation, beside the journal.
        #[error(
            "the finished image holds {package}, {what}{wanted}, and an atomos machine logs \
             everything to the journal, with no log daemon and no log rotation beside it. Take \
             {remedy} out of `packages`",
            wanted = wanted_by.as_ref().map_or_default(|by| format!(", which {by} depends on")),
            remedy = wanted_by.as_deref().unwrap_or(package),
        )]
        OwnLog {
            /// The package.
            package: String,
            /// What it is.
            what: &'static str,
            /// The installed package that depends on it, if one does.
            wanted_by: Option<String>,
        },

        /// dpkg's database in the image, which a rule reads, does not read.
        #[error(
            "the finished image's dpkg database, {}, does not read as Debian Policy writes it: a \
             step wrote it after dpkg, or a package's control file holds what the policy does not \
             allow, which dpkg may take",
            status::PATH
        )]
        Database {
            /// Why it does not.
            #[source]
            why: status::Error,
        },

        /// A service whose standard output or standard error leads where no
        /// journal reads it.
        #[error(
            "{unit:?} in the finished image sends its {stream} {lead} by {by}, where no journal \
             reads it, and everything an atomos machine runs logs to the journal (CONTRIBUTING \
             section 12d, STD-DIAG-04). A service's output and errors lead to the journal -- \
             systemd's default, which the unit, its drop-ins and its manager's \
             DefaultStandardOutput= and DefaultStandardError= leave as it is -- or, for a program a \
             person types into or a peer speaks with, to the stream its standard input is. A unit \
             of atomos's is written by the unit builder, which says so; a package's is turned to \
             the journal by a drop-in of the module that installs the package"
        )]
        Unlogged {
            /// The unit, as the image keys its file.
            unit: String,
            /// `standard output` or `standard error`.
            stream: &'static str,
            /// Where it leads instead.
            lead: Unread,
            /// The lines that lead it there, each `key=value in file`, in the
            /// order they are followed.
            by: String,
        },

        /// A service that starts a program the image does not have.
        #[error(
            "{unit:?} in the finished image starts {program}, {why}, so the service fails every \
             time it is started. A program a service runs comes from a package in `packages`, or \
             from a file in `files`"
        )]
        Unstartable {
            /// The unit, or the drop-in, as the image keys it.
            unit: String,
            /// The program, as the unit names it.
            program: String,
            /// What is wrong with it.
            why: &'static str,
        },

        /// A unit or a drop-in holding a line systemd refuses: past it systemd
        /// reads nothing of the file, and of a unit's own file it loads nothing
        /// at all, so that what it says there is never started.
        #[error(
            "{unit:?} in the finished image holds a line systemd refuses, so systemd reads nothing \
             of it past that line -- of a unit's own file, nothing at all -- and nothing said there \
             is started. A unit comes from a package in `packages`, whose file it is to mend, or \
             from a module, which writes none systemd refuses"
        )]
        RefusedUnit {
            /// The unit, or the drop-in, as the image keys it.
            unit: String,
            /// The line, and why systemd refuses it.
            #[source]
            why: atomos_unit_file::Refused,
        },

        /// A service whose program's path goes round the image's symbolic
        /// links: a fault of whatever laid them, said rather than answered for
        /// another file.
        #[error("{unit:?} in the finished image starts {program}")]
        Unresolvable {
            /// The unit, or the drop-in, as the image keys it.
            unit: String,
            /// The program, as the unit names it.
            program: String,
            /// Why, naming the path and the links: boxed, as the rarest of
            /// what an audit answers is no reason to make every answer larger.
            #[source]
            why: Box<atomos_modulekit::rootfs::Unresolvable>,
        },

        /// A file that belongs to an id the image gives nobody.
        #[error(
            "{path:?} in the finished image belongs to {what} {id}, which the image's /etc/{table} \
             does not define: the account or group made with that id later would be given it. A \
             file belongs to root or to an account or group the image defines -- a package's own, \
             made by its scripts, or one `users` declares"
        )]
        Unowned {
            /// The path, as the image keys it.
            path: String,
            /// `user` or `group`.
            what: &'static str,
            /// The id.
            id: u32,
            /// `passwd` or `group`.
            table: &'static str,
        },

        /// A user of the moment that may leave something behind it.
        #[error(
            "{unit:?} in the finished image runs as a user of the moment (DynamicUser=yes) and \
             {what}, and says nothing of why it leaves nothing there: what it leaves belongs to the \
             uid systemd hands the next such service it starts (§12b). A unit of atomos's says why \
             it makes nothing that outlasts it, as {LEAVES_NOTHING}=, or runs as an account of its \
             own; a package's runs as an account of its own, by a drop-in that names one"
        )]
        LeftBehind {
            /// The unit, as the image keys its file.
            unit: String,
            /// What it may do.
            what: String,
        },

        /// A unit of root's the keyring gives a credential to, which may reach
        /// the keyring itself.
        #[error(
            "{unit:?} in the finished image runs as root, is given its credential {credential} by \
             the keyring at {socket}, and may open a socket of the family AF_UNIX: the keyring takes \
             a process of root's in the unit for systemd setting its credentials up, so the unit's \
             own program could ask for them again (§12b). A unit given a credential by the keyring \
             runs as an account of its own, or as root with RestrictAddressFamilies=none"
        )]
        RootAsksTheKeyring {
            /// The unit, as the image keys its file.
            unit: String,
            /// The credential.
            credential: String,
            /// Where the keyring answers.
            socket: &'static str,
        },

        /// A unit of root's written for the machine that runs in the machine's
        /// PID namespace and says nothing of why.
        #[error(
            "{unit:?} in the finished image runs as root in the machine's PID namespace, where \
             kill(-1) reaches every process of root's -- the keyring and PID 1 among them -- \
             whatever its capabilities (§12b). A unit of root's written for the machine runs each \
             process the first of a PID namespace of its own, PrivatePIDs=yes, or says why it needs \
             the machine's process numbers, as {MACHINE_PIDS}="
        )]
        RootSharesProcesses {
            /// The unit, as the image keys its file.
            unit: String,
        },

        /// A unit in a PID namespace of its own that its stop may not reach,
        /// and that says nothing of why it does.
        #[error(
            "{unit:?} in the finished image runs each command the first process of a PID \
             namespace of its own (PrivatePIDs=yes), which the kernel gives no signal from outside \
             it that it has no handler for but SIGKILL (pid_namespaces(7)), and is stopped by \
             {signal}: a stop its \
             program does not answer waits for the program's own end or systemd's limit, and every \
             halt and shutdown during its run with it (measurement 0358). Stop it by \
             KillSignal=SIGKILL -- what a stop cuts short, a power cut could -- or, where its \
             program answers SIGTERM, say why as {STOP_ANSWERED}="
        )]
        StopUnreached {
            /// The unit, as the image keys its file.
            unit: String,
            /// The signal it is stopped by, as the unit says it.
            signal: String,
        },

        /// A unit or a profile that names atomos's directory on the ESP
        /// otherwise than by its one spelling.
        #[error(
            "{path} in the finished image names atomos's directory on the ESP {named}, which the \
             kernel names {}/{} as PID 1 looked it up: systemd compares a unit's places with that \
             name byte for byte, so a place spelt otherwise is left read-only and every write there \
             fails as on a read-only file system; spell it as atomos_init::esp::DIRECTORY does",
            atomos_init::esp::RUNNING_AT,
            atomos_init::esp::DIRECTORY
        )]
        EspPlaceMisspelt {
            /// The file, from the root.
            path: String,
            /// The directory, as it names it.
            named: String,
        },

        /// A unit written for the machine that keeps the baseline and sees the
        /// whole of `/proc`, and says nothing of why.
        #[error(
            "{unit:?} in the finished image keeps the baseline of every service (§12) and lifts \
             ProcSubset=pid, so it sees what /proc says beside its own processes -- the kernel's \
             settings, every processor's and the memory's state -- which only an exception \
             CONTRIBUTING §15 grants does, and says as {WHOLE_PROC}= (decision 0099). Read what it \
             needs elsewhere -- the processor's capabilities with CPUID, the rest from sysfs -- or \
             have the exception granted"
        )]
        WholeProc {
            /// The unit, as the image keys its file.
            unit: String,
        },

        /// A state directory the state model does not know.
        #[error(
            "{unit:?} in the finished image keeps state in /var/lib/{directory} \
             (StateDirectory=), which the state model does not know: the writable layer is memory, \
             so it is lost at every start unless the model keeps it on the pool, and a place it \
             keeps nowhere says why. Add it to atomos_config::state -- PLACES where what is there \
             outlives a start, REBUILT where it need not (decision 0094)"
        )]
        Unclassified {
            /// The unit, as the image keys its file.
            unit: String,
            /// The directory, as the unit names it.
            directory: String,
        },

        /// A unit of a kept place that keeps it otherwise than the state model
        /// writes it.
        #[error(
            "{unit:?} in the finished image keeps {place} as {found}, and the state model writes it \
             as {written}: the place's dataset is made and claimed as the model writes it, so the \
             service would find it of another owner or mode than its unit makes it. Change \
             atomos_config::state's place to what the unit says, or the unit back (decision 0094)"
        )]
        Unkept {
            /// The unit, as the image keys its file.
            unit: String,
            /// The place.
            place: &'static str,
            /// What the unit says.
            found: String,
            /// What the model writes.
            written: String,
        },

        /// The kiosk's unit, which logs its account in with no password,
        /// beside another unit that opens a login session on a console.
        #[error(
            "{kiosk:?} in the finished image logs the kiosk's account in at boot with no password, \
             and {other:?} opens a login session on a console too: a machine with a session for \
             people never carries the kiosk's. A machine's screen is a kiosk's or a desktop's -- \
             keep `kiosk` for a machine that shows one thing to whoever walks past, `desktop` for \
             one people log in to"
        )]
        KioskBeside {
            /// The kiosk's unit, as the image keys its file.
            kiosk: String,
            /// The other session's unit.
            other: String,
        },

        /// A chain of waits from a target the boot's assessment waits for to
        /// `network-online.target`.
        #[error(
            "the boot waits for the network in the finished image: {chain} -- each waits for the \
             next, so a network that never answers (a link with no DHCP server, a Wi-Fi not \
             joined) holds the boot and fails a version's trial (decision 0061; the brief \
             trialnetwork). Start the unit that waits for the network without it and have it act \
             when the network comes, or let no target wait for it (DefaultDependencies=no, after \
             basic.target)"
        )]
        WaitsForTheNetwork {
            /// The chain, from the boot's target to `network-online.target`,
            /// each name joined to the next by an arrow.
            chain: String,
        },

        /// A unit given a credential by a keyring that is not ordered after it.
        #[error(
            "{unit:?} in the finished image loads {credential:?} from {socket}, and is not ordered \
             after {giver}, until which nothing answers there: started beside it, the unit asks before anything \
             answers, is refused its credential and fails -- closed, but by a race rather than by \
             design (STD-SEC-77). A unit given a credential by a keyring says After={giver}"
        )]
        Unordered {
            /// The unit, as the image keys its file.
            unit: String,
            /// The credential.
            credential: String,
            /// Where the keyring answers.
            socket: &'static str,
            /// The unit until which nothing answers there.
            giver: &'static str,
        },

        /// A unit that runs a program of atomos's in a process that ends by
        /// itself, and names it its stream to journald, by which the program
        /// says its entries natively.
        #[error(
            "{unit:?} in the finished image runs {program} ({key}=) in a process that ends by \
             itself, and names it its stream to journald ({stream}), by which the program says its \
             entries by journald's socket: journald learns a datagram's unit from its sender's \
             /proc, which a process that has ended no longer has, so `journalctl -u` misses its last \
             lines by chance. A unit any of whose processes ends by itself withholds the variable, \
             UnsetEnvironment={stream}, as the unit module writes it for every such unit, and its \
             program says its entries by the stream, whose unit journald knows as it is opened \
             (decision 0256)",
            stream = atomos_journal::STREAM
        )]
        Unattributable {
            /// The unit, as the image keys its file.
            unit: String,
            /// The program of atomos's, by its path.
            program: String,
            /// The key of the command that runs it: `ExecStart`, `ExecStartPost`.
            key: String,
        },

        /// A unit that takes a credential by its name, which what the machine
        /// was handed at its start answers first.
        #[error(
            "{unit:?} in the finished image takes the credential {credential:?} by its name \
             ({setting}=): systemd looks a name up first in what the machine was handed at its \
             start -- a hypervisor's, a firmware's -- so a credential of that name handed from \
             outside the image stands in for the image's own (decision 0337). A unit loads each \
             credential from an absolute path -- LoadCredential=<name>:<path> -- and a package's \
             import is reset by a drop-in (ImportCredential= empty); atomos.vault, the keyring's, \
             is the one credential taken by its name"
        )]
        TakenByName {
            /// The unit, as the image keys its file.
            unit: String,
            /// The setting that takes it: `ImportCredential`,
            /// `LoadCredential` or `LoadCredentialEncrypted`.
            setting: &'static str,
            /// The credential's name, or the pattern, as its unit or a
            /// drop-in says it.
            credential: String,
        },
        /// A firmware file with no owner, or with two (roadmap M24.15).
        #[error(
            "{path:?} in the finished image is under the firmware's directory and {why}: every \
             firmware file is the kernel step's, named with its SHA-256 in /usr/lib/atomos/firmware \
             and claimed by it on the running machine, or a package's, named by dpkg's list of its \
             files or its alternatives -- one or the other"
        )]
        Firmware {
            /// The path, as the image keys it.
            path: String,
            /// What is wrong with it.
            why: String,
        },

        /// A file in OpenSSH's own directory of `sshd`'s configuration, which
        /// atomos never writes and `sshd` reads before atomos's policy.
        #[error(
            "{path:?} in the finished image is a part of sshd's configuration atomos did not write \
             ({by}): atomos writes /etc/ssh/sshd_config whole, which includes \
             /etc/ssh/sshd_config.d first, and sshd takes the first value it reads, so the file \
             would override the ssh module's policy -- a key type, a password, a cipher -- before \
             any claim on a running machine could see it. Leave out what brings it, or ask the \
             `ssh` block for what it sets"
        )]
        OverSshd {
            /// The path, as the image shows it.
            path: String,
            /// The package that ships it, or that none does.
            by: String,
        },

        /// A unit the boot's targets wait for that waits for a network's card.
        #[error(
            "{unit:?} in the finished image is ordered before {target}, and waits for the card of a \
             network ({device}): on a machine where that card is not there -- dead, or not plugged \
             in -- its start waits until the device's job times out, and {target}, and the whole boot \
             behind it, wait with it, a minute and a half before the machine serves its other \
             networks. A unit bound to a card is ordered before no target of the boot or the \
             networks: DefaultDependencies=no, its own dependencies written out without \
             Before={target}; its card's device starts it once the card is there"
        )]
        HoldsTheBoot {
            /// The unit, by the name it is started by: an instance's own, its
            /// template's where only the machine names the instance.
            unit: String,
            /// The target of the boot it is ordered before.
            target: &'static str,
            /// The device it waits for, first or through the units between.
            device: String,
        },

        /// A unit that brings a card up, started where the firewall's ruleset
        /// failed or before it is loaded.
        #[error(
            "{unit:?} in the finished image runs {command:?}, which brings a network card up, and \
             does not say {missing}={RULESET}: where the ruleset fails to load, or before it is \
             loaded, the card comes up with nothing in front of it, and every service listening on \
             it answers (measurement 0043). A unit that brings a card up requires the firewall's \
             unit and starts after it, as the firewall module's drop-in 20-atomos-firewall.conf has \
             NetworkManager do"
        )]
        Unguarded {
            /// The unit, as the image keys its file.
            unit: String,
            /// The setting that runs the command, as its file says it.
            command: String,
            /// The setting it lacks the firewall's unit in: `Requires` (or
            /// `BindsTo`), or `After`.
            missing: &'static str,
        },

        /// The firewall's unit, done or succeeded where its ruleset did not
        /// load.
        #[error(
            "{unit:?} in the finished image says {setting:?}: the firewall's unit is then done, or \
             succeeds, though its ruleset is not loaded, and what waits for it brings every card up \
             with nothing in front of it (measurement 0043). The firewall's unit loads the ruleset \
             as a oneshot that fails where it fails: Type=oneshot, a command that runs nft with \
             neither '-' nor '|' before it, no SuccessExitStatus=, and no condition that skips it"
        )]
        FirewallMaySucceed {
            /// The unit, as the image keys its file.
            unit: String,
            /// The setting, as its file says it.
            setting: String,
        },

        /// A file of a bus's or of udev's that brings a network card up itself,
        /// outside any unit.
        #[error(
            "{unit:?} in the finished image runs {command:?}, which brings a network card up outside \
             any unit: nothing orders it after {RULESET}, so a card this brings up answers \
             before the ruleset is loaded, or where it failed to load, with nothing in front of it. \
             A network of the machine is a profile of the networks module, which NetworkManager \
             brings up once the firewall's unit has loaded the ruleset; take the program that brings \
             one up some other way out of the image, or run it from a unit that requires the \
             firewall's unit and starts after it"
        )]
        BringsACardUp {
            /// The file of a bus's system services, or the file of udev's
            /// rules, as the image keys it.
            unit: String,
            /// The setting that runs it, as its file says it.
            command: String,
        },

        /// An identity the build machine or its sandbox decided.
        #[error(
            "{path:?} in the finished image says who this machine is, and it was written where the \
             image was built -- so every machine built from this configuration would be that same \
             one. {remedy}"
        )]
        Identity {
            /// The path, as the image keys it.
            path: String,
            /// What to do about it, which for the file the machine writes for
            /// itself is not to point it at itself.
            remedy: &'static str,
        },

        /// A file that raises the privilege of whoever runs it.
        #[error(
            "{path:?} in the finished image {raises}, and no file of an atomos image raises a \
             privilege: whoever runs it would be more than their account (decision 0325). A \
             package's or a recipe's file is laid without it; take it out of whatever wrote it \
             -- a `files` copy, a module -- and give the program what it needs as a service, by \
             its unit"
        )]
        RaisesPrivilege {
            /// The path, as the image keys it.
            path: String,
            /// What it carries: its mode's bits, or its capabilities.
            raises: String,
        },

        /// A line or a command that sets a persistent place's state again at
        /// every start.
        #[error(
            "{file:?} in the finished image{at} sets the state of {place}, {what}, again at every \
             start: {said}. A place that outlives a start is given its state once, by what makes it \
             -- the build, Setup, the act that makes the pool, the dataset or the home -- and a \
             departure from it is said, never put right (D-20261226-1659, D-20261226-1701, \
             D-20261223-0423-2): a line of tmpfiles.d is written for a place in memory alone. Leave \
             out what brings it, or have the owner name it on the closed list \
             atomos_config::repairs::RepairDebt, with the brief that removes it",
            at = line.map_or_default(|line| format!(", at line {line},"))
        )]
        SetAgain {
            /// The `tmpfiles.d` file or the unit, absolute.
            file: String,
            /// The line's number, where it is a `tmpfiles.d` file's.
            line: Option<usize>,
            /// What it says.
            said: String,
            /// The persistent place it reaches.
            place: String,
            /// What the place is.
            what: String,
        },

        /// A `tmpfiles.d` file whose line does not read as `systemd-tmpfiles`
        /// reads it.
        #[error(
            "{file:?} in the finished image is a tmpfiles.d file systemd-tmpfiles reads at every \
             start, and its {why}: what is not read cannot be judged, so it is not taken for a line \
             that sets nothing. Mend the line, or leave out what brings it"
        )]
        UnreadTmpfiles {
            /// The file, absolute.
            file: String,
            /// The line, and why.
            why: tmpfiles::Refused,
        },

        /// A bus's service file no bus starts a service by.
        #[error(
            "{path:?} in the finished image is a bus's service file no bus can start its service \
             by: {why}. Name the service's unit (`SystemdService=<name>.service`), in a file named \
             for its name, as every packaged service of the system bus does; a person's bus starts \
             the person's instance of that unit, `<name>@<uid>.service`, a template the image lays \
             (decisions 0325 and 0228)"
        )]
        Unactivatable {
            /// The service file, as the image keys it.
            path: String,
            /// Why no bus starts it.
            why: String,
        },

        /// A person's bus's service file past the names the bus starts.
        #[error(
            "{path:?} in the finished image is a service file of a person's bus past the {} names \
             the bus starts (decision 0228, amended 2026-12-26): each a start that may be in flight \
             between the bus's two processes at once. Carry fewer services on a person's bus",
            atomos_dbus::service::MOST
        )]
        PastActivatable {
            /// The first service file past them, in the order of their names.
            path: String,
        },

        /// A unit that holds a terminal, and is none of the image's declared
        /// consoles.
        #[error(
            "{unit:?} in the finished image holds a terminal -- its input, its output or a console \
             its program opens -- and is none of what an atomos machine's consoles carry: no image \
             has a text login on any console, the serial line among them (D-20261226-1715). Leave \
             out what brings it, or, where it carries no login, declare it and what it carries in \
             atomos_config::expectations::CONSOLES"
        )]
        Undeclared {
            /// The unit, as the image keys its file.
            unit: String,
        },

        /// A declared console whose unit runs something other than declared.
        #[error(
            "{unit:?} in the finished image runs {runs:?}, where atomos_config::expectations::CONSOLES \
             declares {declared:?}: what a console carries is what its unit runs, and a unit that \
             runs another program could open a login there (D-20261226-1715). Take out what changes \
             it, or, where systemd changed it and it still carries no login, declare what it runs"
        )]
        ConsoleChanged {
            /// The unit, as the image keys its file.
            unit: String,
            /// Its `ExecStart=`'s words, once every drop-in over it is read.
            runs: Vec<String>,
            /// What is declared.
            declared: &'static [&'static str],
        },

        /// The login screen's session where it could log somebody in.
        #[error(
            "{unit:?} in the finished image is the login screen's session, which may log nobody in \
             (D-20261226-1715, the coordinator's ruling of 2026-12-27): {why}"
        )]
        GreeterLogsIn {
            /// The unit, as the image keys its file.
            unit: String,
            /// What it does that it may not.
            why: String,
        },

        /// One of systemd's own consoles every image has, not in it.
        #[error(
            "the finished image has no {unit} holding a terminal, which every image has from systemd \
             and which carries {carries}: an image without it says less on its console than \
             declared. Take it out of atomos_config::expectations::CONSOLES where systemd no longer \
             ships it"
        )]
        ConsoleMissing {
            /// The unit.
            unit: &'static str,
            /// What it carries.
            carries: &'static str,
        },

        /// A bus's policy files that do not compile.
        #[error(
            "the finished image's {bus} bus policy does not compile -- {why} -- and atomos's bus \
             compiles the same files by the same compiler as it starts, so the bus would not start \
             on any machine built from this configuration (roadmap M22.37). Change the file, or \
             leave out the module or the package that ships it"
        )]
        BusPolicy {
            /// The bus: `system` or `session`.
            bus: &'static str,
            /// Why, as the compiler says it whole: the file, its line and
            /// column where it has them, and the reason.
            why: String,
        },

        /// Two of atomos's own holders set the kernel two ways at every boot
        /// (`crate::kernel_set`, decision 0276 point 6): atomos's defect.
        #[error(
            "the finished image sets the kernel otherwise than atomos declares: {findings}. Each is \
             between two of atomos's own holders, so no configuration mends it: it is a defect of \
             atomos's, to be reported (decision 0276, roadmap M3.164)"
        )]
        KernelSetTwoWays {
            /// Every finding, said.
            findings: String,
        },

        /// A file the kernel is set by at boot holds a line its reader would
        /// not read or atomos cannot spell (`crate::kernel_set`).
        #[error(
            "{path} sets the kernel at every boot, and atomos cannot judge what it sets: {unread}. \
             What sets the kernel is read whole, or the image is not built (decision 0276, roadmap \
             M3.164)"
        )]
        KernelFileUnread {
            /// The file, absolute.
            path: String,
            /// The line, and why it is not read.
            unread: String,
        },
    }
}

/// Where a service's stream leads that no journal reads
/// ([`Carries::Unlogged`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unread {
    /// Nowhere: `null`, said or followed to it.
    Nowhere,
    /// A file of its own, by its path.
    File(String),
    /// A terminal its input is not.
    Terminal,
    /// A connection its input is not.
    Connection,
}

impl std::fmt::Display for Unread {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Nowhere => formatter.write_str("nowhere (null)"),
            Self::File(path) => write!(formatter, "to a file of its own, {path}"),
            Self::Terminal => formatter.write_str("to a terminal its standard input is not"),
            Self::Connection => formatter.write_str("to a connection its standard input is not"),
        }
    }
}

/// Look through the finished tree for what must not be in it.
///
/// # Errors
///
/// [`Carries`], naming the first such file. The first rather than all of them:
/// the second is nearly always the same mistake, and a build that stops says
/// what to do about one thing.
pub fn fit_to_ship(image: &Rootfs) -> Result<(), Carries> {
    let first_key = first_holding_a_private_key(image);
    for (path, entry) in image.entries() {
        fits_alone(path, entry, first_key == Some(path))?;
        if path.starts_with(SSHD_PARTS) && !matches!(entry.content, Content::Directory) {
            return Err(Carries::OverSshd {
                path: format!("/{path}"),
                by: shipped_by(image, path).map_or_else(
                    || "no package ships it".to_owned(),
                    |package| format!("shipped by {package}"),
                ),
            });
        }
    }
    no_file_raises_a_privilege(image)?;
    every_owner_is_defined(image)?;
    every_bus_service_is_systemd_s(image)?;
    every_bus_policy_compiles(image)?;
    no_unit_in_a_packaged_ones_place(image)?;
    no_log_of_its_own(image)?;
    every_service_starts_what_the_image_has(image)?;
    who_the_services_run_as(image)?;
    the_kiosk_logs_in_alone(image)?;
    every_console_is_declared(image)?;
    every_firmware_file_has_one_owner(image)?;
    every_state_is_classified(image)?;
    every_credential_after_its_giver(image)?;
    every_stop_reaches_its_service(image)?;
    every_ending_program_keeps_its_unit(image)?;
    every_esp_place_is_spelt_as_its_owner(image)?;
    no_boot_target_waits_for_the_network(image)?;
    no_credential_by_name_but_the_vault(image)?;
    no_boot_target_waits_for_a_card(image)?;
    every_card_waits_for_the_firewall(image)
}

/// Where `AppArmor`'s profiles are, which name the paths a service may reach
/// as the kernel names them.
const PROFILES: &str = "etc/apparmor.d/";

/// The rule of a place on the ESP, alone: no unit file or drop-in in
/// systemd's directories, and no `AppArmor` profile, names atomos's
/// directory on the running machine's ESP otherwise than by its one
/// spelling ([`atomos_init::esp::named_otherwise`]). What [`fit_to_ship`]
/// asks of the finished image.
///
/// # Errors
///
/// [`Carries::EspPlaceMisspelt`], naming the first such file in the order
/// of their paths.
pub fn every_esp_place_is_spelt_as_its_owner(image: &Rootfs) -> Result<(), Carries> {
    for (path, entry) in image.entries() {
        if !(atomos_config::schema::in_systemd_s_directories(path) || path.starts_with(PROFILES)) {
            continue;
        }
        let Content::File(contents) = &entry.content else {
            continue;
        };
        if let Some(named) = atomos_init::esp::named_otherwise(&String::from_utf8_lossy(contents)) {
            return Err(Carries::EspPlaceMisspelt {
                path: format!("/{path}"),
                named,
            });
        }
    }
    Ok(())
}

/// The rule of a boot that waits for the network, alone: no target the
/// boot's assessment waits for waits for `network-online.target`, directly
/// or through any chain of the image's units -- of any writer's, with every
/// drop-in over them (`units::waited`) -- but a unit whose wait a block of
/// its own carries (`units::waited::CARRIED`). What [`fit_to_ship`] asks of
/// the finished image.
///
/// # Errors
///
/// [`Carries::WaitsForTheNetwork`], naming the first chain found, the
/// shortest from a target of the boot.
pub fn no_boot_target_waits_for_the_network(image: &Rootfs) -> Result<(), Carries> {
    match crate::units::waited::the_boot_waits_for_the_network(image) {
        Some(chain) => Err(Carries::WaitsForTheNetwork {
            chain: chain.join(" -> "),
        }),
        None => Ok(()),
    }
}

/// OpenSSH's own directory of `sshd`'s configuration, as the image keys
/// what is in it.
const SSHD_PARTS: &str = "etc/ssh/sshd_config.d/";

/// Where dpkg keeps the list of each package's files.
const LISTS: &str = "var/lib/dpkg/info/";

/// The package whose list of files, as dpkg keeps it in `image`, names
/// `path`.
fn shipped_by(image: &Rootfs, path: &str) -> Option<String> {
    let listed = format!("/{path}");
    image
        .entries()
        .range::<str, _>((std::ops::Bound::Included(LISTS), std::ops::Bound::Unbounded))
        .map_while(|(key, entry)| Some((key.strip_prefix(LISTS)?, entry)))
        .find_map(|(list, entry)| {
            let package = list.strip_suffix(".list")?;
            let Content::File(contents) = &entry.content else {
                return None;
            };
            String::from_utf8_lossy(contents)
                .lines()
                .any(|line| line == listed)
                .then(|| package.to_owned())
        })
}

/// The rules a path answers by itself, of `path`'s `entry`, which holds a
/// private key where `a_key`: written to by anybody, a machine's identity, a
/// key.
fn fits_alone(
    path: &str,
    entry: &atomos_modulekit::rootfs::Entry,
    a_key: bool,
) -> Result<(), Carries> {
    // A link's mode is meaningless -- every symbolic link is 0777 and the
    // kernel reads the permissions of what it points at -- so the question
    // is asked of the things that have one.
    let has_a_mode = matches!(
        entry.content,
        Content::Directory | Content::File(_) | Content::HardLink(_)
    );
    // World-writable is right for one thing: a shared temporary
    // directory, where the sticky bit lets anybody create and only the
    // owner remove. On a file the bit means nothing of the kind.
    let shared = matches!(entry.content, Content::Directory) && entry.mode & 0o1000 != 0;
    if has_a_mode && entry.mode & 0o002 != 0 && !shared {
        return Err(Carries::Writable {
            path: format!("/{path}"),
            mode: entry.mode,
        });
    }

    let Content::File(contents) = &entry.content else {
        return Ok(());
    };
    if AN_IDENTITY.contains(&path) && !contents.trim_ascii().is_empty() {
        return Err(Carries::Identity {
            path: format!("/{path}"),
            remedy: if path == "etc/machine-id" {
                "Empty it: an empty one is how systemd is told to make the machine's own on \
                 its first boot"
            } else {
                "Empty it, or point it at \"/etc/machine-id\", which the machine writes on \
                 its first boot"
            },
        });
    }
    if a_key {
        return Err(Carries::Secret {
            path: format!("/{path}"),
        });
    }
    Ok(())
}

/// The rules [`fit_to_ship`] asks of each path by itself -- written to by
/// anybody, a machine's identity, a private key, a privilege raised
/// ([`no_file_raises_a_privilege`]), an owner the image does not define --
/// asked of `paths` of `image` alone: what the build lays after the
/// audit, the image's caches (`crate::image_caches`), once the package
/// tooling is out, whose database a rule of the audit reads. A path `image`
/// no longer holds was taken away, and answers nothing.
///
/// # Errors
///
/// [`Carries`], naming the first such path.
pub fn laid_after_fits(
    image: &Rootfs,
    paths: &std::collections::BTreeSet<String>,
) -> Result<(), Carries> {
    let users = defined(image, Database::Passwd);
    let groups = defined(image, Database::Group);
    for path in paths {
        let Some(entry) = image.entries().get(path) else {
            continue;
        };
        let a_key =
            matches!(&entry.content, Content::File(contents) if holds_a_private_key(contents));
        fits_alone(path, entry, a_key)?;
        if let Some(raises) = raises_a_privilege(entry) {
            return Err(Carries::RaisesPrivilege {
                path: format!("/{path}"),
                raises,
            });
        }
        owned(path, entry, (&users, &groups))?;
    }
    Ok(())
}

/// Who asked for the packages of an image: the person, by the project's
/// `packages`, and atomos, by every other step of the build that installs
/// one by name -- a module's -- or by Debian's base, which every image
/// holds (CONTRIBUTING section 12d: a package of the person's alone is told,
/// one of atomos's is refused).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Asked<'a> {
    /// The project's `packages`, each once, in its order.
    pub person: Vec<&'a str>,
    /// What every other step installs by name.
    pub atomos: Vec<&'a str>,
}

impl<'a> Asked<'a> {
    /// Who asked for what `plan` installs, of `config`: the one step that
    /// installs the project's `packages` names each of them once, so a
    /// name any other step installs as well is atomos's too (as
    /// [`crate::disabled`] counts it).
    #[must_use]
    pub fn of(config: &'a Config, plan: &'a Plan) -> Self {
        // Each once: the configuration refuses a name it lists twice.
        let person: Vec<&str> = config
            .packages
            .iter()
            .map(|package| package.value.as_str())
            .collect();
        let mut atomos: Vec<&str> = plan
            .steps
            .iter()
            .flat_map(|planned| planned.step.installs.iter().map(String::as_str))
            .collect();
        for name in &person {
            if let Some(at) = atomos.iter().position(|installed| installed == name) {
                atomos.remove(at);
            }
        }
        Self { person, atomos }
    }
}

/// Every service unit of `image`, the machine's manager's and a person's
/// -- of any writer's, a template among them, with every drop-in over it,
/// and its manager's defaults for what it leaves unsaid -- sends its
/// standard output and its standard error to the journal, or to the
/// terminal or the connection its standard input is (CONTRIBUTING section
/// 12d), or is a unit of a package only the person asked for, `asked`
/// saying who asked for what: that one the build tells rather than
/// refuses. What the build asks of the finished image beside
/// [`fit_to_ship`].
///
/// Verifies: REQ-BUILD-13, STD-DIAG-04, class P: the build refuses to
/// make an image that holds a service of atomos's whose stream no journal
/// reads, held to a model of how systemd reads its units, so no image that
/// ships holds one.
///
/// # Errors
///
/// [`Carries::Unlogged`], naming the first such unit of atomos's -- the
/// machine's before a person's, each in the order of their names -- and
/// its standard output before its standard error; [`Carries::Database`],
/// for a dpkg database that does not read where a unit is to be judged by
/// its package.
pub fn every_service_logs_to_the_journal(
    image: &Rootfs,
    asked: &Asked<'_>,
) -> Result<Vec<Warning>, Carries> {
    let mut found = Vec::new();
    for manager in Manager::BOTH {
        let defaults = crate::units::defaults(image, manager);
        for unit in &services_of(image, manager) {
            let streams = unit.streams(&defaults);
            for (stream, key, output, by) in [
                (
                    "standard output",
                    "StandardOutput",
                    &streams.output,
                    &streams.output_by,
                ),
                (
                    "standard error",
                    "StandardError",
                    &streams.error,
                    &streams.error_by,
                ),
            ] {
                let name = unit.path.rsplit('/').next().unwrap_or_default();
                // Errors that follow the output where it leads are the
                // output's finding: one line mends both.
                let follows = stream == "standard error"
                    && streams.error == streams.output
                    && streams.error_by.ends_with(&streams.output_by)
                    && !streams.output_by.is_empty();
                match unread(&streams.input, output).filter(|_| !follows) {
                    // The journal's own daemon, and only its words that go
                    // nowhere.
                    Some(Unread::Nowhere) if THE_JOURNAL.contains(&name) => {}
                    Some(lead) => {
                        found.push((unit.path.clone(), manager, stream, key, lead, said_by(by)));
                    }
                    None => {}
                }
            }
        }
    }
    if found.is_empty() {
        return Ok(Vec::new());
    }
    let alone = the_person_s_alone(image, asked)?;
    let owners = owners(image, found.iter().map(|(unit, ..)| unit.as_str()));
    let mut told = Vec::new();
    for (unit, manager, stream, key, lead, by) in found {
        match owners.get(&unit).filter(|package| alone.contains(*package)) {
            Some(package) => told.push(Warning::new(
                &warnings::STREAM_PAST_THE_JOURNAL,
                told_of(&unit, package, manager, (stream, key), &lead, &by),
            )),
            None => {
                return Err(Carries::Unlogged {
                    unit,
                    stream,
                    lead,
                    by,
                });
            }
        }
    }
    Ok(told)
}

/// What the warning of a unit of `package`, a package the person alone
/// asked for, says: the unit, the stream, where it leads and the lines
/// that lead it there, what is lost, and the drop-in that sends it to the
/// journal -- `key` the stream's setting.
fn told_of(
    unit: &str,
    package: &str,
    manager: Manager,
    (stream, key): (&str, &str),
    lead: &Unread,
    by: &str,
) -> String {
    let name = unit.rsplit('/').next().unwrap_or_default();
    let directory = match manager {
        Manager::System => "/etc/systemd/system",
        Manager::User => "/etc/systemd/user",
    };
    format!(
        "{unit:?} of {package}, which the project's `packages` brings, sends its {stream} \
         {lead} by {by}: what it says there is in no journal, and the machine's logs and \
         `journalctl -u {name}` hold none of it. A drop-in {directory}/{name}.d/journal.conf \
         holding `[Service]` and `{key}=journal` sends it to the journal"
    )
}

/// The lines that lead a stream where it leads, as a finding names them:
/// each `key=value in file`, in the order they are followed. A stream no
/// journal reads always has one: systemd's own defaults lead to the
/// journal, so only a line leads anywhere else.
fn said_by(lines: &[crate::units::Line]) -> String {
    lines
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", then ")
}

/// The packages on the disk only the person asked for: those the
/// project's `packages` bring -- each, and what it depends on, transitively
/// -- that neither another step's nor Debian's base brings, the base every
/// package `Essential: yes` or `Priority: required` (as
/// [`crate::resolve::root`] takes it).
fn the_person_s_alone(
    image: &Rootfs,
    asked: &Asked<'_>,
) -> Result<std::collections::BTreeSet<String>, Carries> {
    let database = |why| Carries::Database { why };
    let text = String::from_utf8_lossy(image.read(status::PATH).unwrap_or_default()).into_owned();
    let packages = status::read(&text).map_err(database)?;
    let base = packages.iter().filter(|package| {
        package.status.state.files_on_disk()
            && (package.simple("Essential") == Some("yes")
                || package.simple("Priority") == Some("required"))
    });
    let atomos: Vec<&str> = asked
        .atomos
        .iter()
        .copied()
        .chain(base.map(|package| package.name))
        .collect();
    let theirs = crate::disabled::brought_by(image, &atomos).map_err(database)?;
    Ok(crate::disabled::brought_by(image, &asked.person)
        .map_err(database)?
        .into_keys()
        .filter(|package| !theirs.contains_key(package))
        .collect())
}

/// The package each of `units` is of, by the lists of their files dpkg
/// keeps, each by its path as the image keys it (`/` and its path); a unit
/// no package lists is atomos's own, written by the build. A package
/// listing a file under `/lib` names the one under `/usr/lib` it is, as
/// Debian's merged `/usr` lays it.
fn owners<'a>(
    image: &Rootfs,
    units: impl Iterator<Item = &'a str>,
) -> std::collections::BTreeMap<String, String> {
    let wanted: std::collections::BTreeSet<&str> = units.collect();
    let mut owners = std::collections::BTreeMap::new();
    let lists = "var/lib/dpkg/info/";
    for (path, entry) in image
        .entries()
        .range(lists.to_owned()..)
        .take_while(|(path, _)| path.starts_with(lists))
    {
        let (Some(listed), Content::File(list)) =
            (path[lists.len()..].strip_suffix(".list"), &entry.content)
        else {
            continue;
        };
        let package = listed.split(':').next().unwrap_or(listed);
        for line in String::from_utf8_lossy(list).lines() {
            let merged = line
                .strip_prefix("/lib/")
                .map(|rest| format!("/usr/lib/{rest}"));
            for file in [Some(line.to_owned()), merged].into_iter().flatten() {
                if wanted.contains(file.as_str()) {
                    owners.entry(file).or_insert_with(|| package.to_owned());
                }
            }
        }
    }
    owners
}

/// The journal's own daemon, by the names of its units: the machine's
/// journal and a namespace's. What it says cannot go through itself, so
/// its unit sends its streams nowhere and journald says its own words to
/// the kernel's log buffer, which it reads back into the journal
/// (systemd-journald.service(8)): the one service the rule of the journal
/// is about rather than for -- for a stream that goes nowhere, and no
/// other lead.
const THE_JOURNAL: [&str; 2] = ["systemd-journald.service", "systemd-journald@.service"];

/// Where a stream that leads to `output`, beside an input from `input`,
/// goes unread by the journal; `None` where the journal reads it, or where
/// it is the stream its input is -- the same terminal or connection, a
/// conversation with a person or a peer. A file is never one: systemd
/// holds a file to be no stream both ways (`service_fix_stdio`).
fn unread(input: &Input, output: &Output) -> Option<Unread> {
    match output {
        Output::Journal => None,
        Output::Terminal if *input == Input::Terminal => None,
        Output::Connection(connection) if *input == Input::Connection(connection.clone()) => None,
        Output::Terminal => Some(Unread::Terminal),
        Output::Connection(_) => Some(Unread::Connection),
        Output::File(path) => Some(Unread::File(path.clone())),
        Output::Nowhere => Some(Unread::Nowhere),
    }
}

/// Where the devices' firmware lies, as the image keys it.
const FIRMWARE: &str = "usr/lib/firmware/";

/// Where dpkg keeps the list of each package's files, and its alternatives.
const DPKG_LISTS: &str = "var/lib/dpkg/info/";
const DPKG_ALTERNATIVES: &str = "var/lib/dpkg/alternatives/";

/// Every file and link under `/usr/lib/firmware` has one owner: the kernel
/// step's record, with the bytes it reaches, or a package (the rule "A
/// firmware file nobody laid" of this module). What [`fit_to_ship`] asks of the finished
/// image.
///
/// # Errors
///
/// [`Carries::Firmware`], naming the first path that has none, or two, or
/// other bytes than the record names.
pub fn every_firmware_file_has_one_owner(image: &Rootfs) -> Result<(), Carries> {
    let entries = image.entries();
    let recorded: std::collections::BTreeMap<String, String> = entries
        .get(FIRMWARE_RECORD.trim_start_matches('/'))
        .and_then(|entry| match &entry.content {
            Content::File(contents) => Some(String::from_utf8_lossy(contents).into_owned()),
            _ => None,
        })
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once("  "))
        .map(|(sha256, path)| (path.trim_start_matches('/').to_owned(), sha256.to_owned()))
        .collect();
    let packaged = packaged_paths(image);
    // Each file's SHA-256 once, however many links reach it.
    let mut digests: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let below = entries
        .range::<str, _>((
            std::ops::Bound::Included(FIRMWARE),
            std::ops::Bound::Unbounded,
        ))
        .take_while(|(path, _)| path.starts_with(FIRMWARE));
    for (path, entry) in below {
        if matches!(entry.content, Content::Directory) {
            continue;
        }
        let carries = |why: String| Carries::Firmware {
            path: format!("/{path}"),
            why,
        };
        match (recorded.get(path.as_str()), packaged.get(path.as_str())) {
            (Some(_), Some(owner)) => {
                return Err(carries(format!(
                    "is named by the firmware's record and installed by a package ({owner}): two \
                     owners"
                )));
            }
            (None, Some(_)) => {}
            (None, None) => match reached(image, path) {
                // A link that reaches a directory of the firmware's holds
                // no bytes; the files below it are asked at their own
                // paths. One that reaches out of it would let the kernel
                // load what no claim holds.
                Some(Reached::Directory(directory)) if directory.starts_with(FIRMWARE) => {}
                _ => {
                    return Err(carries(
                        "is named by neither the firmware's record nor a package's list or \
                         alternatives"
                            .to_owned(),
                    ));
                }
            },
            (Some(sha256), None) => {
                let laid = match reached(image, path) {
                    Some(Reached::File(file, bytes)) => {
                        digests
                            .entry(file)
                            .or_insert_with(|| {
                                atomos_hexadecimal::encode(atomos_cryptography::digest::content(
                                    bytes,
                                ))
                            })
                            .as_str()
                            == sha256.as_str()
                    }
                    _ => false,
                };
                if !laid {
                    return Err(carries(
                        "is not what the firmware's record names: its bytes are not the ones \
                         laid, or it reaches no file"
                            .to_owned(),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// What a path of the image reaches.
enum Reached<'a> {
    /// A file: its path, as the image keys it, and its bytes.
    File(String, &'a [u8]),
    /// A directory, by its path as the image keys it.
    Directory(String),
}

/// What `path` reaches in `image`, every link and other name on the way
/// followed, as the kernel's loader walks it ([`Rootfs::resolve`], the one
/// walk); none where it reaches nothing, or goes round the links.
fn reached<'a>(image: &'a Rootfs, path: &str) -> Option<Reached<'a>> {
    let resolved = image.resolve(path, LastComponent::Follow).ok()?;
    let holder = resolved.holder();
    // A followed walk ends at a file or a directory: its holder is never a
    // link, and what is neither reaches nothing.
    let content = &image.entries().get(holder)?.content;
    if let Content::File(bytes) = content {
        return Some(Reached::File(holder.to_owned(), bytes));
    }
    matches!(content, Content::Directory).then_some(Reached::Directory(resolved.key))
}

/// Every path under [`FIRMWARE`] a package owns, as the image keys it --
/// every link above its last part followed, `/lib` to `usr/lib` among them
/// -- with what names it: each line of dpkg's lists of the packages' files,
/// and each link of its alternatives -- a master's, its second line, and
/// each slave's, every second line after it up to the first empty one, as
/// `update-alternatives` writes them.
fn packaged_paths(image: &Rootfs) -> std::collections::BTreeMap<String, String> {
    let below = |directory: &'static str| {
        image
            .entries()
            .range::<str, _>((
                std::ops::Bound::Included(directory),
                std::ops::Bound::Unbounded,
            ))
            .take_while(move |(key, _)| key.starts_with(directory))
            .filter_map(|(key, entry)| match &entry.content {
                Content::File(contents) => Some((key, contents)),
                _ => None,
            })
    };
    let mut owned = std::collections::BTreeMap::new();
    // A line whose path names nothing, or goes round the links, owns no
    // file: what it would name is no file under the firmware's directory
    // (and the tooling's step refuses a list of the second, Q-402).
    let mut own = |line: &str, owner: &str| {
        if let Ok(path) = image.resolve(line.trim(), LastComponent::Keep)
            && path.key.starts_with(FIRMWARE)
        {
            owned.insert(path.key, format!("/{owner}"));
        }
    };
    let lists = below(DPKG_LISTS).filter(|(key, _)| key.strip_suffix(".list").is_some());
    for (list, contents) in lists {
        for line in String::from_utf8_lossy(contents).lines() {
            own(line, list);
        }
    }
    for (alternative, contents) in below(DPKG_ALTERNATIVES) {
        let text = String::from_utf8_lossy(contents);
        let mut lines = text.lines().skip(1);
        let master = lines.next();
        let slaves = lines.take_while(|line| !line.is_empty()).skip(1).step_by(2);
        for line in master.into_iter().chain(slaves) {
            own(line, alternative);
        }
    }
    owned
}

/// The keyrings that give a unit its credentials: where each answers, and
/// the unit until which nothing answers there -- the early unit for its own
/// socket, and for the keyring's the vault's gate, which looks once the
/// keyring is ready whether it gives anything (Q-499).
const GIVERS: [(&str, &str); 2] = [(GIVE, OPENED_UNIT), (EARLY_GIVE, EARLY_UNIT)];

/// The twelfth rule, alone: every service unit of `image` -- of any
/// writer's, a template among them, with every drop-in over it -- that
/// loads a credential from a keyring is ordered after the unit until which
/// nothing answers there -- the vault's gate for the keyring's socket, the
/// early unit for its own (STD-SEC-77). What [`fit_to_ship`] asks of the finished image.
///
/// Verifies: STD-SEC-77, class C: the build refuses to make an image that
/// holds such a unit, so no image that ships can.
///
/// # Errors
///
/// [`Carries::Unordered`], naming the first such unit in the order of their
/// names.
pub fn every_credential_after_its_giver(image: &Rootfs) -> Result<(), Carries> {
    for unit in &services(image) {
        let after = unit.unit.dependencies("After");
        let unordered = ["LoadCredential", "LoadCredentialEncrypted"]
            .into_iter()
            .flat_map(|key| unit.service.assigned(key))
            .find_map(|value| {
                let (credential, source) = value.split_once(':')?;
                let (socket, giver) = GIVERS.into_iter().find(|(socket, _)| source == *socket)?;
                (!after.iter().any(|name| name == giver)).then(|| Carries::Unordered {
                    unit: unit.path.clone(),
                    credential: credential.to_owned(),
                    socket,
                    giver,
                })
            });
        if let Some(refusal) = unordered {
            return Err(refusal);
        }
    }
    Ok(())
}

/// The rule of a program's last lines, alone: every service unit of
/// `image` -- of any writer's, a template among them, with every drop-in
/// over it -- that runs a program of atomos's ([`atomos_programs::PROGRAMS`])
/// in a process that ends by itself withholds the variable that names the
/// stream to journald ([`atomos_journal::STREAM`]), so that the program says
/// its entries by the stream, whose unit journald knows as it is opened
/// (decision 0256 as amended 2026-12-26). A process ends by itself where it
/// is the program of a oneshot, of an instance for one connection, or of a
/// service a timer starts, and where it is any command beside a unit's
/// program. What [`fit_to_ship`] asks of the finished image.
///
/// # Errors
///
/// [`Carries::Unattributable`], naming the first such unit in the order of
/// their names, and its first such command.
pub fn every_ending_program_keeps_its_unit(image: &Rootfs) -> Result<(), Carries> {
    let started = started_units(image);
    // A service a timer starts, and the template of a socket that accepts.
    let ending: std::collections::BTreeSet<&str> = started
        .values()
        .filter(|(ends, _)| *ends)
        .map(|(_, service)| service.as_str())
        .collect();
    for unit in &services(image) {
        let withheld = unit
            .service
            .listed("UnsetEnvironment")
            .iter()
            .any(|name| name == atomos_journal::STREAM);
        if withheld {
            continue;
        }
        let name = unit.path.rsplit('/').next().unwrap_or_default();
        let ends = unit.service.last("Type") == Some("oneshot") || ending.contains(name);
        let found = ran(unit).into_iter().find(|(key, program)| {
            (ends || key != "ExecStart")
                && atomos_programs::PROGRAMS
                    .iter()
                    .any(|ours| ours.path == program)
        });
        if let Some((key, program)) = found {
            return Err(Carries::Unattributable {
                unit: unit.path.clone(),
                program,
                key,
            });
        }
    }
    Ok(())
}

/// The program of each command `unit` runs, by the key that runs it, as
/// systemd reads its lines ([`atomos_unit_file::command::commands`]): an empty
/// assignment takes back each command of its key before it, a command a
/// shell runs (`|`) is the shell's, and a line systemd does not read as
/// written names no program here.
fn ran(unit: &Loaded) -> Vec<(String, String)> {
    let at = unit.path.trim_start_matches('/');
    let of = crate::units::reader::unit_of(at, at);
    let mut out: Vec<(String, String)> = Vec::new();
    for key in crate::units::STARTS {
        for value in unit.service.assigned(key) {
            if value.trim().is_empty() {
                out.retain(|(said, _)| said != key);
                continue;
            }
            // The assignment's value, read already by the one reader of unit
            // files: its commands, none of a value systemd does not read.
            let programs = atomos_unit_file::command::commands(value, &of)
                .into_iter()
                .flatten()
                .filter(|command| !command.prefixes.contains('|'))
                .filter_map(|command| command.words.into_iter().next());
            out.extend(programs.map(|program| ((*key).to_owned(), program)));
        }
    }
    out
}

/// What each timer, socket and path unit of `image` starts, by the unit's
/// name, each loaded as systemd loads it ([`crate::units::sections`]: the
/// machine's file before a package's, its drop-ins read, a unit masked
/// starting nothing): a socket's `Service=`, a timer's or a path unit's
/// `Unit=` (systemd.socket(5), systemd.timer(5), systemd.path(5)), or the
/// service of its own name -- `<name>@.service`, the template of an
/// instance for each connection, for a socket that accepts -- each with
/// whether what it starts is a run that ends by itself: a timer's, or an
/// instance for one connection.
fn started_units(image: &Rootfs) -> std::collections::BTreeMap<String, (bool, String)> {
    let mut out = std::collections::BTreeMap::new();
    for (kind, section, key) in [
        ("timer", "Timer", "Unit"),
        ("socket", "Socket", "Service"),
        ("path", "Path", "Unit"),
    ] {
        for (name, own) in crate::units::sections(image, kind, section) {
            let stem = name.trim_end_matches(&format!(".{kind}")).to_owned();
            let accepts = kind == "socket" && own.last("Accept").is_some_and(crate::units::yes);
            let started = own.last(key).map_or_else(
                || {
                    if accepts {
                        format!("{stem}@.service")
                    } else {
                        format!("{stem}.service")
                    }
                },
                str::to_owned,
            );
            out.insert(name, (kind == "timer" || accepts, started));
        }
    }
    out
}

/// The rule of a credential taken by its name, alone: every service unit of
/// `image` -- of any writer's, a template among them, with every drop-in over
/// it -- loads each credential from an absolute path once every assignment is
/// read (an empty one resets the list): none by its name, an import or a
/// `LoadCredential=` without one, but `atomos.vault` imported by its name for
/// the keyring ([`atomos_config::schema::vault::IMPORTED`]). What
/// [`fit_to_ship`] asks of the finished image: class C, the build refuses to
/// make an image that holds such a unit, so no image that ships can.
///
/// # Errors
///
/// [`Carries::TakenByName`], naming the first such unit in the order of
/// their names, and its first such credential.
pub fn no_credential_by_name_but_the_vault(image: &Rootfs) -> Result<(), Carries> {
    use atomos_config::schema::vault::IMPORTED;
    // A credential's name, before the path or the new name after a colon.
    let named = |value: &str| -> String {
        value
            .split_once(':')
            .map_or(value, |(name, _)| name)
            .trim()
            .to_owned()
    };
    for unit in &services(image) {
        let imported = unit
            .service
            .values("ImportCredential")
            .into_iter()
            .map(|value| ("ImportCredential", value));
        let loaded = ["LoadCredential", "LoadCredentialEncrypted"]
            .into_iter()
            .flat_map(|setting| {
                unit.service
                    .values(setting)
                    .into_iter()
                    .map(move |value| (setting, value))
            })
            .filter(|(_, value)| {
                value
                    .split_once(':')
                    .is_none_or(|(_, source)| !source.trim().starts_with('/'))
            });
        if let Some((setting, credential)) = imported
            .chain(loaded)
            .map(|(setting, value)| (setting, named(value)))
            .find(|(_, credential)| credential != IMPORTED)
        {
            return Err(Carries::TakenByName {
                unit: unit.path.clone(),
                setting,
                credential,
            });
        }
    }
    Ok(())
}

/// The kiosk's unit, where the image has it, is the one unit of the image
/// that opens a login session on a console: no desktop's session and no
/// greeter's beside it (the owner, 2026-12-22).
///
/// # Errors
///
/// [`Carries::KioskBeside`], naming the first other such unit in the
/// order of their names.
pub fn the_kiosk_logs_in_alone(image: &Rootfs) -> Result<(), Carries> {
    let kiosk = format!("/{WRITTEN}{}.service", atomos_config::schema::kiosk::UNIT);
    let services = services(image);
    if !services.iter().any(|unit| unit.path == kiosk) {
        return Ok(());
    }
    let on_a_console = |unit: &&Loaded| {
        unit.path != kiosk
            && unit
                .service
                .last("PAMName")
                .is_some_and(|name| !name.is_empty())
            && unit
                .service
                .last("TTYPath")
                .is_some_and(|path| !path.is_empty())
    };
    match services.iter().find(on_a_console) {
        None => Ok(()),
        Some(other) => Err(Carries::KioskBeside {
            kiosk,
            other: other.path.clone(),
        }),
    }
}

/// systemd's own program, PID 1 of every image: where it is, systemd's
/// units are.
const SYSTEMD: &str = "/usr/lib/systemd/systemd";

/// The consoles' rule, alone: the units of `image` that hold a terminal
/// (the image's whole set, as systemd loads them, each with every drop-in
/// over it) are the declared ones -- each of [`CONSOLES`] where it is,
/// running what it is declared to run, every one of them systemd brings to
/// every image it starts among them, and the sessions the unit builder
/// writes for a program whose manifest opens one on its console, which
/// systemd opens through PAM without asking anything. So no unit that
/// holds a terminal starts a text login on a console of an image
/// (D-20261226-1715): neither a getty, which holds its line as its terminal
/// or is given it by name, nor a login of any other program. What it
/// cannot see is a template's program given its line by the instance's
/// name alone (`%I`) with no terminal said of it; the gettys' own templates
/// are not unpacked.
///
/// Verifies: REQ-LOGIN-169, class C: the build refuses to make an image
/// that holds another, so no image that ships can.
///
/// # Errors
///
/// [`Carries::Undeclared`], naming the first other such unit in the order
/// of their names; [`Carries::ConsoleChanged`], naming the first declared
/// one that runs something else; [`Carries::GreeterLogsIn`], naming the
/// login screen's session where it could log somebody in; or
/// [`Carries::ConsoleMissing`], naming the first of systemd's declared ones
/// the image lacks.
pub fn every_console_is_declared(image: &Rootfs) -> Result<(), Carries> {
    let holding: Vec<Loaded> = services(image)
        .into_iter()
        .filter(Loaded::holds_a_terminal)
        .collect();
    for unit in &holding {
        if unit.is_a_builder_s_session() {
            if console_session(unit.name())
                .is_some_and(|session| session.kind == SessionKind::Greeter)
            {
                the_login_screen_s_logs_nobody_in(image, unit)?;
            }
            continue;
        }
        let Some(console) = CONSOLES.iter().find(|console| console.unit == unit.name()) else {
            return Err(Carries::Undeclared {
                unit: unit.path.clone(),
            });
        };
        let runs = unit.service.listed("ExecStart");
        if runs != console.runs {
            return Err(Carries::ConsoleChanged {
                unit: unit.path.clone(),
                runs,
                declared: console.runs,
            });
        }
    }
    // systemd's own are every image's that systemd starts: its PID 1 is
    // there.
    let started_by_systemd = image.exists(SYSTEMD);
    match CONSOLES.iter().find(|console| {
        started_by_systemd
            && console.every_image
            && !holding.iter().any(|unit| unit.name() == console.unit)
    }) {
        Some(missing) => Err(Carries::ConsoleMissing {
            unit: missing.unit,
            carries: missing.carries,
        }),
        None => Ok(()),
    }
}

/// What a shell of no login is: an account whose shell is one of these
/// runs no command a person types (nologin(8), false(1)).
const NO_SHELL: &[&str] = &[
    "/usr/sbin/nologin",
    "/sbin/nologin",
    "/bin/false",
    "/usr/bin/false",
];

/// The login screen's session, held to what makes it log nobody in (the
/// coordinator's ruling of 2026-12-27 on D-20261226-1715): a session of
/// logind's greeter class ([`GREETER_SESSION_CLASS`]); running the
/// compositor in greeter mode and nothing else ([`GREETER_SESSION_RUNS`]),
/// which serves the login screen's unit alone; as an account of its own,
/// not root's, whose shell is none ([`NO_SHELL`]); through a PAM service
/// that authenticates nobody -- no `auth` line and nothing included, so
/// the login daemon alone authenticates. That no getty or login holds a
/// console beside it is [`every_console_is_declared`]'s own rule.
fn the_login_screen_s_logs_nobody_in(image: &Rootfs, unit: &Loaded) -> Result<(), Carries> {
    let refused = |why: String| {
        Err(Carries::GreeterLogsIn {
            unit: unit.path.clone(),
            why,
        })
    };
    let class = format!("XDG_SESSION_CLASS={GREETER_SESSION_CLASS}");
    if !unit.service.listed("Environment").contains(&class) {
        return refused(format!(
            "its session is not said to be of the class {class}"
        ));
    }
    let runs = unit.service.listed("ExecStart");
    if runs != GREETER_SESSION_RUNS {
        return refused(format!(
            "it runs {runs:?}, not {GREETER_SESSION_RUNS:?} alone"
        ));
    }
    let user = unit.service.last("User").unwrap_or("root").trim();
    let shell = table(image, Database::Passwd).and_then(|text| {
        passwd::entries(&text)
            .find(|entry| entry.name == user)
            .map(|entry| (entry.uid, entry.shell.to_owned()))
    });
    match shell {
        Some((uid, shell)) if uid != 0 && NO_SHELL.contains(&shell.as_str()) => {}
        Some((uid, shell)) => {
            return refused(format!(
                "its account {user}, id {uid}, has the shell {shell:?}: it must be an account of \
                 its own, not root's, with none"
            ));
        }
        None => return refused(format!("its account {user} is not in /etc/passwd")),
    }
    let service = unit.service.last("PAMName").unwrap_or_default().trim();
    let path = format!("etc/pam.d/{service}");
    let Some(Content::File(contents)) = image.entries().get(&path).map(|entry| &entry.content)
    else {
        return refused(format!("its PAM service /{path} is no file"));
    };
    let text = String::from_utf8_lossy(contents);
    if let Some(line) = text.lines().map(str::trim).find(|line| {
        let first = line.split_whitespace().next().unwrap_or_default();
        first.trim_start_matches('-') == "auth" || first.starts_with('@')
    }) {
        return refused(format!(
            "its PAM service /{path} says {line:?}: it may authenticate nobody, the login \
             daemon alone does"
        ));
    }
    Ok(())
}

/// The rule of a file that raises a privilege, alone: no file of `image`
/// that is not a directory is set-user-ID or set-group-ID, and none carries
/// file capabilities (decision 0325) -- a security invariant of class S,
/// with no exception. What [`fit_to_ship`] asks of the finished image, and
/// what the modules' test asks of the examples they build, so that a module
/// that writes such a file is caught before an image is.
///
/// # Errors
///
/// [`Carries::RaisesPrivilege`], naming the first such file in the order of
/// their names.
pub fn no_file_raises_a_privilege(image: &Rootfs) -> Result<(), Carries> {
    for (path, entry) in image.entries() {
        if let Some(raises) = raises_a_privilege(entry) {
            return Err(Carries::RaisesPrivilege {
                path: format!("/{path}"),
                raises,
            });
        }
    }
    Ok(())
}

/// What `entry` carries that raises the privilege of whoever runs it, as a
/// refusal says it: a file's set-user-ID or set-group-ID bit, or its
/// capabilities. A directory's set-group-ID bit hands down its group and
/// raises nothing.
fn raises_a_privilege(entry: &atomos_modulekit::rootfs::Entry) -> Option<String> {
    if matches!(entry.content, Content::Directory) {
        return None;
    }
    if entry.mode & crate::unprivileged::SET_ID != 0 {
        return Some(format!(
            "is set-user-ID or set-group-ID ({:04o})",
            entry.mode & 0o7777
        ));
    }
    entry
        .xattrs
        .contains_key(crate::unprivileged::CAPABILITY)
        .then(|| "carries file capabilities (security.capability)".to_owned())
}

/// Where the system bus reads the services it may start, under any of its
/// prefixes: `/usr/share`, `/usr/local/share`, `/lib`.
const SYSTEM_SERVICES: &str = "dbus-1/system-services/";

/// Where a person's bus reads the services it may start, under any of its
/// prefixes.
const SESSION_SERVICES: &str = "dbus-1/services/";

/// The one directory a person's bus reads (`atomos_bus::launcher`'s
/// `SERVICES`), as the image keys it: its files, no deeper, are the names
/// the bus starts.
const PERSON_S_SERVICES: &str = "usr/share/dbus-1/services/";

/// Every service file of either bus is one a bus starts its service by
/// (`atomos_dbus::service::read`): text, no longer than the reader reads,
/// named for its name, naming its systemd unit (`SystemdService=`) but
/// systemd's own; a person's bus's names a unit a person's instance can be
/// made of, and the directory a person's bus reads holds no more names
/// than it starts (`atomos_dbus::service::MOST`) -- read through a link as
/// the bus reads it; a link to nothing is a file the bus never reads. So
/// the launcher leaves out nothing of a release image's.
///
/// Verifies: REQ-SEC-3, class S: the build refuses an image that holds a
/// service file only D-Bus's set-user-ID activation helper could start
/// (decision 0325), so no image that ships needs the helper.
fn every_bus_service_is_systemd_s(image: &Rootfs) -> Result<(), Carries> {
    let mut person_s = Vec::new();
    for (path, entry) in image.entries() {
        let session = path.contains(SESSION_SERVICES);
        if !(session || path.contains(SYSTEM_SERVICES)) || !path.ends_with(".service") {
            continue;
        }
        let contents = match &entry.content {
            Content::File(contents) => Some(contents.as_slice()),
            Content::HardLink(_) | Content::Symlink(_) => crate::deliver::file(image, path)
                .ok()
                .flatten()
                .map(|(_, contents)| contents),
            Content::Directory => None,
        };
        let Some(contents) = contents else {
            continue;
        };
        let refused = |why: String| Carries::Unactivatable {
            path: format!("/{path}"),
            why,
        };
        let text = std::str::from_utf8(contents)
            .map_err(|error| refused(format!("it is no text: {}", atomos_error::said(&error))))?;
        let file_name = path.rsplit('/').next().unwrap_or_default();
        let read =
            service::read(file_name, text).map_err(|error| refused(atomos_error::said(&error)))?;
        if let (true, Activation::Unit(unit)) = (session, &read.activation) {
            atomos_peer::unit::person_instance(unit, u32::MAX)
                .map_err(|error| refused(atomos_error::said(&error)))?;
        }
        if path
            .strip_prefix(PERSON_S_SERVICES)
            .is_some_and(|rest| !rest.contains('/'))
            && matches!(read.activation, Activation::Unit(_))
        {
            person_s.push(path);
        }
    }
    match person_s.get(service::MOST) {
        Some(past) => Err(Carries::PastActivatable {
            path: format!("/{past}"),
        }),
        None => Ok(()),
    }
}

/// The rule of a bus's policy, alone: the policy files of the system bus,
/// then of the session bus, as `image` holds them -- read where the bus
/// reads them, through every link -- compile with the accounts of the
/// image's own `/etc/passwd` and `/etc/group`, by the compiler atomos's
/// bus runs as it starts (roadmap M22.37). What [`fit_to_ship`] asks of
/// the finished image.
///
/// Verifies: M22.37, class C: the build refuses to make an image whose
/// bus would not start for its policy, so no image that ships has one.
///
/// # Errors
///
/// [`Carries::BusPolicy`], naming the bus and saying the compiler's
/// refusal whole: the first file that does not compile, the place and why.
pub fn every_bus_policy_compiles(image: &Rootfs) -> Result<(), Carries> {
    use atomos_bus_policy::{Accounts, Scope, compile};

    let sources = BusPolicyFiles(image);
    for scope in [Scope::System, Scope::Session] {
        let refused = |error: atomos_bus_policy::Error| Carries::BusPolicy {
            bus: scope.word(),
            why: atomos_error::said(&error),
        };
        let accounts = Accounts::read(&sources).map_err(refused)?;
        compile(scope, &sources, &accounts).map_err(refused)?;
    }
    Ok(())
}

/// An image's tree as a bus's policy is read from it: a path absolute,
/// as the machine names it, every symbolic link on the way followed, its
/// last component's too, and a hard link read as the file it names -- the
/// one way a build and its tests read an image's policy files.
#[derive(Debug)]
pub struct BusPolicyFiles<'a>(pub &'a Rootfs);

impl atomos_bus_policy::Sources for BusPolicyFiles<'_> {
    fn file(&self, path: &str) -> Result<Option<Vec<u8>>, std::io::Error> {
        crate::deliver::file(self.0, path)
            .map(|found| found.map(|(_, contents)| contents.to_vec()))
            .map_err(std::io::Error::other)
    }

    fn directory(&self, path: &str) -> Result<Vec<String>, std::io::Error> {
        let Some(key) = crate::deliver::directory(self.0, path).map_err(std::io::Error::other)?
        else {
            return Ok(Vec::new());
        };
        Ok(self
            .0
            .under(&key)
            .into_iter()
            .filter_map(|(below, _)| {
                let name = below.strip_prefix(key.as_str())?.strip_prefix('/')?;
                (!name.contains('/')).then(|| name.to_owned())
            })
            .collect())
    }
}

/// The eleventh rule, alone: every state directory a service unit of `image`
/// names -- of any writer's, with every drop-in over it -- is one the state
/// model knows (decision 0094), and the unit of each kept place keeps it as
/// the model writes it. What [`fit_to_ship`] asks of the finished image, and
/// what the modules' test of the state model asks of the units every module
/// writes, so that a unit no image of the tests' builds is caught before an
/// image is.
///
/// # Errors
///
/// [`Carries::Unclassified`] or [`Carries::Unkept`], naming the first such
/// unit in the order of their names.
pub fn every_state_is_classified(image: &Rootfs) -> Result<(), Carries> {
    use atomos_config::state::{OPERATOR_SERVICE, PLACES, Reach, class_in};
    for unit in &services(image) {
        let named = unit.service.listed("StateDirectory");
        let file = unit.path.rsplit('/').next().unwrap_or_default();
        let marked = unit.service.last(OPERATOR_SERVICE);
        if let Some(directory) = named
            .iter()
            .find(|directory| class_in(file, marked, directory).is_none())
        {
            return Err(Carries::Unclassified {
                unit: unit.path.clone(),
                directory: directory.clone(),
            });
        }
        let Some(place) = PLACES.iter().find(|place| place.kept_by(file)) else {
            continue;
        };
        // Named as the model says the unit reaches it: by its state
        // directory, or -- never waited for -- by a path it may write where
        // it is there, and no state directory of it.
        let directory = named
            .iter()
            .any(|directory| directory.split(':').next() == Some(place.directory()));
        let keeps = match place.reach {
            Reach::Required => directory,
            Reach::Optional => {
                !directory
                    && unit
                        .service
                        .listed("ReadWritePaths")
                        .iter()
                        .any(|path| path.strip_prefix('-') == Some(place.path))
            }
        };
        let user = unit
            .service
            .last("User")
            .filter(|user| !user.is_empty())
            .unwrap_or("root");
        // No group said: the user's own, as systemd takes it.
        let group = unit
            .service
            .last("Group")
            .filter(|group| !group.is_empty())
            .map(str::to_owned)
            .or_else(|| primary_group(image, user))
            .unwrap_or_default();
        let mode = unit
            .service
            .last("StateDirectoryMode")
            .and_then(|mode| u32::from_str_radix(mode, 8).ok())
            .unwrap_or(0o755);
        if !keeps || user != place.user || group != place.group || mode != place.mode {
            return Err(Carries::Unkept {
                unit: unit.path.clone(),
                place: place.path,
                found: format!(
                    "{}User={user}, its group {group}, StateDirectoryMode={mode:04o}",
                    match (keeps, place.reach) {
                        (true, _) => "",
                        (false, Reach::Required) => "no StateDirectory= of it, ",
                        (false, Reach::Optional) => {
                            "no ReadWritePaths=- of it beside no StateDirectory= of it, "
                        }
                    }
                ),
                written: format!("{}:{} {:04o}", place.user, place.group, place.mode),
            });
        }
    }
    Ok(())
}

/// The rule of a stop, alone: every service unit of `image` -- of any
/// writer's, with every drop-in over it -- whose commands each run the
/// first process of a PID namespace of its own (`PrivatePIDs=yes`) is
/// stopped by `SIGKILL`, the one signal the kernel gives such a process
/// from outside its namespace unasked, or says why its program answers
/// `SIGTERM` ([`STOP_ANSWERED`]). What [`fit_to_ship`] asks of the
/// finished image.
///
/// Why: the first process of a PID namespace -- each command a unit that
/// says `PrivatePIDs=yes` runs -- is given no signal from outside it that
/// it has no handler for, but
/// `SIGKILL` and `SIGSTOP` (`pid_namespaces(7)`): systemd's `SIGTERM` is
/// dropped, and systemd waits until the program ends by itself or the
/// stop's limit passes: the unit's stop limit, a minute and a half unless
/// it says another, or its start limit for a step started during the stop.
/// A halt or a shutdown during such a unit's run waited that long
/// (measurement 0358: the minimum's wait for the clock, 90 s and 120 s).
/// So every such service unit, of any writer's, with every drop-in over it,
/// is stopped by `SIGKILL` (`KillSignal=`), or says why its program answers
/// `SIGTERM` (`X-AtomosStopAnswered=`): a kiosk's program, which the
/// operator chooses and may end at it by a handler of its own, killed five
/// seconds after where it does not. What the rule does not reach: a step
/// of a oneshot whose failure is ignored (`ExecStart=-`) and that a stop
/// ends is followed by the next, which systemd starts under the stop and
/// signals not at all, bounded by the start limit alone -- in the
/// minimum's unit a read of milliseconds (measurement 0358).
///
/// # Errors
///
/// [`Carries::StopUnreached`], naming the first such unit in the order of
/// their names.
pub fn every_stop_reaches_its_service(image: &Rootfs) -> Result<(), Carries> {
    for unit in &services(image) {
        let own = unit
            .service
            .last("PrivatePIDs")
            .is_some_and(crate::units::yes);
        // An empty assignment resets it to systemd's own, SIGTERM.
        let signal = unit
            .service
            .last("KillSignal")
            .map(str::trim)
            .filter(|signal| !signal.is_empty())
            .unwrap_or("SIGTERM");
        let killed = matches!(signal, "SIGKILL" | "KILL" | "9");
        let declared = unit
            .service
            .last(STOP_ANSWERED)
            .is_some_and(|why| !why.trim().is_empty());
        if own && !killed && !declared {
            return Err(Carries::StopUnreached {
                unit: unit.path.clone(),
                signal: signal.to_owned(),
            });
        }
    }
    Ok(())
}

/// The name of the group `user` is a member of by `etc/passwd` in `image`:
/// none where either table does not say.
fn primary_group(image: &Rootfs, user: &str) -> Option<String> {
    let gid = passwd::entries(&table(image, Database::Passwd)?)
        .find(|entry| entry.name == user)?
        .gid;
    Database::Group
        .identities(&table(image, Database::Group)?)
        .find(|identity| identity.id == gid)
        .map(|identity| identity.name.to_owned())
}

/// The two rules of who a service runs as, alone (§12b): no user of the
/// moment that may leave something behind, and no unit of root's the
/// keyring gives a credential to that may reach the keyring -- asked of
/// every service unit of the tree, whoever wrote it, with every drop-in
/// over it. What [`fit_to_ship`] asks of them, and what a module's test asks
/// of the units the module wrote.
///
/// # Errors
///
/// [`Carries::LeftBehind`] or [`Carries::RootAsksTheKeyring`], naming the
/// first such unit in the order of their names.
pub fn who_the_services_run_as(image: &Rootfs) -> Result<(), Carries> {
    let services = services(image);
    no_user_of_the_moment_leaves_anything(&services)?;
    no_root_asks_the_keyring(&services)?;
    no_root_shares_the_machines_processes(&services)?;
    no_unit_sees_the_whole_of_proc_unsaid(&services)
}

/// A service unit of an image as the audit reads it, its drop-ins over it:
/// what [`who_the_services_run_as`] judges it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRead {
    /// Its name, as systemd knows it.
    pub name: String,
    /// Whether it runs as root: no user named, or root by name or number,
    /// and no user of the moment.
    pub as_root: bool,
    /// Whether it runs as a user of the moment (`DynamicUser=`).
    pub of_the_moment: bool,
    /// The program of each of its `ExecStart=` commands, in order.
    pub programs: Vec<String>,
}

/// Every service unit of `image` as the audit reads it: what a
/// differential holds to the units systemd loads of the same tree (roadmap
/// M3.142).
#[must_use]
pub fn services_read(image: &Rootfs) -> Vec<ServiceRead> {
    services(image)
        .iter()
        .map(|service| ServiceRead {
            name: service.name().to_owned(),
            as_root: service.as_root(),
            of_the_moment: service.of_the_moment(),
            programs: service.started_programs(),
        })
        .collect()
}

/// The first file, in path order, that holds a private key.
///
/// Every file read on every core, because reading every file is what this
/// costs and each is a question of its own; the files in order, so that which
/// one is named does not depend on which core got there first.
fn first_holding_a_private_key(image: &Rootfs) -> Option<&String> {
    let files: Vec<(&String, &[u8])> = image
        .entries()
        .iter()
        .filter_map(|(path, entry)| match &entry.content {
            Content::File(contents) => Some((path, contents.as_slice())),
            _ => None,
        })
        .collect();
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let share = files.len().div_ceil(cores).max(1);
    std::thread::scope(|scope| {
        let found: Vec<_> = files
            .chunks(share)
            .map(|files| {
                scope.spawn(crate::spent::accounted(move || {
                    files
                        .iter()
                        .find(|(_, contents)| holds_a_private_key(contents))
                        .map(|(path, _)| *path)
                }))
            })
            .collect();
        // The shares are in path order, so the first that found one has the
        // first there is. A share that panicked is not one that found
        // nothing, so its panic goes on.
        found.into_iter().find_map(|share| {
            share
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
    })
}

/// The ids the image's file of `database` -- `etc/passwd`, `etc/group` --
/// defines: the own id of each line that is an entry of it.
fn defined(image: &Rootfs, database: Database) -> std::collections::BTreeSet<u32> {
    table(image, database).map_or_default(|text| {
        database
            .identities(&text)
            .map(|identity| identity.id)
            .collect()
    })
}

/// The text of the image's file of `database` -- `etc/passwd`, `etc/group`,
/// its path without the leading slash, as the tree names its entries --
/// from the entries as they are: an audit is not a step, and what it reads
/// is no step's input. None where it is no file.
fn table(image: &Rootfs, database: Database) -> Option<String> {
    let name = database.path().trim_start_matches('/');
    match image.entries().get(name).map(|entry| &entry.content) {
        Some(Content::File(contents)) => Some(String::from_utf8_lossy(contents).into_owned()),
        _ => None,
    }
}

/// The integrity rule after the build's runs (M15.6): every owner a file
/// carries is root or an account or group the image defines.
fn every_owner_is_defined(image: &Rootfs) -> Result<(), Carries> {
    let users = defined(image, Database::Passwd);
    let groups = defined(image, Database::Group);
    for (path, entry) in image.entries() {
        owned(path, entry, (&users, &groups))?;
    }
    Ok(())
}

/// Whether `entry`, at `path`, belongs to root or to a user and a group of
/// `defined`'s, the image's own.
fn owned(
    path: &str,
    entry: &atomos_modulekit::rootfs::Entry,
    (users, groups): (
        &std::collections::BTreeSet<u32>,
        &std::collections::BTreeSet<u32>,
    ),
) -> Result<(), Carries> {
    let Owner { uid, gid } = entry.owner;
    if uid != 0 && !users.contains(&uid) {
        return Err(Carries::Unowned {
            path: format!("/{path}"),
            what: "user",
            id: uid,
            table: "passwd",
        });
    }
    if gid != 0 && !groups.contains(&gid) {
        return Err(Carries::Unowned {
            path: format!("/{path}"),
            what: "group",
            id: gid,
            table: "group",
        });
    }
    Ok(())
}

/// The fourth rule: no unit file written for this machine under a name a
/// package's unit has, as its file or as an alias.
fn no_unit_in_a_packaged_ones_place(image: &Rootfs) -> Result<(), Carries> {
    let directly_in = |path: &'_ str, directory: &str| -> Option<String> {
        path.strip_prefix(directory)
            .filter(|name| !name.contains('/'))
            .map(str::to_owned)
    };
    let mut shipped = std::collections::BTreeSet::new();
    for (path, entry) in image.entries() {
        let Some(name) = directly_in(path, SHIPPED) else {
            continue;
        };
        if let Content::File(contents) = &entry.content {
            for line in String::from_utf8_lossy(contents).lines() {
                if let Some(aliases) = line.trim().strip_prefix("Alias=") {
                    shipped.extend(aliases.split_whitespace().map(str::to_owned));
                }
            }
        }
        shipped.insert(name);
    }
    for (path, entry) in image.entries() {
        // A link there is what enabling makes, and an alias is a link too:
        // only a unit file of its own takes a place.
        if !matches!(entry.content, Content::File(_) | Content::HardLink(_)) {
            continue;
        }
        if let Some(name) = directly_in(path, WRITTEN)
            && shipped.contains(&name)
        {
            return Err(Carries::InPlaceOf {
                path: format!("/{path}"),
                unit: name,
            });
        }
    }
    Ok(())
}

/// The sixth rule: every service written for this machine, every drop-in
/// over one, and every service a package shipped that the image enables --
/// a link written for this machine names it, or the timer, socket or path
/// unit that starts it, as the image's preset made it -- starts programs
/// the image has: found through every link on the way, as
/// the kernel finds them, a file that may be run.
fn every_service_starts_what_the_image_has(image: &Rootfs) -> Result<(), Carries> {
    let entries = image.entries();
    let started = started_units(image);
    let mut enabled = std::collections::BTreeSet::new();
    for (path, entry) in entries {
        let Some(name) = path.strip_prefix(WRITTEN) else {
            continue;
        };
        let a_service = match name.split_once('/') {
            None => name.ends_with(".service"),
            Some((unit, file)) => {
                unit.ends_with(".service.d")
                    && !file.contains('/')
                    && std::path::Path::new(file)
                        .extension()
                        .is_some_and(|extension| extension == "conf")
            }
        };
        match &entry.content {
            Content::File(contents) if a_service => {
                starts_what_the_image_has(image, path, contents)?;
            }
            Content::Symlink(target) => enabled.extend(started_by_link(&started, target)),
            _ => {}
        }
    }
    for path in &enabled {
        if let Some(Content::File(contents)) = entries.get(path).map(|entry| &entry.content) {
            starts_what_the_image_has(image, path, contents)?;
        }
    }
    Ok(())
}

/// The package's service a link written for this machine starts, as the
/// image keys its file: the service it points at, or the one the timer,
/// socket or path unit it points at starts ([`started_units`]). None for a
/// mask, or a service of this machine's own, which is asked as a file.
fn started_by_link(
    started: &std::collections::BTreeMap<String, (bool, String)>,
    target: &str,
) -> Option<String> {
    let name = target.rsplit('/').next()?;
    let (_, kind) = name.rsplit_once('.')?;
    let service = match kind {
        "service" if target.trim_start_matches('/').starts_with(SHIPPED) => name.to_owned(),
        "timer" | "socket" | "path" => started.get(name)?.1.clone(),
        _ => return None,
    };
    Some(format!("{SHIPPED}{service}"))
}

/// That each program the unit or drop-in at `path`, of `contents`, starts is
/// in the image, and may be run.
fn starts_what_the_image_has(image: &Rootfs, path: &str, contents: &[u8]) -> Result<(), Carries> {
    let entries = image.entries();
    let text = String::from_utf8_lossy(contents);
    // A unit's own command a drop-in over it empties is never run: the
    // drop-in's lines are asked as its own.
    let emptied = match path.rsplit_once('/') {
        Some((_, name)) if name.ends_with(".service") => {
            crate::units::emptied_by_drop_ins(image, name)
        }
        _ => std::collections::BTreeSet::new(),
    };
    // A line only the machine decides is not this rule's to judge; a line
    // systemd refuses is, once what it reads before it is judged.
    let (started, _, refused) = crate::edges::started(image, path, &text);
    for crate::edges::Started {
        line,
        program,
        found,
    } in started
    {
        if line
            .split_once('=')
            .is_some_and(|(key, _)| emptied.contains(key.trim()))
        {
            continue;
        }
        // Walked by the one walk: a path that goes round the image's links
        // is refused with the links, never read as no file.
        let walked = match &found {
            Some(at) => crate::deliver::file(image, &format!("/{}", at.trim_start_matches('/'))),
            None if program.starts_with('/') => crate::deliver::file(image, &program),
            // By its name: none found, or one of the directories searched
            // goes round the image's links.
            None if !program.contains('/') => crate::units::SEARCHED
                .iter()
                .map(|directory| crate::deliver::file(image, &format!("/{directory}/{program}")))
                .find(Result::is_err)
                .unwrap_or(Ok(None)),
            None => Ok(None),
        };
        let found = walked.map_err(|why| Carries::Unresolvable {
            unit: format!("/{path}"),
            program: program.clone(),
            why: Box::new(why),
        })?;
        let why = match found {
            // By its name, where every file of it is one no one may run.
            None if !program.contains('/')
                && !crate::edges::files(image, &program, crate::units::SEARCHED).is_empty() =>
            {
                "which is not executable"
            }
            None => "which the image does not have",
            Some((at, _)) if entries.get(&at.key).is_some_and(|it| it.mode & 0o111 == 0) => {
                "which is not executable"
            }
            Some(_) => continue,
        };
        return Err(Carries::Unstartable {
            unit: format!("/{path}"),
            program,
            why,
        });
    }
    refused.map_or(Ok(()), |why| {
        Err(Carries::RefusedUnit {
            unit: format!("/{path}"),
            why,
        })
    })
}

/// The seventh rule: no unit that runs as a user of the moment may write a
/// path beside its own directories, or open `/dev/zfs`, unless it says why it
/// makes nothing that outlasts it.
fn no_user_of_the_moment_leaves_anything(services: &[Loaded]) -> Result<(), Carries> {
    for unit in services {
        let declared = unit
            .service
            .last(LEAVES_NOTHING)
            .is_some_and(|why| !why.trim().is_empty());
        if !unit.of_the_moment() || declared {
            continue;
        }
        let own: Vec<String> = [
            ("StateDirectory", "/var/lib/"),
            ("StateDirectory", "/var/lib/private/"),
            ("CacheDirectory", "/var/cache/"),
            ("CacheDirectory", "/var/cache/private/"),
            ("LogsDirectory", "/var/log/"),
            ("LogsDirectory", "/var/log/private/"),
            ("RuntimeDirectory", "/run/"),
        ]
        .into_iter()
        .flat_map(|(key, under)| {
            unit.service.listed(key).into_iter().map(move |name| {
                // `name:link` names a link to it as well, which systemd makes.
                let name = name.split(':').next().unwrap_or_default().to_owned();
                format!("{under}{name}")
            })
        })
        .collect();
        let beside = ["ReadWritePaths", "BindPaths"]
            .into_iter()
            .flat_map(|key| unit.service.listed(key))
            .map(|path| {
                // Whether its missing is no failure, and for a bound path
                // where it is seen: what is written is the path itself.
                let path = path.trim_start_matches(['-', '+']);
                path.split(':').next().unwrap_or(path).to_owned()
            })
            .find(|path| {
                !own.iter().any(|own| {
                    path == own
                        || path
                            .strip_prefix(own.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                })
            });
        let zfs = unit.service.listed("DeviceAllow").iter().any(|device| {
            // `char-misc` names every device of the class `/dev/zfs` is of.
            device == "/dev/zfs" || device == "char-misc"
        });
        let what = match (beside, zfs) {
            (Some(path), _) => format!("may write {path}, beside its own directories"),
            (None, true) => "may open /dev/zfs, and a dataset it made would be its".to_owned(),
            (None, false) => continue,
        };
        return Err(Carries::LeftBehind {
            unit: unit.path.clone(),
            what,
        });
    }
    Ok(())
}

/// The eighth rule: no unit given a credential by the keyring runs as root
/// and may open a socket of the family `AF_UNIX`, by which it could ask the
/// keyring itself -- and be taken for systemd.
fn no_root_asks_the_keyring(services: &[Loaded]) -> Result<(), Carries> {
    for unit in services {
        if !unit.as_root() || !unit.may_open("AF_UNIX") {
            continue;
        }
        let given = ["LoadCredential", "LoadCredentialEncrypted"]
            .into_iter()
            .flat_map(|key| unit.service.assigned(key))
            .find_map(|value| {
                let (credential, source) = value.split_once(':')?;
                let socket = [GIVE, EARLY_GIVE]
                    .into_iter()
                    .find(|socket| source == *socket)?;
                Some((credential.to_owned(), socket))
            });
        if let Some((credential, socket)) = given {
            return Err(Carries::RootAsksTheKeyring {
                unit: unit.path.clone(),
                credential,
                socket,
            });
        }
    }
    Ok(())
}

/// The ninth rule: every service unit written for the machine -- its file in
/// `/etc/systemd/system` -- that runs as root runs each process the first of
/// a PID namespace of its own, or says why it needs the machine's. A
/// package's unit is the package's: Debian's own run as root by the dozen.
fn no_root_shares_the_machines_processes(services: &[Loaded]) -> Result<(), Carries> {
    let written = format!("/{WRITTEN}");
    for unit in services {
        if !unit.path.starts_with(&written) || !unit.as_root() {
            continue;
        }
        let own = unit
            .service
            .last("PrivatePIDs")
            .is_some_and(crate::units::yes);
        let declared = unit
            .service
            .last(MACHINE_PIDS)
            .is_some_and(|why| !why.trim().is_empty());
        if !own && !declared {
            return Err(Carries::RootSharesProcesses {
                unit: unit.path.clone(),
            });
        }
    }
    Ok(())
}

/// The tenth rule: every service unit written for the machine that keeps the
/// baseline (§12) -- `NoNewPrivileges=yes` -- keeps `ProcSubset=pid` of it,
/// or says why it lifts it, as only an exception §15 grants does (decision
/// 0099): held of every unit of every image, the engine's own among them,
/// rather than of the units one module writes.
fn no_unit_sees_the_whole_of_proc_unsaid(services: &[Loaded]) -> Result<(), Carries> {
    let written = format!("/{WRITTEN}");
    for unit in services {
        let keeps_the_baseline = unit
            .service
            .last("NoNewPrivileges")
            .is_some_and(crate::units::yes);
        if !unit.path.starts_with(&written) || !keeps_the_baseline {
            continue;
        }
        let own = unit.service.last("ProcSubset") == Some("pid");
        let declared = unit
            .service
            .last(WHOLE_PROC)
            .is_some_and(|why| !why.trim().is_empty());
        if !own && !declared {
            return Err(Carries::WholeProc {
                unit: unit.path.clone(),
            });
        }
    }
    Ok(())
}

/// The fifth rule: nothing that keeps a log of its own beside the journal.
fn no_log_of_its_own(image: &Rootfs) -> Result<(), Carries> {
    let Some(status) = image.read(status::PATH) else {
        return Ok(());
    };
    let status = String::from_utf8_lossy(status);
    let database = |why| Carries::Database { why };
    // What the image carries is what dpkg keeps files of, configured or not.
    let carried: Vec<(status::Package<'_>, Vec<String>, Vec<String>)> = status::read(&status)
        .map_err(database)?
        .into_iter()
        .filter(|package| package.status.state.files_on_disk())
        .map(|package| {
            let names = package.names().map_err(database)?;
            let needs = package
                .needs()
                .map_err(database)?
                .into_iter()
                .flat_map(|relation| relation.alternatives)
                .map(|alternative| alternative.name)
                .collect();
            Ok((package, names, needs))
        })
        .collect::<Result<_, Carries>>()?;
    for (package, known_as, _) in &carried {
        let what = if package.name == ROTATES_LOGS {
            "which rotates log files"
        } else if known_as
            .iter()
            .any(|name| A_LOG_DAEMON.contains(&name.as_str()))
        {
            "a log daemon"
        } else {
            continue;
        };
        let wanted_by = carried
            .iter()
            .find(|(other, _, needs)| {
                other.name != package.name && needs.iter().any(|need| known_as.contains(need))
            })
            .map(|(other, _, _)| other.name.to_owned());
        return Err(Carries::OwnLog {
            package: package.name.to_owned(),
            what,
            wanted_by,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
