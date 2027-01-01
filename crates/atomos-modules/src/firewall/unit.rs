// SPDX-License-Identifier: Apache-2.0

//! What loads the ruleset at boot and holds it (roadmap M21.57):
//! `atomos-firewall`, the packet filter's owner, as a unit of the image's
//! own -- in place of Debian's `nftables.service`, which read a text file
//! with `nft` and left the table it made anybody's. The owner reads the
//! build's declaration ([`atomos_firewall_interface::file::PLACE`]) at its
//! start, loads it as one transaction on a socket of its own, which owns
//! the table, and keeps that socket in systemd's store across a restart
//! (`atomos_firewall::program`), so that no moment of the running machine
//! finds the table an orphan. Its unit and its socket are laid in the
//! holder step, the image's boot check waits for it, a stop by hand is
//! refused, and the networks come up after it, or not at all.

use std::num::NonZeroU8;

use atomos_config::layers::Layer;
use atomos_config::schema::firewall::{OWNER_ACCOUNT, RULESET_UNIT};
use atomos_firewall_interface::file::DIRECTORY;
use atomos_firewall_interface::{LISTENING, SOCKET, TABLE_SIZE, TABLE_SIZE_SOURCE};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_program_manifest::{
    Capability, Directories, Enforcement, KeptThrough, Kind, Network, ProgramManifest, Recovery,
    Restart, User,
};

use super::ID;
use crate::account::{self, Account};
use crate::systemd::{self, Framing, Listening, Service, Stage};

/// The one descriptor systemd keeps for the owner across a restart: the
/// netlink socket the table is owned by (`atomos_firewall::program::KEPT`).
const KEPT: NonZeroU8 = match NonZeroU8::new(1) {
    Some(kept) => kept,
    None => panic!("the owner's socket is kept"),
};

/// How the owner is started again after it failed: at once -- the table
/// stays loaded and owned by the socket systemd kept, and the new start
/// takes it on that socket again -- then after waits that grow to a
/// minute, for as long as it fails.
const RECOVERY: Recovery = Recovery {
    first: "1s",
    steps: 6,
    last: "1min",
};

/// The unit that sizes the connection table, whose size the owner's unit
/// reads as it starts ([`TABLE_SIZE`]): `systemd-sysctl` applies the
/// image's settings and the sizing unit's.
const SETTINGS: &str = "systemd-sysctl.service";

/// What the networks wait for before they come up: the owner's start is
/// done once its ruleset is loaded and read back, before it.
const NETWORK_PRE: &str = "network-pre.target";

/// The owner as a check of the boot's assessment (Q-383): a version whose
/// ruleset does not load is one with nothing in front of it. It needs
/// nothing before it but its files and the kernel's settings, which its
/// unit is ordered after: every interface the ruleset names it matches by
/// name (`iifname`, `oifname`), compared as each packet passes, the
/// loopback among them, which every network namespace has from its start;
/// its sets hold addresses, and its `fib` lookups are asked of each packet.
/// So it loads with no card there and no link up, before
/// `network-pre.target`, before any network is brought up.
pub(super) const CHECKED: systemd::BootCheck<'static> = systemd::BootCheck {
    unit: RULESET_UNIT,
    prerequisites: &[],
    passed: None,
};

/// The owner's unit: of its own account, with the one capability that
/// changes the packet filter, reaching the kernel over netlink and its
/// callers over the socket systemd listens on ([`SOCKET`], everyone's to
/// connect to: the owner judges each caller by its user), started early
/// -- before `network-pre.target`, after the kernel's settings -- and done
/// starting once its ruleset is loaded.
#[must_use]
pub(super) fn service() -> Service {
    let program = ProgramManifest {
        kind: Kind::Notify,
        user: User::Fixed(OWNER_ACCOUNT.to_owned()),
        restart: Restart::Recovering(RECOVERY),
        kept_descriptors: Some(KEPT),
        // And kept past a stop: its close would leave the table to no
        // socket until the next start.
        kept_through: KeptThrough::AStop,
        capabilities: vec![Capability::ManageNetwork],
        // The build's declaration, in the configuration directory systemd
        // names to it, read-only.
        directories: Directories {
            configuration: vec![DIRECTORY.to_owned()],
            ..Directories::default()
        },
        // The accounts a set's writers are named by, which it resolves to
        // their numbers: it does not start without them.
        readable: vec![atomos_accounts::Database::Passwd.path().to_owned()],
        // The connection table's size, which its walls hide
        // (`ProcSubset=pid`), read for it as it starts: what the SYN
        // proxy's thresholds are sized by. Empty where the kernel says
        // none, and the owner then sizes them for the least table.
        proc_reads: vec![TABLE_SIZE_SOURCE.to_owned()],
        credentials: vec![(TABLE_SIZE.to_owned(), TABLE_SIZE_SOURCE.to_owned())],
        optional_credentials: vec![TABLE_SIZE.to_owned()],
        // No device: the packet filter is reached over netlink.
        private_devices: true,
        // No AppArmor profile: SELinux confines it once it enforces
        // (D-20270101-0213), its walls above hold it until then, and it
        // stands on the list of units without a profile by Q-749.
        apparmor: Enforcement::Unprofiled,
        ..ProgramManifest::new(
            RULESET_UNIT.trim_end_matches(".service"),
            "Load the firewall's ruleset and own its table",
        )
        .program(&atomos_programs::FIREWALL, &[])
        .reaching(Network::KernelAndUnix)
    };
    let mut service = Service::declared(program).in_layer(Layer::Network).at_boot(
        Stage::SystemInitialisation,
        "the ruleset stands in front of every network, loaded before the first comes up",
    );
    service.ordering = systemd::Ordering::Early;
    service.after = vec![SETTINGS.to_owned()];
    service.before = vec![NETWORK_PRE.to_owned()];
    service.wants = vec![NETWORK_PRE.to_owned()];
    service.listening = Some(Listening {
        path: SOCKET.to_owned(),
        framing: Framing::Stream,
        mode: 0o666,
        owner: None,
        name: Some(LISTENING.to_owned()),
    });
    service
}

/// What [`laid`] writes: the account databases, the owner's unit, its
/// socket and their links and preset lines, its boot check and the drop-in
/// that keeps it on -- what the holder step says it writes (Q-106).
pub(super) fn written() -> Vec<Place> {
    crate::account::DATABASES
        .iter()
        .map(Place::path)
        .chain(systemd::written_by(&service()))
        .chain(systemd::made_a_boot_check(&CHECKED))
        .chain([systemd::keeping(RULESET_UNIT)])
        .collect()
}

/// The owner laid: its account, its unit and socket, its check of the
/// boot's assessment, and its unit kept on while the machine runs -- its
/// stop leaves the table to no socket (decision 0086 as amended
/// 2026-12-24).
///
/// # Errors
///
/// What writing the account, the units or their drop-ins said.
pub(super) fn laid(build: &mut Build<'_>, failed: systemd::Failed) -> Result<(), Error> {
    account::install(
        build.image,
        &Account::service(&atomos_config::accounts::FIREWALL),
    )?;
    systemd::install(build.image, ID, &service())?;
    systemd::boot_check(build.image, ID, &CHECKED, failed)?;
    systemd::kept_on(build.image, RULESET_UNIT)
}

#[cfg(test)]
mod tests {
    use super::service;

    #[test]
    fn the_owner_runs_as_its_own_account_with_the_one_capability_and_its_socket() {
        let service = service();
        assert_eq!(
            service.program.user,
            atomos_program_manifest::User::Fixed("atomos-firewall".to_owned())
        );
        assert_eq!(
            service.program.capabilities,
            [atomos_program_manifest::Capability::ManageNetwork]
        );
        assert_eq!(
            service
                .listening
                .as_ref()
                .map(|listening| listening.path.as_str()),
            Some(atomos_firewall_interface::SOCKET)
        );
        // The name systemd hands the socket by is the one the program
        // takes it by, and the store outlives a stop.
        assert_eq!(
            service
                .listening
                .and_then(|listening| listening.name)
                .as_deref(),
            Some("varlink")
        );
        assert_eq!(
            service.program.kept_through,
            atomos_program_manifest::KeptThrough::AStop
        );
        assert_eq!(service.ordering, crate::systemd::Ordering::Early);
        assert_eq!(service.before, ["network-pre.target"]);
    }
}
