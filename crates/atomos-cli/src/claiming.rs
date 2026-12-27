// SPDX-License-Identifier: Apache-2.0

//! What a configuration claims, and the one binding it is derived after.
//!
//! The claims an image carries and its protection matrix, read off them
//! (Q-494), depend on more than the files: the project's CA root the
//! machine trusts, the project's SSH host authority and the certificate
//! kept for the machine (decision 0268), and the sockets its networks are
//! bound to (Q-052) -- a VLAN its socket carries untagged is judged by no
//! tag. So the commands that say a machine's claims or cells -- `atomos
//! build`, `atomos validate`, `atomos protection show`, `atomos coverage
//! show` -- derive them here, by [`bound`], once each has bound the
//! configuration the one way: what one of them says of a machine, the
//! others say of the same files, and an image built of them with no
//! `--keys` or `--settings` of its own carries. [`derived`] is this
//! module's: none of them can derive claims of a configuration bound
//! otherwise. `atomos doc show` binds each machine of its project the same
//! way, making nothing, for the claims its chapter 30 lists and the matrix
//! its chapter 10 shows: what a command reads is [`Bindable`], a machine
//! read by [`reading::checked`] or one the document assembles with the
//! project's others.

use std::path::{Path, PathBuf};

use anyhow::Error;

use crate::reading::{self, Place, Read};

/// What [`bound`] binds: a machine's configuration as a command read it,
/// which takes what the binding says of the SSH host certificate kept for
/// it.
pub(crate) trait Bindable {
    /// The configuration, to be bound.
    fn config(&mut self) -> &mut atomos_config::schema::Config;

    /// What the binding says of the certificate kept for the machine where
    /// it ends soon (Q-485): the risk analysis's finding of a machine that
    /// lags.
    fn lagging(&mut self, said: Vec<atomos_config::warnings::Warning>);
}

impl Bindable for Read {
    fn config(&mut self) -> &mut atomos_config::schema::Config {
        &mut self.config
    }

    fn lagging(&mut self, said: Vec<atomos_config::warnings::Warning>) {
        self.lagging = said;
    }
}

/// What a configuration claims: the claims its image carries, and its
/// protection matrix read off them (Q-494).
pub(crate) struct Claimed {
    /// The claims it derives.
    pub(crate) claims: Vec<atomos_config::expectations::Expectation>,
    /// Its protection matrix, per network and flow class.
    pub(crate) protection: atomos_config::protection::matrix::Matrix,
}

/// Where [`bound`] binds a configuration from: the places the instance's
/// keys are looked for, the machine's own keys, and its settings file.
pub(crate) struct Binding<'a> {
    /// Where the instance's public halves are looked for, the first that
    /// holds one giving it: the project's CA root, the SSH host
    /// authority's.
    pub(crate) keys: Vec<PathBuf>,
    /// Where the machine's own keys are kept: its SSH host certificate.
    pub(crate) machine_keys: PathBuf,
    /// The machine's settings file, where one is given for it
    /// ([`crate::assignment`]).
    pub(crate) settings: Option<&'a Path>,
}

impl<'a> Binding<'a> {
    /// As a command that keeps nothing binds `place`: from the keys beside
    /// its project, and by `settings` where they are named -- as a build
    /// that is not given `--keys` binds it.
    pub(crate) fn beside(place: &Place, settings: Option<&'a Path>) -> Self {
        Self {
            keys: vec![place.shared_keys()],
            machine_keys: place.keys(),
            settings,
        }
    }
}

/// The one binding of a configuration before its claims are derived, which
/// `atomos build`, `atomos validate`, `atomos protection show` and `atomos
/// coverage show` all make, so that the claims and the protection matrix
/// one of them says are those the others say of the same files: the
/// project's CA root the machine trusts ([`reading::trusting`]), the project's SSH
/// host authority and the certificate kept for the machine
/// ([`crate::ssh_hosts::bound`]) -- whose findings of a root or a
/// certificate that ends soon are `read`'s -- then what `made` makes, then the sockets the
/// configuration names and those of the settings file
/// ([`crate::machine::bound`]); its claims and matrix derived once, of the
/// configuration as bound. Each of these changes what the image claims: a
/// root it trusts, a host certificate, a VLAN a socket carries untagged
/// (Q-052, Q-494, decision 0268).
///
/// `made` is what a build makes between the two -- a host certificate
/// issued by the authority just bound, the restore orders, the key
/// material whose generated peers' public halves are in the profiles the
/// sockets' binding writes (Q-158) -- and nothing for a command that writes
/// nothing. One function with the build's own steps handed in, rather than
/// two halves every command calls in turn: no command can derive claims of
/// a configuration bound otherwise, or bind one part and forget another.
///
/// # Errors
///
/// As [`reading::trusting`], [`crate::ssh_hosts::bound`], `made` and
/// [`crate::machine::bound`]; and a cell a class of flow requires that
/// nothing accounts for ([`derived`]).
pub(crate) fn bound<B: Bindable, T>(
    display: &str,
    read: &mut B,
    binding: &Binding<'_>,
    made: impl FnOnce(&mut B) -> Result<T, Error>,
) -> Result<(Claimed, T), Error> {
    let keys: Vec<&Path> = binding.keys.iter().map(PathBuf::as_path).collect();
    let ending = reading::trusting(read.config(), &keys)?;
    let mut lagging = crate::ssh_hosts::bound(read.config(), &keys, &binding.machine_keys)?;
    lagging.extend(ending);
    read.lagging(lagging);
    let made = made(read)?;
    crate::machine::bound(display, read.config(), binding.settings)?;
    Ok((derived(display, read.config())?, made))
}

/// What the configuration claims, derived once, of the configuration as
/// [`bound`] binds it.
///
/// # Errors
///
/// A cell a class of flow requires that nothing accounts for: atomos's own
/// fault, refused (Q-494).
fn derived(display: &str, config: &atomos_config::schema::Config) -> Result<Claimed, Error> {
    let claims = atomos_config::expectations::derive(config);
    let protection = read_off(display, config, &claims)?;
    Ok(Claimed { claims, protection })
}

/// The protection matrix of `config`, read off its `claims`.
///
/// # Errors
///
/// A cell a class of flow requires that nothing accounts for, said of the
/// configuration's file.
fn read_off(
    display: &str,
    config: &atomos_config::schema::Config,
    claims: &[atomos_config::expectations::Expectation],
) -> Result<atomos_config::protection::matrix::Matrix, Error> {
    atomos_config::protection::matrix::of(config, claims).map_err(|contradiction| {
        anyhow::anyhow!("{display}: {}", atomos_error::said(&contradiction))
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Binding, Claimed, bound, derived, read_off};
    use crate::reading::{Place, Read, Reading};

    /// Verifies: REQ-FIREWALL-72. Technique: fault-injection. Oracle: specification.
    ///
    /// The one claim of a router's C1 firewall cell taken away: a required
    /// cell nothing accounts for is atomos's own fault, refused naming the
    /// file and the cell (Q-494); with the claim, the matrix reads.
    #[test]
    fn a_matrix_a_cell_of_lacks_its_claim_is_refused_of_the_configuration_s_file() {
        let project = "name: home\ndomain: home.arpa\nsites:\n  - name: berlin\n    timezone: \
                       Europe/Berlin\n    people: 4\nnetworks:\n  - name: lan\n    range: \
                       10.0.1.0/24\n    vlan: 11\nmachines:\n  - name: gw\n    instances: one\n";
        let router = "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: \
                      passphrase\n";
        let config = atomos_config::recommended::machine(project, "gw", router).expect("it reads");
        let claims = atomos_config::expectations::derive(&config);
        assert!(read_off("gw.atomos.yaml", &config, &claims).is_ok());
        let lacking: Vec<_> = claims
            .into_iter()
            .filter(|claim| claim.id != "networks:peers_counted/lan")
            .collect();
        let refused = read_off("gw.atomos.yaml", &config, &lacking).expect_err("refused");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.starts_with("gw.atomos.yaml: the protection matrix's cell C1 lan")
                && said.contains("networks:peers_counted/lan"),
            "{said}"
        );
    }

    /// The gateway fixture's machine, read in a project of `directory`'s,
    /// unbound: its file carries `dmz` untagged on its socket and `voice`
    /// tagged, and it serves NTS by the internal CA, so that it trusts the
    /// instance's root. Its `updates` block is left out: the project admits
    /// no administrator here, which a push needs.
    fn gateway(directory: &Path) -> (Place, String, Read) {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/machines/gateway");
        std::fs::copy(
            fixture.join("atomos.project.yaml"),
            directory.join("atomos.project.yaml"),
        )
        .expect("the project");
        let mut inside = false;
        let machine: String = std::fs::read_to_string(fixture.join("gateway.atomos.yaml"))
            .expect("the machine")
            .lines()
            .filter(|line| {
                inside = line.starts_with("updates:") || (inside && line.starts_with(' '));
                !inside
            })
            .flat_map(|line| [line, "\n"])
            .collect();
        std::fs::write(directory.join("gateway.atomos.yaml"), machine)
            .expect("the machine written");
        let located = crate::reading::located(Some(directory)).expect("the project");
        let mut places =
            crate::reading::chosen(located.places, &["gateway".to_owned()]).expect("chosen");
        let place = places.pop().expect("its machine");
        let route = atomos_output::Output::new(false).route("Read gateway");
        let reading = Reading::on(&route);
        let (display, read) = crate::reading::checked(&place, &route, &reading).expect("it reads");
        (place, display, read)
    }

    /// Verifies: REQ-FIREWALL-72. Technique: state-transition. Oracle: specification.
    ///
    /// Read, then bound: the gateway fixture's file carries `dmz` untagged
    /// on its socket and `voice` tagged, and the ingress program judges a
    /// frame by its tag alone (`ingress:judged`), so a machine bound on its
    /// sockets is claimed, and its protection matrix read, as it is bound
    /// (Q-052, Q-494).
    #[test]
    fn a_machine_bound_on_its_sockets_is_claimed_and_its_matrix_read_as_bound() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-bound-")
            .tempdir()
            .expect("a directory of the test's own");
        let (place, display, mut read) = gateway(directory.path());
        let judged = |claimed: &Claimed, network: &str| {
            let id = format!("ingress:judged/{network}");
            (
                claimed.claims.iter().any(|claim| claim.id == id),
                claimed
                    .protection
                    .rows
                    .iter()
                    .flat_map(|row| &row.cells)
                    .any(|(_, cell)| cell.said().contains(&format!("`{id}`"))),
            )
        };
        // Unbound, every VLAN is a tag on its socket.
        let unbound = derived(&display, &read.config).expect("it claims");
        assert_eq!(judged(&unbound, "dmz"), (true, true));
        let (claimed, ()) = bound(&display, &mut read, &Binding::beside(&place, None), |_| {
            Ok(())
        })
        .expect("it binds");
        assert_eq!(judged(&claimed, "dmz"), (false, false));
        assert_eq!(judged(&claimed, "voice"), (true, true));
    }

    /// Verifies: REQ-FIREWALL-72, REQ-LOGIN-106. Technique: state-transition, fault-injection. Oracle: specification.
    ///
    /// The order decision 0268 and Q-158 ask: the root the machine trusts
    /// and the project's SSH host authority bound before what a build
    /// makes -- the certificate it issues by that authority -- and that
    /// before the sockets are bound, whose profiles carry a generated
    /// peer's public half; a failure to make stops it there. The trust
    /// module's claims are made only where a root was there to give it.
    #[test]
    fn what_a_build_makes_comes_after_the_root_is_trusted_and_before_the_sockets_are_bound() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-binding-")
            .tempdir()
            .expect("a directory of the test's own");
        let (place, display, mut read) = gateway(directory.path());
        let trusted = |claimed: &Claimed| {
            claimed
                .claims
                .iter()
                .any(|claim| claim.id == "trust:root_installed")
        };
        assert!(read.config.trust.is_some(), "the gateway serves NTS");
        assert!(!trusted(
            &derived(&display, &read.config).expect("it claims")
        ));
        // The one certificate a build writes of the project's root, made
        // now, so that the binding reads it.
        let root = atomos_pki::authority::Root::made(
            "office",
            "office.example.com",
            std::time::SystemTime::now(),
        )
        .expect("a root")
        .certificate()
        .expect("its certificate");
        let authority = atomos_vault::ssh::HostAuthority::made()
            .and_then(|authority| authority.public())
            .expect("an authority's public half");
        let keys = place.shared_keys();
        std::fs::create_dir_all(&keys).expect("the project's keys");
        std::fs::write(keys.join("ca-root.crt"), &root).expect("its root");
        std::fs::write(
            keys.join("ssh-host-authority.pub"),
            format!("{authority}\n"),
        )
        .expect("its authority");
        let binding = Binding::beside(&place, None);
        let refused = bound(&display, &mut read, &binding, |_| {
            Err::<(), _>(anyhow::anyhow!("nothing made"))
        })
        .map(|_| ())
        .expect_err("refused");
        assert_eq!(atomos_error::said(refused.as_ref()), "nothing made");
        assert!(read.config.machine.is_none(), "bound on no socket");
        let (claimed, seen) = bound(&display, &mut read, &binding, |read| {
            Ok((
                read.config
                    .trust
                    .as_ref()
                    .and_then(|trust| trust.root.clone()),
                read.config.ssh_hosts.authority.clone(),
                read.config.machine.is_some(),
            ))
        })
        .expect("it binds");
        assert_eq!(seen, (Some(root), Some(authority), false));
        assert!(read.config.machine.is_some(), "bound on its sockets");
        assert!(trusted(&claimed), "the root it trusts is claimed");
    }
}
