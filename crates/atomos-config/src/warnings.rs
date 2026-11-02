// SPDX-License-Identifier: Apache-2.0

//! The warnings catalogue (CONTRIBUTING §6a, the owner's rule of
//! 2026-10-18): every warning an atomos command raises, by an identifier,
//! in a category, with a page of its own under `docs/warnings/` that says why
//! it warns and what to do.
//!
//! A warning is raised as one of these entries and nothing else -- a
//! [`Warning`] cannot be made without one -- and said with its identifier,
//! `warning[clients-isolated-on-a-wire]: ...`, so that a person can look it
//! up and a configuration can acknowledge it: by the identifier, with a
//! reason beside it
//! ([`Acknowledgement`](crate::schema::acknowledge::Acknowledgement), Q-225).
//! What the configuration did not decide -- the archive's answer, the cache,
//! the machine the build ran on -- is about one build, and cannot be
//! acknowledged; neither can an error, which is not a warning.

/// What a warning is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    /// The machine is less safe than it could be, or than it looks.
    Security,
    /// The configuration says something it likely does not mean, or that the
    /// machine cannot keep.
    Sense,
    /// What the configuration says and nothing builds yet.
    Unbuilt,
    /// What the build machine could not do for this build: the archive, the
    /// cache. About the build, not the configuration.
    Build,
    /// What a test could not show.
    Test,
}

impl Category {
    /// As a page and the overview name it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::Sense => "configuration sense",
            Self::Unbuilt => "not built yet",
            Self::Build => "the build",
            Self::Test => "the test",
        }
    }
}

/// One entry of the catalogue.
#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    /// What it is looked up and acknowledged by: lower case, words joined by
    /// hyphens, never reused. Its page is `docs/warnings/<id>.md`.
    pub id: &'static str,
    /// What it is about.
    pub category: Category,
    /// What it warns of, in a few words: its page's title.
    pub title: &'static str,
    /// Whether a configuration may acknowledge it: what the configuration
    /// decides, never what is about one build's machine.
    pub acknowledgeable: bool,
    /// Whether it says a setting weakens the machine: then it is a build
    /// error until the configuration acknowledges it, with a reason (round
    /// 15, rule 3.1).
    pub weakens: bool,
}

/// One warning raised: its entry, what it says this time, and the setting
/// that raised it where it is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    /// The entry it is.
    pub entry: &'static Entry,
    /// What it says, about what.
    pub text: String,
    /// The field that raised it, and where it was written.
    pub at: Option<(String, crate::error::Location)>,
}

impl Warning {
    /// A warning of `entry`, saying `text`.
    #[must_use]
    pub fn new(entry: &'static Entry, text: impl Into<String>) -> Self {
        Self {
            entry,
            text: text.into(),
            at: None,
        }
    }

    /// The same, raised by `field` where it was written.
    #[must_use]
    pub fn at(self, field: impl Into<String>, location: crate::error::Location) -> Self {
        Self {
            at: Some((field.into(), location)),
            ..self
        }
    }

    /// Its identifier.
    #[must_use]
    pub fn id(&self) -> &'static str {
        self.entry.id
    }
}

/// An entry, declared once: its constant, and its line in [`CATALOGUE`].
macro_rules! entries {
    ($($(#[$doc:meta])* $name:ident = $id:literal, $category:ident, $acknowledgeable:literal, $weakens:literal, $title:literal;)+) => {
        $(
            $(#[$doc])*
            pub static $name: Entry = Entry {
                id: $id,
                category: Category::$category,
                title: $title,
                acknowledgeable: $acknowledgeable,
                weakens: $weakens,
            };
        )+

        /// Every entry, in the order of their pages.
        pub static CATALOGUE: &[&Entry] = &[$(&$name),+];
    };
}

entries! {
    /// A provider network's clients kept apart only where they pass this
    /// machine: on a wire, the switch decides (Q-199).
    CLIENTS_ISOLATED_ON_A_WIRE = "clients-isolated-on-a-wire", Security, true, false,
        "Isolated clients on a wire reach each other through the switch";
    /// A site served with the internal CA's certificate, which every device
    /// has to be told to trust (Q-202).
    INTERNAL_CERTIFICATE = "internal-certificate", Security, true, false,
        "A site is served with a certificate of the internal CA";
    /// The machines of a project are to trust the internal CA's root, and
    /// there is none to give them yet (round 15).
    INSTANCE_ROOT_NOT_MADE = "instance-root-not-made", Security, false, false,
        "The project's machines are to trust a root that is not made yet";
    /// An entry of a project's vault no machine of the project refers to
    /// (round 15).
    VAULT_ENTRY_UNUSED = "vault-entry-unused", Security, false, false,
        "The project's vault holds an entry no machine refers to";
    /// No CAA record says who may issue for a site of Let's Encrypt's, as
    /// public DNS told the build (Q-202).
    CAA_MISSING = "caa-missing", Security, true, false,
        "No CAA record says who may issue a site's certificate";
    /// A site of the user's own the internet reaches (Q-132, the owner's
    /// line of 2026-10-18).
    PUBLIC_SITE = "public-site", Security, true, false,
        "A site is reachable from the internet";
    /// A service's own port the internet reaches, with no proxy in front of
    /// it (Q-200).
    SERVICE_ON_THE_INTERNET = "service-on-the-internet", Security, true, true,
        "A service's own port is reachable from the internet";
    /// `ssh.users` names root, which logs in by a generated key (Q-178).
    ROOT_OVER_SSH = "root-over-ssh", Security, true, true,
        "Root may log in over SSH, by key";
    /// `enforce_integrity: false`: a pool's checksum errors found and not
    /// repaired (§12, round 15's rule 3.1).
    POOL_WITHOUT_INTEGRITY = "pool-without-integrity", Security, true, true,
        "A pool finds its checksum errors and does not repair them";
    /// `dns.dnssec: false`: answers passed on unchecked (Q-151, Q-220).
    DNS_WITHOUT_DNSSEC = "dns-without-dnssec", Security, true, true,
        "Names are passed on without their signatures checked";
    /// `writable: true`: a container's root may be written (Q-261).
    WRITABLE_CONTAINER_ROOT = "writable-container-root", Security, true, true,
        "A container may write to its own root";
    /// A web app built on Node by a command that runs no pnpm (Q-220).
    NODE_WITHOUT_PNPM = "node-without-pnpm", Security, true, false,
        "A web app is built on Node without pnpm";
    /// The archive could not be asked, and the packages are as of its last
    /// answer (decision 0034).
    ARCHIVE_NOT_ASKED = "archive-not-asked", Security, false, false,
        "The archive could not be asked: security updates since may be missing";
    /// The archive could not be asked and never was on this machine.
    ARCHIVE_NEVER_ANSWERED = "archive-never-answered", Security, false, false,
        "The archive has never answered on this machine";
    /// A cached step installed packages, and nothing said where from.
    PACKAGES_NOT_CHECKED = "packages-not-checked", Security, false, false,
        "Packages from the cache were not checked against the archive";
    /// Installed packages the archive's indexes do not name.
    PACKAGES_WITHOUT_CHECKSUM = "packages-without-checksum", Security, false, false,
        "Installed packages are recorded without a checksum";
    /// Two declared accounts whose names lead to one id (Q-125).
    ACCOUNT_ID_DISPLACED = "account-id-displaced", Sense, true, false,
        "An account has another id than its name leads to";
    /// A declared account whose id the image already held (Q-125).
    ACCOUNT_ID_HELD_BY_THE_IMAGE = "account-id-held-by-the-image", Sense, true, false,
        "An account's id is held by one the image already had";
    /// A raw disk of a machine that is not virtual: a boot stick.
    RAW_IMAGE_IS_ONLY_THE_ESP = "raw-image-is-only-the-esp", Sense, true, false,
        "The raw image is a boot stick, not an installed system";
    /// A site's certificate of Let's Encrypt's, asked for again at every
    /// boot by a machine that keeps nothing (Q-202).
    CERTIFICATE_NOT_KEPT = "certificate-not-kept", Sense, true, false,
        "A site's certificate is asked for again at every boot";
    /// PostgreSQL's databases on a machine with no pool, in memory and gone
    /// at every reboot (Q-172).
    DATABASES_IN_MEMORY = "databases-in-memory", Sense, true, false,
        "PostgreSQL keeps its databases in memory, and loses them at every reboot";
    /// A site of Let's Encrypt's whose name public DNS does not have, as it
    /// told the build (Q-202).
    PUBLIC_NAME_UNKNOWN = "public-name-unknown", Sense, true, false,
        "A site of Let's Encrypt's has no address in public DNS";
    /// A CAA record that does not let Let's Encrypt issue for a site of its,
    /// as public DNS told the build (Q-202).
    CAA_REFUSES_LETS_ENCRYPT = "caa-refuses-lets-encrypt", Sense, true, false,
        "A CAA record keeps Let's Encrypt from issuing a site's certificate";
    /// An acknowledgement of a warning this configuration does not raise.
    ACKNOWLEDGED_BUT_NOT_RAISED = "acknowledged-but-not-raised", Sense, false, false,
        "A warning is acknowledged that nothing raises";
    /// `output: live_installer`, which nothing builds yet.
    UNBUILT_LIVE_INSTALLER = "unbuilt-live-installer", Unbuilt, true, false,
        "The live installer is not built yet";
    /// An installation's pools, which nobody makes yet.
    UNBUILT_STORAGE_POOLS = "unbuilt-storage-pools", Unbuilt, true, false,
        "An installation's pools are not made yet";
    /// A network without `port:`, whose socket only the installer knows.
    UNBUILT_NETWORK_PORTS = "unbuilt-network-ports", Unbuilt, true, false,
        "A network without a port does not come up";
    /// A vault opened at boot by a TPM, which only the installer seals.
    UNBUILT_VAULT_AT_BOOT = "unbuilt-vault-at-boot", Unbuilt, true, false,
        "The vault is not opened at boot";
    /// A backup, which nothing runs yet (V6).
    UNBUILT_BACKUP = "unbuilt-backup", Unbuilt, true, false,
        "The machine is not backed up yet";
    /// The SSH host key kept in the vault, which is not opened at boot.
    UNBUILT_SSH_HOST_KEY = "unbuilt-ssh-host-key", Unbuilt, true, false,
        "The SSH host key is not kept from one boot to the next";
    /// The Debian this atomos builds on nears the end of its support, or
    /// passed it (round 15's 3.5, decision 0044).
    DEBIAN_SUPPORT_ENDING = "debian-support-ending", Build, false, false,
        "The Debian this atomos builds on nears the end of its security support";
    /// The initramfs carries no rescue shell (Q-094).
    NO_RESCUE_SHELL = "no-rescue-shell", Build, false, false,
        "The initramfs carries no rescue shell";
    /// The archive's package indexes could not be read.
    INDEXES_UNREAD = "indexes-unread", Build, false, false,
        "The archive's package indexes could not be read";
    /// Something built was not kept in the cache.
    NOT_KEPT = "not-kept", Build, false, false,
        "Something built was not kept in the cache";
    /// `build --test` built the image and could not test it (Q-185).
    NOT_TESTED = "not-tested", Test, false, false,
        "The image was built and not tested";
    /// The prober's claims about itself did not all hold.
    PROBER_DOUBTS_ITSELF = "prober-doubts-itself", Test, false, false,
        "The prober's claims about itself did not all hold";
}

/// A warning as a command says it: with the reason the configuration
/// acknowledged it with, where it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// The warning.
    pub warning: Warning,
    /// The configuration's reason, where it acknowledged it (Q-225).
    pub because: Option<String>,
}

/// The warnings `raised`, each with the reason the configuration
/// acknowledged it with, if it did -- and, where `raised` is every warning
/// the build raised, each acknowledgement nothing answered, as a warning of
/// its own: a reason that answers nothing would silence the warning unread
/// the day the configuration raises it again.
#[must_use]
pub fn said(config: &crate::schema::Config, raised: Vec<Warning>, every: bool) -> Vec<Said> {
    let reason = |warning: &Warning| {
        config
            .acknowledge
            .iter()
            .find(|acknowledged| acknowledged.warning.value == warning.id())
            .filter(|_| warning.entry.acknowledgeable)
            .map(|acknowledged| acknowledged.because.value.clone())
    };
    let unanswered: Vec<Warning> = if every {
        config
            .acknowledge
            .iter()
            .filter(|acknowledged| {
                !raised
                    .iter()
                    .any(|warning| warning.id() == acknowledged.warning.value)
            })
            .map(|acknowledged| {
                Warning::new(
                    &ACKNOWLEDGED_BUT_NOT_RAISED,
                    format!(
                        "{:?} is acknowledged (acknowledge, line {}), and this build did not \
                         raise it: take the acknowledgement out",
                        acknowledged.warning.value,
                        acknowledged.warning.defined.line()
                    ),
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    raised
        .into_iter()
        .chain(unanswered)
        .map(|warning| Said {
            because: reason(&warning),
            warning,
        })
        .collect()
}

/// One entry, by its identifier.
#[must_use]
pub fn entry(id: &str) -> Option<&'static Entry> {
    CATALOGUE.iter().copied().find(|entry| entry.id == id)
}

/// Refuse a setting that weakens the machine and that the configuration does
/// not acknowledge (round 15, rule 3.1): what was a warning is a build error
/// until the configuration says, by the warning's identifier and with a
/// reason, that it is right anyway.
///
/// # Errors
///
/// [`crate::ConfigError::Invalid`] at the first such setting.
pub fn weakening(path: &str, config: &crate::schema::Config) -> Result<(), crate::ConfigError> {
    let acknowledged = |id: &str| {
        config
            .acknowledge
            .iter()
            .any(|acknowledged| acknowledged.warning.value == id)
    };
    // Every such warning is raised at its setting, which is where it is
    // refused: a test holds each of them to it.
    let Some(((field, location), warning)) = crate::caveats::derive(config)
        .into_iter()
        .filter(|warning| warning.entry.weakens && !acknowledged(warning.id()))
        .find_map(|warning| Some((warning.at.clone()?, warning)))
    else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location,
        field,
        problem: format!(
            "{} -- which weakens the machine, and is not acknowledged",
            warning.entry.title
        ),
        expected: format!(
            "an acknowledgement: `acknowledge: [{{ warning: {}, because: <the reason> }}]`",
            warning.id()
        ),
        found: warning.text.clone(),
        remedy: format!(
            "say why this machine is right anyway, or take the setting out: \
             docs/warnings/{}.md says what it costs",
            warning.id()
        ),
    }
    .at())
}

#[cfg(test)]
mod tests {
    use super::{CATALOGUE, entry};

    #[test]
    fn every_identifier_is_one_entry_s_and_written_as_a_page_is_named() {
        for (index, one) in CATALOGUE.iter().enumerate() {
            assert!(
                !one.id.is_empty()
                    && one.id.split('-').all(|word| !word.is_empty()
                        && word
                            .bytes()
                            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())),
                "{:?}: lower case, words joined by hyphens",
                one.id
            );
            assert!(
                CATALOGUE[index + 1..]
                    .iter()
                    .all(|other| other.id != one.id),
                "{:?} twice",
                one.id
            );
            assert_eq!(entry(one.id).map(|found| found.id), Some(one.id));
        }
        assert_eq!(entry("no-such-warning"), None);
    }

    #[test]
    fn what_is_about_one_build_cannot_be_acknowledged() {
        use super::Category;
        for one in CATALOGUE {
            if matches!(one.category, Category::Build | Category::Test) {
                assert!(!one.acknowledgeable, "{}", one.id);
            }
        }
    }
}
