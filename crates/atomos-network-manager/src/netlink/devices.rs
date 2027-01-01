// SPDX-License-Identifier: Apache-2.0

//! What the kernel says of a machine's devices beside the route family --
//! each link's offloads (ethtool), the regulatory domain (nl80211), the
//! radios' switches (rfkill, [`crate::wifi::rfkill`]) -- read, written,
//! and heard: each family's announcements are what wakes the service to
//! look again, never what it acts on (research atomos-network-manager,
//! section 4.5: level-triggered).
//!
//! A family the kernel does not have -- nl80211 before the wireless core
//! is loaded, rfkill before a radio's driver is -- is none of the
//! machine's devices: nothing of it is read, and it is looked for again at
//! the next reading, so that a radio plugged in later is told its country
//! and its soft block.

use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_netlink::ethtool::{self, Ethtool, MONITOR};
use atomos_netlink::generic::Family as _;
use atomos_netlink::nl80211::{self, Nl80211, REGULATORY};
use atomos_network_plan::Country;
use atomos_syscall::event::{PollFd, PollFlags, poll};

use super::generic::Generic;
use super::request::{self, Request};
use super::{Error, Socket};
use crate::kernel::{Action, Devices, Regulatory};
use crate::wifi::rfkill::{EVENT, Radios, Switches};

/// `ENOENT`: what the generic controller answers for a family no module
/// registered, and opening a device node that is not there.
const NO_ENTRY: i32 = 2;

/// `EPERM`: what opening a device node the unit's device policy does not
/// allow answers -- the switches' device is allowed only where the machine
/// has a radio (`DeviceAllow=`, research atomos-network-manager ~:991).
const NOT_PERMITTED: i32 = 1;

/// The most a country asked is waited for: the regulatory core takes it in
/// its own work, at once where its database is loaded, never where the
/// database lacks it.
const TAKEN: Duration = Duration::from_secs(2);

/// The families that say a machine's devices, open.
#[derive(Debug)]
pub struct DeviceFamilies {
    generic: Generic,
    /// ethtool's announcements, where the kernel has ethtool's family.
    monitor: Option<Socket>,
    /// The regulatory core's announcements, once nl80211 is registered.
    regulatory: Option<Socket>,
    /// The radios' switches, once the kernel has them.
    switches: Option<Switches>,
    /// Where the switches' device is.
    rfkill: PathBuf,
    /// What the switches' events told.
    radios: Radios,
}

/// Each link's features among `messages`, by the link's index.
fn features_of(messages: Vec<Ethtool>) -> BTreeMap<u32, ethtool::Features> {
    messages
        .into_iter()
        .filter_map(|message| match message {
            Ethtool::Features(features) => Some((features.card.index, features)),
            _ => None,
        })
        .collect()
}

/// The country of the kernel's own regulatory domain among `messages`, not
/// of a driver's that keeps its own for its wiphy.
fn country_of(messages: Vec<Nl80211>) -> Option<String> {
    messages.into_iter().find_map(|message| match message {
        Nl80211::Regulatory(domain) if domain.wiphy.is_none() => Some(domain.country),
        _ => None,
    })
}

/// `result`, none where it failed as of no entry: a family no module
/// registered, a device node not there.
fn registered<T>(result: Result<T, Error>) -> Result<Option<T>, Error> {
    match result {
        Ok(found) => Ok(Some(found)),
        Err(Error::Refused { source, .. }) if source.raw_os_error() == Some(NO_ENTRY) => Ok(None),
        Err(error) => Err(error),
    }
}

impl DeviceFamilies {
    /// The families of the network namespace the process is in, the radios'
    /// switches at `rfkill` -- `/dev/rfkill`, [`crate::wifi::rfkill::DEVICE`].
    ///
    /// # Errors
    ///
    /// [`Error::Socket`], and what joining ethtool's announcements fails
    /// with but that the kernel has no ethtool family.
    pub fn new(rfkill: &Path) -> Result<Self, Error> {
        let mut generic = Generic::new()?;
        let monitor = registered(generic.listen(Ethtool::NAME, MONITOR))?;
        Ok(Self {
            generic,
            monitor,
            regulatory: None,
            switches: None,
            rfkill: rfkill.to_owned(),
            radios: Radios::default(),
        })
    }

    /// What the kernel has of the devices now: every link's features, the
    /// regulatory domain, the radios' switches. What the families announced
    /// since the last reading is read and passed over: it only made this
    /// reading.
    ///
    /// # Errors
    ///
    /// What asking a family fails with, but that it is not registered;
    /// [`Error::Switches`] where the switches cannot be read; and
    /// [`Error::Undecodable`] for an event of theirs the kernel never
    /// writes.
    pub fn read(&mut self) -> Result<Devices, Error> {
        self.heard()?;
        let request = ethtool::every_features()?;
        let dumped = self
            .generic
            .dump::<Ethtool>(&request, "every link's features");
        let features = registered(dumped)?;
        let regulatory = self.domain()?.map(|country| Regulatory { country });
        Ok(Devices {
            features: features_of(features.unwrap_or_default()),
            regulatory,
            radios: self.radios.clone(),
        })
    }

    /// The kernel's regulatory domain, its country as the kernel says it;
    /// none where the kernel has no wireless core.
    fn domain(&mut self) -> Result<Option<String>, Error> {
        let request = nl80211::regulatory_domain()?;
        let asked = self
            .generic
            .ask::<Nl80211>(&request, "the regulatory domain");
        Ok(country_of(registered(asked)?.unwrap_or_default()))
    }

    /// What the families announced since the last call read and passed
    /// over, the regulatory core's announcements joined where the kernel
    /// has it now, and the switches' events taken in: whether there was
    /// any.
    ///
    /// # Errors
    ///
    /// What joining the regulatory core's announcements fails with, but
    /// that it is not registered; [`Error::Socket`]; [`Error::Switches`]
    /// where the switches cannot be read; and [`Error::Undecodable`] for an
    /// event of theirs the kernel never writes.
    pub fn heard(&mut self) -> Result<bool, Error> {
        if self.regulatory.is_none() {
            self.regulatory = registered(self.generic.listen(Nl80211::NAME, REGULATORY))?;
        }
        let mut heard = false;
        for socket in [&mut self.monitor, &mut self.regulatory]
            .into_iter()
            .flatten()
        {
            heard |= socket.emptied()?;
        }
        Ok(self.listened()? || heard)
    }

    /// The switches' events since the last reading taken in -- the switches
    /// opened first where the kernel has them now and the unit may: whether
    /// there was one.
    fn listened(&mut self) -> Result<bool, Error> {
        if self.switches.is_none() {
            self.switches = match Switches::open(&self.rfkill) {
                Ok(switches) => Some(switches),
                Err(error) if matches!(error.raw_os_error(), Some(NO_ENTRY | NOT_PERMITTED)) => {
                    None
                }
                Err(error) => return Err(Error::Switches(error)),
            };
        }
        let Some(switches) = &mut self.switches else {
            return Ok(false);
        };
        let events = switches.events().map_err(Error::Switches)?;
        for event in &events {
            self.radios
                .heard(event.as_ref().map_err(|_| Error::Undecodable)?);
        }
        Ok(!events.is_empty())
    }

    /// `action` written, where it is a write of the devices' -- an
    /// offload, the regulatory domain, the radios' soft blocks --: whether
    /// it was one. What was asked is the reconciler's record, never this.
    ///
    /// # Errors
    ///
    /// What asking its family fails with, a request too long for an
    /// attribute, and [`Error::Switches`].
    pub fn written(&mut self, action: &Action) -> Result<bool, Error> {
        // Said in a refusal's text: without the addresses it names.
        let what = format!("{action:#}");
        match request::of(action)? {
            Request::Route(..) => return Ok(false),
            Request::Ethtool(command) => {
                self.generic.ask::<Ethtool>(&command, &what)?;
            }
            Request::Regulatory { country, command } => {
                self.generic.ask::<Nl80211>(&command, &what)?;
                self.taken(country)?;
            }
            Request::Rfkill(event) => self.switch(event)?,
        }
        Ok(true)
    }

    /// The regulatory core's announcements waited on until the kernel
    /// holds `country`, [`TAKEN`] at most: the next reading finds what the
    /// core did with it, not the domain before it.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
    )]
    fn taken(&mut self, country: Country) -> Result<(), Error> {
        let deadline = Instant::now() + TAKEN;
        while self.domain()?.as_deref() != Some(country.code())
            && let Some(left) = deadline.checked_duration_since(Instant::now())
            && let Some(regulatory) = &mut self.regulatory
        {
            {
                let mut polled = [PollFd::new(&*regulatory, PollFlags::IN)];
                let left = atomos_syscall::time::Timespec::from(left);
                let waited = atomos_syscall::io::retry_on_intr(|| poll(&mut polled, Some(&left)));
                waited.map_err(io::Error::from).map_err(Error::Socket)?;
            }
            regulatory.emptied()?;
        }
        Ok(())
    }

    /// `event` written to the switches, opened first where they were not.
    fn switch(&mut self, event: [u8; EVENT]) -> Result<(), Error> {
        let switches = match &mut self.switches {
            Some(switches) => switches,
            None => self
                .switches
                .insert(Switches::open(&self.rfkill).map_err(Error::Switches)?),
        };
        switches.write(&event).map_err(Error::Switches)
    }

    /// What tells of a change of the devices, to be waited on: ethtool's
    /// and the regulatory core's announcements, and the switches' events.
    #[must_use]
    pub fn watched(&self) -> Vec<(BorrowedFd<'_>, PollFlags)> {
        let sockets = [&self.monitor, &self.regulatory]
            .into_iter()
            .flatten()
            .map(|socket| socket.as_fd());
        let switches = self.switches.iter().map(|switches| switches.as_fd());
        sockets
            .chain(switches)
            .map(|descriptor| (descriptor, PollFlags::IN))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use atomos_ip_address::Family;
    use atomos_netlink::ethtool::{Bitset, Card, Ethtool, Features, LinkState};
    use atomos_netlink::nl80211::{self, Nl80211};
    use atomos_netlink::route::KernelRule;
    use atomos_network_plan::Country;

    use super::{DeviceFamilies, country_of, features_of, registered};
    use crate::kernel::{Action, PROTOCOL};
    use crate::netlink::{Error, Socket};
    use crate::wifi::rfkill::{self, EVENT, Kind};

    /// A switch's event as the kernel writes it: of `index`, of the kind
    /// numbered `kind`, the operation numbered `operation`, blocked by
    /// software where `soft` is 1.
    fn event(index: u32, kind: u8, operation: u8, soft: u8) -> Vec<u8> {
        let mut bytes = index.to_ne_bytes().to_vec();
        bytes.extend([kind, operation, soft, 0]);
        bytes
    }

    /// The families of the test's network namespace, the switches at
    /// `rfkill`.
    fn families(rfkill: &Path) -> DeviceFamilies {
        DeviceFamilies::new(rfkill).unwrap()
    }

    /// The soft block of every Wi-Fi radio, `blocked` or let go.
    const fn wifi(blocked: bool) -> Action {
        Action::Radios {
            kind: Kind::Wlan,
            blocked,
        }
    }

    #[test]
    fn the_features_and_the_kernel_s_country_are_taken_from_what_the_families_answer() {
        let card = Card {
            index: 3,
            name: "uplink".to_owned(),
        };
        let none = Bitset {
            size: 0,
            bits: BTreeMap::new(),
            masked: false,
        };
        let features = Features {
            card: card.clone(),
            changeable: none.clone(),
            wanted: none.clone(),
            active: none.clone(),
            fixed: none,
        };
        let state = LinkState {
            card,
            link: Some(true),
            quality: None,
            down_because: None,
            downs: None,
        };
        assert_eq!(
            features_of(vec![
                Ethtool::LinkState(state),
                Ethtool::Features(features.clone())
            ]),
            BTreeMap::from([(3, features)])
        );
        // A driver's own domain, of its wiphy, is not the kernel's.
        let domain = |country: &str, wiphy| {
            Nl80211::Regulatory(nl80211::Regulatory {
                country: country.to_owned(),
                wiphy,
                dfs: None,
                rules: Vec::new(),
            })
        };
        assert_eq!(
            country_of(vec![
                Nl80211::WiphyGone(0),
                domain("US", Some(0)),
                domain("DE", None)
            ]),
            Some("DE".to_owned())
        );
        assert_eq!(country_of(vec![domain("US", Some(0))]), None);
    }

    #[test]
    fn a_family_not_registered_is_none_and_every_other_failure_said() {
        assert_eq!(registered(Ok(1)).unwrap(), Some(1));
        assert!(matches!(
            registered::<()>(Err(Error::Undecodable)),
            Err(Error::Undecodable)
        ));
    }

    #[test]
    fn the_switches_are_read_and_a_block_written_through_their_device() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("rfkill");
        // RFKILL_OP_ADD of a Wi-Fi radio, not blocked.
        std::fs::write(&path, event(3, 1, 0, 0)).unwrap();
        let mut families = families(&path);
        let devices = families.read().unwrap();
        assert_eq!(devices.radios.blocked(Kind::Wlan), Some(false));
        assert!(!families.heard().unwrap(), "nothing more was told");
        assert!(families.written(&wifi(true)).unwrap());
        assert_eq!(
            &std::fs::read(&path).unwrap()[EVENT..],
            &rfkill::switch_all(Kind::Wlan, true)
        );
        // A rule is the route family's, none of the devices'.
        let rule = KernelRule {
            family: Family::Ipv4,
            priority: 1500,
            table: 1500,
            mark: None,
            suppress_prefix_length: None,
            protocol: PROTOCOL,
        };
        assert!(!families.written(&Action::DeleteRule(rule)).unwrap());
    }

    #[test]
    fn switches_are_opened_by_the_first_write_and_a_device_that_cannot_be_is_said() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("rfkill");
        std::fs::write(&path, []).unwrap();
        assert!(families(&path).written(&wifi(false)).unwrap());
        assert_eq!(
            std::fs::read(&path).unwrap(),
            rfkill::switch_all(Kind::Wlan, false)
        );
        // No device is no radio to read, but a write to it fails.
        let mut nowhere = families(&directory.path().join("none"));
        assert_eq!(nowhere.read().unwrap().radios, rfkill::Radios::default());
        assert!(matches!(
            nowhere.written(&wifi(true)),
            Err(Error::Switches(_))
        ));
        // A directory is no device, and an event shorter than any the
        // kernel writes none of its.
        assert!(matches!(
            families(directory.path()).heard(),
            Err(Error::Switches(_))
        ));
        let short = directory.path().join("short");
        std::fs::write(&short, [1, 2, 3]).unwrap();
        assert!(matches!(families(&short).heard(), Err(Error::Undecodable)));
    }

    #[test]
    fn a_country_the_kernel_does_not_take_is_waited_for_no_longer_than_its_bound() {
        let directory = tempfile::tempdir().unwrap();
        let mut families = families(&directory.path().join("none"));
        // Announcements that never come, where the kernel's are not.
        families.regulatory = Some(Socket::requests().unwrap());
        families
            .taken(Country::try_from("DE".to_owned()).unwrap())
            .unwrap();
    }
}
