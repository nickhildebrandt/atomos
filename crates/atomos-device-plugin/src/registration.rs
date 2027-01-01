// SPDX-License-Identifier: Apache-2.0

//! The kubelet's directory of plugins, reconciled (decision 0386). The
//! kubelet serves its registration at [`KUBELET`] in its directory of
//! device plugins, `/var/lib/kubelet/device-plugins`, and calls a plugin
//! at the socket the plugin names in its registration, its [`ENDPOINT`] in
//! the same directory. When the kubelet starts, it removes the sockets
//! there -- every plugin's, and its own old one -- listens at its socket
//! anew, and has forgotten every plugin: a plugin then serves its socket
//! anew and registers anew (the device-plugin API's "Handling kubelet
//! restarts").
//!
//! The plugin does not follow events to learn that. It looks at the two
//! sockets as they are ([`look`]) and compares them with what it served
//! and what it registered with ([`Registration::next`]): its endpoint not
//! the socket it bound -- removed, or replaced -- is served anew, and the
//! kubelet's socket not the one it registered at is registered at. So a
//! change seen late, twice or out of order leads to the same end, which a
//! property test holds against every order of the kubelet's restarts.
//!
//! A socket is known by its file's identity: its device, its inode and
//! when its inode last changed. A socket made anew is told from the one
//! before by its inode, and, where the file system hands the same inode
//! number again, by its change time, which is when it was made where
//! nothing changed it since -- the time of the kubelet's start against
//! the old socket's, of its start before. A change of a socket's metadata
//! (its mode, its owner, an ACL) may change its identity too: for the
//! kubelet's socket that costs a registration more, after which the
//! kubelet calls the plugin anew; the plugin reads its own endpoint's identity after
//! it has set the socket up ([`Registration::served`]), so that its own
//! changes are within it.
//!
//! ```
//! use atomos_device_plugin::registration::{Observed, Registration, Step};
//!
//! // Nothing served yet: the endpoint is served first.
//! let observed = Observed { kubelet: None, endpoint: None };
//! assert_eq!(Registration::default().next(&observed), Step::Serve);
//! ```

use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::Path;

/// The kubelet's socket in it, where a plugin registers (the API's
/// `KubeletSocket`).
pub const KUBELET: &str = "kubelet.sock";

/// This plugin's socket in it, which it names in its registration.
pub const ENDPOINT: &str = "atomos-kvm.sock";

/// A socket's identity: its file's device and inode, and when its inode
/// last changed, to the nanosecond.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Identity {
    /// The device its file is on.
    device: u64,
    /// Its inode.
    inode: u64,
    /// When its inode last changed: seconds since the epoch.
    seconds: i64,
    /// And nanoseconds within the second.
    nanoseconds: i64,
}

/// What the directory holds, as [`look`] finds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Observed {
    /// The kubelet's socket, where there is one.
    pub kubelet: Option<Identity>,
    /// This plugin's socket, where there is one.
    pub endpoint: Option<Identity>,
}

/// What the plugin does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Step {
    /// Serve its socket anew: the socket it bound is not its endpoint.
    Serve,
    /// Register at the kubelet's socket of this identity.
    Register(Identity),
    /// Nothing, until the directory changes.
    Wait,
}

/// What the plugin served and what it registered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Registration {
    /// The socket it bound as its endpoint.
    served: Option<Identity>,
    /// The kubelet's socket it registered at, since it last served.
    registered: Option<Identity>,
}

impl Registration {
    /// What to do where the directory holds `observed`: serve where the
    /// endpoint is not the socket served, register where the kubelet's
    /// socket is there and not the one registered at, and wait otherwise --
    /// for the kubelet's socket where there is none.
    #[must_use]
    pub fn next(&self, observed: &Observed) -> Step {
        match (observed.endpoint, observed.kubelet) {
            (Some(endpoint), _) if Some(endpoint) != self.served => Step::Serve,
            (None, _) => Step::Serve,
            (Some(_), Some(kubelet)) if self.registered != Some(kubelet) => Step::Register(kubelet),
            (Some(_), Some(_) | None) => Step::Wait,
        }
    }

    /// The endpoint served anew as the socket `endpoint`, its identity read
    /// after the socket is bound and set up -- its mode and owner -- so that
    /// the next look finds it the same: the kubelet calls the socket it was
    /// told of, which is gone, so a registration made before is made
    /// again.
    pub fn served(&mut self, endpoint: Identity) {
        self.served = Some(endpoint);
        self.registered = None;
    }

    /// Registered at the kubelet's socket `kubelet`.
    pub fn registered(&mut self, kubelet: Identity) {
        self.registered = Some(kubelet);
    }
}

/// The socket named `name` in `directory`, where there is one; a file of
/// another kind is none.
///
/// # Errors
///
/// Where the name cannot be looked at but is not missing.
pub fn socket(directory: &Path, name: &str) -> Result<Option<Identity>, std::io::Error> {
    match std::fs::symlink_metadata(directory.join(name)) {
        Ok(metadata) if metadata.file_type().is_socket() => Ok(Some(Identity {
            device: metadata.dev(),
            inode: metadata.ino(),
            seconds: metadata.ctime(),
            nanoseconds: metadata.ctime_nsec(),
        })),
        Ok(_) => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The kubelet's socket and this plugin's in `directory`, as they are.
///
/// # Errors
///
/// Where either cannot be looked at but is not missing.
pub fn look(directory: &Path) -> Result<Observed, std::io::Error> {
    Ok(Observed {
        kubelet: socket(directory, KUBELET)?,
        endpoint: socket(directory, ENDPOINT)?,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use proptest::prelude::*;

    use super::{ENDPOINT, Identity, KUBELET, Observed, Registration, Step, look, socket};

    /// An identity of a socket no file system holds: the model's.
    fn identity(inode: u64) -> Identity {
        Identity {
            device: 1,
            inode,
            seconds: 0,
            nanoseconds: 0,
        }
    }

    /// Verifies: REQ-DEVICEPLUGIN-4. Technique: state transition, every
    /// transition of a start, a kubelet's restart and the endpoint
    /// removed. Oracle: specification, the device-plugin API's handling
    /// of kubelet restarts: serve anew, then register anew.
    #[test]
    fn the_plugin_serves_and_registers_anew_after_the_kubelet_restarts() {
        let mut registration = Registration::default();
        // Started before the kubelet: served, then waiting for it.
        let mut observed = Observed {
            kubelet: None,
            endpoint: None,
        };
        assert_eq!(registration.next(&observed), Step::Serve);
        observed.endpoint = Some(identity(10));
        registration.served(identity(10));
        assert_eq!(registration.next(&observed), Step::Wait);
        // The kubelet comes: registered at it.
        observed.kubelet = Some(identity(1));
        assert_eq!(registration.next(&observed), Step::Register(identity(1)));
        registration.registered(identity(1));
        assert_eq!(registration.next(&observed), Step::Wait);
        // The kubelet restarts: its socket anew, the endpoint removed.
        observed = Observed {
            kubelet: Some(identity(2)),
            endpoint: None,
        };
        assert_eq!(registration.next(&observed), Step::Serve);
        observed.endpoint = Some(identity(11));
        registration.served(identity(11));
        assert_eq!(registration.next(&observed), Step::Register(identity(2)));
        registration.registered(identity(2));
        assert_eq!(registration.next(&observed), Step::Wait);
        // The endpoint replaced by another socket: served anew, and the
        // kubelet, which calls the socket it was told of, told again.
        observed.endpoint = Some(identity(12));
        assert_eq!(registration.next(&observed), Step::Serve);
        registration.served(identity(13));
        observed.endpoint = Some(identity(13));
        assert_eq!(registration.next(&observed), Step::Register(identity(2)));
        // The kubelet gone: nothing to register at until it is back.
        registration.registered(identity(2));
        observed.kubelet = None;
        assert_eq!(registration.next(&observed), Step::Wait);
    }

    /// Verifies: REQ-DEVICEPLUGIN-4. Technique: partition, each kind of
    /// file at a socket's name, and a socket made anew under the name.
    /// Oracle: specification, lstat(2): a socket's file and its identity.
    #[test]
    fn the_directory_is_looked_at_as_it_is() {
        let directory = atomos_testkit::shallow::directory("device-plugin").expect("a directory");
        let path = directory.path();
        assert_eq!(
            look(path).expect("looked"),
            Observed {
                kubelet: None,
                endpoint: None
            }
        );
        let kubelet = UnixListener::bind(path.join(KUBELET)).expect("bound");
        std::fs::write(path.join(ENDPOINT), b"").expect("a file, no socket");
        let first = look(path).expect("looked");
        assert!(first.kubelet.is_some());
        assert_eq!(first.endpoint, None);
        assert_eq!(look(path).expect("looked again"), first);
        // The kubelet's socket made anew: made beside the old one, so the
        // file system cannot give it the old inode, then named in its
        // place.
        let anew = UnixListener::bind(path.join("anew.sock")).expect("bound");
        std::fs::remove_file(path.join(KUBELET)).expect("removed");
        atomos_testkit::links::hard(path.join("anew.sock"), path.join(KUBELET)).expect("named");
        std::fs::remove_file(path.join("anew.sock")).expect("removed");
        let second = look(path).expect("looked");
        // Registered at the first, the plugin registers at the second.
        let mut registration = Registration::default();
        std::fs::remove_file(path.join(ENDPOINT)).expect("removed");
        let endpoint = UnixListener::bind(path.join(ENDPOINT)).expect("bound");
        let served = look(path).expect("looked").endpoint.expect("a socket");
        registration.served(served);
        registration.registered(first.kubelet.expect("a socket"));
        let observed = look(path).expect("looked");
        assert_eq!(observed.endpoint, Some(served));
        assert_eq!(observed.kubelet, second.kubelet);
        assert_eq!(
            registration.next(&observed),
            Step::Register(second.kubelet.expect("a socket"))
        );
        registration.registered(second.kubelet.expect("a socket"));
        assert_eq!(registration.next(&observed), Step::Wait);
        drop((kubelet, anew, endpoint));
        // A name below a file cannot be looked at.
        let file = path.join("file");
        std::fs::write(&file, b"").expect("a file");
        let refused = socket(&file, KUBELET).expect_err("refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::NotADirectory);
        let refused = look(&file).expect_err("refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::NotADirectory);
    }

    /// What happens to the directory between two looks.
    #[derive(Debug, Clone, Copy)]
    enum Event {
        /// The kubelet starts anew: every other socket removed, its own
        /// made anew.
        KubeletRestarts,
        /// The kubelet stops: its socket removed.
        KubeletStops,
        /// The endpoint removed by another hand.
        EndpointRemoved,
        /// The endpoint replaced by another socket.
        EndpointReplaced,
        /// Nothing.
        Nothing,
    }

    /// The directory and the kubelet, as a model: the sockets' identities,
    /// and which endpoint the kubelet calls.
    #[derive(Debug, Default)]
    struct World {
        /// The next identity a socket made is given.
        made: u64,
        /// The kubelet's socket.
        kubelet: Option<Identity>,
        /// The endpoint's socket.
        endpoint: Option<Identity>,
        /// The endpoint the kubelet calls, and at which of its sockets it
        /// was told of it.
        calls: Option<(Identity, Identity)>,
    }

    impl World {
        /// A socket made anew.
        fn made(&mut self) -> Identity {
            self.made += 1;
            identity(self.made)
        }

        /// `event` happens.
        fn happens(&mut self, event: Event) {
            match event {
                Event::KubeletRestarts => {
                    self.endpoint = None;
                    self.calls = None;
                    self.kubelet = Some(self.made());
                }
                Event::KubeletStops => {
                    self.kubelet = None;
                    self.calls = None;
                }
                Event::EndpointRemoved => self.endpoint = None,
                Event::EndpointReplaced => self.endpoint = Some(self.made()),
                Event::Nothing => {}
            }
        }

        /// The directory, as `look` finds it.
        fn observed(&self) -> Observed {
            Observed {
                kubelet: self.kubelet,
                endpoint: self.endpoint,
            }
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-DEVICEPLUGIN-4. Technique: property, model-based,
        /// every sequence of restarts and removals. Oracle: invariant,
        /// after at most two steps the plugin waits, its endpoint is the
        /// socket it served, and a kubelet that is there calls that socket.
        #[test]
        fn every_order_of_restarts_ends_registered_at_the_kubelet_that_is_there(
            events in prop::collection::vec(
                prop_oneof![
                    Just(Event::KubeletRestarts),
                    Just(Event::KubeletStops),
                    Just(Event::EndpointRemoved),
                    Just(Event::EndpointReplaced),
                    Just(Event::Nothing),
                ],
                0..24,
            )
        ) {
            let mut world = World::default();
            let mut registration = Registration::default();
            for event in events {
                world.happens(event);
                let mut steps = 0;
                loop {
                    match registration.next(&world.observed()) {
                        Step::Serve => {
                            let endpoint = world.made();
                            world.endpoint = Some(endpoint);
                            registration.served(endpoint);
                        }
                        Step::Register(kubelet) => {
                            prop_assert_eq!(Some(kubelet), world.kubelet);
                            let endpoint = world.endpoint.expect("served before registering");
                            world.calls = Some((endpoint, kubelet));
                            registration.registered(kubelet);
                        }
                        Step::Wait => break,
                    }
                    steps += 1;
                    prop_assert!(steps <= 2, "{steps} steps after {event:?}");
                }
                prop_assert!(world.endpoint.is_some());
                prop_assert_eq!(world.endpoint, registration.served);
                if let Some(kubelet) = world.kubelet {
                    prop_assert_eq!(world.calls, Some((world.endpoint.expect("served"), kubelet)));
                }
            }
        }
    }
}
