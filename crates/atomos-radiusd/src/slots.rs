// SPDX-License-Identifier: Apache-2.0

//! The connections the server runs at once, in all and of one address: a
//! connection accepted takes a [`Slot`] where one is free under the
//! server's [`Bounds`] (CONTRIBUTING §14) and gives it back as it ends;
//! one that finds none is closed at once, and the server says why
//! ([`Crowded`]). A thread per connection holds its slot, so the count is
//! shared under a lock; the serving loop of the socket services keeps its
//! census of users on one thread (`atomos_serving::Caps`).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

/// How many connections a server runs at once: in all, and of one
/// address, each at least one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// In all.
    pub all: usize,
    /// Of one address.
    pub per_peer: usize,
}

/// The connections a server runs: in all, and of each address.
#[derive(Debug, Default)]
pub struct Active {
    /// In all.
    all: usize,
    /// Of each address that runs any.
    of: HashMap<IpAddr, usize>,
}

impl Active {
    /// How many run in all, and of how many addresses.
    #[must_use]
    pub fn running(&self) -> (usize, usize) {
        (self.all, self.of.len())
    }
}

/// Why a connection found no slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Crowded {
    /// As many as the bounds allow run already.
    #[error("{0} run already")]
    All(usize),
    /// As many of its address as the bounds allow run already.
    #[error("{most} from {peer} run already")]
    Peer {
        /// How many of one address run at most.
        most: usize,
        /// The address.
        peer: IpAddr,
    },
}

/// One of the connections a server runs at once, given back as it ends.
#[derive(Debug)]
pub struct Slot {
    /// Those running.
    active: Arc<Mutex<Active>>,
    /// The address it is of.
    peer: IpAddr,
}

impl Slot {
    /// A slot of `active`'s for a connection of `peer`, where one is free
    /// under `bounds`: fewer run than they allow in all, and fewer of
    /// `peer`.
    ///
    /// # Errors
    ///
    /// [`Crowded`]: which bound is reached.
    pub fn taken(
        active: &Arc<Mutex<Active>>,
        peer: IpAddr,
        bounds: Bounds,
    ) -> Result<Self, Crowded> {
        let mut running = active.lock().unwrap_or_else(PoisonError::into_inner);
        if running.all >= bounds.all {
            return Err(Crowded::All(bounds.all));
        }
        let of_peer = running.of.entry(peer).or_insert(0);
        if *of_peer >= bounds.per_peer {
            return Err(Crowded::Peer {
                most: bounds.per_peer,
                peer,
            });
        }
        *of_peer += 1;
        running.all += 1;
        Ok(Self {
            active: Arc::clone(active),
            peer,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut running = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        running.all -= 1;
        // A slot taken counted its address once: at least one is there.
        let left = running.of.get(&self.peer).map_or(0, |of_peer| of_peer - 1);
        if left == 0 {
            running.of.remove(&self.peer);
        } else {
            running.of.insert(self.peer, left);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex};

    use super::{Active, Bounds, Crowded, Slot};

    /// The `last`th address of 10.0.0.0/24.
    fn address(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    /// Verifies: CONTRIBUTING §14 (at most `all` connections at once and
    /// `per_peer` of one address; a slot freed as its connection ends, and
    /// an address left with none forgotten). Technique: boundaries.
    #[test]
    fn at_most_the_connections_allowed_run_at_once_and_the_share_of_one_address() {
        let bounds = Bounds {
            all: 6,
            per_peer: 2,
        };
        let active = Arc::new(Mutex::new(Active::default()));
        let mut one: Vec<Slot> = (0..2)
            .map(|_| Slot::taken(&active, address(1), bounds).expect("free"))
            .collect();
        assert_eq!(
            Slot::taken(&active, address(1), bounds).map(drop),
            Err(Crowded::Peer {
                most: 2,
                peer: address(1)
            })
        );
        one.pop();
        one.push(Slot::taken(&active, address(1), bounds).expect("freed"));
        let others: Vec<Slot> = (2..6)
            .map(|last| Slot::taken(&active, address(last), bounds).expect("free"))
            .collect();
        assert_eq!(
            Slot::taken(&active, address(200), bounds).map(drop),
            Err(Crowded::All(6))
        );
        assert_eq!(Crowded::All(6).to_string(), "6 run already");
        assert_eq!(
            Crowded::Peer {
                most: 2,
                peer: address(1)
            }
            .to_string(),
            "2 from 10.0.0.1 run already"
        );
        assert_eq!(active.lock().expect("the count").running(), (6, 5));
        drop(one);
        drop(others);
        assert_eq!(active.lock().expect("the count").running(), (0, 0));
    }
}
