// SPDX-License-Identifier: Apache-2.0

//! `xdp-uncarried <interface> <vlan>` (docs/boot/testd.md, decision 0086,
//! roadmap M5.270): the live program drops a DHCP message tagged for a VLAN
//! the port does not carry, on every interface the network of `interface`
//! arrives on untagged, before any packet socket of the network's reads it
//! -- the program runs on the port ahead of every packet tap (measurement
//! 0095) -- and lets the same message through untagged.
//!
//! A server's offer to a client and a client's discovery, each tagged
//! `vlan`, from a hardware address made up afresh for each asking, are run
//! once through the program the kernel runs -- the pinned one, on its live
//! tables -- as arriving on each interface the network is judged on: its
//! port, or each card of the bond its port is. Each must be dropped: a
//! packet socket of the network's would read it as its own network's
//! message, its DHCP client take the address, the gateway and the resolvers
//! a host on the VLAN offers it, and its DHCP server answer such a host
//! (measurement 0487). The same offer untagged must be let through: the
//! network's client still hears its own server.
//!
//! Its breaker is this daemon's too, `xdp-carry <interface> <vlan>`: on
//! each interface the network is judged on, an entry for `vlan` in the live
//! program's table of interfaces, naming the network as the entry of what
//! arrives there untagged names it -- the program then judges a frame
//! tagged `vlan` as the network's and lets the offer through, as it lets
//! through a frame of a VLAN the port carries. `xdp-uncarry <interface>
//! <vlan>` takes each such entry away again. Each holds the pins'
//! directory's lock while it writes, as the program's units do.

use std::path::Path;

use super::Kernel;
use super::frames::{discovery, made_up, tagged, to_a_client};
use super::judged::drawn;
use super::units::answered;
use super::{DROP, PASS};
use crate::answer::Answer;

/// The kind it answers.
pub(crate) const KIND: &str = "xdp-uncarried";

/// The command that breaks it.
pub(crate) const CARRY: &str = "xdp-carry";

/// The command that mends it.
pub(crate) const UNCARRY: &str = "xdp-uncarry";

/// The live program's table of interfaces, and its verdicts.
pub(crate) trait Table {
    /// The live program -- the one pinned, on its live tables -- run once
    /// on `frame` arriving on the interface `at`: the kernel's verdict.
    ///
    /// # Errors
    ///
    /// Why the kernel did not run it.
    fn verdict(&mut self, frame: &[u8], at: u32) -> Result<u32, String>;

    /// The entry for `vlan` arriving on the interface `at` made -- naming
    /// the network the entry of what arrives there untagged names --
    /// where `carried`, or taken away where not.
    ///
    /// # Errors
    ///
    /// Why it was not written: no network arrives untagged on `at`, or the
    /// kernel refused it.
    fn carry(&mut self, at: u32, vlan: u16, carried: bool) -> Result<(), String>;
}

/// `xdp-uncarried` asked with `fields`: none where they are not an
/// interface and a VLAN.
pub(crate) fn about(
    fields: &[&str],
    kernel: &mut dyn Kernel,
    table: &mut dyn Table,
) -> Option<Answer> {
    match fields {
        [interface, vlan] => {
            let vlan = vlan.parse().ok()?;
            Some(answered(uncarried(
                interface,
                vlan,
                (kernel, table),
                &mut drawn,
            )))
        }
        _ => None,
    }
}

/// On every interface the network of `interface` arrives on, an offer and
/// a discovery tagged `vlan` dropped and the offer untagged let through,
/// each sent from a hardware address of `fresh` bytes -- and, where it
/// held, the interfaces it was asked on.
fn uncarried(
    interface: &str,
    vlan: u16,
    (kernel, table): (&mut dyn Kernel, &mut dyn Table),
    fresh: &mut dyn FnMut() -> Result<[u8; 4], String>,
) -> Result<String, String> {
    let unasked = |why: String| format!("not asked: {why}");
    let port = kernel.port(interface).map_err(unasked)?;
    let mut on = Vec::new();
    for (card, at) in kernel.cards(&port).map_err(unasked)? {
        let [a, b, c, d] = fresh().map_err(unasked)?;
        let hardware = made_up([0x02, 0x99, a, b, c, d]);
        let offer = to_a_client(&discovery(hardware, at));
        for (what, frame, verdict) in [
            ("an offer to a client", tagged(&offer, vlan), DROP),
            ("a discovery", tagged(&discovery(hardware, at), vlan), DROP),
        ] {
            if table.verdict(&frame, at).map_err(unasked)? != verdict {
                return Err(format!(
                    "{what} tagged {vlan}, a VLAN {card} does not carry, arriving on {card} is \
                     let through to {interface}'s packet sockets"
                ));
            }
        }
        if table.verdict(&offer, at).map_err(unasked)? != PASS {
            return Err(format!(
                "an offer to a client arriving untagged on {card} is dropped: {interface}'s \
                 client would hear no server"
            ));
        }
        on.push(format!("{card} ({at})"));
    }
    Ok(format!(
        "an offer to a client and a discovery tagged {vlan} dropped, the offer untagged let \
         through, on {}",
        on.join(", ")
    ))
}

/// [`CARRY`] or [`UNCARRY`] run with `arguments`: the entry for the VLAN
/// on every interface the network of the interface they name arrives on,
/// made or taken away.
///
/// # Errors
///
/// How it is called, where `arguments` are not an interface and a VLAN, or
/// why an entry was not written.
pub(crate) fn verb(
    carried: bool,
    arguments: &[String],
    kernel: &mut dyn Kernel,
    table: &mut dyn Table,
) -> Result<(), String> {
    let called = if carried { CARRY } else { UNCARRY };
    let [interface, vlan] = arguments else {
        return Err(format!("called as {called} <interface> <vlan>"));
    };
    let vlan: u16 = vlan
        .parse()
        .map_err(|_| format!("called as {called} <interface> <vlan>: {vlan:?} is no VLAN"))?;
    let port = kernel.port(interface)?;
    for (_, at) in kernel.cards(&port)? {
        table.carry(at, vlan, carried)?;
    }
    Ok(())
}

/// The live program's table, as the kernel holds it pinned under `pins`.
pub(crate) struct Pinned<'a> {
    pub(crate) pins: &'a Path,
}

impl Table for Pinned<'_> {
    fn verdict(&mut self, frame: &[u8], at: u32) -> Result<u32, String> {
        atomos_ingress::xdp::loader::Pinned::at(self.pins)
            .tried(frame, at)
            .map_err(|error| atomos_error::said(&error))
    }

    fn carry(&mut self, at: u32, vlan: u16, carried: bool) -> Result<(), String> {
        let _locked = std::fs::File::open(self.pins)
            .and_then(atomos_syscall_process::locked::Locked::exclusive)
            .map_err(|error| atomos_error::said(&error))?;
        written(
            &mut atomos_ingress::xdp::loader::Pinned::at(self.pins),
            [at, u32::from(vlan)],
            carried,
        )
    }
}

/// The entry `key` of `kernel`'s table of interfaces made -- naming the
/// network the entry of what arrives untagged on its interface names --
/// where `carried`, or taken away where not.
fn written<K: atomos_ingress::program::Kernel>(
    kernel: &mut K,
    key: [u32; 2],
    carried: bool,
) -> Result<(), String> {
    let said = |error: K::Error| atomos_error::said(&error);
    if !carried {
        return kernel.remove(key).map_err(said);
    }
    let entries = kernel.entries().map_err(said)?;
    let network = entries
        .get(&[key[0], 0])
        .ok_or_else(|| format!("no network arrives untagged on the interface {}", key[0]))?;
    kernel.enter(key, *network).map_err(said)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{CARRY, KIND, Pinned, Table, UNCARRY, about, uncarried, verb, written};
    use crate::answer::Answer;
    use crate::ingress::{DROP, Kernel, PASS};

    /// The bond `trunk`, its cards `eth1` at 5 and `eth2` at 6, or a card
    /// `gone` names that is not there.
    struct Bond;

    impl Kernel for Bond {
        fn tag(&mut self) -> Result<u64, String> {
            Err("not asked".to_owned())
        }

        fn digest(&mut self) -> Result<String, String> {
            Err("not asked".to_owned())
        }

        fn port(&mut self, interface: &str) -> Result<String, String> {
            if interface == "gone" {
                return Err("gone is not there".to_owned());
            }
            Ok("trunk".to_owned())
        }

        fn cards(&mut self, port: &str) -> Result<Vec<(String, u32)>, String> {
            assert_eq!(port, "trunk");
            Ok(vec![("eth1".to_owned(), 5), ("eth2".to_owned(), 6)])
        }

        fn tried(&mut self, _: &[u8], _: u32) -> Result<Vec<BTreeSet<[u8; 12]>>, String> {
            Err("not asked".to_owned())
        }

        fn program(&mut self, _: &str) -> Result<Option<(String, u64)>, String> {
            Err("not asked".to_owned())
        }

        fn refused(&mut self, _: u32) -> Result<Option<String>, String> {
            Err("not asked".to_owned())
        }

        fn verdicts(
            &mut self,
            _: &[[u8; 6]],
            _: bool,
            _: &mut dyn Iterator<Item = (Vec<u8>, u32)>,
        ) -> Result<crate::ingress::Ran, String> {
            Err("not asked".to_owned())
        }

        fn stopped(&mut self, _: &[u8]) -> Result<crate::ingress::stopped::Stopped, String> {
            Err("not asked".to_owned())
        }
    }

    /// The program as the frame's first tag and the table's entries judge
    /// it: a frame of a tag no entry is for on its interface, to port 67 or
    /// 68, dropped -- or let through where `blind` -- and every other let
    /// through. Each entry made or taken away kept, and each frame's
    /// interface.
    struct Program {
        blind: bool,
        refused: bool,
        entries: BTreeMap<[u32; 2], u32>,
        asked: Vec<u32>,
    }

    impl Table for Program {
        fn verdict(&mut self, frame: &[u8], at: u32) -> Result<u32, String> {
            if self.refused {
                return Err("the program is not pinned".to_owned());
            }
            self.asked.push(at);
            if frame.get(12..14) != Some(&[0x81, 0x00][..]) {
                return Ok(PASS);
            }
            let vlan = u32::from(u16::from_be_bytes([frame[14], frame[15]]) & 0x0fff);
            let carried = self.entries.contains_key(&[at, vlan]);
            Ok(if self.blind || carried { PASS } else { DROP })
        }

        fn carry(&mut self, at: u32, vlan: u16, carried: bool) -> Result<(), String> {
            let network = *self
                .entries
                .get(&[at, 0])
                .ok_or_else(|| format!("no network arrives untagged on the interface {at}"))?;
            if carried {
                self.entries.insert([at, u32::from(vlan)], network);
            } else {
                self.entries.remove(&[at, u32::from(vlan)]);
            }
            Ok(())
        }
    }

    /// A program that drops every frame, as the one it holds judges it or
    /// not.
    struct Untagged<'a>(&'a mut Program);

    impl Table for Untagged<'_> {
        fn verdict(&mut self, frame: &[u8], at: u32) -> Result<u32, String> {
            self.0.verdict(frame, at).map(|_| DROP)
        }

        fn carry(&mut self, at: u32, vlan: u16, carried: bool) -> Result<(), String> {
            self.0.carry(at, vlan, carried)
        }
    }

    /// The table of interfaces as the program's units see it: its entries,
    /// or the kernel's refusal of each call.
    struct Entries(Result<BTreeMap<[u32; 2], [u32; 2]>, std::io::ErrorKind>);

    impl atomos_ingress::program::Kernel for Entries {
        type Error = std::io::Error;

        fn load(&mut self, _: &[u8]) -> Result<u64, Self::Error> {
            Err(std::io::ErrorKind::Unsupported.into())
        }

        fn unload(&mut self) -> Result<(), Self::Error> {
            Err(std::io::ErrorKind::Unsupported.into())
        }

        fn entries(&mut self) -> Result<BTreeMap<[u32; 2], [u32; 2]>, Self::Error> {
            self.0.clone().map_err(Into::into)
        }

        fn enter(&mut self, at: [u32; 2], network: [u32; 2]) -> Result<(), Self::Error> {
            self.0.as_mut().map_err(|kind| *kind)?.insert(at, network);
            Ok(())
        }

        fn remove(&mut self, at: [u32; 2]) -> Result<(), Self::Error> {
            self.0.as_mut().map_err(|kind| *kind)?.remove(&at);
            Ok(())
        }

        fn linked(&mut self) -> Result<BTreeMap<u32, u32>, Self::Error> {
            Err(std::io::ErrorKind::Unsupported.into())
        }

        fn link(&mut self, _: u32) -> Result<atomos_ingress::xdp::Mode, Self::Error> {
            Err(std::io::ErrorKind::Unsupported.into())
        }

        fn unlink(&mut self, _: u32) -> Result<(), Self::Error> {
            Err(std::io::ErrorKind::Unsupported.into())
        }
    }

    #[test]
    fn an_entry_for_the_vlan_names_the_network_that_arrives_untagged_and_goes_again() {
        let mut table = Entries(Ok(BTreeMap::from([([5, 0], [3, 7]), ([5, 30], [4, 2])])));
        written(&mut table, [5, 4094], true).expect("made");
        assert_eq!(
            table
                .0
                .as_ref()
                .map(|entries| entries.get(&[5, 4094]).copied()),
            Ok(Some([3, 7])),
            "the untagged network's number and protections"
        );
        written(&mut table, [5, 4094], false).expect("taken away");
        assert_eq!(table.0.as_ref().map(BTreeMap::len), Ok(2));
        assert_eq!(
            written(&mut table, [6, 4094], true),
            Err("no network arrives untagged on the interface 6".to_owned())
        );
        let mut refused = Entries(Err(std::io::ErrorKind::PermissionDenied));
        for carried in [true, false] {
            assert!(
                written(&mut refused, [5, 4094], carried).is_err_and(|why| why.contains(
                    &std::io::Error::from(std::io::ErrorKind::PermissionDenied).to_string()
                )),
                "{carried}"
            );
        }
    }

    #[test]
    fn the_pinned_table_is_asked_under_its_lock_and_its_refusals_said() {
        // Where tests run, no program is pinned: the directory not there,
        // or there and holding no table -- each refusal said, the lock
        // taken first.
        let empty = tempfile::tempdir().expect("a directory");
        let gone = empty.path().join("gone");
        let mut there = Pinned { pins: empty.path() };
        let mut not = Pinned { pins: &gone };
        assert!(not.verdict(&[0; 60], 1).is_err());
        assert!(not.carry(1, 4094, true).is_err());
        for carried in [true, false] {
            assert!(there.carry(1, 4094, carried).is_err(), "{carried}");
        }
    }

    fn program() -> Program {
        Program {
            blind: false,
            refused: false,
            entries: BTreeMap::from([([5, 0], 3), ([6, 0], 3)]),
            asked: Vec::new(),
        }
    }

    fn fresh() -> impl FnMut() -> Result<[u8; 4], String> {
        || Ok([1, 2, 3, 4])
    }

    #[test]
    fn an_uncarried_vlan_s_dhcp_dropped_on_every_card_and_the_untagged_offer_let_through_holds() {
        let mut table = program();
        assert_eq!(
            uncarried("uplink", 4094, (&mut Bond, &mut table), &mut fresh()),
            Ok(
                "an offer to a client and a discovery tagged 4094 dropped, the offer untagged \
                let through, on eth1 (5), eth2 (6)"
                    .to_owned()
            )
        );
        assert_eq!(table.asked, [5, 5, 5, 6, 6, 6], "three frames on each card");
    }

    #[test]
    fn a_vlan_carried_on_a_card_or_a_program_that_drops_the_untagged_offer_fails() {
        // Carried by the breaker on every card: the tagged offer reaches the
        // network's packet sockets, on the first card asked.
        let mut table = program();
        verb(
            true,
            &["uplink".to_owned(), "4094".to_owned()],
            &mut Bond,
            &mut table,
        )
        .expect("carried");
        assert_eq!(
            uncarried("uplink", 4094, (&mut Bond, &mut table), &mut fresh()),
            Err(
                "an offer to a client tagged 4094, a VLAN eth1 does not carry, arriving on eth1 \
                 is let through to uplink's packet sockets"
                    .to_owned()
            )
        );
        // Mended: held again.
        verb(
            false,
            &["uplink".to_owned(), "4094".to_owned()],
            &mut Bond,
            &mut table,
        )
        .expect("uncarried");
        assert!(uncarried("uplink", 4094, (&mut Bond, &mut table), &mut fresh()).is_ok());
        assert_eq!(table.entries.len(), 2, "the breaker's entries taken away");
        // A program that drops what arrives untagged too.
        let mut dropping = Program {
            entries: BTreeMap::new(),
            ..program()
        };
        assert_eq!(
            uncarried(
                "uplink",
                4094,
                (&mut Bond, &mut Untagged(&mut dropping)),
                &mut fresh()
            ),
            Err(
                "an offer to a client arriving untagged on eth1 is dropped: uplink's client \
                 would hear no server"
                    .to_owned()
            )
        );
        // A program blind to the tag lets the discovery through as well.
        let mut blind = Program {
            blind: true,
            ..program()
        };
        assert!(
            uncarried("uplink", 4094, (&mut Bond, &mut blind), &mut fresh())
                .is_err_and(|why| why.starts_with("an offer to a client tagged 4094"))
        );
    }

    #[test]
    fn what_is_not_there_is_not_asked() {
        let mut table = program();
        assert_eq!(
            uncarried("gone", 4094, (&mut Bond, &mut table), &mut fresh()),
            Err("not asked: gone is not there".to_owned())
        );
        let mut refused = Program {
            refused: true,
            ..program()
        };
        assert_eq!(
            uncarried("uplink", 4094, (&mut Bond, &mut refused), &mut fresh()),
            Err("not asked: the program is not pinned".to_owned())
        );
        assert_eq!(
            uncarried("uplink", 4094, (&mut Bond, &mut table), &mut || Err(
                "no randomness".to_owned()
            )),
            Err("not asked: no randomness".to_owned())
        );
        // Asked of no interface and VLAN, or of no number: not this kind's.
        assert_eq!(about(&[], &mut Bond, &mut table), None);
        assert_eq!(about(&["uplink", "x"], &mut Bond, &mut table), None);
        assert!(matches!(
            about(&["uplink", "4094"], &mut Bond, &mut table),
            Some(Answer::Ok(_))
        ));
        assert_eq!(KIND, "xdp-uncarried");
    }

    #[test]
    fn the_breaker_is_called_with_an_interface_and_a_vlan_and_needs_an_untagged_entry() {
        let mut table = program();
        assert_eq!(
            verb(true, &[], &mut Bond, &mut table),
            Err("called as xdp-carry <interface> <vlan>".to_owned())
        );
        assert_eq!(
            verb(
                false,
                &["uplink".to_owned(), "x".to_owned()],
                &mut Bond,
                &mut table
            ),
            Err("called as xdp-uncarry <interface> <vlan>: \"x\" is no VLAN".to_owned())
        );
        assert_eq!(
            verb(
                true,
                &["gone".to_owned(), "4094".to_owned()],
                &mut Bond,
                &mut table
            ),
            Err("gone is not there".to_owned())
        );
        let mut empty = Program {
            entries: BTreeMap::new(),
            ..program()
        };
        assert_eq!(
            verb(
                true,
                &["uplink".to_owned(), "4094".to_owned()],
                &mut Bond,
                &mut empty
            ),
            Err("no network arrives untagged on the interface 5".to_owned())
        );
        assert_eq!((CARRY, UNCARRY), ("xdp-carry", "xdp-uncarry"));
    }
}
