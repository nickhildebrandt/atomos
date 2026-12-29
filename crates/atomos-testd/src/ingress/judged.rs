// SPDX-License-Identifier: Apache-2.0

//! `xdp-judged <interface> <number> <vlan>` (docs/boot/testd.md, decision
//! 0086): the live program judges a frame tagged with a network's VLAN, on
//! every interface the network's frames arrive on, as the network's.
//!
//! A DHCP discovery tagged `vlan`, from a hardware address made up afresh
//! for each asking, is run once through the program the kernel runs -- the
//! pinned one, on its live tables -- as arriving on each interface the network is
//! judged on: its port, or each card of the bond its port is, where the tag
//! is still in the frame. The program records a newcomer, or a broadcaster,
//! under the number of the network it judged the frame as: a record under
//! `number` is the network's. A frame judged as another network's -- the
//! port's untagged one, a bond's that the program was attached to instead
//! of its cards -- leaves none there. The live tables keep every record a
//! frame made before, an asking's among them: an address of a former
//! asking would find its record still there under the network's number,
//! and the claim would hold of a program that judges the frame as another
//! network's now (the gateway's breaking test of 2026-12-27, whose broken
//! VLAN the claim held of). So no two askings send from one address.

use std::io::Read as _;

use atomos_ingress::xdp::loader::source;

use super::Kernel;
use super::frames::{discovery, made_up, tagged};
use super::units::answered;
use crate::answer::Answer;

/// The kind it answers.
pub(crate) const KIND: &str = "xdp-judged";

/// `xdp-judged` asked with `fields`: none where they are not an interface,
/// a network's number and a VLAN.
pub(crate) fn about(fields: &[&str], kernel: &mut dyn Kernel) -> Option<Answer> {
    match fields {
        [interface, number, vlan] => {
            let number = number.parse().ok()?;
            let vlan = vlan.parse().ok()?;
            Some(answered(judged(
                interface,
                (number, vlan),
                kernel,
                &mut drawn,
            )))
        }
        _ => None,
    }
}

/// Four bytes of the kernel's randomness, which make an asking's hardware
/// address one no asking before sent from.
pub(super) fn drawn() -> Result<[u8; 4], String> {
    drawn_from(std::path::Path::new("/dev/urandom"))
}

/// Four bytes read from `randomness`, or why not.
fn drawn_from(randomness: &std::path::Path) -> Result<[u8; 4], String> {
    let mut bytes = [0; 4];
    std::fs::File::open(randomness)
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|error| format!("{}: {}", randomness.display(), atomos_error::said(&error)))?;
    Ok(bytes)
}

/// The frame of the VLAN `vlan` judged as the network numbered `number` on
/// every interface the network of `interface` arrives on, each sent from a
/// hardware address of `fresh` bytes -- and, where it held, the cards it was
/// judged on.
fn judged(
    interface: &str,
    (number, vlan): (u32, u16),
    kernel: &mut dyn Kernel,
    fresh: &mut dyn FnMut() -> Result<[u8; 4], String>,
) -> Result<String, String> {
    let unasked = |why: String| format!("not asked: {why}");
    let port = kernel.port(interface).map_err(unasked)?;
    let mut on = Vec::new();
    for (card, at) in kernel.cards(&port).map_err(unasked)? {
        let shown = format!("{card} ({at})");
        judged_on((card, at), interface, (number, vlan), kernel, fresh)?;
        on.push(shown);
    }
    Ok(format!(
        "a DHCP discovery tagged {vlan} recorded under the network's number {number} on {}",
        on.join(", ")
    ))
}

/// The frame of the VLAN `vlan` -- a priority tag where it is 0, which the
/// program reads through as the kernel does -- judged as the network
/// numbered `number`, `interface`'s, arriving on the interface `card` at
/// the index `at`, sent from a hardware address of `fresh` bytes.
pub(super) fn judged_on(
    (card, at): (String, u32),
    interface: &str,
    (number, vlan): (u32, u16),
    kernel: &mut dyn Kernel,
    fresh: &mut dyn FnMut() -> Result<[u8; 4], String>,
) -> Result<(), String> {
    let unasked = |why: String| format!("not asked: {why}");
    let [a, b, c, d] = fresh().map_err(unasked)?;
    let hardware = made_up([0x02, 0x4a, a, b, c, d]);
    let frame = tagged(&discovery(hardware, at), vlan);
    let records = kernel.tried(&frame, at).map_err(unasked)?;
    let own = source(number, hardware);
    if records.iter().any(|class| class.contains(&own)) {
        Ok(())
    } else {
        Err(format!(
            "a DHCP discovery tagged {vlan} arriving on {card} is judged as none of \
             {interface}'s: the program recorded nothing of it under the network's number \
             {number}"
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_ingress::xdp::loader::source;

    use super::about;
    use crate::answer::Answer;
    use crate::ingress::Kernel;

    /// The bond `trunk`, its cards `eth1` at 5 and `eth2` at 6; the records
    /// the program makes under `number`, or its refusal -- each kept, as the
    /// live tables keep them.
    struct Bond {
        number: Result<u32, String>,
        tried: Vec<(usize, u32)>,
        kept: BTreeSet<[u8; 12]>,
    }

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

        fn tried(&mut self, frame: &[u8], at: u32) -> Result<Vec<BTreeSet<[u8; 12]>>, String> {
            self.tried.push((frame.len(), at));
            let number = self.number.clone()?;
            let hardware: [u8; 6] = frame[6..12].try_into().expect("a source");
            self.kept.insert(source(number, hardware));
            Ok(vec![BTreeSet::new(), self.kept.clone()])
        }

        fn shown(&mut self, _: &str) -> Result<String, String> {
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

    fn bond(number: Result<u32, String>) -> Bond {
        Bond {
            number,
            tried: Vec::new(),
            kept: BTreeSet::new(),
        }
    }

    #[test]
    fn a_vlan_s_frame_judged_as_its_network_on_every_card_holds() {
        let mut kernel = bond(Ok(2));
        assert_eq!(
            about(&["voice", "2", "30"], &mut kernel),
            Some(Answer::Ok(crate::answer::value(
                "a DHCP discovery tagged 30 recorded under the network's number 2 on eth1 (5), \
                 eth2 (6)"
            )))
        );
        // A tagged discovery, on each card.
        let tried: Vec<u32> = kernel.tried.iter().map(|(_, at)| *at).collect();
        assert_eq!(tried, [5, 6]);
        assert!(kernel.tried.iter().all(|(length, _)| *length > 60));
        // Nothing else of the kernel's is asked.
        assert!(kernel.tag().is_err() && kernel.digest().is_err());
        assert!(kernel.shown("eth1").is_err() && kernel.refused(5).is_err());
        assert!(kernel.verdicts(&[], true, &mut std::iter::empty()).is_err());
    }

    #[test]
    fn a_frame_judged_as_another_network_s_or_unasked_fails() {
        assert_eq!(
            about(&["voice", "2", "30"], &mut bond(Ok(1))),
            Some(Answer::Failed(
                "a DHCP discovery tagged 30 arriving on eth1 is judged as none of voice's: the \
                 program recorded nothing of it under the network's number 2"
                    .to_owned()
            ))
        );
        assert_eq!(
            about(&["voice", "2", "30"], &mut bond(Err("no pins".to_owned()))),
            Some(Answer::Failed("not asked: no pins".to_owned()))
        );
        assert_eq!(
            about(&["gone", "2", "30"], &mut bond(Ok(2))),
            Some(Answer::Failed("not asked: gone is not there".to_owned()))
        );
    }

    #[test]
    fn a_record_an_asking_before_left_does_not_hold_the_claim_of_a_frame_judged_elsewhere() {
        // Requirement: the claim fails while the VLAN is judged as another
        // network's, whatever the tables kept of an asking before (Q-230).
        // Technique: state transition -- held, then the program judging the
        // VLAN's frames as network 1's. Oracle: the gateway's breaking test
        // of 2026-12-27, which a record of the first asking held.
        let mut kernel = bond(Ok(2));
        assert!(matches!(
            about(&["voice", "2", "30"], &mut kernel),
            Some(Answer::Ok(_))
        ));
        kernel.number = Ok(1);
        assert!(
            matches!(
                about(&["voice", "2", "30"], &mut kernel),
                Some(Answer::Failed(why)) if why.contains("recorded nothing of it")
            ),
            "{:?}",
            kernel.kept
        );
        // Each card of each asking sent from an address of its own: two
        // of the first, and the first card of the second, where it failed.
        let sources: BTreeSet<&[u8]> = kernel.kept.iter().map(|record| &record[4..]).collect();
        assert_eq!(
            (kernel.tried.len(), sources.len()),
            (3, 3),
            "{:?}",
            kernel.kept
        );
    }

    #[test]
    fn randomness_that_cannot_be_read_is_said_by_its_path() {
        let why = super::drawn_from(std::path::Path::new("/nonexistent/urandom"))
            .expect_err("nothing to read");
        assert!(why.starts_with("/nonexistent/urandom: "), "{why}");
        let short = tempfile::NamedTempFile::new().expect("a file");
        std::fs::write(short.path(), [1, 2]).expect("two bytes");
        assert!(super::drawn_from(short.path()).is_err());
    }

    #[test]
    fn asked_with_other_fields_it_is_no_claim_of_this_kind() {
        for fields in [
            &["voice", "2"][..],
            &["voice", "two", "30"],
            &["voice", "2", "4096000"],
        ] {
            assert_eq!(about(fields, &mut bond(Ok(2))), None, "{fields:?}");
        }
    }
}
