// SPDX-License-Identifier: Apache-2.0

//! The world the claims ask about, as the prober serves it
//! ([`docs/boot/testd.md`]): its names, and the address it answers each with.
//! One place for the claims that ask and the zone that answers, which is
//! signed from these.
//!
//! [`docs/boot/testd.md`]: ../../../../docs/boot/testd.md

/// The name a machine's resolver proves it reaches the world with
/// (`dns:reaches/`), whose address has stood since 1993.
pub const REACHED: (&str, [u8; 4]) = ("a.root-servers.net", [198, 41, 0, 4]);

/// A name answered with an address of a private network, as a rebinding
/// attack does, which a resolver that asks only the internet must not pass
/// on (`dns:refuses_rebinding`) -- under `.example`, which no real name is.
pub const REBINDING: (&str, [u8; 4]) = ("rebinding.example", [192, 168, 1, 5]);

/// A name the world serves with the signature over its address broken: what
/// a validating resolver refuses, and one that does not validate passes on
/// (`dns:refuses_forgeries`).
pub const FORGED: (&str, [u8; 4]) = ("bogus.example", [192, 0, 2, 66]);

/// A name the world answers with an address every DNS threat feed it serves
/// lists (decision 0089): what a machine that fetches them refuses, by the
/// name where a feed lists names and by its answer where a feed lists
/// addresses -- one of the range RFC 7526 retired, which nothing serves and
/// a feed's reader takes for the internet's.
pub const LISTED: (&str, [u8; 4]) = ("listed.example", [192, 88, 99, 66]);

/// Every name the world has.
pub const NAMES: [(&str, [u8; 4]); 4] = [REACHED, REBINDING, FORGED, LISTED];

/// What the world serves as `feed`'s list: [`LISTED`], as the feed's format
/// writes it.
#[must_use]
pub fn listed(feed: atomos_threats::feed::Feed) -> String {
    let (name, address) = LISTED;
    match feed.format() {
        atomos_threats::feed::Format::Addresses => {
            format!(
                "# The test world's list.\n{}\n",
                std::net::Ipv4Addr::from(address)
            )
        }
        atomos_threats::feed::Format::Zone => format!(
            "$TTL 30\n@ SOA rpz.world.example. hostmaster.world.example. 1 300 1800 604800 \
             30\n NS localhost.\n; The test world's zone.\n{name} CNAME .\n"
        ),
    }
}

/// Where the time servers every machine keeps time from by default stand
/// (Q-150): at their addresses in the real world, as the world's names do
/// where they can. The world adds them to its names for a machine that keeps
/// time from them, and serves the time there.
pub const CLOCKS: [(&str, [u8; 4]); 4] = [
    ("ptbtime1.ptb.de", [192, 53, 103, 108]),
    ("ptbtime4.ptb.de", [194, 94, 95, 123]),
    ("sth1.nts.netnod.se", [194, 58, 207, 69]),
    ("sth2.nts.netnod.se", [194, 58, 207, 74]),
];

#[cfg(test)]
mod tests {
    use atomos_threats::feed::Feed;

    #[test]
    fn every_feed_the_world_serves_lists_the_listed_name_as_its_reader_reads_it() {
        for feed in Feed::ALL {
            let listed = super::listed(feed);
            match feed.format() {
                atomos_threats::feed::Format::Addresses => assert_eq!(
                    atomos_threats::addresses::read(&listed).expect("a list"),
                    [std::net::IpAddr::from(super::LISTED.1)]
                ),
                atomos_threats::feed::Format::Zone => assert_eq!(
                    atomos_threats::rpz::read(&listed)
                        .expect("a list")
                        .iter()
                        .map(atomos_threats::name::Name::as_text)
                        .collect::<Vec<_>>(),
                    [super::LISTED.0]
                ),
            }
        }
    }

    #[test]
    fn the_world_has_a_place_for_every_server_a_machine_keeps_time_from() {
        let placed: Vec<&str> = super::CLOCKS.iter().map(|(name, _)| *name).collect();
        assert_eq!(placed, crate::schema::time::SERVERS);
    }
}
