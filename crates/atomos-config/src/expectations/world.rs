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
/// (`dns:refuses_forgeries`) -- at an address of the range RFC 7526 retired,
/// which nothing serves and which the guard against rebinding passes as the
/// internet's: asked with checking disabled, the forgery comes through
/// whole. One of the documentation's networks, which the guard strips, came
/// through as an empty answer (the testd oracle, at 0ee0371e's fixes). It
/// stands beside [`LISTED`], and no list the world serves may cover it: a
/// response policy refuses an answer given with checking disabled too, and
/// a list that covered it would refuse the forgery before validation could
/// -- which a test holds, trigger by trigger, as the resolver reads them.
pub const FORGED: (&str, [u8; 4]) = ("bogus.example", [192, 88, 99, 67]);

/// The reason a validating resolver gives in its answer when it refuses
/// [`FORGED`], as `dig` prints it: Extended DNS Error 6, DNSSEC Bogus (RFC
/// 8914), a line of its own (`dns:explains_refusals`, roadmap M5.199).
pub const FORGERY_REASON: &str = "\n; EDE: 6 (DNSSEC Bogus)\n";

/// A name the world answers with an address every DNS threat feed it serves
/// lists (decision 0089): what a machine that fetches them refuses, by the
/// name where a feed lists names and by its answer where a feed lists
/// addresses -- one of the range RFC 7526 retired, which nothing serves and
/// a feed's reader takes for the internet's.
pub const LISTED: (&str, [u8; 4]) = ("listed.example", [192, 88, 99, 66]);

/// The name the world's TAXII 2.1 collection lists beside [`LISTED`]'s
/// address (roadmap M5.175), which the world answers nothing for: refused
/// by the name, the refusal is the collection's alone. Unbound applies a
/// name's trigger before an answer's, whichever zone each is in, so a
/// collection that listed [`LISTED`]'s name would refuse it before Feodo
/// Tracker's address could -- and the operator's test that asks for
/// Feodo's word in the refusal would hear the collection's.
pub const COLLECTED: &str = "collected.example";

/// A host of the world's signed zone that serves HTTPS and publishes, for
/// its port 443, the authority its certificate is issued by as DANE names
/// one (RFC 6698): its address, and a TLSA record at [`CERTIFIED`] --
/// asked of the machine's resolver from a network it serves, both to come
/// back with their signatures and marked authenticated
/// (`dns:authenticated/`). At an address of the range RFC 7526 retired, as
/// [`FORGED`]'s and [`LISTED`]'s are.
pub const DANE: (&str, [u8; 4]) = ("dane.example", [192, 88, 99, 68]);

/// Where [`DANE`]'s TLSA record is: its port and its transport before its
/// name (RFC 6698 section 3).
pub const CERTIFIED: &str = "_443._tcp.dane.example";

/// A zone the world's signed zone delegates without signing it -- an NS
/// record and the NSEC that proves no DS beside it (RFC 4035 section
/// 5.2) -- whose every name the world answers with this address, unsigned,
/// as the zone's own server would. A validating resolver takes such an
/// answer as insecure and can prove no name beneath it absent from a
/// signed denial it holds (RFC 8198): every name asked beneath it that it
/// was never asked before goes to the world, which is what the claim that
/// the resolver's questions are unpredictable needs (`dns:unpredictable`).
/// At the last address of the upper half of RFC 2544's range, which the
/// world's placed names count up to from its first and the guard against
/// rebinding passes as the internet's.
pub const UNSIGNED: (&str, [u8; 4]) = ("unsigned.example", [198, 19, 255, 254]);

/// Every name the world has.
pub const NAMES: [(&str, [u8; 4]); 5] = [REACHED, REBINDING, FORGED, LISTED, DANE];

/// What the world serves as `feed`'s list: [`LISTED`], as the feed's format
/// writes it -- the collection's [`COLLECTED`] by its name, and [`LISTED`]
/// by its address.
#[must_use]
pub fn listed(feed: atomos_feeds::feed::Feed) -> String {
    let (name, address) = LISTED;
    match feed.format() {
        atomos_feeds::feed::Format::Addresses => {
            format!(
                "# The test world's list.\n{}\n",
                std::net::Ipv4Addr::from(address)
            )
        }
        atomos_feeds::feed::Format::Zone => format!(
            "$TTL 30\n@ SOA rpz.world.example. hostmaster.world.example. 1 300 1800 604800 \
             30\n NS localhost.\n; The test world's zone.\n{name} CNAME .\n"
        ),
        atomos_feeds::feed::Format::Networks => format!(
            "; The test world's list.\n{}/32 ; SBL000000\n",
            std::net::Ipv4Addr::from(address)
        ),
        // Before it is packed, which a page of the world's text cannot be.
        atomos_feeds::feed::Format::Countries => {
            format!("{0},{0},ZZ\n", std::net::Ipv4Addr::from(address))
        }
        // One page of a TAXII 2.1 collection, on one line: an indicator of
        // the name, and one of the address.
        atomos_feeds::feed::Format::Indicators => {
            let indicator = |number: u8, pattern: String| {
                format!(
                    "{{\"type\": \"indicator\", \"spec_version\": \"2.1\", \"id\": \
                     \"indicator--00000000-0000-4000-8000-0000000000{number:02x}\", \
                     \"pattern\": \"{pattern}\", \"pattern_type\": \"stix\", \
                     \"valid_from\": \"2026-01-01T00:00:00Z\"}}"
                )
            };
            format!(
                "{{\"more\": false, \"objects\": [{}, {}]}}",
                indicator(1, format!("[domain-name:value = '{COLLECTED}']")),
                indicator(
                    2,
                    format!(
                        "[ipv4-addr:value = '{}']",
                        std::net::Ipv4Addr::from(address)
                    )
                ),
            )
        }
    }
}

/// Where the time servers every machine keeps time from by default stand
/// (Q-150): at their addresses in the real world, as the world's names do
/// where they can. The world adds them to its names for a machine that keeps
/// time from them, and serves the time there.
pub const CLOCKS: [(&str, [u8; 4]); 9] = [
    ("ptbtime1.ptb.de", [192, 53, 103, 108]),
    ("ptbtime4.ptb.de", [194, 94, 95, 123]),
    ("sth1.nts.netnod.se", [194, 58, 207, 69]),
    ("gbg1.nts.netnod.se", [192, 36, 133, 209]),
    ("bevtime1.metrologie.at", [178, 189, 127, 148]),
    ("bevtime2.metrologie.at", [178, 189, 127, 149]),
    ("ntppool3.time.nl", [145, 102, 0, 156]),
    ("ntppool4.time.nl", [145, 102, 0, 154]),
    ("time.cloudflare.com", [162, 159, 200, 1]),
];

#[cfg(test)]
mod tests {
    use atomos_feeds::feed::Feed;

    #[test]
    fn every_feed_the_world_serves_lists_the_listed_name_as_its_reader_reads_it() {
        for feed in Feed::ALL {
            let listed = super::listed(feed);
            match feed.format() {
                atomos_feeds::feed::Format::Addresses => assert_eq!(
                    atomos_feeds::addresses::read(&listed).expect("a list"),
                    [std::net::IpAddr::from(super::LISTED.1)]
                ),
                atomos_feeds::feed::Format::Zone => assert_eq!(
                    atomos_feeds::rpz::read(&listed)
                        .expect("a list")
                        .iter()
                        .map(atomos_feeds::name::Name::as_text)
                        .collect::<Vec<_>>(),
                    [super::LISTED.0]
                ),
                atomos_feeds::feed::Format::Networks => assert_eq!(
                    atomos_feeds::networks::read(&listed).expect("a list"),
                    [atomos_feeds::networks::Network::single(
                        super::LISTED.1.into()
                    )]
                ),
                atomos_feeds::feed::Format::Countries => assert_eq!(
                    atomos_feeds::countries::read(&listed)
                        .expect("a table")
                        .iter()
                        .map(|located| (located.first, located.last))
                        .collect::<Vec<_>>(),
                    [(super::LISTED.1.into(), super::LISTED.1.into())]
                ),
                atomos_feeds::feed::Format::Indicators => assert_eq!(
                    atomos_feeds::stix::read(&listed, 1_797_984_000)
                        .expect("a page")
                        .taken
                        .into_iter()
                        .map(|taken| taken.observable)
                        .collect::<Vec<_>>(),
                    [
                        atomos_feeds::stix::Observable::Name(
                            atomos_feeds::name::read(super::COLLECTED).expect("a name")
                        ),
                        atomos_feeds::stix::Observable::Address(super::LISTED.1.into()),
                    ]
                ),
            }
        }
    }

    #[test]
    fn no_list_the_world_serves_covers_the_forged_name_or_its_address() {
        use atomos_feeds::feed::Format;
        use atomos_feeds::zone::{self, Action, Trigger};
        let (name, address) = super::FORGED;
        let forged = u32::from(std::net::Ipv4Addr::from(address));
        for feed in Feed::ALL {
            let listed = super::listed(feed);
            // Each entry as the fetcher makes it a trigger of the feed's
            // zone: an address an `rpz-ip` trigger, a name a name.
            let triggers: Vec<Trigger> = match feed.format() {
                Format::Addresses => atomos_feeds::addresses::read(&listed)
                    .expect("a list")
                    .into_iter()
                    .map(Trigger::Address)
                    .collect(),
                Format::Zone => atomos_feeds::rpz::read(&listed)
                    .expect("a list")
                    .into_iter()
                    .map(Trigger::Name)
                    .collect(),
                // What the firewall drops, as a trigger of a zone writes
                // it: the forged name's address is no network of it.
                Format::Networks => atomos_feeds::networks::read(&listed)
                    .expect("a list")
                    .into_iter()
                    .map(|network| Trigger::Address(std::net::IpAddr::V4(network.first())))
                    .collect(),
                Format::Countries => atomos_feeds::countries::read(&listed)
                    .expect("a table")
                    .into_iter()
                    .map(|located| Trigger::Address(std::net::IpAddr::V4(located.first)))
                    .collect(),
                Format::Indicators => atomos_feeds::stix::read(&listed, 1_797_984_000)
                    .expect("a page")
                    .taken
                    .into_iter()
                    .map(|taken| match taken.observable {
                        atomos_feeds::stix::Observable::Name(name) => Trigger::Name(name),
                        atomos_feeds::stix::Observable::Address(address) => {
                            Trigger::Address(address)
                        }
                        atomos_feeds::stix::Observable::Network(network) => {
                            Trigger::Network(network)
                        }
                    })
                    .collect(),
            };
            assert!(!triggers.is_empty(), "{} lists something", feed.word());
            let written = zone::written("feed.test", &[], Action::Blocked, &triggers);
            for line in written.lines() {
                let Some(owner) = line.strip_suffix(" CNAME .") else {
                    continue;
                };
                if let Some(trigger) = owner.strip_suffix(".rpz-ip") {
                    // `<prefix>.<d>.<c>.<b>.<a>`: the network it covers.
                    let parts: Vec<u32> = trigger
                        .split('.')
                        .map(|part| part.parse().expect("an IPv4 trigger"))
                        .collect();
                    let [prefix, d, c, b, a] = parts[..] else {
                        panic!("{line} is no IPv4 trigger");
                    };
                    let network = (a << 24) | (b << 16) | (c << 8) | d;
                    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                    assert_ne!(
                        forged & mask,
                        network & mask,
                        "{}'s {line} covers {name}'s address",
                        feed.word()
                    );
                } else {
                    let covered = owner == name
                        || owner
                            .strip_prefix("*.")
                            .is_some_and(|below| name.ends_with(&format!(".{below}")));
                    assert!(!covered, "{}'s {line} covers {name}", feed.word());
                }
            }
        }
    }

    #[test]
    fn the_world_has_a_place_for_every_server_a_machine_keeps_time_from() {
        let placed: Vec<&str> = super::CLOCKS.iter().map(|(name, _)| *name).collect();
        assert_eq!(placed, crate::choices::TIME_SERVERS);
    }
}
