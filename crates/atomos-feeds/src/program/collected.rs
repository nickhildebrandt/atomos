// SPDX-License-Identifier: Apache-2.0

//! The project's TAXII 2.1 collection (roadmap M5.175), fetched page by
//! page and made a version of its indicators: each object passed over said
//! by its reason, the names, addresses and networks taken checked as every
//! feed's are, and kept as its zone and its firewall's list.

use std::collections::BTreeMap;
use std::net::IpAddr;

use super::{Asking, Context, Failure, NAMED, Outcome, Priority, about, believed_list, needs, say};
use crate::collection::{self, Continued};
use crate::feed::{self, Feed};
use crate::fetch::{self, Paged};
use crate::kept::{self, Kept, Version};
use crate::networks::{self, Network};
use crate::settings::{Needed, Settings};
use crate::stix::{self, Observable, PassedOver, Why};
use crate::zone::{self, Action, Trigger};

/// The project's collection asked page by page, as `settings` locate it,
/// with its credentials, and a new version read from what it sent, checked
/// and kept as `feed`'s.
pub(super) fn collected(
    feed: Feed,
    settings: &Settings,
    needed: &[Needed],
    before: Option<&Kept>,
    context: &Context,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<Outcome, Failure> {
    let located = settings.collection.as_ref().ok_or(Failure::Unlocated)?;
    let credentials =
        atomos_secret::credential::text(context.credentials.as_deref(), collection::CREDENTIAL)
            .map_err(Failure::Credentials)?;
    let authorization = collection::authorization(credentials.expose_secret())?;
    let mut read = stix::Page::default();
    let mut continued: Option<Continued> = None;
    let mut weight: u64 = 0;
    // The pages together within the time one whole version of any feed
    // may take: each asked within what is left of it.
    let started = std::time::Instant::now();
    for pages in 1..=collection::MOST_PAGES {
        let within = fetch::WHOLE
            .checked_sub(started.elapsed())
            .filter(|left| !left.is_zero())
            .ok_or(Failure::Slow)?;
        let (text, added_last) = match fetch::page(
            &context.client,
            (located, authorization.expose_secret()),
            continued.as_ref(),
            context.now,
            within,
        )? {
            Paged::Page { text, added_last } => (text, added_last),
            Paged::Absent => {
                return Err(Failure::Absent {
                    address: located.url().to_owned(),
                });
            }
            Paged::Waiting(until) => return Ok(Outcome::Waiting(until)),
        };
        weight = weight.saturating_add(u64::try_from(text.len()).unwrap_or(u64::MAX));
        if weight > feed::HEAVIEST {
            return Err(Failure::Heavy);
        }
        let page =
            stix::read(&text, context.now).map_err(|source| Failure::Page { pages, source })?;
        read.taken.extend(page.taken);
        read.passed_over.extend(page.passed_over);
        if !page.more {
            passed_over(feed, &read.passed_over, journal);
            let version = indicated(
                feed,
                &read.taken,
                &Asking {
                    settings,
                    needed,
                    before,
                    context,
                },
                journal,
            )?;
            let changed =
                kept::keep(&context.directory, feed, &version, before).map_err(Failure::Kept)?;
            return Ok(Outcome::Kept(version.kept.entries, changed));
        }
        // By the `next` it named; or after its last object, where it named
        // none -- a moment that moves on, or the server pages in a circle.
        continued = Some(match (page.next, added_last) {
            (Some(next), _) => Continued::Next(next),
            (None, Some(moment)) if continued != Some(Continued::AddedAfter(moment.clone())) => {
                Continued::AddedAfter(moment)
            }
            _ => return Err(Failure::Unpaged { pages }),
        });
    }
    Err(Failure::Endless)
}

/// Say what of `feed`'s collection was passed over, a line for each reason:
/// how many, and the ids of the first [`NAMED`]. Those its organisation
/// shares and no machine enforces -- another language, version or pattern,
/// a value no feed may list, an object STIX does not allow -- at `warning`;
/// those it is right not to take -- no indicator, revoked, not valid yet or
/// no more -- at `info`.
fn passed_over(feed: Feed, objects: &[PassedOver], journal: &mut dyn atomos_journal::Journal) {
    for why in Why::ALL {
        let ids: Vec<&str> = objects
            .iter()
            .filter(|over| over.why == why)
            .map(|over| {
                if over.id.is_empty() {
                    "an object of no id"
                } else {
                    over.id.as_str()
                }
            })
            .collect();
        if ids.is_empty() {
            continue;
        }
        // What a collection holds as a matter of course -- other objects,
        // indicators of other patterns or languages, those not valid -- at
        // `info`, said again every run; what the organisation may mend at
        // `warning`.
        let priority = match why {
            Why::NoIndicator
            | Why::OtherLanguage
            | Why::Pattern
            | Why::Revoked
            | Why::NotYetValid
            | Why::Expired => Priority::Info,
            Why::OtherVersion | Why::Value | Why::Wide | Why::Malformed => Priority::Warning,
        };
        let more = ids.len().saturating_sub(NAMED);
        say(
            journal,
            priority,
            format_args!(
                "{}: {} {} not taken, {why}: {}{}",
                feed.word(),
                ids.len(),
                if ids.len() == 1 { "object" } else { "objects" },
                ids[..ids.len().min(NAMED)].join(", "),
                if more > 0 {
                    format!(" and {more} more")
                } else {
                    String::new()
                }
            ),
        );
    }
}

/// The version of `feed` the indicators `taken` make, checked against what
/// `asked` holds: each name a trigger of its zone, each address and network
/// one of an answer -- those the machine needs taken out, and said -- the
/// IPv4 addresses and networks the firewall's list, each entry once, and
/// believed no longer than the last of them ends, where every one names its
/// end -- each entry's end kept ([`Kept::ends`]), so that the next version
/// is measured against the entries still valid. An indicator that ends before is refused until the next version
/// leaves it out, a quarter of an hour later, or for as long as the server
/// cannot be reached and the rest are believed: the version is kept whole,
/// as every feed's is (fail open), never half rewritten.
fn indicated(
    feed: Feed,
    taken: &[stix::Indicator],
    asked: &Asking<'_>,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<Version, Failure> {
    let now = asked.context.now;
    // Each entry once, with when it ends: the latest of the indicators
    // that name it, none where one of them names no end.
    let mut ending: BTreeMap<&Observable, Option<u64>> = BTreeMap::new();
    for taken in taken {
        ending
            .entry(&taken.observable)
            .and_modify(|end| *end = end.zip(taken.until).map(|(end, until)| end.max(until)))
            .or_insert(taken.until);
    }
    let observables: Vec<&Observable> = ending.keys().copied().collect();
    kept::checked(feed, asked.before, now, observables.len())?;
    let mut names: Vec<Trigger> = Vec::new();
    let mut wide: Vec<Network> = Vec::new();
    let mut sixes: Vec<IpAddr> = Vec::new();
    for observable in &observables {
        match observable {
            Observable::Name(name) => names.push(Trigger::Name(name.clone())),
            Observable::Address(IpAddr::V4(address)) => wide.push(Network::single(*address)),
            Observable::Address(address) => sixes.push(*address),
            Observable::Network(network) => wide.push(*network),
        }
    }
    let before = believed_list(feed, asked.before, asked.context)
        .and_then(|text| networks::read(&text).ok())
        .map(|networks| networks::reach(&networks));
    kept::widened(feed, before, networks::reach(&wide))?;
    // What the machine needs is said, and taken out of the zone and the
    // list; the rest of the version is kept.
    let kept_out = networks::covered(&wide, asked.needed);
    needs(feed, &kept_out, journal);
    // Every IPv4 address the machine needs is a hole: one outside the list
    // takes nothing out of it.
    let holes: Vec<std::net::Ipv4Addr> = asked
        .needed
        .iter()
        .filter_map(|needed| match needed.address {
            IpAddr::V4(address) => Some(address),
            IpAddr::V6(_) => None,
        })
        .collect();
    let list = networks::excluding(&wide, &holes);
    let needed_sixes: Vec<&Needed> = asked
        .needed
        .iter()
        .filter(|needed| sixes.contains(&needed.address))
        .collect();
    needs(feed, &needed_sixes, journal);
    let mut triggers = names;
    triggers.extend(
        sixes
            .into_iter()
            .filter(|address| !needed_sixes.iter().any(|needed| needed.address == *address))
            .map(Trigger::Address),
    );
    triggers.extend(list.iter().copied().map(Trigger::Network));
    // The canary is the zone's, never the feed's: it is not counted.
    triggers.push(Trigger::Name(feed.canary()));
    Ok(Version {
        zone: Some(zone::written(
            &feed.zone(),
            &about(feed),
            Action::Blocked,
            &triggers,
        )),
        published: None,
        list: Some(networks::written(&about(feed), &list)),
        kept: Kept {
            fetched: now,
            since: now,
            entries: observables.len(),
            tag: None,
            modified: None,
            until: ending
                .values()
                .copied()
                .collect::<Option<Vec<u64>>>()
                .and_then(|ends| ends.into_iter().max()),
            ends: kept::grouped(ending.values().flatten().copied().collect()),
        },
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_testkit_servers::published::Document;

    use super::super::RETRY;
    use super::super::tests::World;
    use crate::feed::Feed;
    use crate::{kept, settings};

    /// Where the publisher serves the collection of [`World::collecting`].
    const COLLECTION: &str = "/taxii2/api1/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/";

    /// The collection's credentials, and the `Authorization` they make.
    const CREDENTIALS: (&str, &str) = ("atomos:open sesame", "Basic YXRvbW9zOm9wZW4gc2VzYW1l");

    /// 2026-12-23T00:00:00Z, past every example of OASIS's `valid_from`.
    const NOW: u64 = 1_797_984_000;

    /// The objects of OASIS's example `file`, each as its JSON.
    fn oasis(file: &str) -> Vec<String> {
        let text = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/stix")
                .join(file),
        )
        .expect("an example of OASIS's");
        let bundle: atomos_json::Value = atomos_json::from_str(&text).expect("a bundle");
        bundle["objects"]
            .as_array()
            .expect("its objects")
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// An indicator of `pattern`, valid from 2016 and until `until` where
    /// it names a moment.
    fn indicator(number: u8, pattern: &str, until: Option<&str>) -> String {
        format!(
            r#"{{"type": "indicator", "spec_version": "2.1",
                "id": "indicator--00000000-0000-4000-8000-0000000000{number:02x}",
                "created": "2016-01-01T00:00:00Z", "modified": "2016-01-01T00:00:00Z",
                "pattern": {pattern:?}, "pattern_type": "stix",
                "valid_from": "2016-01-01T00:00:00Z"{}}}"#,
            until.map_or_else(String::new, |until| format!(
                r#", "valid_until": "{until}""#
            ))
        )
    }

    impl World {
        /// A world whose machine fetches the project's collection alone, at
        /// [`COLLECTION`], with its credentials, `extra` settings beside.
        fn collecting(extra: &str) -> Self {
            let world = Self::new("");
            let url = world.published.url(COLLECTION);
            std::fs::write(
                world.directory.path().join("settings"),
                format!("feed collection\nblocked collection\ncollection {url}\n{extra}"),
            )
            .expect("settings");
            std::fs::write(
                world.directory.path().join("credentials/collection_key"),
                format!("{}\n", CREDENTIALS.0),
            )
            .expect("credentials");
            world
        }

        /// The collection holding `objects`.
        fn collect(&self, objects: &[String]) {
            self.published
                .collection(COLLECTION, objects, CREDENTIALS.1);
        }

        /// The first page of the collection answered with `document`.
        fn first_page(&self, document: Document) {
            self.published.publish(
                &format!("{COLLECTION}objects/?match%5Btype%5D=indicator"),
                document,
            );
        }
    }

    #[test]
    fn an_object_of_no_id_and_a_url_of_one_page_are_said_and_refuse_nothing() {
        let world = World::collecting("");
        world.collect(&[
            r#"{"type": "relationship"}"#.to_owned(),
            indicator(1, "[domain-name:value = 'a.example.org']", None),
            indicator(2, "[url:value = 'https://github.com/x/payload']", None),
            // The same name again, ending: one entry, which ends never, as
            // the first indicator of it says.
            indicator(
                3,
                "[domain-name:value = 'a.example.org']",
                Some("2027-01-01T00:00:00Z"),
            ),
        ]);
        let (status, said) = world.run(NOW);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.starts_with(
                "<6>atomos-feeds: collection: 1 object not taken, no indicator: an object of no \
                 id\n"
            ),
            "{said}"
        );
        // A URL of one page of a shared host refuses none of it (the
        // coordinator's ruling of 2026-12-23), said at `warning`: the
        // organisation may share the host instead, where it means it.
        assert!(
            said.contains(
                "\n<4>atomos-feeds: collection: 1 object not taken, a value that is no address \
                 the internet routes, no name a feed may list and no URL of such a host alone: \
                 indicator--00000000-0000-4000-8000-000000000002\n"
            ),
            "{said}"
        );
        let zone = world.zone(Feed::Collection);
        assert!(zone.contains("\na.example.org CNAME .\n"), "{zone}");
        assert!(!zone.contains("github.com"), "{zone}");
        let known = world.known(Feed::Collection);
        assert_eq!(
            (known.entries, known.until, known.ends),
            (1, None, Vec::new())
        );
    }

    #[test]
    fn the_collection_is_read_page_by_page_and_kept_as_its_zone_and_list() {
        let world = World::collecting("");
        world.collect(&oasis("apt1.json"));
        let (status, said) = world.run(NOW);
        assert_eq!(status, 0, "{said}");
        // Every object not taken said with its reason, its first ids named.
        assert!(
            said.starts_with(
                "<6>atomos-feeds: collection: 64 objects not taken, no indicator: \
                 intrusion-set--da1065ce-972c-4605-8755-9cd1074e3b5a, threat-actor--"
            ),
            "{said}"
        );
        assert!(said.contains(" and 59 more\n"), "{said}");
        // A collection's hashes and certificates are no fault of it: said
        // at `info`, every run.
        assert!(
            said.contains(
                "<6>atomos-feeds: collection: 5 objects not taken, a pattern that is no single \
                 equality comparison of an address, a domain name or a URL: indicator--"
            ),
            "{said}"
        );
        assert!(
            said.ends_with("<6>atomos-feeds: collection: 7 entries, the zone changed\n"),
            "{said}"
        );
        // Every page asked, the next named by the one before.
        let asked: Vec<String> = world
            .published
            .heard()
            .into_iter()
            .map(|heard| heard.path)
            .collect();
        assert_eq!(asked.len(), 8, "{asked:?}");
        assert!(asked[7].ends_with("objects/?match%5Btype%5D=indicator&next=7"));
        let zone = world.zone(Feed::Collection);
        for line in [
            "; the project's TAXII 2.1 collection: the addresses, networks, domains and URLs' \
             hosts of the indicators its organisation shares.\n",
            "\narrowservice.net CNAME .\nhugesoft.org CNAME .\nmsnhome.org CNAME .\n",
            "\n15.0.0.246.58.rpz-ip CNAME .\n15.0.0.64.112.rpz-ip CNAME .\n\
             15.0.0.226.139.rpz-ip CNAME .\n15.0.0.166.223.rpz-ip CNAME .\n\
             canary.collection.threats.atomos.ts13.de CNAME .\n",
        ] {
            assert!(zone.contains(line), "{line:?} in\n{zone}");
        }
        let list = World::read(&kept::list_file(&world.state(), Feed::Collection));
        assert!(
            list.ends_with("58.246.0.0/15\n112.64.0.0/15\n139.226.0.0/15\n223.166.0.0/15\n"),
            "{list}"
        );
        let known = world.known(Feed::Collection);
        assert_eq!((known.entries, known.until, known.tag), (7, None, None));
        assert!(world.changed());
        // Asked again, the same: nothing changed, and it was asked whole.
        let (status, said) = world.run(NOW + 900);
        assert_eq!(status, 0);
        assert!(
            said.ends_with("collection: 7 entries, the zone as it was\n"),
            "{said}"
        );
        assert!(!world.changed());
        assert_eq!(world.published.heard().len(), 16);
    }

    #[test]
    fn a_bad_update_of_the_collection_keeps_the_version_before() {
        let world = World::collecting("");
        world.collect(&oasis("poisonivy.json"));
        assert_eq!(world.run(NOW).0, 0);
        assert!(world.changed());
        let zone = world.zone(Feed::Collection);
        assert!(zone.contains("\nweile3322b.3322.org CNAME .\n"), "{zone}");
        let refusals = [
            (
                Document {
                    body: b"<html>Service Unavailable</html>".to_vec(),
                    ..Document::default()
                },
                "collection: page 1 of the collection: what was fetched is no TAXII 2.1 \
                 envelope: ",
            ),
            (
                Document {
                    body: b"{}".to_vec(),
                    authorization: Some(atomos_secret::SecretString::from("Basic b3RoZXI6b25l")),
                    ..Document::default()
                },
                "collection: fetching https://localhost:",
            ),
            (
                Document {
                    body: br#"{"more": true, "objects": []}"#.to_vec(),
                    ..Document::default()
                },
                "collection: page 1 of the collection says it has more, and names neither a `next` nor \
                 a moment after its last object, other than the page before's, to ask it by",
            ),
        ];
        for (document, refusal) in refusals {
            world.first_page(document);
            let (status, said) = world.run(NOW + 900);
            assert_eq!(status, 0, "{said}");
            assert!(
                said.starts_with(&format!("<4>atomos-feeds: {refusal}")),
                "{said}"
            );
            assert!(
                said.ends_with("; the version fetched 0 hours ago is kept, 4 entries\n"),
                "{said}"
            );
            assert_eq!(world.zone(Feed::Collection), zone);
            assert!(!world.changed());
        }
        // A server that fails: said with its status, the version kept.
        world.first_page(Document {
            status: Some(500),
            ..Document::default()
        });
        let (_, said) = world.run(NOW + 900);
        assert!(
            said.contains(
                "/: the server answered 500; the version fetched 0 hours ago is kept, 4 entries\n"
            ),
            "{said}"
        );
        // The credentials refused say so, and never themselves.
        world.first_page(Document {
            body: b"{}".to_vec(),
            authorization: Some(atomos_secret::SecretString::from("Basic b3RoZXI6b25l")),
            ..Document::default()
        });
        let (_, said) = world.run(NOW + 900);
        assert!(
            said.contains("the server refused the collection's credentials (401)"),
            "{said}"
        );
        assert!(
            !said.contains("sesame") && !said.contains("YXRvbW9z"),
            "{said}"
        );
        // A version that would empty a large one: refused, as every feed's.
        world.collect(&oasis("poisonivy.json")[..1]);
        let place = kept::kept_file(&world.state(), Feed::Collection);
        let known = World::read(&place).replace("entries 4\n", "entries 4000\n");
        std::fs::write(&place, known).expect("a kept version said to be large");
        let (_, said) = world.run(NOW + 1800);
        assert!(
            said.contains(
                "collection: what was fetched is refused: 0 entries where the version kept has \
                 4000: half or more vanished at once"
            ),
            "{said}"
        );
        assert_eq!(world.zone(Feed::Collection), zone);
    }

    #[test]
    fn indicators_that_end_on_schedule_leave_a_version_the_next_replaces() {
        // The review of 2026-12-23, as OpenCTI's decay ends a batch at one
        // moment: 700 of 1,200 indicators end at 01:00, and the server then
        // sends the 500 still valid -- kept, not refused as half of the
        // version vanished.
        let world = World::collecting("");
        let indicators = |count: usize, ending: usize| -> Vec<String> {
            (0..count)
                .map(|index| {
                    let until = if index < ending {
                        r#", "valid_until": "2026-12-23T01:00:00Z""#
                    } else {
                        ""
                    };
                    format!(
                        r#"{{"type": "indicator", "spec_version": "2.1",
                            "id": "indicator--00000000-0000-4000-8000-{index:012x}",
                            "pattern": "[domain-name:value = 'n{index}.example.org']",
                            "pattern_type": "stix",
                            "valid_from": "2016-01-01T00:00:00Z"{until}}}"#
                    )
                })
                .collect()
        };
        world.collect(&indicators(1_200, 700));
        let (status, said) = world.run(NOW);
        assert_eq!(status, 0, "{said}");
        let known = world.known(Feed::Collection);
        assert_eq!(
            (known.entries, known.ends),
            (1_200, vec![(NOW + 3600, 700)])
        );
        // The 500 sent a moment before the 700 end: half of it vanished.
        let still: Vec<String> = indicators(1_200, 700).split_off(700);
        world.collect(&still);
        let (_, said) = world.run(NOW + 3599);
        assert!(
            said.contains(
                "collection: what was fetched is refused: 500 entries where the version kept has \
                 1200: half or more vanished at once"
            ),
            "{said}"
        );
        // The same 500 once the 700 ended: the version they leave, kept.
        let (status, said) = world.run(NOW + 3600);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.ends_with("collection: 500 entries, the zone changed\n"),
            "{said}"
        );
        assert_eq!(world.known(Feed::Collection).entries, 500);
        assert!(
            !world
                .zone(Feed::Collection)
                .contains("\nn0.example.org CNAME")
        );
    }

    #[test]
    fn the_last_indicator_s_end_ends_the_version_s_belief() {
        let world = World::collecting("");
        world.collect(&[
            indicator(
                1,
                "[domain-name:value = 'ending.example.org']",
                Some("2026-12-23T01:00:00Z"),
            ),
            indicator(
                2,
                "[domain-name:value = 'lasting.example.org']",
                Some("2026-12-23T02:00:00Z"),
            ),
            indicator(
                3,
                "[domain-name:value = 'ended.example.org']",
                Some("2026-12-22T00:00:00Z"),
            ),
            indicator(
                4,
                "[ipv6-addr:value = '2a00:1450:4001:80b::200e']",
                Some("2026-12-23T02:00:00Z"),
            ),
        ]);
        let (status, said) = world.run(NOW);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.starts_with(
                "<6>atomos-feeds: collection: 1 object not taken, valid no more: \
                 indicator--00000000-0000-4000-8000-000000000003\n"
            ),
            "{said}"
        );
        // Believed until the last indicator ends.
        assert_eq!(world.known(Feed::Collection).until, Some(NOW + 7200));
        let zone = world.zone(Feed::Collection);
        assert!(
            zone.contains("\nending.example.org CNAME .\nlasting.example.org CNAME .\n"),
            "{zone}"
        );
        assert!(
            zone.contains("\n128.200e.zz.80b.4001.1450.2a00.rpz-ip CNAME .\n"),
            "{zone}"
        );
        // Its server gone: kept whole past the first indicator's end, as
        // every feed's version is kept (fail open), until the last one's;
        // then withdrawn, the canary alone refused.
        let (_held, closed) = atomos_testkit_network::listening::refusing();
        std::fs::write(
            world.directory.path().join("settings"),
            format!(
                "feed collection\nblocked collection\ncollection https://{closed}{COLLECTION}\n"
            ),
        )
        .expect("settings");
        let (status, said) = world.run(NOW + 3600);
        assert_eq!(status, RETRY, "{said}");
        assert!(
            said.contains("the version fetched 1 hours ago is kept, 3 entries"),
            "{said}"
        );
        assert!(
            world
                .zone(Feed::Collection)
                .contains("\nending.example.org CNAME .\n")
        );
        let (_, said) = world.run(NOW + 7200);
        assert!(
            said.contains(
                "every indicator of the version fetched 2 hours ago has ended (valid_until), \
                 and is withdrawn: it blocks nothing but its canary until a version is fetched \
                 again"
            ),
            "{said}"
        );
        assert!(
            world
                .zone(Feed::Collection)
                .ends_with("@ NS localhost.\ncanary.collection.threats.atomos.ts13.de CNAME .\n")
        );
    }

    #[test]
    fn an_address_the_machine_needs_is_taken_out_of_the_collection() {
        let world = World::collecting(
            "needed 58.246.0.1 a resolver the machine asks upstream\n\
             needed 2a00:1450:4001:80b::200e a server the clock is kept from\n",
        );
        world.collect(&[
            indicator(1, "[ipv4-addr:value = '58.246.0.0/15']", None),
            indicator(2, "[ipv6-addr:value = '2a00:1450:4001:80b::200e']", None),
        ]);
        let (status, said) = world.run(NOW);
        assert_eq!(status, 0, "{said}");
        for needed in [
            "collection: it lists 58.246.0.1, a resolver the machine asks upstream, which is \
             never dropped",
            "collection: it lists 2a00:1450:4001:80b::200e, a server the clock is kept from, \
             which is never dropped",
        ] {
            assert!(said.contains(needed), "{needed} in {said}");
        }
        let list = World::read(&kept::list_file(&world.state(), Feed::Collection));
        assert!(list.ends_with("58.246.0.0/32\n58.246.0.2/31\n58.246.0.4/30\n58.246.0.8/29\n58.246.0.16/28\n58.246.0.32/27\n58.246.0.64/26\n58.246.0.128/25\n58.246.1.0/24\n58.246.2.0/23\n58.246.4.0/22\n58.246.8.0/21\n58.246.16.0/20\n58.246.32.0/19\n58.246.64.0/18\n58.246.128.0/17\n58.247.0.0/16\n"), "{list}");
        let zone = world.zone(Feed::Collection);
        assert!(!zone.contains("2a00"), "{zone}");
        assert!(
            zone.contains("\n32.0.0.246.58.rpz-ip CNAME .\n31.2.0.246.58.rpz-ip CNAME .\n"),
            "{zone}"
        );
    }

    #[test]
    fn a_server_that_names_no_next_is_asked_after_its_last_object_s_moment() {
        // TAXII 2.1, section 3.7: `more` without `next`, and the moment
        // the page's last object was added in `X-TAXII-Date-Added-Last`,
        // the next page asked `added_after` it. OASIS's APT1 report on
        // eight such pages reads as on eight pages of `next`.
        let world = World::collecting("");
        world
            .published
            .collection_by_date(COLLECTION, &oasis("apt1.json"), (CREDENTIALS.1, false));
        let (status, said) = world.run(NOW);
        let asked: Vec<String> = world
            .published
            .heard()
            .into_iter()
            .map(|heard| heard.path)
            .collect();
        assert_eq!(asked.len(), 8, "{asked:?}\n{said}");
        assert_eq!(status, 0, "{said}");
        assert!(
            said.ends_with("collection: 7 entries, the zone changed\n"),
            "{said}"
        );
        assert!(
            asked[1].ends_with("&added_after=2026-12-23T00%3A00%3A00.000Z"),
            "{asked:?}"
        );
        assert!(
            asked[7].ends_with("&added_after=2026-12-23T00%3A00%3A06.000Z"),
            "{asked:?}"
        );
        // A server whose moment never moves on: refused at the second page,
        // not asked a thousand times.
        let circling = World::collecting("");
        circling.published.collection_by_date(
            COLLECTION,
            &oasis("apt1.json"),
            (CREDENTIALS.1, true),
        );
        let (_, said) = circling.run(NOW);
        assert!(
            said.contains(
                "collection: page 2 of the collection says it has more, and names neither a \
                 `next` nor a moment after its last object, other than the page before's, to \
                 ask it by"
            ),
            "{said}"
        );
        assert_eq!(circling.published.heard().len(), 2);
    }

    #[test]
    fn the_collection_s_pages_are_bounded_in_weight() {
        let world = World::collecting("");
        // Pages that weigh more together than a version may: nine of 7.5
        // MiB, each under the most one page may weigh.
        let heavy = |next: usize| Document {
            body: format!(
                r#"{{"more": true, "next": "{next}", "objects": []}}{}"#,
                " ".repeat(15 << 19)
            )
            .into_bytes(),
            ..Document::default()
        };
        world.first_page(heavy(1));
        for page in 1..9 {
            world.published.publish(
                &format!("{COLLECTION}objects/?match%5Btype%5D=indicator&next={page}"),
                heavy(page + 1),
            );
        }
        let (_, said) = world.run(NOW);
        assert!(
            said.contains(
                "the collection's pages weigh more than the 67108864 bytes a version may"
            ),
            "{said}"
        );
        // One page heavier than a page may weigh (boundary: a byte past it).
        world.first_page(Document {
            body: format!(
                r#"{{"objects": []}}{}"#,
                " ".repeat(usize::try_from(crate::collection::HEAVIEST_PAGE).expect("small") - 14)
            )
            .into_bytes(),
            ..Document::default()
        });
        let (_, said) = world.run(NOW);
        assert!(
            said.contains("the answer is longer than the 8388608 bytes it may be"),
            "{said}"
        );
        // A page of bytes that are no text, within its weight.
        world.first_page(Document {
            body: vec![0xff, 0xfe, 0x00],
            ..Document::default()
        });
        let (_, said) = world.run(NOW);
        assert!(said.contains("the server sent no UTF-8 text"), "{said}");
    }

    #[test]
    fn the_collection_s_failures_are_said_and_block_nothing() {
        let world = World::collecting("");
        // Nothing at its address.
        let (status, said) = world.run(NOW);
        assert_eq!(status, 0);
        assert!(
            said.starts_with(&format!(
                "<3>atomos-feeds: collection: there is nothing at {} (404); no version is \
                 kept, and it blocks nothing\n",
                world.published.url(COLLECTION)
            )),
            "{said}"
        );
        // An empty collection is one of nothing.
        world.collect(&[]);
        let (_, said) = world.run(NOW);
        assert!(
            said.ends_with("collection: 0 entries, the zone changed\n"),
            "{said}"
        );
        // Its server asks to be left alone.
        world.first_page(Document {
            status: Some(429),
            retry_after: Some("120".to_owned()),
            ..Document::default()
        });
        let (_, said) = world.run(NOW);
        assert!(
            said.contains("asked to be left alone for 2 more minutes"),
            "{said}"
        );
        std::fs::remove_file(kept::waiting_file(&world.state(), Feed::Collection))
            .expect("forgotten");
        // A server that says it has more without end.
        let endless = Document {
            body: br#"{"more": true, "next": "0", "objects": []}"#.to_vec(),
            ..Document::default()
        };
        world.first_page(endless.clone());
        world.published.publish(
            &format!("{COLLECTION}objects/?match%5Btype%5D=indicator&next=0"),
            endless,
        );
        let (_, said) = world.run(NOW);
        assert!(
            said.contains(
                "collection: the collection still says it has more after 1000 pages, the most \
                 it is asked in"
            ),
            "{said}"
        );
        // Its credentials not given, and given wrongly: never said.
        let credentials = world.directory.path().join("credentials/collection_key");
        std::fs::write(&credentials, "no colon\n").expect("credentials that are none");
        let (_, said) = world.run(NOW);
        assert!(
            said.contains(
                "collection: the collection's credentials, the credential collection_key: the \
                 collection's credentials are `<user>:<password>`"
            ),
            "{said}"
        );
        assert!(!said.contains("no colon"), "{said}");
        std::fs::remove_file(&credentials).expect("removed");
        let (_, said) = world.run(NOW);
        assert!(
            said.contains(
                "collection: the collection's credentials, the credential collection_key, could \
                 not be read: "
            ),
            "{said}"
        );
    }

    #[test]
    fn a_collection_the_settings_do_not_locate_is_fetched_by_nobody() {
        let world = World::collecting("");
        let settings = settings::Settings {
            feeds: vec![Feed::Collection],
            blocked: Vec::new(),
            countries: Vec::new(),
            needed: Vec::new(),
            passed: Vec::new(),
            collection: None,
        };
        let mut journal = Vec::new();
        let asked = super::super::asked(
            Feed::Collection,
            &settings,
            &[],
            &world.context(NOW),
            &mut journal,
        );
        assert!(!asked.again && !asked.changes.any());
        assert_eq!(
            String::from_utf8(journal).expect("text"),
            "<3>atomos-feeds: collection: the settings name the collection, and not its URL; no \
             version is kept, and it blocks nothing\n"
        );
    }
}
