// SPDX-License-Identifier: Apache-2.0

//! The same bytes twice (§13): the flagship example built twice, each time
//! in a cache of its own, is one file byte for byte, and two records that
//! say the same thing but when -- one lock list, one state, even where
//! Debian published or signed a suite again between the two builds.

use atomos_testkit::qemu::workspace;

use crate::acceptance::building::{
    built, built_with_its_desktop, flagship_in, signing_keys, the_flagship_is_as_checked_out,
    the_keys_of,
};
use crate::acceptance::desktop::a_desktop_project;
use crate::acceptance::reproducible::{
    archive_state, every_account_was_made_on_the_archive_s_day, record_of,
    the_same_build_again_is_its_cache_s, what_was_built, what_was_listed,
};

#[test]
fn the_same_configuration_built_twice_is_the_same_image() {
    // §13 as a standing check rather than a measurement: the flagship example,
    // built twice as it ships, each time in a cache of its own so that every
    // step runs again, is one file byte for byte -- and two records that say
    // the same thing but when. Here rather than in a test of its own because it
    // needs what the acceptance tests need: the archive, and a merge run's time.
    // One configuration is one machine of one project, signed with its keys
    // and carrying its own vault: the second build takes the first's keys
    // directory, since what a build signs -- the UKI, the loader and the
    // OpenZFS modules it builds -- is part of its bytes; and both builds read
    // one project's vault, whose compartment of the machine keeps the vault
    // the image carries (Q-489). A vault the second build sealed again for
    // nothing would be another image.
    // Each its own version (Q-325): no version is in the image's bytes.
    // Both from one copy of the project, outside the source tree: the lock
    // list the first build writes beside it is the one the second takes.
    let at = workspace();
    let (first, second) = (at.directory("first"), at.directory("second"));
    let flagship = flagship_in(&first).display().to_string();
    let mut one = built(&first, &flagship, false, None);
    the_keys_of(&first, &second);
    let other = built(&second, &flagship, false, None);
    if record_of(&first)["archive"] != record_of(&second)["archive"] {
        // Debian published between the two builds (Q-079): the second, held
        // to the lock list's state, took it from snapshot.debian.org, as the
        // archive had moved on from it, and said so -- one state, taken from
        // another place in another world. The first is built once more
        // under the same lock list, in the world the second was built in.
        // A suite merely signed again is no publication: it is recorded as
        // the lock list names it, and the two records are alike.
        one = built(&first, &flagship, false, None);
        assert_eq!(
            record_of(&first)["archive"],
            record_of(&second)["archive"],
            "Debian's archive was published to twice while the two builds ran: as the first \
             was built again, and as the second was"
        );
    }
    assert_eq!(
        archive_state(&record_of(&first)),
        archive_state(&record_of(&second)),
        "one lock list, one state"
    );

    // When each was built is the one thing the two may say differently.
    assert_eq!(what_was_built(&first), what_was_built(&second));
    assert_eq!(what_was_listed(&first), what_was_listed(&second));
    // Compared after the records, which say what went into each -- a package
    // the archive moved past between the two builds is named there, where a
    // byte of the UKI says nothing: its first difference is the checksum in
    // its header, whatever changed below it.
    assert!(
        one == other,
        "two builds of one configuration, recorded alike, differ: {} and {} bytes, first at \
         byte {:?}, last at byte {:?}",
        one.len(),
        other.len(),
        one.iter().zip(&other).position(|(a, b)| a != b),
        one.iter().zip(&other).rposition(|(a, b)| a != b)
    );
    every_account_was_made_on_the_archive_s_day(&first);
    the_same_build_again_is_its_cache_s(&second, &flagship, &other);
    the_flagship_is_as_checked_out();
}

#[test]
fn the_desktop_built_twice_is_the_same_image() {
    // The image's caches are built last, over the finished tree at the
    // times it ships with (CONTRIBUTING §15.18): fontconfig's, the icon
    // themes', the schemas', GIO's, the MIME database's, gdk-pixbuf's and
    // the linker's -- each a program's output, which records what it read.
    // The desktop holds every one of them, so its image built twice, each
    // time in a cache of its own and from one project and one set of keys,
    // is one file byte for byte, as the flagship's is.
    let at = workspace();
    let (first, second) = (at.directory("first"), at.directory("second"));
    let public = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHCqk2kP4xB2tfuL6WwqnMvFtPKy6WkZf0iZ4Jr0lXl3 \
                  desktop@test";
    let (machine, its_copy) = (
        a_desktop_project(&first, public),
        a_desktop_project(&second, public),
    );
    signing_keys(&first.join("keys"));
    let mut image = built_with_its_desktop(&first, &machine.display().to_string());
    // The keys the first build made -- root's SSH key among them, which
    // the configuration has generated -- are the second's too.
    the_keys_of(&first, &second);
    let rebuilt = built_with_its_desktop(&second, &its_copy.display().to_string());
    if record_of(&first)["archive"] != record_of(&second)["archive"] {
        // Debian published between the two builds (Q-079): the first is
        // built once more, in the world the second was built in.
        image = built_with_its_desktop(&first, &machine.display().to_string());
    }
    assert_eq!(
        archive_state(&record_of(&first)),
        archive_state(&record_of(&second)),
        "one lock list, one state"
    );
    assert_eq!(what_was_built(&first), what_was_built(&second));
    assert!(
        image == rebuilt,
        "the desktop built twice, recorded alike, differs: {} and {} bytes, first at byte \
         {:?}, last at byte {:?}",
        image.len(),
        rebuilt.len(),
        image.iter().zip(&rebuilt).position(|(a, b)| a != b),
        image.iter().zip(&rebuilt).rposition(|(a, b)| a != b)
    );
}
