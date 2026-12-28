// SPDX-License-Identifier: Apache-2.0

//! The bookmarks, their tags and their file.

use super::{Bookmarks, Error, LONGEST_TAG, MOST_BOOKMARKS, MOST_TAGS, Tag, Taken};
use crate::address::{Address, Origin};
use crate::import;
use crate::moment::Moment;

fn at(seconds: i64) -> Moment {
    Moment::from_seconds(seconds).unwrap()
}

fn address(path: &str) -> Address {
    Address::new(
        &format!("https://example.org/{path}"),
        Some(Origin::new("https", "example.org", 443).unwrap()),
    )
    .unwrap()
}

fn named(name: &str) -> Tag {
    Tag::named(name).unwrap()
}

fn texts(bookmarks: &Bookmarks) -> Vec<&str> {
    bookmarks
        .bookmarks()
        .iter()
        .map(|bookmark| bookmark.address().text())
        .collect()
}

#[test]
fn a_tag_s_name_is_held_to_a_name_s_form() {
    assert_eq!(named("Work"), Tag::Named("Work".to_owned()));
    for refused in ["", " Work", "Work ", "a\u{7}b"] {
        assert_eq!(Tag::named(refused), Err(Error::TagName(refused.to_owned())));
    }
    assert!(Tag::named(&"a".repeat(LONGEST_TAG)).is_ok());
    assert!(Tag::named(&"a".repeat(LONGEST_TAG + 1)).is_err());
    assert_eq!(Tag::Favourites.to_string(), "the favourites");
    assert_eq!(named("Work").to_string(), "Work");
}

#[test]
fn one_bookmark_an_address_titled_moved_and_readdressed() {
    let mut bookmarks = Bookmarks::new();
    assert_eq!(bookmarks.tags(), [Tag::Favourites]);
    bookmarks.add(address("a"), "A", at(1)).unwrap();
    bookmarks.add(address("b"), "B", at(2)).unwrap();
    assert_eq!(
        bookmarks.add(address("a"), "again", at(3)),
        Err(Error::Present("https://example.org/a".to_owned()))
    );
    bookmarks.retitle("https://example.org/a", "Ah").unwrap();
    assert_eq!(
        bookmarks.find("https://example.org/a").unwrap().title(),
        "Ah"
    );
    assert_eq!(
        bookmarks.find("https://example.org/a").unwrap().added(),
        at(1)
    );
    bookmarks.move_to("https://example.org/b", 0).unwrap();
    assert_eq!(
        texts(&bookmarks),
        ["https://example.org/b", "https://example.org/a"]
    );
    bookmarks.move_to("https://example.org/b", 9).unwrap();
    assert_eq!(
        texts(&bookmarks),
        ["https://example.org/a", "https://example.org/b"]
    );
    assert_eq!(
        bookmarks.readdress("https://example.org/a", address("b")),
        Err(Error::Present("https://example.org/b".to_owned()))
    );
    bookmarks
        .readdress("https://example.org/a", address("a"))
        .unwrap();
    bookmarks
        .readdress("https://example.org/a", address("c"))
        .unwrap();
    assert!(bookmarks.find("https://example.org/c").is_some());
    assert!(bookmarks.remove("https://example.org/c"));
    assert!(!bookmarks.remove("https://example.org/c"));
    let absent = Err(Error::Absent("https://example.org/z".to_owned()));
    assert_eq!(bookmarks.retitle("https://example.org/z", "Z"), absent);
    assert_eq!(bookmarks.move_to("https://example.org/z", 0), absent);
    assert_eq!(
        bookmarks.tag("https://example.org/z", Tag::Favourites),
        absent
    );
    assert_eq!(
        bookmarks.untag("https://example.org/z", &Tag::Favourites),
        absent
    );
}

#[test]
fn an_error_keeps_the_address_or_the_tag_s_name_and_its_text_says_neither() {
    let address = "https://example.org/private-page";
    let name = "Private name";
    for (error, said) in [
        (
            Error::Present(address.to_owned()),
            "the address is bookmarked already",
        ),
        (
            Error::Absent(address.to_owned()),
            "the address is not bookmarked",
        ),
        (
            Error::TagName(name.to_owned()),
            "the tag's name is empty, longer than 256 characters, or holds a control character or a space at an end",
        ),
        (Error::NoTag(named(name)), "there is no tag of that name"),
    ] {
        let text = error.to_string();
        assert_eq!(text, said);
        assert!(
            !text.contains("private-page") && !text.contains(name),
            "{text}"
        );
    }
}

#[test]
fn a_bookmark_s_tags_follow_the_list_s_order_and_the_favourites_stay_first() {
    let mut bookmarks = Bookmarks::new();
    bookmarks.add(address("a"), "A", at(1)).unwrap();
    bookmarks
        .tag("https://example.org/a", named("Work"))
        .unwrap();
    bookmarks
        .tag("https://example.org/a", Tag::Favourites)
        .unwrap();
    bookmarks
        .tag("https://example.org/a", named("Work"))
        .unwrap();
    bookmarks.create_tag(named("Empty")).unwrap();
    bookmarks.create_tag(named("Empty")).unwrap();
    let bookmark = bookmarks.find("https://example.org/a").unwrap();
    assert_eq!(bookmark.tags(), [Tag::Favourites, named("Work")]);
    assert!(bookmark.has(&Tag::Favourites));
    assert_eq!(
        bookmarks.tags(),
        [Tag::Favourites, named("Work"), named("Empty")]
    );
    assert_eq!(bookmarks.tagged(&named("Work")).count(), 1);
    bookmarks.move_tag(&named("Empty"), 0).unwrap();
    assert_eq!(
        bookmarks.tags(),
        [Tag::Favourites, named("Empty"), named("Work")]
    );
    assert_eq!(
        bookmarks.move_tag(&Tag::Favourites, 2),
        Err(Error::Favourites)
    );
    assert_eq!(
        bookmarks.move_tag(&named("None"), 2),
        Err(Error::NoTag(named("None")))
    );
    bookmarks
        .untag("https://example.org/a", &Tag::Favourites)
        .unwrap();
    assert_eq!(
        bookmarks.find("https://example.org/a").unwrap().tags(),
        [named("Work")]
    );
}

#[test]
fn a_tag_renamed_merges_into_one_of_that_name_and_a_tag_deleted_leaves_every_bookmark() {
    let mut bookmarks = Bookmarks::new();
    bookmarks.add(address("a"), "A", at(1)).unwrap();
    bookmarks.add(address("b"), "B", at(1)).unwrap();
    // A bookmark without the tag renamed keeps its tags as they were.
    bookmarks.add(address("c"), "C", at(1)).unwrap();
    bookmarks
        .tag("https://example.org/a", named("Old"))
        .unwrap();
    bookmarks
        .tag("https://example.org/b", named("Old"))
        .unwrap();
    bookmarks
        .tag("https://example.org/b", named("New"))
        .unwrap();
    bookmarks
        .rename_tag(&named("Old"), &named("Renamed"))
        .unwrap();
    assert_eq!(
        bookmarks.tags(),
        [Tag::Favourites, named("Renamed"), named("New")]
    );
    bookmarks
        .rename_tag(&named("Renamed"), &named("New"))
        .unwrap();
    assert_eq!(bookmarks.tags(), [Tag::Favourites, named("New")]);
    assert_eq!(
        bookmarks.find("https://example.org/b").unwrap().tags(),
        [named("New")]
    );
    assert_eq!(
        bookmarks.rename_tag(&Tag::Favourites, &named("X")),
        Err(Error::Favourites)
    );
    assert_eq!(
        bookmarks.rename_tag(&named("New"), &Tag::Favourites),
        Err(Error::Favourites)
    );
    assert_eq!(
        bookmarks.rename_tag(&named("X"), &named("Y")),
        Err(Error::NoTag(named("X")))
    );
    assert_eq!(
        bookmarks.find("https://example.org/c").unwrap().tags(),
        Vec::<Tag>::new()
    );
    bookmarks.delete_tag(&named("New")).unwrap();
    assert_eq!(bookmarks.bookmarks().len(), 3);
    assert!(
        bookmarks
            .bookmarks()
            .iter()
            .all(|bookmark| bookmark.tags().is_empty())
    );
    assert_eq!(
        bookmarks.delete_tag(&Tag::Favourites),
        Err(Error::Favourites)
    );
    assert_eq!(
        bookmarks.delete_tag(&named("New")),
        Err(Error::NoTag(named("New")))
    );
}

#[test]
fn a_tag_renamed_to_its_own_name_stays_and_the_file_reads_back() {
    let mut bookmarks = Bookmarks::new();
    bookmarks.add(address("a"), "A", at(1)).unwrap();
    bookmarks
        .tag("https://example.org/a", named("Same"))
        .unwrap();
    let before = bookmarks.clone();
    bookmarks
        .rename_tag(&named("Same"), &named("Same"))
        .unwrap();
    assert_eq!(bookmarks, before);
    assert_eq!(Bookmarks::read(&bookmarks.written()).unwrap(), bookmarks);
}

#[test]
fn no_more_tags_than_are_kept_and_an_import_names_those_beyond() {
    let mut bookmarks = Bookmarks::new();
    for index in 1..MOST_TAGS {
        bookmarks.create_tag(named(&format!("t{index}"))).unwrap();
    }
    assert_eq!(bookmarks.create_tag(named("more")), Err(Error::TooManyTags));
    bookmarks.create_tag(named("t1")).unwrap();
    bookmarks.add(address("a"), "A", at(1)).unwrap();
    assert_eq!(
        bookmarks.tag("https://example.org/a", named("more")),
        Err(Error::TooManyTags)
    );
    let imported = import::Bookmark {
        address: "https://example.org/b".to_owned(),
        title: None,
        tags: vec!["t1".to_owned(), "more".to_owned()],
        added: None,
    };
    let taken = bookmarks
        .add_imported(address("b"), &imported, "Favorites", at(2))
        .unwrap()
        .unwrap();
    assert_eq!(taken.refused_tags, ["more"]);
    assert_eq!(bookmarks.tags().len(), MOST_TAGS);
}

#[test]
fn no_more_bookmarks_than_are_kept() {
    let mut bookmarks = Bookmarks::new();
    let origin = Origin::new("https", "example.org", 443).unwrap();
    for index in 0..MOST_BOOKMARKS {
        bookmarks.list.push(super::Bookmark {
            address: Address::new(
                &format!("https://example.org/{index}"),
                Some(origin.clone()),
            )
            .unwrap(),
            title: String::new(),
            added: at(0),
            tags: Vec::new(),
        });
    }
    assert_eq!(
        bookmarks.add(address("more"), "", at(0)),
        Err(Error::TooMany)
    );
}

#[test]
fn a_bookmark_imported_takes_its_tags_and_time_and_names_what_it_could_not_take() {
    let mut bookmarks = Bookmarks::new();
    let imported = import::Bookmark {
        address: "https://example.org/a".to_owned(),
        title: None,
        tags: vec!["Favorites".to_owned(), "Work".to_owned(), " bad".to_owned()],
        added: Some(at(7)),
    };
    let taken = bookmarks
        .add_imported(address("a"), &imported, "Favorites", at(9))
        .unwrap();
    assert_eq!(
        taken,
        Some(Taken {
            refused_tags: vec![" bad".to_owned()]
        })
    );
    let bookmark = bookmarks.find("https://example.org/a").unwrap();
    assert_eq!(bookmark.title(), "https://example.org/a");
    assert_eq!(bookmark.added(), at(7));
    assert_eq!(bookmark.tags(), [Tag::Favourites, named("Work")]);
    assert_eq!(
        bookmarks
            .add_imported(address("a"), &imported, "Favorites", at(9))
            .unwrap(),
        None
    );
    let untimed = import::Bookmark {
        added: None,
        title: Some("B".to_owned()),
        ..imported
    };
    bookmarks
        .add_imported(address("b"), &untimed, "Favorites", at(9))
        .unwrap();
    assert_eq!(
        bookmarks.find("https://example.org/b").unwrap().added(),
        at(9)
    );
}

mod stored {
    use super::{Bookmarks, Tag, address, at, named};
    use crate::stored::Error;
    use crate::stored::tests::set;

    fn bookmarks() -> Bookmarks {
        let mut bookmarks = Bookmarks::new();
        bookmarks.add(address("a"), "A", at(1)).unwrap();
        bookmarks.add(address("b"), "B", at(2)).unwrap();
        bookmarks
            .tag("https://example.org/a", Tag::Favourites)
            .unwrap();
        bookmarks
            .tag("https://example.org/a", named("Work"))
            .unwrap();
        bookmarks.create_tag(named("Empty")).unwrap();
        bookmarks
    }

    #[test]
    fn the_bookmarks_written_read_back_as_they_were() {
        let bookmarks = bookmarks();
        assert_eq!(Bookmarks::read(&bookmarks.written()).unwrap(), bookmarks);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bookmarks");
        assert_eq!(Bookmarks::open(&path).unwrap(), Bookmarks::new());
        bookmarks.write(&path).unwrap();
        assert_eq!(Bookmarks::open(&path).unwrap(), bookmarks);
    }

    fn broken(change: impl Fn(&mut atomos_cbor::Value)) -> String {
        let format = crate::stored::Format {
            magic: b"atomos-web-bookmarks\n",
            most: 1 << 30,
        };
        let mut value = format.read(&bookmarks().written()).unwrap();
        change(&mut value);
        match Bookmarks::read(&format.written(&value)).unwrap_err() {
            Error::Malformed { place, .. } => place,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_file_that_breaks_what_the_bookmarks_keep_true_is_refused_with_its_place() {
        use atomos_cbor::Value;
        let text = |text: &str| Value::Text(text.to_owned());
        assert_eq!(
            broken(|v| set(v, &["tags", "0"], text("Work"))),
            "bookmarks.tags"
        );
        assert_eq!(
            broken(|v| set(v, &["tags", "2"], text("Work"))),
            "bookmarks.tags"
        );
        assert_eq!(
            broken(|v| set(v, &["tags", "1"], text(" x"))),
            "bookmarks.tags[1]"
        );
        assert_eq!(
            broken(|v| set(v, &["tags", "1"], Value::Null)),
            "bookmarks.tags[1]"
        );
        assert_eq!(
            broken(|v| set(
                v,
                &["bookmarks", "1", "address"],
                crate::stored::address_value(&address("a"))
            )),
            "bookmarks.bookmarks[1].address"
        );
        assert_eq!(
            broken(|v| set(v, &["bookmarks", "0", "tags", "0"], text("Unknown"))),
            "bookmarks.bookmarks[0].tags"
        );
        assert_eq!(
            broken(|v| set(
                v,
                &["bookmarks", "0", "tags"],
                Value::Array(vec![text("Work"), Value::Bool(true)])
            )),
            "bookmarks.bookmarks[0].tags"
        );
        let mut many = vec![Value::Bool(true)];
        many.extend((1..=super::MOST_TAGS).map(|index| text(&format!("t{index}"))));
        assert_eq!(
            broken(|v| set(v, &["tags"], Value::Array(many.clone()))),
            "bookmarks.tags"
        );
        assert_eq!(
            broken(|v| set(v, &["bookmarks", "0", "tags", "0"], Value::Null)),
            "bookmarks.bookmarks[0].tags[0]"
        );
        let too_many = vec![Value::Null; super::MOST_BOOKMARKS + 1];
        assert_eq!(
            broken(|v| set(v, &["bookmarks"], Value::Array(too_many.clone()))),
            "bookmarks.bookmarks"
        );
    }
}
