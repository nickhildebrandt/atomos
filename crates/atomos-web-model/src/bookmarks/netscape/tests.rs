// SPDX-License-Identifier: Apache-2.0

//! The Netscape bookmark file, read as the browsers write it and written so
//! that it reads back.

use proptest::prelude::{prop, proptest};

use super::{DEEPEST, DOCTYPE, Error, LARGEST, MOST_BOOKMARKS, MOST_TAGS, read, written};
use crate::address::{Address, Origin};
use crate::bookmarks::{Bookmarks, Tag};
use crate::import::Bookmark;
use crate::moment::Moment;

/// A file as Firefox exports it: folders, `TAGS`, a separator, a
/// description, an address read twice and references.
const FIREFOX: &str = "\u{feff}  <!DOCTYPE NETSCAPE-Bookmark-file-1>
<!-- This is an automatically generated file. -->
<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'\">
<TITLE>Bookmarks</TITLE>
<H1>Bookmarks Menu</H1>

<DL><p>
    <DT><A HREF=\"https://www.mozilla.org/\" ADD_DATE=\"1700000000\" LAST_MODIFIED=\"1700000001\" TAGS=\"web, browser\">Mozilla &amp; Firefox</A>
    <DD>A description, passed over.
    <HR>
    <DT><H3 ADD_DATE=\"1700000000\" PERSONAL_TOOLBAR_FOLDER=\"true\">Bookmarks &lt;Toolbar&gt;</H3>
    <DL><p>
        <DT><A HREF='https://example.org/?a=1&amp;b=2' ADD_DATE=1700000002>Caf&#233; &#x2603; &nbsp;&unknown; &#xzz;</A>
        <DT><A HREF=\"https://www.mozilla.org/\" TAGS=\"web\">Again</A>
        <DT><A NAME=\"no-address\">Nothing</A>
        <DT><A HREF=\"https://untitled.example/\" ADD_DATE=\"99999999999999999999\"></A>
    </DL><p>
    <DT><a href=\"https://lower.example/\" add_date=\"5\" checked>lower case</a>
</DL><p>
";

#[test]
fn a_file_as_firefox_exports_it_reads_with_its_folders_as_tags() {
    let read = read(FIREFOX.as_bytes()).unwrap();
    assert_eq!(
        read,
        [
            Bookmark {
                address: "https://www.mozilla.org/".to_owned(),
                title: Some("Mozilla & Firefox".to_owned()),
                tags: vec![
                    "web".to_owned(),
                    "browser".to_owned(),
                    "Bookmarks <Toolbar>".to_owned()
                ],
                added: Moment::from_seconds(1_700_000_000),
            },
            Bookmark {
                address: "https://example.org/?a=1&b=2".to_owned(),
                title: Some("Caf\u{e9} \u{2603} \u{a0}&unknown; &#xzz;".to_owned()),
                tags: vec!["Bookmarks <Toolbar>".to_owned()],
                added: Moment::from_seconds(1_700_000_002),
            },
            Bookmark {
                address: "https://untitled.example/".to_owned(),
                title: None,
                tags: vec!["Bookmarks <Toolbar>".to_owned()],
                added: None,
            },
            Bookmark {
                address: "https://lower.example/".to_owned(),
                title: Some("lower case".to_owned()),
                tags: Vec::new(),
                added: Moment::from_seconds(5),
            },
        ]
    );
}

#[test]
fn what_is_no_such_file_is_refused() {
    assert_eq!(read(b"<html></html>"), Err(Error::Doctype));
    assert_eq!(
        read(b"<!DOCTYPE NETSCAPE-Bookmark-file-1>\xff"),
        Err(Error::Encoding(35))
    );
    assert_eq!(
        read(b"<!DOCTYPE NETSCAPE-Bookmark-file-1><DL"),
        Err(Error::Unclosed(35))
    );
    assert_eq!(
        read(b"<!DOCTYPE NETSCAPE-Bookmark-file-1><!-- open"),
        Err(Error::Unclosed(35))
    );
    assert_eq!(
        read(b"<!doctype netscape-bookmark-file-1>").unwrap(),
        Vec::<Bookmark>::new()
    );
    let deep = format!(
        "<!DOCTYPE NETSCAPE-Bookmark-file-1>{}",
        "<DL>".repeat(DEEPEST + 1)
    );
    assert!(matches!(read(deep.as_bytes()), Err(Error::TooDeep(_))));
    let large = vec![b' '; LARGEST + 1];
    assert_eq!(read(&large), Err(Error::TooLarge(LARGEST + 1)));
    let many: String = (0..=MOST_BOOKMARKS)
        .flat_map(|index| {
            [
                "<A HREF=\"h:".to_owned(),
                index.to_string(),
                "\">".to_owned(),
            ]
        })
        .collect();
    let many = format!("<!DOCTYPE NETSCAPE-Bookmark-file-1>{many}");
    assert_eq!(read(many.as_bytes()), Err(Error::TooMany));
    let tags = |count: usize| {
        (0..count)
            .map(|index| format!("t{index}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    let most = format!(
        "{DOCTYPE}<A HREF=\"h:a\" TAGS=\"{},t0\">A</A>",
        tags(MOST_TAGS)
    );
    assert_eq!(read(most.as_bytes()).unwrap()[0].tags.len(), MOST_TAGS);
    let more = format!(
        "{DOCTYPE}<A HREF=\"h:a\" TAGS=\"{}\">A</A>",
        tags(MOST_TAGS + 1)
    );
    assert_eq!(read(more.as_bytes()), Err(Error::TooManyTags));
    let again = format!(
        "{DOCTYPE}<A HREF=\"h:a\" TAGS=\"{}\">A</A><A HREF=\"h:a\" TAGS=\"x\">A</A>",
        tags(MOST_TAGS)
    );
    assert_eq!(read(again.as_bytes()), Err(Error::TooManyTags));
    // A folder's name given to more bookmarks than a file of their names
    // would be long.
    let name = "n".repeat(1024);
    let mut links = String::new();
    for index in 0..=LARGEST / 1024 {
        links.push_str("<A HREF=\"h:");
        links.push_str(&index.to_string());
        links.push_str("\">");
    }
    let folder = format!("{DOCTYPE}<H3>{name}</H3><DL>{links}</DL>");
    assert_eq!(read(folder.as_bytes()), Err(Error::FolderNames));
    assert_eq!(
        Error::Doctype.to_string(),
        "the file does not begin with <!DOCTYPE NETSCAPE-Bookmark-file-1>"
    );
}

#[test]
fn a_tag_quoted_across_a_closing_bracket_and_a_declaration_are_read_whole() {
    let input =
        "<!DOCTYPE NETSCAPE-Bookmark-file-1><?xml x?><A HREF=\"https://a/?q=>\" TAGS = x>T</A>";
    let read = read(input.as_bytes()).unwrap();
    assert_eq!(read[0].address, "https://a/?q=>");
    assert_eq!(read[0].tags, ["x"]);
}

#[test]
fn a_stray_end_a_tag_twice_and_an_attribute_without_a_name_are_passed_over() {
    let input = "<!DOCTYPE NETSCAPE-Bookmark-file-1></H3><DL><DT><H3>F</H3><DL>\
                 <DT><A =\"x\" HREF=\"https://a/\" TAGS=\"a, a, F\">It&apos;s</A></DL></DL>";
    assert_eq!(
        read(input.as_bytes()).unwrap(),
        [Bookmark {
            address: "https://a/".to_owned(),
            title: Some("It's".to_owned()),
            tags: vec!["a".to_owned(), "F".to_owned()],
            added: None,
        }]
    );
}

fn address(path: &str) -> Address {
    Address::new(
        &format!("https://example.org/{path}"),
        Some(Origin::new("https", "example.org", 443).unwrap()),
    )
    .unwrap()
}

#[test]
fn the_bookmarks_written_name_their_tags_and_the_favourites_by_the_word_given() {
    let mut bookmarks = Bookmarks::new();
    bookmarks
        .add(
            address("a?x=1&y=\"2\""),
            "  <A> & 'B'\n",
            Moment::from_seconds(7).unwrap(),
        )
        .unwrap();
    bookmarks
        .tag("https://example.org/a?x=1&y=\"2\"", Tag::Favourites)
        .unwrap();
    bookmarks
        .tag(
            "https://example.org/a?x=1&y=\"2\"",
            Tag::named("Work").unwrap(),
        )
        .unwrap();
    let text = written(&bookmarks, "Favoriten");
    assert!(text.starts_with("<!DOCTYPE NETSCAPE-Bookmark-file-1>\n"));
    assert!(text.contains("TAGS=\"Favoriten,Work\""));
    assert!(text.contains("ADD_DATE=\"7\""));
    let read = read(text.as_bytes()).unwrap();
    assert_eq!(read[0].address, "https://example.org/a?x=1&y=\"2\"");
    assert_eq!(read[0].title.as_deref(), Some("  <A> & 'B'\n"));
    assert_eq!(read[0].tags, ["Favoriten", "Work"]);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Every bookmark written reads back with its address, title, tags and
    /// time: titles of any text but control characters, tags without a
    /// comma (the format's own limit).
    #[test]
    fn every_bookmark_written_reads_back_as_itself(
        drawn in prop::collection::vec(
            ("[a-z0-9/?=&%._-]{1,20}", "[^\\p{Cc}]{1,30}", prop::collection::vec("[A-Za-z][A-Za-z &<>'\"]{0,8}[A-Za-z]", 0..3), -10_000_000_000_i64..10_000_000_000),
            0..8,
        )
    ) {
        let mut bookmarks = Bookmarks::new();
        for (path, title, tags, seconds) in &drawn {
            let Ok(()) = bookmarks.add(address(path), title, Moment::from_seconds(*seconds).unwrap()) else { continue };
            for tag in tags {
                bookmarks.tag(&format!("https://example.org/{path}"), Tag::named(tag).unwrap()).unwrap();
            }
        }
        let read = read(written(&bookmarks, "Favourites").as_bytes()).unwrap();
        assert_eq!(read.len(), bookmarks.bookmarks().len());
        for (read, bookmark) in read.iter().zip(bookmarks.bookmarks()) {
            assert_eq!(read.address.as_str(), bookmark.address().text());
            assert_eq!(read.title.as_deref().unwrap_or(""), bookmark.title());
            assert_eq!(read.added, Some(bookmark.added()));
            let tags: Vec<String> = bookmark.tags().iter().map(ToString::to_string).collect();
            assert_eq!(read.tags, tags);
        }
    }
}
