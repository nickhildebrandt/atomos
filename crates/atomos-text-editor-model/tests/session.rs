// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Text Editor keeps between runs: the words a session holds,
//! each refused where it could do harm (a draft identifier that climbs out
//! of the drafts directory first); a session written and read back whole;
//! every file [`read`] refuses, each made by the writer and then changed
//! (CONTRIBUTING.md 5d rule 32); what a start restores; which drafts are
//! unused; what the open popover lists; and the history and the drafts as
//! upstream's defects left them, mended.

use atomos_json::{Value, json};
use atomos_text_editor_model::session::{
    Draft, DraftId, Drafts, Encoding, Error, FILE_NAME, Full, History, Item, LARGEST_FILE,
    LONGEST_ENCODING, LONGEST_LANGUAGE, LONGEST_STAMP, LONGEST_TITLE, LONGEST_URI, Language,
    LanguageId, MOST_DRAFTS, MOST_PAGES, MOST_RECENTS, MOST_WINDOWS, Malformed, Page, Pending,
    Position, Recent, Selection, SpellingLanguage, Stamp, State, Title, Uri, Window,
    frequent_languages, read, read_pending,
};
use proptest::prelude::*;

/// A value of a word's type, which the test knows is one.
fn word<T>(text: &str) -> T
where
    T: std::str::FromStr<Err = Malformed>,
{
    text.parse()
        .unwrap_or_else(|error: Malformed| panic!("{text:?}: {}", atomos_error::said(&error)))
}

/// The draft identifier of a number, in the canonical form.
fn draft_id(number: u64) -> DraftId {
    word(&format!(
        "{:08x}-0000-4000-8000-{number:012x}",
        number >> 32
    ))
}

/// A file's URI of a name.
fn uri(name: &str) -> Uri {
    word(&format!("file:///home/ann/{name}"))
}

/// A page of a file, or of a draft alone.
fn page(name: Option<&str>, draft: u64, active: bool) -> Page {
    Page {
        uri: name.map(uri),
        draft: draft_id(draft),
        encoding: None,
        language: None,
        selection: Selection::default(),
        active,
    }
}

/// A window of pages.
fn window(pages: Vec<Page>, active: bool) -> Window {
    Window {
        active,
        folder: None,
        pages,
    }
}

/// A draft listed with a time, the stamp of its file where it has one.
fn draft(number: u64, name: Option<&str>, stashed: i64) -> Draft {
    Draft {
        id: draft_id(number),
        title: Some(word("A title")),
        uri: name.map(uri),
        stamp: name.map(|_| word("1765000000:0 42 2049:131")),
        stashed,
        remnant: false,
        codes: false,
    }
}

/// A session of every kind of value.
fn full_session() -> State {
    let mut history = History::new();
    history.visit(&uri("old.txt"), 100);
    history.visit(&uri("notes.md"), 200);
    history.remember_cursor(&uri("notes.md"), Position { line: 3, column: 4 });
    history.remember_language(&uri("notes.md"), Some(Language::Plain));
    history.remember_spelling(&uri("notes.md"), Some(word("en_GB")));
    history.remember_language(&uri("old.txt"), Some(Language::Id(word("rust"))));
    let mut drafts = Drafts::new();
    drafts
        .stash(Draft {
            id: draft_id(9),
            title: Some(word("Shopping \"list\"\n\u{1}")),
            uri: None,
            stamp: None,
            stashed: 150,
            remnant: true,
            codes: true,
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drafts
        .stash(draft(10, Some("notes.md"), 120))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    State {
        windows: vec![
            Window {
                active: false,
                folder: Some(uri("project")),
                pages: vec![Page {
                    uri: Some(uri("notes.md")),
                    draft: draft_id(1),
                    encoding: Some(word("ISO-8859-15")),
                    language: Some(Language::Id(word("markdown"))),
                    selection: Selection {
                        insert: Position { line: 3, column: 4 },
                        bound: Position {
                            line: u32::MAX,
                            column: 0,
                        },
                    },
                    active: true,
                }],
            },
            window(
                vec![page(None, 2, false), page(Some("b.txt"), 3, true)],
                true,
            ),
        ],
        drafts,
        history,
        shutdown: true,
    }
}

/// A session's bytes, written.
fn written(state: &State) -> Vec<u8> {
    state
        .json()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A session's JSON, written by the writer, to be changed.
fn written_value(state: &State) -> Value {
    atomos_json::from_slice(&written(state))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What reading a changed document answers.
fn read_value(value: &Value) -> Result<State, Error> {
    read(
        &atomos_json::to_vec(value)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    )
}

/// The error a changed document is refused with.
fn refusal(value: &Value) -> Error {
    match read_value(value) {
        Ok(state) => panic!("the document is read: {state:?}"),
        Err(error) => error,
    }
}

/// That `value` is refused as a value the session's form does not hold
/// where `stands` -- a part of the document as `read_value` writes it --
/// ends: said by the fault's kind and its place, never by JSON's reader's
/// text, which may repeat what the person's session holds (CONTRIBUTING
/// §12d).
fn refused_where(value: &Value, stands: &str) {
    let text = String::from_utf8(
        atomos_json::to_vec(value).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let column = text
        .find(stands)
        .map_or_else(|| panic!("{stands} is in {text}"), |at| at + stands.len());
    let error = refusal(value);
    assert!(
        matches!(
            error,
            Error::Json {
                fault: "a value is not what the document holds there",
                line: 1,
                column: at,
            } if at == column
        ),
        "{stands} ends at column {column}: {}",
        atomos_error::said(&error)
    );
}

mod words {
    use super::{
        DraftId, Encoding, LONGEST_ENCODING, LONGEST_LANGUAGE, LONGEST_STAMP, LONGEST_TITLE,
        LONGEST_URI, LanguageId, Malformed, SpellingLanguage, Stamp, Title, Uri, draft_id, word,
    };

    #[test]
    fn a_canonical_draft_identifier_is_written_as_itself() {
        let text = "4f9ae3c2-8d1b-4e63-a0f5-0c2b7d1e9a44";
        let id: DraftId = word(text);
        assert_eq!(id.as_str(), text);
        assert_eq!(id.to_string(), text);
        assert_eq!(String::from(id), text);
        assert_eq!(draft_id(7).as_str(), "00000000-0000-4000-8000-000000000007");
    }

    #[test]
    fn a_draft_identifier_that_could_leave_its_directory_is_refused() {
        for (text, refused) in [
            ("../../.bashrc", Malformed::Character { offset: 0 }),
            ("/etc/passwd", Malformed::Character { offset: 0 }),
            (
                "4f9ae3c2/8d1b-4e63-a0f5-0c2b7d1e9a44",
                Malformed::Character { offset: 8 },
            ),
            (
                "4f9ae3c2-8d1b-4e63-a0f5-0c2b7d1e9a4.",
                Malformed::Character { offset: 35 },
            ),
            ("", Malformed::Empty),
        ] {
            assert_eq!(text.parse::<DraftId>(), Err(refused), "{text:?}");
        }
    }

    #[test]
    fn only_the_canonical_form_of_a_uuid_is_a_draft_identifier() {
        for (text, refused) in [
            (
                "4F9AE3C2-8D1B-4E63-A0F5-0C2B7D1E9A44",
                Malformed::Character { offset: 1 },
            ),
            (
                "4f9ae3c28d1b-4e63-a0f5-0c2b7d1e9a44x",
                Malformed::Character { offset: 8 },
            ),
            ("4f9ae3c2-8d1b-4e63-a0f5-0c2b7d1e9a4", Malformed::Form),
            (
                "4f9ae3c2-8d1b-4e63-a0f5-0c2b7d1e9a444",
                Malformed::TooLong { longest: 36 },
            ),
            (
                "{4f9ae3c2-8d1b-4e63-a0f5-0c2b7d1e9a4}",
                Malformed::TooLong { longest: 36 },
            ),
            (
                "4f9ae3c2-8d1b-4e63-a0f5-0c2b7d1e9a4\u{e9}",
                Malformed::TooLong { longest: 36 },
            ),
        ] {
            assert_eq!(text.parse::<DraftId>(), Err(refused), "{text:?}");
        }
    }

    #[test]
    fn a_uri_is_a_scheme_then_the_characters_of_rfc_3986() {
        for text in [
            "file:///home/ann/a%20b.txt",
            "sftp://ann@[::1]:22/x;y?z#w",
            "admin:///etc/hosts",
            "x-a.b+c:~!$&'()*,=",
        ] {
            let parsed: Uri = word(text);
            assert_eq!(parsed.as_str(), text);
            assert_eq!(parsed.to_string(), text);
            assert_eq!(String::from(parsed), text);
        }
    }

    #[test]
    fn a_uri_without_its_form_is_refused() {
        let long = format!("file:///{}", "a".repeat(LONGEST_URI));
        for (text, refused) in [
            ("", Malformed::Empty),
            ("no scheme", Malformed::Character { offset: 2 }),
            ("relative/path", Malformed::Form),
            (":empty-scheme", Malformed::Form),
            ("1st:x", Malformed::Form),
            ("fi_le:x", Malformed::Form),
            ("file:///a\"b", Malformed::Character { offset: 9 }),
            ("file:///caf\u{e9}", Malformed::Character { offset: 11 }),
            ("file:///%zz", Malformed::Character { offset: 8 }),
            ("file:///%2", Malformed::Character { offset: 8 }),
            ("file:///%", Malformed::Character { offset: 8 }),
            (
                long.as_str(),
                Malformed::TooLong {
                    longest: LONGEST_URI,
                },
            ),
        ] {
            assert_eq!(text.parse::<Uri>(), Err(refused), "{text:?}");
        }
    }

    #[test]
    fn an_encoding_is_a_charset_name_of_rfc_2978() {
        for text in ["UTF-8", "ISO-8859-15", "SHIFT_JIS", "x!#$%&'+-^_`{}~"] {
            let parsed: Encoding = word(text);
            assert_eq!(parsed.as_str(), text);
            assert_eq!(parsed.to_string(), text);
            assert_eq!(String::from(parsed), text);
        }
        assert_eq!(
            "UTF 8".parse::<Encoding>(),
            Err(Malformed::Character { offset: 3 })
        );
        assert_eq!(
            "A".repeat(LONGEST_ENCODING + 1).parse::<Encoding>(),
            Err(Malformed::TooLong {
                longest: LONGEST_ENCODING
            })
        );
    }

    #[test]
    fn a_stamp_is_printable_ascii_neither_empty_nor_too_long() {
        for text in ["1765000000:123456 42 2049:131", "\"5f3a-1c\"", "~"] {
            let parsed: Stamp = word(text);
            assert_eq!(parsed.as_str(), text);
            assert_eq!(parsed.to_string(), text);
            assert_eq!(String::from(parsed), text);
        }
        let longest: Stamp = word(&"9".repeat(LONGEST_STAMP));
        assert_eq!(longest.as_str().len(), LONGEST_STAMP);
        assert_eq!("".parse::<Stamp>(), Err(Malformed::Empty));
        assert_eq!(
            "9".repeat(LONGEST_STAMP + 1).parse::<Stamp>(),
            Err(Malformed::TooLong {
                longest: LONGEST_STAMP
            })
        );
        for (text, offset) in [
            ("12\t34", 2),
            ("12\n", 2),
            ("r\u{e9}vision", 1),
            ("\u{7f}", 0),
        ] {
            assert_eq!(
                text.parse::<Stamp>(),
                Err(Malformed::Character { offset }),
                "{text:?}"
            );
        }
    }

    #[test]
    fn a_language_is_named_as_gtksourceview_names_one() {
        for text in ["c", "python3", "gtk-doc", "objective_caml"] {
            let parsed: LanguageId = word(text);
            assert_eq!(parsed.as_str(), text);
            assert_eq!(parsed.to_string(), text);
            assert_eq!(String::from(parsed), text);
        }
        assert_eq!(
            "c++".parse::<LanguageId>(),
            Err(Malformed::Character { offset: 1 })
        );
        assert_eq!(
            "a".repeat(LONGEST_LANGUAGE + 1).parse::<LanguageId>(),
            Err(Malformed::TooLong {
                longest: LONGEST_LANGUAGE
            })
        );
    }

    #[test]
    fn a_spelling_language_is_named_as_a_dictionary_is() {
        for text in [
            "en_US",
            "de_DE_frami",
            "ca_ES-valencia",
            "sr_RS@latin",
            "x.y",
        ] {
            let parsed: SpellingLanguage = word(text);
            assert_eq!(parsed.as_str(), text);
            assert_eq!(parsed.to_string(), text);
            assert_eq!(String::from(parsed), text);
        }
        assert_eq!(
            "en US".parse::<SpellingLanguage>(),
            Err(Malformed::Character { offset: 2 })
        );
    }

    #[test]
    fn a_title_is_any_text_neither_empty_nor_too_long() {
        let text = "Line\nbreak \"quoted\" \u{1F600}";
        let parsed: Title = word(text);
        assert_eq!(parsed.as_str(), text);
        assert_eq!(parsed.to_string(), text);
        assert_eq!(String::from(parsed), text);
        assert_eq!("".parse::<Title>(), Err(Malformed::Empty));
        assert_eq!(
            "a".repeat(LONGEST_TITLE + 1).parse::<Title>(),
            Err(Malformed::TooLong {
                longest: LONGEST_TITLE
            })
        );
        let longest: Title = word(&"\u{e9}".repeat(LONGEST_TITLE / 2));
        assert_eq!(longest.as_str().len(), LONGEST_TITLE);
    }

    #[test]
    fn a_word_refused_says_why() {
        assert_eq!(Malformed::Empty.to_string(), "the value is empty");
        assert_eq!(
            Malformed::TooLong { longest: 36 }.to_string(),
            "the value is longer than 36 bytes"
        );
        assert_eq!(
            Malformed::Character { offset: 2 }.to_string(),
            "the value holds a character it may not hold, at byte 2"
        );
        assert_eq!(
            Malformed::Form.to_string(),
            "the value is not of its type's form"
        );
    }
}

mod reading_and_writing {
    use super::{
        Error, FILE_NAME, LARGEST_FILE, State, Value, full_session, json, read, read_value,
        refusal, refused_where, written, written_value,
    };

    #[test]
    fn a_session_written_reads_back_the_same() {
        for state in [State::default(), full_session()] {
            let bytes = written(&state);
            assert!(bytes.len() <= LARGEST_FILE);
            let again =
                read(&bytes).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(again, state);
            assert_eq!(written(&again), bytes, "written again, byte for byte");
        }
    }

    #[test]
    fn the_document_has_the_documented_shape() {
        let value = written_value(&full_session());
        let keys = |value: &Value| -> Vec<String> {
            value
                .as_object()
                .unwrap_or_else(|| panic!("an object"))
                .keys()
                .cloned()
                .collect()
        };
        assert_eq!(keys(&value), ["drafts", "history", "shutdown", "windows"]);
        assert_eq!(keys(&value["windows"][0]), ["active", "folder", "pages"]);
        let page = &value["windows"][0]["pages"][0];
        assert_eq!(
            keys(page),
            [
                "active",
                "draft",
                "encoding",
                "language",
                "selection",
                "uri"
            ]
        );
        assert_eq!(page["language"], json!({ "id": "markdown" }));
        assert_eq!(
            page["selection"]["insert"],
            json!({ "line": 3, "column": 4 })
        );
        assert_eq!(
            keys(&value["drafts"][0]),
            ["codes", "id", "remnant", "stamp", "stashed", "title", "uri"]
        );
        assert_eq!(value["drafts"][0]["stamp"], json!(null));
        assert_eq!(
            value["drafts"][1]["stamp"],
            json!("1765000000:0 42 2049:131")
        );
        assert_eq!(value["drafts"][0]["remnant"], json!(true));
        assert_eq!(value["drafts"][0]["codes"], json!(true));
        assert_eq!(value["drafts"][1]["remnant"], json!(false));
        assert_eq!(
            value["drafts"][1]["uri"],
            json!("file:///home/ann/notes.md")
        );
        assert_eq!(
            keys(&value["history"][0]),
            ["cursor", "language", "spelling", "uri", "visited"]
        );
        assert_eq!(value["history"][0]["language"], json!("plain"));
        assert_eq!(value["history"][1]["language"], json!({ "id": "rust" }));
        assert_eq!(FILE_NAME, "session.json");
    }

    #[test]
    fn a_file_too_long_is_not_read() {
        let bytes = vec![b' '; LARGEST_FILE + 1];
        let error = read(&bytes).err().unwrap_or_else(|| panic!("refused"));
        assert!(matches!(error, Error::TooLarge { length } if length == LARGEST_FILE + 1));
        assert_eq!(
            error.to_string(),
            format!(
                "the session is {} bytes long, longer than the {LARGEST_FILE} a session can be",
                LARGEST_FILE + 1
            )
        );
    }

    #[test]
    fn a_file_of_no_json_is_refused_with_its_place() {
        for bytes in [&b""[..], b"{", b"[]", b"{\"shutdown\": true} x", b"\xff"] {
            let error = read(bytes)
                .err()
                .unwrap_or_else(|| panic!("{bytes:?} is refused"));
            assert!(
                matches!(error, Error::Json { .. }),
                "{bytes:?}: {}",
                atomos_error::said(&error)
            );
            let said = atomos_error::said(&error);
            assert!(
                said.starts_with("the session is not JSON of the session's form"),
                "{said}"
            );
            assert!(said.contains("line 1"), "{said}");
        }
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- no JSON, JSON that
    /// ends early, and JSON of another form whose refused value is words
    /// of the person's. Oracle: the journal's content rule (CONTRIBUTING
    /// §12d): the refusal says what JSON's reader found and where, never
    /// the value it refused, which is the person's.
    #[test]
    fn a_refusal_of_json_says_what_and_where_and_never_the_value() {
        let said = |bytes: &[u8]| {
            read(bytes)
                .err()
                .map_or_else(String::new, |error| error.to_string())
        };
        assert_eq!(
            said(b"x"),
            "the session is not JSON of the session's form: it is no JSON, at line 1, column 1"
        );
        assert_eq!(
            said(b"{"),
            "the session is not JSON of the session's form: it ends before it is whole, at line 1, \
             column 1"
        );
        assert_eq!(
            said(b"{\"windows\": \"Letter to Bea\"}"),
            "the session is not JSON of the session's form: a value is not what the document holds \
             there, at line 1, column 27"
        );
    }

    #[test]
    fn a_field_the_format_does_not_name_is_refused_everywhere() {
        let base = written_value(&full_session());
        for place in [
            "",
            "/windows/0",
            "/windows/0/pages/0",
            "/windows/0/pages/0/selection",
            "/windows/0/pages/0/selection/insert",
            "/drafts/0",
            "/history/0",
            "/history/0/cursor",
        ] {
            let mut value = base.clone();
            value
                .pointer_mut(place)
                .and_then(Value::as_object_mut)
                .unwrap_or_else(|| panic!("{place} is an object"))
                .insert("unknown".to_owned(), json!(true));
            refused_where(&value, "\"unknown\"");
        }
    }

    #[test]
    fn a_field_the_format_names_is_required() {
        let base = written_value(&full_session());
        for (place, field) in [
            ("", "shutdown"),
            ("/windows/0", "pages"),
            ("/drafts/0", "stashed"),
            ("/drafts/0", "remnant"),
            ("/drafts/0", "codes"),
        ] {
            let mut value = base.clone();
            value
                .pointer_mut(place)
                .and_then(Value::as_object_mut)
                .unwrap_or_else(|| panic!("{place} is an object"))
                .remove(field);
            // Said where the object that lacks it ends.
            let lacking = atomos_json::to_string(
                value
                    .pointer(place)
                    .unwrap_or_else(|| panic!("{place} is there")),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            refused_where(&value, &lacking);
        }
    }

    /// Verifies: roadmap M22.737. Technique: a draft written before the
    /// stamp was listed, its field left out. Oracle: specification -- the
    /// draft is read without a stamp, which its restore counts as a file
    /// changed: nothing is taken as unchanged that was not compared.
    #[test]
    fn a_draft_listed_without_a_stamp_is_read_as_one_of_none() {
        let mut value = written_value(&full_session());
        value
            .pointer_mut("/drafts/1")
            .and_then(Value::as_object_mut)
            .unwrap_or_else(|| panic!("a second draft"))
            .remove("stamp");
        let state =
            read_value(&value).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let stamps: Vec<_> = state
            .drafts
            .iter()
            .map(|draft| draft.stamp.clone())
            .collect();
        assert_eq!(stamps, [None, None]);
    }

    #[test]
    fn an_absent_optional_value_reads_as_none() {
        let mut value = written_value(&full_session());
        value["windows"][0]["pages"][0]
            .as_object_mut()
            .unwrap_or_else(|| panic!("a page"))
            .remove("encoding");
        let state =
            read_value(&value).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(state.windows[0].pages[0].encoding, None);
    }

    #[test]
    fn a_draft_identifier_that_climbs_out_is_refused_where_it_stands() {
        let base = written_value(&full_session());
        for place in ["/windows/0/pages/0/draft", "/drafts/0/id"] {
            let mut value = base.clone();
            *value
                .pointer_mut(place)
                .unwrap_or_else(|| panic!("{place}")) = json!("../../.bashrc");
            refused_where(&value, "\"../../.bashrc\"");
        }
    }

    #[test]
    fn a_malformed_word_is_refused_where_it_stands() {
        let base = written_value(&full_session());
        for (place, malformed) in [
            ("/windows/0/pages/0/uri", json!("no scheme")),
            ("/windows/0/pages/0/encoding", json!("UTF 8")),
            ("/windows/0/pages/0/language", json!({ "id": "c++" })),
            ("/windows/0/pages/0/language", json!("rust")),
            ("/history/0/spelling", json!("")),
            ("/drafts/0/title", json!("")),
            ("/history/0/visited", json!(1.5)),
            ("/windows/0/pages/0/selection/insert/line", json!(-1)),
        ] {
            let mut value = base.clone();
            *value
                .pointer_mut(place)
                .unwrap_or_else(|| panic!("{place}")) = malformed;
            assert!(matches!(refusal(&value), Error::Json { .. }), "{place}");
        }
    }
}

mod bounds_and_meaning {
    use super::{
        Error, LARGEST_FILE, LONGEST_ENCODING, LONGEST_LANGUAGE, LONGEST_STAMP, LONGEST_TITLE,
        LONGEST_URI, Language, MOST_DRAFTS, MOST_PAGES, MOST_RECENTS, MOST_WINDOWS, Page, Position,
        Selection, State, Value, draft, draft_id, full_session, json, page, read, refusal, window,
        word, written, written_value,
    };

    #[test]
    fn too_many_windows_are_neither_written_nor_read() {
        let state = State {
            windows: (0..=MOST_WINDOWS)
                .map(|_| window(Vec::new(), false))
                .collect(),
            ..State::default()
        };
        let error = state.json().err().unwrap_or_else(|| panic!("refused"));
        assert!(
            matches!(error, Error::TooManyWindows { count: 65 }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            "the session holds 65 windows, more than the 64 it can"
        );
        let mut value = written_value(&State::default());
        value["windows"] = json!(vec![
            written_value(&full_session())["windows"][1].clone();
            MOST_WINDOWS + 1
        ]);
        assert!(matches!(
            refusal(&value),
            Error::TooManyWindows { count: 65 }
        ));
    }

    #[test]
    fn too_many_pages_are_neither_written_nor_read() {
        let mut state = State {
            windows: vec![
                window(
                    (0..512).map(|number| page(None, number, false)).collect(),
                    false,
                ),
                window(
                    (512..=1024)
                        .map(|number| page(None, number, false))
                        .collect(),
                    false,
                ),
            ],
            ..State::default()
        };
        let error = state.json().err().unwrap_or_else(|| panic!("refused"));
        assert!(
            matches!(error, Error::TooManyPages { count } if count == MOST_PAGES + 1),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            "the session holds 1025 pages, more than the 1024 it can"
        );
        state.windows[1].pages.pop();
        let bytes = written(&state);
        assert_eq!(
            read(&bytes).map(|read| read.windows[1].pages.len()).ok(),
            Some(512)
        );
    }

    #[test]
    fn two_windows_in_front_are_neither_written_nor_read() {
        let mut state = full_session();
        state.windows[0].active = true;
        let error = state.json().err().unwrap_or_else(|| panic!("refused"));
        assert!(
            matches!(
                error,
                Error::ActiveWindows {
                    first: 1,
                    second: 2
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            "windows 1 and 2 both say they were in front"
        );
        let mut value = written_value(&full_session());
        value["windows"][0]["active"] = json!(true);
        assert!(matches!(refusal(&value), Error::ActiveWindows { .. }));
    }

    #[test]
    fn a_window_showing_two_pages_is_neither_written_nor_read() {
        let mut state = full_session();
        state.windows[1].pages[0].active = true;
        let error = state.json().err().unwrap_or_else(|| panic!("refused"));
        assert!(
            matches!(
                error,
                Error::ActivePages {
                    window: 2,
                    first: 1,
                    second: 2
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(error.to_string(), "window 2 shows two pages, 1 and 2");
    }

    #[test]
    fn two_pages_of_one_draft_are_neither_written_nor_read() {
        let mut state = full_session();
        state.windows[1].pages[1].draft = draft_id(1);
        let error = state.json().err().unwrap_or_else(|| panic!("refused"));
        assert!(
            matches!(&error, Error::PagesShareDraft { id } if *id == draft_id(1)),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            "two pages keep their text in the draft 00000000-0000-4000-8000-000000000001"
        );
        let mut value = written_value(&full_session());
        value["windows"][1]["pages"][0]["draft"] = value["windows"][0]["pages"][0]["draft"].clone();
        assert!(matches!(refusal(&value), Error::PagesShareDraft { .. }));
    }

    #[test]
    fn a_page_may_keep_its_text_in_a_draft_the_session_does_not_list() {
        let state = full_session();
        assert!(state.drafts.get(&state.windows[0].pages[0].draft).is_none());
        assert_eq!(read(&written(&state)).ok(), Some(state));
    }

    #[test]
    fn drafts_listed_twice_or_too_many_are_not_read() {
        let mut value = written_value(&full_session());
        let first = value["drafts"][0].clone();
        value["drafts"] = json!([first.clone(), first]);
        let error = refusal(&value);
        assert!(
            matches!(&error, Error::DraftTwice { id } if *id == draft_id(9)),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            "the drafts list 00000000-0000-4000-8000-000000000009 twice"
        );
        let many: Vec<Value> = (0..=MOST_DRAFTS as u64)
            .map(|number| {
                let mut listed = written_value(&full_session())["drafts"][1].clone();
                listed["id"] = json!(draft_id(number).as_str());
                listed
            })
            .collect();
        value["drafts"] = json!(many);
        let error = refusal(&value);
        assert!(
            matches!(error, Error::TooManyDrafts { count: 1025 }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            "the session lists 1025 drafts, more than the 1024 it can"
        );
    }

    #[test]
    fn a_history_twice_out_of_order_or_too_long_is_not_read() {
        let mut value = written_value(&full_session());
        let first = value["history"][0].clone();
        let mut second = value["history"][1].clone();
        value["history"] = json!([first.clone(), first.clone()]);
        let error = refusal(&value);
        assert!(
            matches!(
                error,
                Error::RecentTwice {
                    first: 1,
                    second: 2
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            "documents 1 and 2 of the history are one file"
        );
        second["visited"] = json!(1000);
        value["history"] = json!([first, second]);
        let error = refusal(&value);
        assert!(
            matches!(error, Error::Unordered { position: 2 }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            "document 2 of the history was visited later than the one before it"
        );
        let many: Vec<Value> = (0..=MOST_RECENTS)
            .map(|number| {
                json!({
                    "uri": format!("file:///{number}"),
                    "visited": 0,
                    "cursor": null,
                    "language": null,
                    "spelling": null,
                })
            })
            .collect();
        value["history"] = json!(many);
        let error = refusal(&value);
        assert!(
            matches!(error, Error::TooManyRecents { count: 1001 }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            "the history holds 1001 documents, more than the 1000 it can"
        );
    }

    #[test]
    fn the_largest_session_fits_the_largest_file() {
        // Every count at its bound and every word at its longest: the
        // session LARGEST_FILE is computed from, written and read back.
        let long_uri = |number: usize| -> super::Uri {
            let prefix = format!("file:///{number}/");
            word(&format!(
                "{prefix}{}",
                "a".repeat(LONGEST_URI - prefix.len())
            ))
        };
        let encoding: super::Encoding = word(&"E".repeat(LONGEST_ENCODING));
        let language = Language::Id(word(&"l".repeat(LONGEST_LANGUAGE)));
        let mut state = State::default();
        for window_number in 0..MOST_WINDOWS {
            let mut opened = window(Vec::new(), window_number == 0);
            let pages = MOST_PAGES / MOST_WINDOWS;
            for page_number in 0..pages {
                let number = window_number * pages + page_number;
                opened.pages.push(Page {
                    uri: Some(long_uri(number)),
                    draft: draft_id(number as u64),
                    encoding: Some(encoding.clone()),
                    language: Some(language.clone()),
                    selection: Selection {
                        insert: Position {
                            line: u32::MAX,
                            column: u32::MAX,
                        },
                        bound: Position {
                            line: u32::MAX,
                            column: u32::MAX,
                        },
                    },
                    active: page_number == 0,
                });
            }
            state.windows.push(opened);
        }
        let title: super::Title = word(&"\u{1}".repeat(LONGEST_TITLE));
        // Every byte of the longest stamp written with a backslash before it.
        let stamp: super::Stamp = word(&"\"".repeat(LONGEST_STAMP));
        for number in 0..MOST_DRAFTS {
            let mut listed = draft(number as u64, None, i64::MIN);
            listed.title = Some(title.clone());
            listed.uri = Some(long_uri(number));
            listed.stamp = Some(stamp.clone());
            state
                .drafts
                .stash(listed)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let spelling: super::SpellingLanguage = word(&"s".repeat(LONGEST_LANGUAGE));
        for number in 0..MOST_RECENTS {
            let visited = long_uri(number);
            state.history.visit(&visited, i64::MIN);
            state.history.remember_cursor(
                &visited,
                Position {
                    line: u32::MAX,
                    column: u32::MAX,
                },
            );
            state
                .history
                .remember_language(&visited, Some(language.clone()));
            state
                .history
                .remember_spelling(&visited, Some(spelling.clone()));
        }
        state.shutdown = false;
        let bytes = written(&state);
        assert!(
            bytes.len() <= LARGEST_FILE,
            "{} bytes fit {LARGEST_FILE}",
            bytes.len()
        );
        assert!(
            bytes.len() * 10 > LARGEST_FILE * 9,
            "the bound is tight: {} of {LARGEST_FILE}",
            bytes.len()
        );
        let again = read(&bytes).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(again, state);
    }
}

mod restoring {
    use super::{State, Window, full_session, page, uri, window};

    #[test]
    fn a_session_is_restored_with_the_window_in_front_last() {
        let state = full_session();
        let restoration = state.restoration(true);
        assert_eq!(
            restoration.windows,
            vec![&state.windows[0], &state.windows[1]]
        );
        let mut reordered = state.clone();
        reordered.windows.swap(0, 1);
        let restoration = reordered.restoration(true);
        assert_eq!(
            restoration.windows,
            vec![&reordered.windows[1], &reordered.windows[0]]
        );
    }

    #[test]
    fn a_session_the_person_does_not_restore_restores_no_window() {
        let state = full_session();
        let restoration = state.restoration(false);
        assert_eq!(restoration.windows, Vec::<&Window>::new());
    }

    #[test]
    fn a_session_left_by_a_crash_is_restored_whatever_the_setting() {
        let mut state = full_session();
        state.shutdown = false;
        assert_eq!(state.restoration(false).windows.len(), 2);
    }

    #[test]
    fn a_window_in_front_without_pages_is_not_restored() {
        let state = State {
            windows: vec![
                window(vec![page(None, 1, true)], false),
                window(Vec::new(), true),
                window(vec![page(None, 2, true)], false),
            ],
            ..State::default()
        };
        let restoration = state.restoration(true);
        assert_eq!(
            restoration.windows,
            vec![&state.windows[0], &state.windows[2]]
        );
    }

    /// A window with a folder and no pages is restored, in its place in
    /// front where it was (requirement:
    /// the folder is part of the window's session, M12.22; technique:
    /// partition of windows by pages and folder; oracle: the restoration's
    /// specification in `State::restoration`).
    #[test]
    fn a_window_with_a_folder_and_no_pages_is_restored() {
        let mut folder_only = window(Vec::new(), true);
        folder_only.folder = Some(uri("project"));
        let state = State {
            windows: vec![folder_only, window(vec![page(None, 2, true)], false)],
            ..State::default()
        };
        let restoration = state.restoration(true);
        assert_eq!(
            restoration.windows,
            vec![&state.windows[1], &state.windows[0]],
            "the window in front opens last"
        );
    }

    #[test]
    fn a_window_names_the_page_it_showed() {
        let state = full_session();
        assert_eq!(state.windows[0].active_page(), Some(0));
        assert_eq!(state.windows[1].active_page(), Some(1));
        assert_eq!(
            window(vec![page(None, 5, false)], false).active_page(),
            None
        );
    }
}

mod drafts_directory {
    use super::{State, Window, full_session};

    #[test]
    fn every_draft_the_session_does_not_name_is_unnamed() {
        let state = full_session();
        let names = [
            "00000000-0000-4000-8000-000000000001",
            "00000000-0000-4000-8000-000000000009",
            "00000000-0000-4000-8000-00000000000a",
            "00000000-0000-4000-8000-000000000003",
            "00000000-0000-4000-8000-000000000004",
        ];
        assert_eq!(
            state.unnamed_drafts(names),
            vec!["00000000-0000-4000-8000-000000000004"]
        );
    }

    #[test]
    fn a_page_not_restored_names_its_draft() {
        let state = full_session();
        assert_eq!(state.restoration(false).windows, Vec::<&Window>::new());
        assert_eq!(
            state.unnamed_drafts(["00000000-0000-4000-8000-000000000002"]),
            Vec::<&str>::new()
        );
        assert_eq!(State::default().unnamed_drafts(["x"]), Vec::<&str>::new());
    }

    #[test]
    fn a_name_of_another_form_is_no_draft_of_the_session() {
        let names = [
            "notes.txt",
            "00000000-0000-4000-8000-00000000000A",
            ".atomos-draft-fedcba9876543210",
            "00000000-0000-4000-8000-000000000005",
        ];
        assert_eq!(
            State::default().unnamed_drafts(names),
            vec!["00000000-0000-4000-8000-000000000005"]
        );
    }
}

mod open_popover {
    use super::{DraftId, History, Item, State, Uri, draft, draft_id, uri};

    /// A session of drafts and documents of the history.
    fn listed() -> State {
        let mut state = State::default();
        for (number, name, stashed) in [
            (1, None, 300),
            (2, Some("drafted.txt"), 250),
            (3, Some("drafted.txt"), 260),
            (4, None, 100),
            (5, Some("open-by-file.txt"), 400),
        ] {
            state
                .drafts
                .stash(draft(number, name, stashed))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let mut history = History::new();
        for (name, visited) in [
            ("drafted.txt", 500),
            ("old.txt", 50),
            ("same-age.txt", 100),
            ("open.txt", 600),
            ("new.txt", 350),
        ] {
            history.visit(&uri(name), visited);
        }
        state.history = history;
        state
    }

    /// The entry's short name in the assertions below: a draft's last
    /// digit, or a file's name.
    fn short_name(item: &Item<'_>) -> String {
        match item {
            Item::Draft(draft) => format!("draft {}", &draft.id.as_str()[35..]),
            Item::Recent(recent) => recent.uri.as_str()["file:///home/ann/".len()..].to_owned(),
        }
    }

    #[test]
    fn the_list_holds_what_no_page_shows_newest_first() {
        let state = listed();
        let open_uris: Vec<Uri> = vec![uri("open.txt"), uri("open-by-file.txt")];
        let open_drafts: Vec<DraftId> = vec![draft_id(9)];
        let items = state.items(
            &open_uris.iter().collect::<Vec<_>>(),
            &open_drafts.iter().collect::<Vec<_>>(),
        );
        let names: Vec<String> = items.iter().map(short_name).collect();
        assert_eq!(
            names,
            [
                "new.txt",
                "draft 1",
                "draft 2",
                "draft 4",
                "same-age.txt",
                "old.txt"
            ]
        );
    }

    #[test]
    fn a_draft_whose_page_is_open_is_not_listed() {
        let state = listed();
        let open = draft_id(1);
        let items = state.items(&[], &[&open]);
        assert!(
            items
                .iter()
                .all(|item| !matches!(item, Item::Draft(listed) if listed.id == open))
        );
        assert_eq!(items.len(), 7);
    }

    #[test]
    fn an_entry_says_its_age_file_and_whether_it_holds_unsaved_text() {
        let state = listed();
        let items = state.items(&[], &[]);
        let drafted = items
            .iter()
            .find(|item| matches!(item, Item::Draft(listed) if listed.id == draft_id(2)))
            .unwrap_or_else(|| panic!("the draft is listed"));
        assert_eq!((drafted.age(), drafted.is_modified()), (250, true));
        assert_eq!(drafted.uri(), Some(&uri("drafted.txt")));
        let blank = items
            .iter()
            .find(|item| matches!(item, Item::Draft(listed) if listed.id == draft_id(1)))
            .unwrap_or_else(|| panic!("the draft is listed"));
        assert_eq!(blank.uri(), None);
        let recent = items
            .iter()
            .find(|item| matches!(item, Item::Recent(_)))
            .unwrap_or_else(|| panic!("a document is listed"));
        assert_eq!((recent.age(), recent.is_modified()), (600, false));
        assert_eq!(recent.uri(), Some(&uri("open.txt")));
    }

    #[test]
    fn the_history_may_be_cleared_where_a_document_is_listed() {
        let state = listed();
        assert!(state.can_clear_history(&[], &[]));
        let mut drafts_only = state.clone();
        drafts_only.history.clear();
        assert!(!drafts_only.can_clear_history(&[], &[]));
        let mut one_open = drafts_only.clone();
        one_open.history.visit(&uri("open.txt"), 1);
        assert!(!one_open.can_clear_history(&[&uri("open.txt")], &[]));
        assert!(one_open.can_clear_history(&[], &[]));
    }

    #[test]
    fn forgetting_an_entry_forgets_its_file_and_hands_back_its_draft() {
        let mut state = listed();
        let forgotten = state.forget(Some(&uri("drafted.txt")), Some(&draft_id(2)));
        assert_eq!(forgotten.map(|draft| draft.id), Some(draft_id(2)));
        assert!(state.history.get(&uri("drafted.txt")).is_none());
        assert!(state.drafts.get(&draft_id(2)).is_none());
        assert_eq!(state.forget(None, Some(&draft_id(77))), None);
        assert_eq!(state.forget(Some(&uri("old.txt")), None), None);
        assert!(state.history.get(&uri("old.txt")).is_none());
    }

    #[test]
    fn languages_used_most_come_first() {
        assert_eq!(
            frequent(["c", "rust", "markdown", "rust", "c", "rust"]),
            ["rust", "c", "markdown"]
        );
        assert_eq!(frequent(["b", "a"]), ["a", "b"]);
        assert_eq!(frequent([]), Vec::<&str>::new());
    }

    /// The languages ranked.
    fn frequent<const N: usize>(languages: [&'static str; N]) -> Vec<&'static str> {
        super::frequent_languages(languages)
    }
}

mod history {
    use super::{History, Language, MOST_RECENTS, Position, Recent, uri, word};

    /// The history's files, as names.
    fn names(history: &History) -> Vec<String> {
        history
            .iter()
            .map(|recent| recent.uri.as_str()["file:///home/ann/".len()..].to_owned())
            .collect()
    }

    #[test]
    fn a_document_visited_again_moves_to_the_front() {
        let mut history = History::new();
        history.visit(&uri("a"), 10);
        history.visit(&uri("b"), 20);
        history.visit(&uri("a"), 30);
        assert_eq!(names(&history), ["a", "b"]);
        assert_eq!(
            history.get(&uri("a")).map(|recent| recent.visited),
            Some(30)
        );
    }

    #[test]
    fn a_visit_takes_the_place_its_time_gives_it() {
        let mut history = History::new();
        history.visit(&uri("a"), 10);
        history.visit(&uri("b"), 30);
        history.visit(&uri("earlier"), 20);
        history.visit(&uri("same"), 30);
        assert_eq!(names(&history), ["same", "b", "earlier", "a"]);
    }

    #[test]
    fn the_history_keeps_the_most_recent_thousand() {
        let mut history = History::new();
        for number in 0..=MOST_RECENTS {
            history.visit(
                &uri(&number.to_string()),
                i64::try_from(number).unwrap_or(i64::MAX),
            );
        }
        assert_eq!(history.len(), MOST_RECENTS);
        assert!(history.get(&uri("0")).is_none(), "the oldest is forgotten");
        assert!(history.get(&uri("1000")).is_some());
    }

    #[test]
    fn what_is_remembered_of_a_document_stays_with_its_visits() {
        let mut history = History::new();
        let notes = uri("notes");
        assert!(!history.remember_cursor(&notes, Position { line: 1, column: 2 }));
        assert!(!history.remember_language(&notes, Some(Language::Plain)));
        assert!(!history.remember_spelling(&notes, Some(word("en_GB"))));
        history.visit(&notes, 1);
        assert!(history.remember_cursor(&notes, Position { line: 1, column: 2 }));
        assert!(history.remember_language(&notes, Some(Language::Plain)));
        assert!(history.remember_spelling(&notes, Some(word("en_GB"))));
        history.visit(&notes, 2);
        assert_eq!(
            history.get(&notes),
            Some(&Recent {
                uri: notes.clone(),
                visited: 2,
                cursor: Some(Position { line: 1, column: 2 }),
                language: Some(Language::Plain),
                spelling: Some(word("en_GB")),
            })
        );
        assert!(history.remember_language(&notes, None));
        assert!(history.remember_spelling(&notes, None));
        assert_eq!(
            history
                .get(&notes)
                .and_then(|recent| recent.language.clone()),
            None
        );
    }

    #[test]
    fn a_document_forgotten_is_remembered_when_opened_again() {
        let mut history = History::new();
        history.visit(&uri("a"), 1);
        history.remember_cursor(&uri("a"), Position { line: 5, column: 0 });
        let forgotten = history.forget(&uri("a"));
        assert_eq!(forgotten.map(|recent| recent.visited), Some(1));
        assert!(history.forget(&uri("a")).is_none());
        history.visit(&uri("a"), 2);
        assert_eq!(
            history.get(&uri("a")).map(|recent| recent.cursor),
            Some(None)
        );
    }

    #[test]
    fn a_cleared_history_holds_nothing_until_the_next_visit() {
        let mut history = History::new();
        history.visit(&uri("a"), 1);
        history.visit(&uri("b"), 2);
        history.clear();
        assert!(history.is_empty());
        history.visit(&uri("c"), 3);
        assert_eq!(names(&history), ["c"]);
        assert_eq!((&history).into_iter().count(), 1);
    }
}

mod drafts {
    use super::{Draft, Drafts, Full, MOST_DRAFTS, draft, draft_id, uri, word};

    #[test]
    fn a_draft_stashed_again_is_updated_in_its_place() {
        let mut drafts = Drafts::new();
        assert!(drafts.is_empty());
        for listed in [draft(1, None, 10), draft(2, Some("b"), 20)] {
            drafts
                .stash(listed)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let updated = Draft {
            id: draft_id(1),
            title: Some(word("Renamed")),
            uri: Some(uri("a")),
            stamp: Some(word("\"revision 7\"")),
            stashed: 30,
            remnant: true,
            codes: false,
        };
        drafts
            .stash(updated.clone())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(drafts.len(), 2);
        assert_eq!(drafts.iter().next(), Some(&updated));
        assert_eq!(
            (&drafts).into_iter().nth(1).map(|listed| listed.stashed),
            Some(20)
        );
    }

    #[test]
    fn a_full_list_takes_no_new_draft_but_updates_one() {
        let mut drafts = Drafts::new();
        for number in 0..MOST_DRAFTS as u64 {
            drafts
                .stash(draft(number, None, 0))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let refused = drafts.stash(draft(MOST_DRAFTS as u64, None, 0));
        assert_eq!(refused, Err(Full));
        assert_eq!(
            Full.to_string(),
            "the session lists 1024 drafts, the most it lists"
        );
        assert_eq!(drafts.stash(draft(0, None, 5)), Ok(()));
        assert_eq!(drafts.len(), MOST_DRAFTS);
    }

    #[test]
    fn a_draft_is_found_by_its_identifier_and_by_its_file() {
        let mut drafts = Drafts::new();
        for listed in [
            draft(1, Some("a"), 1),
            draft(2, Some("a"), 2),
            draft(3, None, 3),
        ] {
            drafts
                .stash(listed)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        assert_eq!(
            drafts.for_uri(&uri("a")).map(|listed| listed.id.clone()),
            Some(draft_id(1))
        );
        assert!(drafts.for_uri(&uri("b")).is_none());
        assert_eq!(
            drafts.get(&draft_id(3)).map(|listed| listed.stashed),
            Some(3)
        );
        assert_eq!(
            drafts.remove(&draft_id(1)).map(|listed| listed.stashed),
            Some(1)
        );
        assert!(drafts.remove(&draft_id(1)).is_none());
        assert_eq!(
            drafts.for_uri(&uri("a")).map(|listed| listed.id.clone()),
            Some(draft_id(2))
        );
    }
}

mod held {
    //! A session not read yet is never written: its windows go beside the
    //! file, as a pending session in the file's own form, which the next
    //! start takes into the session it reads.

    use atomos_text_editor_model::session::{
        Error, Held, MOST_PAGES, MOST_WINDOWS, PENDING_PREFIX, Pending, Position, Selection, State,
        Window, Write, is_pending, kept_after, pending_name, read, read_pending,
    };

    use super::{draft, draft_id, full_session, page, uri, window, written};

    /// What a write of `held` puts where, `windows` its windows.
    fn written_of(held: &mut Held, windows: Vec<Window>, shutdown: bool, history: bool) -> Write {
        held.written(windows, shutdown, history)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// A pending session read back.
    fn pending_of(bytes: &[u8]) -> Pending {
        read_pending(bytes).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Verifies: the session file not read yet is never written over.
    /// Technique: equivalence partitioning -- unread without windows,
    /// unread with them, read. Oracle: specification -- an unread session
    /// writes nothing, or its windows alone as a pending session, which
    /// the session file's reader reads too; a read one is written whole as
    /// the session's writer writes it, and keeps whether it ended.
    #[test]
    fn an_unread_session_is_never_written_and_its_windows_go_beside_it() {
        let mut unread = Held::Unread;
        assert_eq!(unread.state(), None);
        assert_eq!(unread.state_mut(), None);
        assert_eq!(
            written_of(&mut unread, Vec::new(), true, true),
            Write::Nothing
        );
        let windows = vec![window(vec![page(Some("named.txt"), 1, true)], true)];
        let Write::Pending(bytes) = written_of(&mut unread, windows.clone(), true, true) else {
            panic!("an unread session's windows are not written beside it");
        };
        assert_eq!(
            pending_of(&bytes),
            Pending {
                windows: windows.clone(),
                shutdown: true,
            }
        );
        let as_session =
            read(&bytes).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(as_session.drafts.is_empty() && as_session.history.is_empty());
        assert_eq!(unread, Held::Unread, "a write read the session");

        let state = full_session();
        let mut held = Held::Read(State {
            shutdown: false,
            ..state.clone()
        });
        assert_eq!(held.state().map(|kept| kept.history.len()), Some(2));
        let Write::Session(bytes) = written_of(&mut held, windows.clone(), true, true) else {
            panic!("a read session is not written whole");
        };
        let expected = State {
            windows: windows.clone(),
            ..state.clone()
        };
        assert_eq!(bytes, written(&expected));
        assert_eq!(held.state().map(|kept| kept.shutdown), Some(true));
        assert_eq!(
            held.state().map(|kept| kept.windows.clone()),
            Some(state.windows.clone()),
            "the windows written are the write's alone"
        );
        let Write::Session(private) = written_of(&mut held, windows, false, false) else {
            panic!("a read session is not written whole");
        };
        let read_back =
            read(&private).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(read_back.history.is_empty() && !read_back.shutdown);
        assert_eq!(held.state().map(|kept| kept.history.len()), Some(2));
        if let Some(kept) = held.state_mut() {
            kept.history.clear();
        }
        assert_eq!(held.state().map(|kept| kept.history.len()), Some(0));
    }

    /// Verifies: what an unread session cannot write is refused as a read
    /// one's is. Technique: error guessing -- two windows in front.
    /// Oracle: specification -- the session's own refusal.
    #[test]
    fn an_unread_session_refuses_windows_a_session_cannot_hold() {
        let two_in_front = vec![
            window(vec![page(None, 1, true)], true),
            window(vec![page(None, 2, true)], true),
        ];
        let refused = Held::Unread.written(two_in_front, true, true);
        assert!(
            matches!(
                refused,
                Err(Error::ActiveWindows {
                    first: 1,
                    second: 2
                })
            ),
            "{refused:?}"
        );
    }

    /// Verifies: a pending session holds windows alone. Technique:
    /// equivalence partitioning -- drafts listed, a history, bytes no
    /// session. Oracle: specification -- each refused.
    #[test]
    fn a_pending_session_with_drafts_or_a_history_is_refused() {
        let mut with_drafts = State::default();
        with_drafts
            .drafts
            .stash(draft(5, None, 1))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut with_history = State::default();
        with_history.history.visit(&uri("seen.txt"), 1);
        for state in [with_drafts, with_history] {
            assert!(matches!(
                read_pending(&written(&state)),
                Err(Error::PendingKeepsMore)
            ));
        }
        assert!(matches!(read_pending(b"{ broken"), Err(Error::Json { .. })));
        assert_eq!(pending_of(&written(&State::default())), Pending::default());
    }

    /// Verifies: a page opens from the draft listed for its file, with the
    /// cursor and language its history remembers. Technique: equivalence
    /// partitioning -- a file remembered, a file drafted, a file unknown,
    /// a session unread. Oracle: specification.
    #[test]
    fn a_page_opens_from_what_the_session_knows_of_its_file() {
        let state = full_session();
        let cursor = Position { line: 3, column: 4 };
        let remembered = state.opened_page(uri("notes.md"), draft_id(77));
        assert_eq!(remembered.draft, draft_id(10), "not the listed draft");
        assert_eq!(
            remembered.selection,
            Selection {
                insert: cursor,
                bound: cursor
            }
        );
        assert_eq!(
            remembered.language,
            state
                .history
                .get(&uri("notes.md"))
                .and_then(|recent| recent.language.clone())
        );
        assert!(!remembered.active && remembered.encoding.is_none());
        let unknown = page(Some("unknown.txt"), 77, false);
        assert_eq!(state.opened_page(uri("unknown.txt"), draft_id(77)), unknown);
        assert_eq!(
            Held::Read(state).opened_page(uri("notes.md"), draft_id(77)),
            remembered
        );
        assert_eq!(
            Held::Unread.opened_page(uri("notes.md"), draft_id(77)),
            page(Some("notes.md"), 77, false),
            "an unread session knows nothing of a file"
        );
    }

    /// Verifies: a pending session joins the session read next. Technique:
    /// equivalence partitioning -- a file the session shows already, a
    /// file it lists a draft for, a page without a file, a window of
    /// nothing new, a crash. Oracle: specification -- each window after
    /// the session's, kept once, its files opened as a command's would be,
    /// in front only where no window is; ended only where both ended.
    #[test]
    fn a_pending_session_joins_the_session_read_next() {
        let cursor = Position { line: 3, column: 4 };
        let mut state = State {
            windows: vec![window(vec![page(Some("shown.txt"), 1, true)], true)],
            shutdown: true,
            ..State::default()
        };
        state.history.visit(&uri("remembered.txt"), 100);
        state
            .history
            .remember_cursor(&uri("remembered.txt"), cursor);
        state
            .drafts
            .stash(draft(10, Some("drafted.txt"), 100))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let before = state.windows.clone();
        let pending = Pending {
            windows: vec![
                window(
                    vec![
                        page(Some("shown.txt"), 40, false),
                        page(Some("remembered.txt"), 41, false),
                        page(Some("drafted.txt"), 42, false),
                        page(None, 43, true),
                    ],
                    true,
                ),
                window(vec![page(Some("shown.txt"), 44, true)], false),
            ],
            shutdown: true,
        };
        assert_eq!(state.merge(pending), 0);
        assert!(state.shutdown);
        assert_eq!(state.windows.len(), 2, "{:?}", state.windows);
        assert_eq!(state.windows[..1], before[..]);
        let joined = &state.windows[1];
        assert!(!joined.active, "a second window in front");
        assert_eq!(
            joined.pages,
            [
                atomos_text_editor_model::session::Page {
                    selection: Selection {
                        insert: cursor,
                        bound: cursor
                    },
                    ..page(Some("remembered.txt"), 41, false)
                },
                page(Some("drafted.txt"), 10, false),
                page(None, 43, true),
            ],
            "the shown file kept twice, or a file not opened as a command's"
        );
        let crashed = Pending {
            windows: Vec::new(),
            shutdown: false,
        };
        assert_eq!(state.merge(crashed), 0);
        assert!(!state.shutdown, "a crash beside is not ended");
        assert!(state.json().is_ok());
    }

    /// Verifies: a merge holds the session's bounds. Technique: boundary
    /// value analysis -- the most windows, then the most pages. Oracle:
    /// specification -- the windows past the room are left out and
    /// counted.
    #[test]
    fn a_pending_session_past_the_session_s_room_is_left_out() {
        let pending = |name: &str, draft: u64| Pending {
            windows: vec![window(vec![page(Some(name), draft, false)], false)],
            shutdown: true,
        };
        let mut windowed = State {
            windows: (1_u64..)
                .take(MOST_WINDOWS - 1)
                .map(|number| window(vec![page(None, number, false)], false))
                .collect(),
            ..State::default()
        };
        assert_eq!(
            windowed.merge(pending("last.txt", 5000)),
            0,
            "the last room"
        );
        assert_eq!(windowed.windows.len(), MOST_WINDOWS);
        assert_eq!(windowed.merge(pending("late.txt", 5001)), 1);
        assert_eq!(windowed.windows.len(), MOST_WINDOWS);
        let mut paged = State {
            windows: vec![window(
                (1_u64..)
                    .take(MOST_PAGES - 1)
                    .map(|number| page(None, number, false))
                    .collect(),
                false,
            )],
            ..State::default()
        };
        assert_eq!(paged.merge(pending("last.txt", 5000)), 0, "the last page");
        assert_eq!(paged.windows.len(), 2);
        assert_eq!(paged.merge(pending("late.txt", 5001)), 1);
        assert_eq!(paged.windows.len(), 2);
        assert!(paged.json().is_ok() && windowed.json().is_ok());
    }

    /// Verifies: a window being opened keeps no page whose draft or file a
    /// page before it has, in the windows before or in itself; it is in
    /// front only where no window before is, and none where it is left
    /// with neither page nor folder. Technique: equivalence partitioning.
    /// Oracle: specification.
    #[test]
    fn a_window_kept_after_others_keeps_no_draft_or_file_twice_nor_a_second_front() {
        let before = [window(
            vec![page(Some("shown.txt"), 1, false), page(None, 2, false)],
            true,
        )];
        let opening = window(
            vec![
                page(None, 1, false),
                page(Some("shown.txt"), 3, false),
                page(None, 4, false),
                page(Some("new.txt"), 4, false),
                page(Some("other.txt"), 3, false),
            ],
            true,
        );
        assert_eq!(
            kept_after(&before, opening),
            Some(window(
                vec![page(None, 4, false), page(Some("other.txt"), 3, false)],
                false
            ))
        );
        assert_eq!(
            kept_after(&before, window(vec![page(None, 2, false)], false)),
            None
        );
        let folder = Window {
            folder: Some(uri("folder")),
            ..window(vec![page(None, 2, false)], true)
        };
        assert_eq!(
            kept_after(&before, folder.clone()),
            Some(Window {
                active: false,
                pages: Vec::new(),
                ..folder.clone()
            })
        );
        assert_eq!(kept_after(&[], folder.clone()), Some(folder));
    }

    /// Verifies: a pending session's name is the prefix and 16 lowercase
    /// hexadecimal digits. Technique: boundary value analysis. Oracle:
    /// specification.
    #[test]
    fn a_pending_session_s_name_is_its_prefix_and_sixteen_digits() {
        assert_eq!(
            pending_name(0xab),
            format!("{PENDING_PREFIX}00000000000000ab")
        );
        assert_eq!(
            pending_name(u64::MAX),
            format!("{PENDING_PREFIX}ffffffffffffffff")
        );
        assert!(is_pending(&pending_name(7)));
        for name in [
            "session.json",
            "session.json.refused",
            "session.json.pending-",
            "session.json.pending-000000000000000",
            "session.json.pending-0000000000000000.refused",
            "session.json.pending-000000000000000A",
            "session.json.pending-000000000000000g",
            ".atomos-draft-0000000000000000",
        ] {
            assert!(!is_pending(name), "{name}");
        }
    }
}

#[test]
fn a_session_without_its_history_keeps_the_rest() {
    let state = full_session();
    let private = state.without_history();
    assert!(private.history.is_empty());
    assert_eq!(private.windows, state.windows);
    assert_eq!(private.drafts, state.drafts);
    assert_eq!(
        state.history.len(),
        2,
        "the session itself keeps its history"
    );
}

/// A draft identifier of random digits.
fn any_draft_id() -> impl Strategy<Value = DraftId> {
    any::<[u8; 16]>().prop_map(|bytes| {
        let hex = format!("{:032x}", u128::from_be_bytes(bytes));
        word(&format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        ))
    })
}

/// A URI of a few path characters, escapes among them.
fn any_uri() -> impl Strategy<Value = Uri> {
    "(file|sftp|admin):///[a-z0-9/._~-]{0,12}(%[0-9A-F]{2})?".prop_map(|text| word(&text))
}

/// A position anywhere.
fn any_position() -> impl Strategy<Value = Position> {
    (any::<u32>(), any::<u32>()).prop_map(|(line, column)| Position { line, column })
}

/// A highlighting choice.
fn any_language() -> impl Strategy<Value = Option<Language>> {
    prop_oneof![
        Just(None),
        Just(Some(Language::Plain)),
        "[a-z][a-z0-9_-]{0,8}".prop_map(|id| Some(Language::Id(word(&id)))),
    ]
}

/// A page whose draft is of a number.
fn any_page(draft: u64) -> impl Strategy<Value = Page> {
    (
        proptest::option::of(any_uri()),
        proptest::option::of("UTF-8|ISO-8859-1|SHIFT_JIS".prop_map(|text| word::<Encoding>(&text))),
        any_language(),
        any_position(),
        any_position(),
    )
        .prop_map(move |(uri, encoding, language, insert, bound)| Page {
            uri,
            draft: draft_id(draft),
            encoding,
            language,
            selection: Selection { insert, bound },
            active: false,
        })
}

/// A session within every bound and meaning: unique drafts of pages, one
/// window in front at most and one page shown in each at most.
fn any_state() -> impl Strategy<Value = State> {
    let windows = proptest::collection::vec(
        (
            proptest::collection::vec(0u64..1, 0..4),
            any::<Option<usize>>(),
        ),
        0..4,
    );
    let drafts = proptest::collection::vec(
        (
            proptest::option::of("\\PC{1,12}"),
            proptest::option::of(any_uri()),
            proptest::option::of("[ -~]{1,40}"),
            any::<i64>(),
            any::<bool>(),
        ),
        0..5,
    );
    let visits = proptest::collection::vec(
        (
            any_uri(),
            any::<i64>(),
            proptest::option::of(any_position()),
            any_language(),
        ),
        0..8,
    );
    (
        windows,
        drafts,
        visits,
        any::<bool>(),
        any::<Option<usize>>(),
        any_page(0),
    )
        .prop_map(|(windows, drafts, visits, shutdown, front, template)| {
            let mut number = 0;
            let mut state = State {
                shutdown,
                ..State::default()
            };
            for (index, (pages, shown)) in windows.into_iter().enumerate() {
                let mut opened = Window {
                    active: front.is_some_and(|front| front % 4 == index),
                    folder: (index % 2 == 1).then(|| uri(&format!("folder-{index}"))),
                    pages: Vec::new(),
                };
                for _ in pages {
                    number += 1;
                    opened.pages.push(Page {
                        draft: draft_id(number),
                        ..template.clone()
                    });
                }
                let count = opened.pages.len();
                if let Some(shown) = shown.filter(|_| count > 0) {
                    opened.pages[shown % count].active = true;
                }
                state.windows.push(opened);
            }
            for (title, uri, stamp, stashed, remnant) in drafts {
                number += 1;
                let listed = Draft {
                    id: draft_id(number),
                    title: title.map(|text| word(&text)),
                    uri,
                    stamp: stamp.map(|text| word(&text)),
                    stashed,
                    remnant,
                    codes: !remnant,
                };
                state
                    .drafts
                    .stash(listed)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            }
            for (visited, at, cursor, language) in visits {
                state.history.visit(&visited, at);
                if let Some(cursor) = cursor {
                    state.history.remember_cursor(&visited, cursor);
                }
                state.history.remember_language(&visited, language);
            }
            state
        })
}

/// Whether a text is a draft identifier's canonical form, said plainly.
fn canonical(text: &str) -> bool {
    text.len() == 36
        && text.char_indices().all(|(offset, character)| {
            if [8, 13, 18, 23].contains(&offset) {
                character == '-'
            } else {
                character.is_ascii_digit() || ('a'..='f').contains(&character)
            }
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_session_written_reads_back_the_same(state in any_state()) {
        let bytes = written(&state);
        prop_assert!(bytes.len() <= LARGEST_FILE);
        let again = read(&bytes);
        prop_assert_eq!(again.as_ref().ok(), Some(&state));
    }

    #[test]
    fn any_pending_session_joins_any_session_as_one_written_and_read_back(state in any_state(), beside in any_state()) {
        // The pending session's pages are of drafts and files the session
        // does not know: a file of an address no session of `any_state`
        // names, a draft of a number past its own.
        let mut fresh = 0_u64;
        let windows: Vec<Window> = beside
            .windows
            .iter()
            .map(|kept| Window {
                pages: kept
                    .pages
                    .iter()
                    .map(|page| {
                        fresh += 1;
                        Page {
                            draft: draft_id(1_000_000 + fresh),
                            uri: page.uri.as_ref().map(|_| word(&format!("file:///p%20/{fresh}"))),
                            ..page.clone()
                        }
                    })
                    .collect(),
                ..kept.clone()
            })
            .collect();
        let pending = Pending { windows: windows.clone(), shutdown: beside.shutdown };
        let bytes = pending.json();
        prop_assert_eq!(bytes.as_ref().ok().and_then(|bytes| read_pending(bytes).ok()), Some(pending.clone()));
        let mut merged = state.clone();
        prop_assert_eq!(merged.merge(pending), 0);
        prop_assert_eq!(&merged.windows[..state.windows.len()], &state.windows[..]);
        let added: Vec<&Window> = windows
            .iter()
            .filter(|kept| !kept.pages.is_empty() || kept.folder.is_some())
            .collect();
        prop_assert_eq!(merged.windows.len(), state.windows.len() + added.len());
        let front = state.windows.iter().any(|kept| kept.active);
        for (joined, was) in merged.windows[state.windows.len()..].iter().zip(added) {
            prop_assert_eq!(&joined.folder, &was.folder);
            prop_assert_eq!(joined.active, was.active && !front);
            let pages: Vec<_> = joined.pages.iter().map(|page| (&page.draft, &page.uri, page.active)).collect();
            let expected: Vec<_> = was.pages.iter().map(|page| (&page.draft, &page.uri, page.active)).collect();
            prop_assert_eq!(pages, expected);
        }
        prop_assert_eq!(merged.shutdown, state.shutdown && beside.shutdown);
        prop_assert_eq!(&merged.drafts, &state.drafts);
        prop_assert_eq!(&merged.history, &state.history);
        let again = read(&written(&merged));
        prop_assert_eq!(again.ok(), Some(merged));
    }

    #[test]
    fn any_bytes_read_end_in_a_session_within_bounds_or_an_error(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        if let Ok(state) = read(&bytes) {
            prop_assert!(state.windows.len() <= MOST_WINDOWS);
            prop_assert!(state.drafts.len() <= MOST_DRAFTS);
            prop_assert!(state.history.len() <= MOST_RECENTS);
        }
    }

    #[test]
    fn a_written_session_changed_at_random_reads_or_is_refused(state in any_state(), at in any::<usize>(), byte in any::<u8>()) {
        let mut bytes = written(&state);
        if !bytes.is_empty() {
            let place = at % bytes.len();
            bytes[place] = byte;
        }
        if let Ok(changed) = read(&bytes) {
            let again = read(&written(&changed));
            prop_assert_eq!(again.ok(), Some(changed));
        }
    }

    #[test]
    fn the_history_stays_ordered_unique_and_bounded(steps in proptest::collection::vec((0u8..40, -5i64..5, any::<bool>()), 0..200)) {
        let mut history = History::new();
        for (name, at, forget) in steps {
            let file = uri(&name.to_string());
            if forget {
                history.forget(&file);
            } else {
                history.visit(&file, at);
            }
            let recents: Vec<&Recent> = history.iter().collect();
            prop_assert!(recents.windows(2).all(|pair| pair[0].visited >= pair[1].visited));
            let mut seen = std::collections::BTreeSet::new();
            prop_assert!(recents.iter().all(|recent| seen.insert(recent.uri.clone())));
            prop_assert!(history.len() <= MOST_RECENTS);
        }
    }

    #[test]
    fn a_draft_identifier_is_exactly_the_canonical_form(text in "[0-9a-fA-F./-]{34,38}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}") {
        prop_assert_eq!(text.parse::<DraftId>().is_ok(), canonical(&text));
    }

    #[test]
    fn every_random_draft_identifier_is_read(id in any_draft_id()) {
        prop_assert_eq!(id.as_str().parse::<DraftId>().ok(), Some(id.clone()));
    }
}
