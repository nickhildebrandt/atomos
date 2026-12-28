// SPDX-License-Identifier: Apache-2.0

//! The search engines, the shortcuts that pick them and their file.

use super::{Engine, Engines, LONGEST, MOST_ENGINES, Refused};

fn engine(name: &str, shortcut: Option<&str>) -> Engine {
    Engine::new(name, &format!("https://{name}.example/?q=%s"), shortcut).unwrap()
}

#[test]
fn the_defaults_are_duckduckgo_first_and_bing_and_no_google() {
    let engines = Engines::new();
    let names: Vec<&str> = engines.engines().iter().map(Engine::name).collect();
    assert_eq!(names, ["DuckDuckGo", "Bing"]);
    assert_eq!(engines.default_engine().name(), "DuckDuckGo");
    assert_eq!(
        engines.default_engine().address(),
        "https://duckduckgo.com/?q=%s&kd=-1"
    );
    assert_eq!(engines.default_engine().shortcut(), Some("!ddg"));
    assert!(
        engines
            .engines()
            .iter()
            .all(|engine| !engine.address().contains("google"))
    );
}

#[test]
fn an_engine_holds_one_query_and_texts_of_a_text_s_form() {
    assert_eq!(
        Engine::new("", "https://a/?q=%s", None),
        Err(Refused::Text("name"))
    );
    assert_eq!(
        Engine::new("a\nb", "https://a/?q=%s", None),
        Err(Refused::Text("name"))
    );
    assert_eq!(
        Engine::new(&"a".repeat(LONGEST + 1), "https://a/?q=%s", None),
        Err(Refused::Text("name"))
    );
    assert!(Engine::new(&"a".repeat(LONGEST), "https://a/?q=%s", None).is_ok());
    assert_eq!(Engine::new("a", "", None), Err(Refused::Text("address")));
    assert_eq!(Engine::new("a", "https://a/", None), Err(Refused::Query(0)));
    assert_eq!(
        Engine::new("a", "https://a/%s/%s", None),
        Err(Refused::Query(2))
    );
    assert_eq!(
        Engine::new("a", "https://a/%s", Some("")),
        Err(Refused::Text("shortcut"))
    );
    assert_eq!(
        Engine::new("a", "https://a/%s", Some("! a")),
        Err(Refused::Shortcut)
    );
    let google = Engine::new("Google", "https://www.google.com/search?q=%s", Some("!g")).unwrap();
    assert_eq!(google.around(), ("https://www.google.com/search?q=", ""));
    assert_eq!(
        Refused::Query(2).to_string(),
        "the engine's address holds %s 2 times, not once"
    );
}

#[test]
fn a_shortcut_picks_its_engine_for_one_search_and_else_the_default_searches() {
    let engines = Engines::new();
    let (picked, query) = engines.search("!b  rust lifetimes ").unwrap();
    assert_eq!((picked.name(), query), ("Bing", "rust lifetimes"));
    let (picked, query) = engines.search("  rust lifetimes").unwrap();
    assert_eq!((picked.name(), query), ("DuckDuckGo", "rust lifetimes"));
    let (picked, query) = engines.search("!unknown rust").unwrap();
    assert_eq!((picked.name(), query), ("DuckDuckGo", "!unknown rust"));
    assert!(engines.search("!b").is_none());
    assert!(engines.search("!b   ").is_none());
    assert!(engines.search("   ").is_none());
}

#[test]
fn any_engine_is_added_changed_made_default_and_taken_away_but_the_last() {
    let mut engines = Engines::new();
    engines.add(engine("Google", Some("!g"))).unwrap();
    assert_eq!(
        engines.add(engine("Google", None)),
        Err(Refused::Taken("name"))
    );
    assert_eq!(
        engines.add(engine("Other", Some("!g"))),
        Err(Refused::Taken("shortcut"))
    );
    engines.add(engine("Plain", None)).unwrap();
    engines.add(engine("Plainer", None)).unwrap();
    engines.set_default("Google").unwrap();
    assert_eq!(engines.default_engine().name(), "Google");
    assert_eq!(
        engines.set_default("Absent"),
        Err(Refused::Absent("Absent".to_owned()))
    );
    engines
        .change("Google", engine("Search", Some("!g")))
        .unwrap();
    assert_eq!(engines.default_engine().name(), "Search");
    assert_eq!(
        engines.change("Search", engine("Bing", None)),
        Err(Refused::Taken("name"))
    );
    assert_eq!(
        engines.change("Absent", engine("x", None)),
        Err(Refused::Absent("Absent".to_owned()))
    );
    // Taking an engine before the default keeps the default.
    engines.remove("DuckDuckGo").unwrap();
    assert_eq!(engines.default_engine().name(), "Search");
    // Taking an engine after it keeps it too.
    engines.remove("Plainer").unwrap();
    assert_eq!(engines.default_engine().name(), "Search");
    // Taking the default makes the first the default.
    engines.remove("Search").unwrap();
    assert_eq!(engines.default_engine().name(), "Bing");
    engines.remove("Bing").unwrap();
    assert_eq!(engines.remove("Plain"), Err(Refused::Last));
    let refused = engines.remove("Private engine").unwrap_err();
    assert_eq!(refused, Refused::Absent("Private engine".to_owned()));
    // The name a person gave is kept, and not said (decision 0122).
    assert_eq!(refused.to_string(), "there is no engine of that name");
}

#[test]
fn no_more_engines_than_are_kept_are_added() {
    let mut engines = Engines::new();
    for number in engines.engines().len()..MOST_ENGINES {
        engines.add(engine(&format!("e{number}"), None)).unwrap();
    }
    assert_eq!(engines.add(engine("last", None)), Err(Refused::TooMany));
}

mod stored {
    use atomos_cbor::Value;

    use super::{Engines, engine};
    use crate::stored::Error;
    use crate::stored::tests::set;

    fn engines() -> Engines {
        let mut engines = Engines::new();
        engines.add(engine("Plain", None)).unwrap();
        engines.set_default("Bing").unwrap();
        engines
    }

    #[test]
    fn the_engines_written_read_back_as_they_were() {
        let engines = engines();
        assert_eq!(Engines::read(&engines.written()).unwrap(), engines);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("search-engines");
        assert_eq!(Engines::open(&path).unwrap(), Engines::new());
        engines.write(&path).unwrap();
        assert_eq!(Engines::open(&path).unwrap(), engines);
    }

    fn broken(change: impl Fn(&mut Value)) -> String {
        let format = crate::stored::Format {
            magic: b"atomos-web-search-engines\n",
            most: 1024 * 1024,
        };
        let mut value = format.read(&engines().written()).unwrap();
        change(&mut value);
        match Engines::read(&format.written(&value)).unwrap_err() {
            Error::Malformed { place, .. } => place,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_file_that_breaks_what_the_engines_keep_true_is_refused_with_its_place() {
        let text = |text: &str| Value::Text(text.to_owned());
        assert_eq!(
            broken(|v| set(v, &["engines"], Value::Array(Vec::new()))),
            "search.engines"
        );
        assert_eq!(
            broken(|v| set(v, &["engines"], Value::Array(vec![Value::Null; 65]))),
            "search.engines"
        );
        assert_eq!(
            broken(|v| set(v, &["engines", "0", "address"], text("x"))),
            "search.engines[0]"
        );
        assert_eq!(
            broken(|v| set(v, &["engines", "1", "name"], text("DuckDuckGo"))),
            "search.engines[1]"
        );
        assert_eq!(
            broken(|v| set(v, &["default"], text("Absent"))),
            "search.default"
        );
        assert_eq!(
            broken(|v| set(v, &["default"], Value::Null)),
            "search.default"
        );
    }
}
