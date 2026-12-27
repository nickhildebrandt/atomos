// SPDX-License-Identifier: Apache-2.0

//! The base directories, held to the XDG Base Directory Specification 0.8
//! over every class of value each variable may hold: unset, empty,
//! relative and absolute.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use atomos_directories::{
    Base, CONFIG_DIRECTORIES, DATA_DIRECTORIES, Directories, Error, Variable,
};
use proptest::prelude::*;

/// A variable's value of each class the specification tells apart.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    /// Not in the environment.
    Unset,
    /// Set and empty.
    Empty,
    /// A relative path, which the specification has ignored.
    Relative(String),
    /// An absolute path.
    Absolute(String),
}

impl Value {
    /// The value as the environment holds it.
    fn held(&self) -> Option<OsString> {
        match self {
            Self::Unset => None,
            Self::Empty => Some(OsString::new()),
            Self::Relative(path) | Self::Absolute(path) => Some(OsString::from(path)),
        }
    }

    /// The path it names where it is absolute: the specification's one
    /// class that names a place.
    fn place(&self) -> Option<PathBuf> {
        match self {
            Self::Absolute(path) => Some(PathBuf::from(path)),
            Self::Unset | Self::Empty | Self::Relative(_) => None,
        }
    }
}

/// The directories of an environment that holds `values`, every other
/// variable unset.
fn of(values: &BTreeMap<Variable, OsString>) -> Directories {
    Directories::of(|variable| values.get(&variable).cloned())
}

/// The environment of `pairs`.
fn environment(pairs: &[(Variable, &str)]) -> BTreeMap<Variable, OsString> {
    pairs
        .iter()
        .map(|(variable, value)| (*variable, OsString::from(value)))
        .collect()
}

/// A value of any class, its paths drawn from the characters a path may
/// hold but the NUL and the colon a list separates by.
fn values() -> impl Strategy<Value = Value> {
    let segment = "[a-zA-Z0-9 ._-]{1,8}";
    prop_oneof![
        Just(Value::Unset),
        Just(Value::Empty),
        proptest::collection::vec(segment, 1..4)
            .prop_map(|segments| Value::Relative(segments.join("/"))),
        proptest::collection::vec(segment, 0..4)
            .prop_map(|segments| Value::Absolute(format!("/{}", segments.join("/")))),
    ]
}

/// A search list's value: absent from the environment, or any number of
/// entries -- empty, relative or absolute -- joined by the colons it is
/// separated by.
fn lists() -> impl Strategy<Value = Option<Vec<Value>>> {
    proptest::option::of(proptest::collection::vec(
        values().prop_filter("an entry of a list is in the environment", |value| {
            *value != Value::Unset
        }),
        0..5,
    ))
}

/// The value of a search list of `entries` as the environment holds it,
/// or none where the list is absent from it.
fn joined(entries: Option<&Vec<Value>>) -> Option<OsString> {
    entries.map(|entries| {
        let held: Vec<OsString> = entries
            .iter()
            .map(|entry| entry.held().unwrap_or_default())
            .collect();
        held.join(std::ffi::OsStr::new(":"))
    })
}

/// The four base directories are each their variable where it names an
/// absolute path, whatever `HOME` says; else the specification's place
/// beneath an absolute home; else refused, naming both variables.
///
/// Verifies: REQ-DIRECTORIES-1, REQ-DIRECTORIES-2. Technique: partition. Oracle: specification.
#[test]
fn a_base_directory_is_its_absolute_variable_else_beneath_an_absolute_home() {
    let classes = [
        Value::Unset,
        Value::Empty,
        Value::Relative("relative/place".to_owned()),
        Value::Absolute("/var/place".to_owned()),
    ];
    let homes = [
        Value::Unset,
        Value::Empty,
        Value::Relative("home/ada".to_owned()),
        Value::Absolute("/home/ada".to_owned()),
    ];
    let beneath = [
        (Base::Config, "/home/ada/.config"),
        (Base::Data, "/home/ada/.local/share"),
        (Base::State, "/home/ada/.local/state"),
        (Base::Cache, "/home/ada/.cache"),
    ];
    for (base, default) in beneath {
        for class in &classes {
            for home in &homes {
                let values: BTreeMap<Variable, OsString> = [
                    (Variable::Home, home.held()),
                    (base.variable(), class.held()),
                ]
                .into_iter()
                .filter_map(|(variable, value)| Some((variable, value?)))
                .collect();
                let directories = of(&values);
                let expected = class
                    .place()
                    .or_else(|| home.place().map(|_| PathBuf::from(default)));
                match expected {
                    Some(expected) => assert_eq!(
                        directories.base(base).ok(),
                        Some(expected.as_path()),
                        "{base:?} {class:?} {home:?}"
                    ),
                    None => assert!(
                        matches!(directories.base(base), Err(Error::Homeless(refused)) if refused == base),
                        "{base:?} {class:?} {home:?}"
                    ),
                }
            }
        }
    }
}

/// atomos's own directory is `atomos` beneath each base directory, where
/// that is its variable and where it is the place beneath the home; and
/// refused as the base directory is, where neither is known.
///
/// Verifies: REQ-DIRECTORIES-1. Technique: partition. Oracle: specification.
#[test]
fn atomos_s_own_directory_is_atomos_beneath_the_base_directory() {
    let named = of(&environment(&[
        (Variable::Home, "/home/ada"),
        (Variable::CacheHome, "/var/cache/ada"),
    ]));
    assert_eq!(
        named.atomos(Base::Cache).ok(),
        Some(PathBuf::from("/var/cache/ada/atomos"))
    );
    assert_eq!(
        named.atomos(Base::State).ok(),
        Some(PathBuf::from("/home/ada/.local/state/atomos"))
    );
    let homeless = of(&environment(&[(Variable::Home, "home/ada")]));
    assert!(matches!(
        homeless.atomos(Base::Cache),
        Err(Error::Homeless(Base::Cache))
    ));
}

/// The home is `HOME` where it is an absolute path, and refused, named,
/// where it is unset, empty or relative: nothing else is asked in its
/// place.
///
/// Verifies: REQ-DIRECTORIES-2. Technique: partition. Oracle: specification.
#[test]
fn the_home_is_an_absolute_home_variable_and_nothing_else() {
    assert_eq!(
        of(&environment(&[(Variable::Home, "/home/ada")]))
            .home()
            .ok(),
        Some(Path::new("/home/ada"))
    );
    for home in [
        Value::Unset,
        Value::Empty,
        Value::Relative("ada".to_owned()),
    ] {
        let values: BTreeMap<Variable, OsString> = home
            .held()
            .map(|held| (Variable::Home, held))
            .into_iter()
            .collect();
        let refused = of(&values).home().map(Path::to_path_buf);
        assert!(
            matches!(refused, Err(Error::NotAbsolute(Variable::Home))),
            "{home:?}: {refused:?}"
        );
    }
}

/// The runtime directory is `XDG_RUNTIME_DIR` where it is an absolute
/// path, and has no default: unset, empty and relative are refused,
/// whatever the home.
///
/// Verifies: REQ-DIRECTORIES-3. Technique: partition. Oracle: specification.
#[test]
fn the_runtime_directory_is_only_an_absolute_variable() {
    assert_eq!(
        of(&environment(&[(
            Variable::RuntimeDirectory,
            "/run/user/1000"
        )]))
        .runtime()
        .ok(),
        Some(Path::new("/run/user/1000"))
    );
    for runtime in ["", "run/user/1000"] {
        let refused = of(&environment(&[
            (Variable::Home, "/home/ada"),
            (Variable::RuntimeDirectory, runtime),
        ]))
        .runtime()
        .map(Path::to_path_buf);
        assert!(
            matches!(refused, Err(Error::NotAbsolute(Variable::RuntimeDirectory))),
            "{runtime:?}: {refused:?}"
        );
    }
    assert!(matches!(
        of(&environment(&[(Variable::Home, "/home/ada")])).runtime(),
        Err(Error::NotAbsolute(Variable::RuntimeDirectory))
    ));
}

/// A search list is its variable's absolute entries in their order, and
/// its default where the variable is unset, empty or holds none; a file
/// is searched in its base directory first.
///
/// Verifies: REQ-DIRECTORIES-4. Technique: partition. Oracle: specification.
#[test]
fn a_search_list_is_its_absolute_entries_in_order_else_its_default() {
    let paths = |list: &[&str]| list.iter().map(PathBuf::from).collect::<Vec<_>>();
    let searched = |directories: &Directories, base| {
        directories
            .search(base)
            .into_iter()
            .map(Path::to_path_buf)
            .collect::<Vec<_>>()
    };
    for (data, expected) in [
        (None, paths(&DATA_DIRECTORIES)),
        (Some(""), paths(&DATA_DIRECTORIES)),
        (Some("share:relative"), paths(&DATA_DIRECTORIES)),
        (
            Some("/opt/share:relative::/usr/share/:/opt/share"),
            paths(&["/opt/share", "/usr/share/", "/opt/share"]),
        ),
    ] {
        let mut values = environment(&[
            (Variable::Home, "/home/ada"),
            (Variable::ConfigDirectories, "/etc/xdg/atomos:etc"),
        ]);
        if let Some(data) = data {
            values.insert(Variable::DataDirectories, OsString::from(data));
        }
        let directories = of(&values);
        assert_eq!(directories.data_directories(), expected, "{data:?}");
        assert_eq!(
            directories.config_directories(),
            paths(&["/etc/xdg/atomos"])
        );
        assert_eq!(
            searched(&directories, Base::Data),
            [vec![PathBuf::from("/home/ada/.local/share")], expected].concat(),
            "{data:?}"
        );
        assert_eq!(
            searched(&directories, Base::Config),
            paths(&["/home/ada/.config", "/etc/xdg/atomos"])
        );
    }
    let homeless = of(&BTreeMap::new());
    assert_eq!(
        searched(&homeless, Base::Config),
        paths(&CONFIG_DIRECTORIES)
    );
    assert_eq!(searched(&homeless, Base::Data), paths(&DATA_DIRECTORIES));
    assert_eq!(searched(&homeless, Base::State), Vec::<PathBuf>::new());
    let homed = of(&environment(&[(Variable::Home, "/home/ada")]));
    assert_eq!(
        searched(&homed, Base::State),
        paths(&["/home/ada/.local/state"])
    );
    assert_eq!(searched(&homed, Base::Cache), paths(&["/home/ada/.cache"]));
}

/// Each variable and base directory is named as the specification spells
/// it, and a refusal names the variables that would have said the place.
///
/// Verifies: REQ-DIRECTORIES-2, REQ-DIRECTORIES-3. Technique: partition. Oracle: specification.
#[test]
fn every_variable_is_spelled_as_the_specification_spells_it() {
    assert_eq!(
        Variable::ALL.map(Variable::word),
        [
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
            "XDG_RUNTIME_DIR",
            "XDG_DATA_DIRS",
            "XDG_CONFIG_DIRS",
        ]
    );
    assert_eq!(
        Base::ALL.map(|base| (base.variable(), base.beneath_home())),
        [
            (Variable::ConfigHome, ".config"),
            (Variable::DataHome, ".local/share"),
            (Variable::StateHome, ".local/state"),
            (Variable::CacheHome, ".cache"),
        ]
    );
    assert_eq!(
        atomos_error::said(&Error::Homeless(Base::State)),
        "neither XDG_STATE_HOME nor HOME names an absolute path"
    );
    assert_eq!(
        atomos_error::said(&Error::NotAbsolute(Variable::RuntimeDirectory)),
        "XDG_RUNTIME_DIR names no absolute path"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Whatever each variable holds, every directory is the one the
    /// specification's rules give, and each is asked of the environment
    /// once.
    ///
    /// Verifies: REQ-DIRECTORIES-1, REQ-DIRECTORIES-2, REQ-DIRECTORIES-3, REQ-DIRECTORIES-4. Technique: property. Oracle: specification.
    #[test]
    fn every_directory_of_any_environment_is_the_specification_s(
        held in proptest::collection::vec(values(), Variable::ALL.len()),
        data in lists(),
        config in lists(),
    ) {
        let values: BTreeMap<Variable, Value> = Variable::ALL.into_iter().zip(held).collect();
        let lists = BTreeMap::from([
            (Variable::DataDirectories, data),
            (Variable::ConfigDirectories, config),
        ]);
        let mut asked = Vec::new();
        let directories = Directories::of(|variable| {
            asked.push(variable);
            match lists.get(&variable) {
                Some(entries) => joined(entries.as_ref()),
                None => values[&variable].held(),
            }
        });
        asked.sort();
        prop_assert_eq!(asked, Variable::ALL.to_vec());
        let home = values[&Variable::Home].place();
        prop_assert_eq!(directories.home().ok(), home.as_deref());
        for base in Base::ALL {
            let expected = values[&base.variable()]
                .place()
                .or_else(|| home.as_ref().map(|home| home.join(base.beneath_home())));
            prop_assert_eq!(directories.base(base).ok(), expected.as_deref());
        }
        let runtime = values[&Variable::RuntimeDirectory].place();
        prop_assert_eq!(directories.runtime().ok(), runtime.as_deref());
        for (base, variable, default) in [
            (Base::Data, Variable::DataDirectories, &DATA_DIRECTORIES[..]),
            (Base::Config, Variable::ConfigDirectories, &CONFIG_DIRECTORIES[..]),
        ] {
            // Its absolute entries in their order, each as often as it is
            // there; the default where none is left.
            let absolute: Vec<PathBuf> = lists[&variable]
                .iter()
                .flatten()
                .filter_map(Value::place)
                .collect();
            let list = if absolute.is_empty() {
                default.iter().map(PathBuf::from).collect()
            } else {
                absolute
            };
            let searched: Vec<PathBuf> = directories
                .search(base)
                .into_iter()
                .map(Path::to_path_buf)
                .collect();
            let expected: Vec<PathBuf> = directories
                .base(base)
                .ok()
                .map(Path::to_path_buf)
                .into_iter()
                .chain(list)
                .collect();
            prop_assert_eq!(searched, expected);
        }
    }
}
