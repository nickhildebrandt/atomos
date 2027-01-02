// SPDX-License-Identifier: GPL-3.0-or-later

//! The actions apps offer on files (decision 0329), as Files and the
//! viewers read, show and run them: one catalogue of what the installed
//! entries declare ([`Catalogue`]), a menu's section of what fits a
//! selection ([`section`]), and the hand-over of the files chosen to the
//! app ([`handover`]).
//!
//! The catalogue reads only what the image installed and declares by
//! `Implements=` ([`crate::declaration`]), of an app a launcher reaches by
//! D-Bus activation (`DBusActivatable=true`, decision 0239): the menu is
//! known without starting anything, and nothing an app answers can hold
//! it up. The installed apps are the table of the applications installed
//! (`atomos_desktop_entry::installed`), the one the shell's list,
//! providers and search read: the catalogue opens no file, it takes each
//! declaring entry's group as the table read it, its `Name` in the
//! person's language, and hands it to the model's reader
//! ([`FileAction::read`]); a declaration that does not read is refused
//! whole and said to the caller, which says it to the journal. The
//! catalogue is taken again ([`Catalogue::renew`]) whenever the table is
//! read again.
//!
//! The hand-over is the person's choice in the menu: the app is asked, on
//! the session bus, to run its own action with the URIs of exactly the
//! files chosen (`org.freedesktop.Application.ActivateAction`, the
//! parameter an `as`, [`crate::application`]), started by the bus in its
//! own unit where it does not run. Each file is checked against what the
//! action declared -- that the person may read it, and write it where the
//! action `Changes` them, as access(2) says with the person's own IDs --
//! and a file the person may not use so is refused before the app is
//! asked. Once a confined app sees the person's files only through the
//! document store (roadmap M22.3 and M22.43), the grant is the store's for
//! exactly these files, and the URIs are the documents'.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use atomos_app_id::AppId;
use atomos_dbus::message::Message;
use atomos_desktop_entry::entry::{self, Flag, List};
use atomos_desktop_entry::installed::Installed;
use atomos_desktop_entry::keyfile::{KeyFile, Locale};
use atomos_shell_model::file_action::{self, Access, Declared, FileAction, Malformed, Offer};
use atomos_shell_model::provided::{FILE_ACTION, Kind};
use atomos_syscall::fs::{AtFlags, CWD};
use atomos_syscall_process::Errno;

use crate::{application, declaration};

/// The key of an entry's `Name`, the one key of the group in the person's
/// language.
const NAME: &str = "Name";

/// The parameter an action a file action runs takes: the files' URIs.
pub const URIS: &str = "as";

/// Why a file action was not taken, or not handed over. A file handed to
/// the action is the person's, and its URI or path -- below their home,
/// naming their document -- is held as their content, which no text of
/// the error says and no journal entry holds (CONTRIBUTING §12d).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The entry's app is not reached by D-Bus activation, by which alone
    /// an action is run.
    #[error("{desktop_id} declares a file action and is not DBusActivatable=true")]
    Unreachable {
        /// The entry's desktop file ID.
        desktop_id: String,
    },
    /// The entry's group of the file action is not there, or a value of it
    /// does not read. Its file is held, never said: an entry of the
    /// person's own lies below the home.
    #[error("the file action of {desktop_id} could not be read")]
    Unread {
        /// The entry's desktop file ID.
        desktop_id: String,
        /// Its file.
        file: PathBuf,
        /// What is wrong with the group.
        #[source]
        source: Unread,
    },
    /// The declaration does not read.
    #[error("the file action of {desktop_id} is refused")]
    Refused {
        /// The entry's desktop file ID.
        desktop_id: String,
        /// What is wrong with it.
        #[source]
        source: Malformed,
    },
    /// A file the action was to be handed is one the person may not read.
    #[error("a file handed to the action may not be read")]
    Unreadable {
        /// The file's URI, for the person.
        uri: String,
    },
    /// A file the action that changes files was to be handed is one the
    /// person may not write.
    #[error("a file handed to the action, which changes files, may not be written")]
    Unwritable {
        /// The file's URI, for the person.
        uri: String,
    },
    /// A file's access could not be read.
    #[error("whether a file handed to the action may be used could not be read")]
    Unknown {
        /// The file's URI, for the person.
        uri: String,
        /// The system's reason.
        #[source]
        source: Errno,
    },
    /// A file named by a relative path, which names no one file. The path
    /// is held, never said.
    #[error("a file handed to the action names no one file: its path is relative")]
    Relative {
        /// The path, for the person.
        path: PathBuf,
    },
    /// The app's name makes no name on the bus.
    #[error("{desktop_id} names no app on the bus")]
    Nameless {
        /// The entry's desktop file ID.
        desktop_id: String,
    },
    /// The call that asks the app could not be made of its name and
    /// path.
    #[error("the file action of {desktop_id} cannot be asked on the bus")]
    Unmade {
        /// The entry's desktop file ID.
        desktop_id: String,
        /// atomos-dbus's reason.
        #[source]
        source: atomos_dbus::message::Error,
    },
}

/// What is wrong with an entry's group of the file action.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The entry declares the file action and has no such group.
    #[error("it has no group [{FILE_ACTION}]")]
    Groupless,
    /// A value of the group does not read.
    #[error("a value of [{FILE_ACTION}] does not read")]
    Value(#[source] atomos_desktop_entry::keyfile::Malformed),
}

/// The keys of the group `FILE_ACTION` of `key_file`, in the file's order,
/// each with its value unescaped -- `Name` in the person's language
/// `locale` -- without the names of another language (`Name[de]`), which
/// the one chosen is of. Any other key of a language (`Action[de]`) stays,
/// for the declaration to refuse: only the name is translated.
///
/// # Errors
///
/// [`Unread`] where the entry has no such group or a value does not read.
pub fn group(key_file: &KeyFile, locale: Option<&Locale>) -> Result<Vec<(String, String)>, Unread> {
    let word = FILE_ACTION.word();
    let mut keys: Vec<String> = Vec::new();
    let mut grouped = false;
    for (group, pair) in key_file.pairs() {
        if group != word {
            continue;
        }
        grouped = true;
        let key = match pair.locale() {
            None => pair.key().to_owned(),
            Some(_) if pair.key() == NAME => continue,
            Some(locale) => format!("{}[{locale}]", pair.key()),
        };
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    if !grouped && !key_file.groups().contains(&word) {
        return Err(Unread::Groupless);
    }
    keys.into_iter()
        .map(|key| {
            let value = match (key.as_str(), locale) {
                (NAME, Some(locale)) => key_file.localised(word, NAME, locale),
                _ => localised_key(key_file, word, &key),
            };
            let value = value.map_or(
                Ok(String::new()),
                atomos_desktop_entry::keyfile::Value::string,
            );
            value.map(|value| (key, value)).map_err(Unread::Value)
        })
        .collect()
}

/// The value of `key` -- with its locale, `Action[de]`, where it names one
/// -- in `group` of `key_file`.
fn localised_key<'a>(
    key_file: &'a KeyFile,
    group: &str,
    key: &str,
) -> Option<&'a atomos_desktop_entry::keyfile::Value> {
    let (bare, locale) = key
        .strip_suffix(']')
        .and_then(|key| key.split_once('['))
        .map_or((key, None), |(bare, locale)| (bare, Some(locale)));
    key_file
        .pairs()
        .filter(|(found, pair)| *found == group && pair.key() == bare && pair.locale() == locale)
        .map(|(_, pair)| pair.value())
        .last()
}

/// What the entries of `installed` beneath `image` declare -- the image's
/// `/usr`, [`declaration::INSTALLED`], or a test's directory -- each
/// `Name` in `locale`, and what was refused. No file is opened: each
/// entry is as the table read it.
#[must_use]
pub fn read(
    installed: &Installed,
    image: &Path,
    locale: Option<&Locale>,
) -> (Vec<Declared>, Vec<Error>) {
    let mut declared = Vec::new();
    let mut refused = Vec::new();
    for app in installed.apps() {
        let Some(declaration) = declaration::of(app, image) else {
            continue;
        };
        if !declaration.kinds.contains(&Kind::FileAction) {
            continue;
        }
        let desktop_id = declaration.desktop_id;
        if !app.entry().is(Flag::DBusActivatable) {
            refused.push(Error::Unreachable { desktop_id });
            continue;
        }
        let pairs = match group(app.entry().key_file(), locale) {
            Ok(pairs) => pairs,
            Err(source) => {
                refused.push(Error::Unread {
                    desktop_id,
                    file: declaration.file,
                    source,
                });
                continue;
            }
        };
        match FileAction::read(&pairs) {
            Ok(action) => declared.push(Declared {
                app: desktop_id,
                action,
            }),
            Err(source) => refused.push(Error::Refused { desktop_id, source }),
        }
    }
    (declared, refused)
}

/// What a catalogue holds and asks.
#[derive(Debug)]
struct Inner {
    /// Where the entries that declare lie: [`declaration::INSTALLED`], or
    /// a test's directory.
    image: PathBuf,
    /// The person's language, of each action's name.
    locale: Option<Locale>,
    /// The actions taken at the last read.
    declared: RefCell<Rc<[Declared]>>,
    /// The reads taken.
    reads: Cell<u64>,
    /// The apps whose action a menu withheld, each said once.
    withheld: RefCell<BTreeSet<String>>,
}

/// The file actions the installed entries declare, taken from the table
/// of the applications installed each time it is read. A clone is the
/// same catalogue.
#[derive(Debug, Clone)]
pub struct Catalogue {
    inner: Rc<Inner>,
}

impl Catalogue {
    /// The catalogue of the entries beneath `image` --
    /// [`declaration::INSTALLED`], or a test's directory -- each action's
    /// name in `locale`: empty until it is first [renewed](Self::renew).
    #[must_use]
    pub fn new(image: PathBuf, locale: Option<Locale>) -> Self {
        Self {
            inner: Rc::new(Inner {
                image,
                locale,
                declared: RefCell::new(Rc::from([])),
                reads: Cell::new(0),
                withheld: RefCell::default(),
            }),
        }
    }

    /// Takes the actions of `installed` again, as the table was read anew,
    /// and hands back the declarations not taken, for the caller to say.
    #[must_use = "the declarations not taken are the caller's to say"]
    pub fn renew(&self, installed: &Installed) -> Vec<Error> {
        let (declared, refused) = read(installed, &self.inner.image, self.inner.locale.as_ref());
        self.inner.declared.replace(Rc::from(declared));
        self.inner.reads.set(self.inner.reads.get() + 1);
        refused
    }

    /// The actions taken at the last read.
    #[must_use]
    pub fn declared(&self) -> Rc<[Declared]> {
        Rc::clone(&self.inner.declared.borrow())
    }

    /// How many reads have been taken: 0 before the first.
    #[must_use]
    pub fn reads(&self) -> u64 {
        self.inner.reads.get()
    }

    /// What a menu of `own` labels offers of `declared` -- the catalogue's
    /// actions -- for files of `types` (see [`file_action::offer`], `is_a`
    /// saying whether a type is of another), and the actions it withholds
    /// that no menu of the process withheld before, for the caller to say
    /// once.
    #[must_use]
    pub fn offered<'a>(
        &self,
        declared: &'a [Declared],
        types: &[String],
        own: &[String],
        is_a: impl Fn(&str, &str) -> bool,
    ) -> (Offer<'a>, Vec<&'a Declared>) {
        let types: Vec<&str> = types.iter().map(String::as_str).collect();
        let own: Vec<&str> = own.iter().map(String::as_str).collect();
        let offer = file_action::offer(declared, &types, &own, is_a);
        let first: Vec<&Declared> = offer
            .withheld
            .iter()
            .copied()
            .filter(|withheld| {
                self.inner
                    .withheld
                    .borrow_mut()
                    .insert(withheld.app.clone())
            })
            .collect();
        (offer, first)
    }

    /// The action of the app `app` a menu of `own` labels offers for files
    /// of `types` now, shown or under "More Actions": what a menu's item
    /// runs, looked up again as it is chosen.
    #[must_use]
    pub fn chosen(
        &self,
        app: &str,
        types: &[String],
        own: &[String],
        is_a: impl Fn(&str, &str) -> bool,
    ) -> Option<Declared> {
        let declared = self.declared();
        let (offer, _) = self.offered(&declared, types, own, is_a);
        offer
            .shown
            .iter()
            .chain(&offer.more)
            .find(|declared| declared.app == app)
            .map(|declared| (*declared).clone())
    }
}

/// What the journal says of `declared`, an action a menu withholds.
#[must_use]
pub fn withholding(declared: &Declared) -> String {
    format!(
        "the file action {:?} of {} is not offered: it is named as an item of the menu or as \
         another app's action",
        declared.action.name(),
        declared.app
    )
}

/// An item of a menu's section: an action offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Its label, the action's name, every `_` doubled so that a menu
    /// shows it as it is rather than read it as an access key's mark.
    pub label: String,
    /// The app's desktop file ID, the target of the menu's action.
    pub app: String,
    /// The icon the action names, if any.
    pub icon: Option<String>,
}

/// A menu's section of an offer: the actions shown, and the rest under a
/// submenu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// The items shown.
    pub shown: Vec<Item>,
    /// The submenu's label and items, where there are more.
    pub more: Option<(String, Vec<Item>)>,
}

/// A menu's section of `offer`: an item for each action shown, and the
/// rest under a submenu `more`.
#[must_use]
pub fn section(offer: &Offer<'_>, more: &str) -> Section {
    let items = |declared: &[&Declared]| {
        declared
            .iter()
            .map(|declared| Item {
                label: declared.action.name().replace('_', "__"),
                app: declared.app.clone(),
                icon: declared.action.icon().map(str::to_owned),
            })
            .collect::<Vec<Item>>()
    };
    Section {
        shown: items(&offer.shown),
        more: (!offer.more.is_empty()).then(|| (more.to_owned(), items(&offer.more))),
    }
}

/// Whether the person may use `path`, whose URI is `uri`, as `access`
/// says: access(2) with the person's own IDs, as GIO reads a file's
/// access -- read first, then written where the action writes.
fn checked(path: &Path, uri: &str, access: Access) -> Result<(), Error> {
    let asked = |mode| atomos_syscall::fs::accessat(CWD, path, mode, AtFlags::empty());
    asked(atomos_syscall::fs::Access::READ_OK)
        .map_err(|source| refused(source, uri, Access::Read))?;
    if access == Access::Write {
        asked(atomos_syscall::fs::Access::WRITE_OK)
            .map_err(|source| refused(source, uri, Access::Write))?;
    }
    Ok(())
}

/// The refusal of `uri`, whose check of `access` failed with `source`:
/// the person's own, or one the system's.
fn refused(source: Errno, uri: &str, access: Access) -> Error {
    let uri = uri.to_owned();
    match (source, access) {
        (Errno::ACCESS | Errno::PERM, Access::Read) => Error::Unreadable { uri },
        (Errno::ACCESS | Errno::PERM | Errno::ROFS, Access::Write) => Error::Unwritable { uri },
        _ => Error::Unknown { uri, source },
    }
}

/// The hand-over of files to an app's file action: whom to ask, and what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handover {
    /// The app's desktop file ID.
    pub desktop_id: String,
    /// Its app's ID, its name on the bus.
    pub app: AppId,
    /// The action it runs.
    pub action: String,
    /// The URIs of the files, in the order chosen.
    pub uris: Vec<String>,
}

impl Handover {
    /// The call that asks the app, with the activation `token` where the
    /// person's act came with one.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where the call cannot be made of the app's name
    /// and path.
    pub fn message(&self, token: Option<&str>) -> Result<Message, Error> {
        let files = atomos_dbus::value::Array::of_strings(self.uris.clone());
        let files = Some(atomos_dbus::value::Value::Array(files));
        self.made(application::activate_action(
            &self.app,
            &self.action,
            files,
            token,
        ))
    }

    /// The call `made` of the app's name and path, or the refusal that
    /// names the entry whose call could not be made: what a person reading
    /// the journal is told.
    fn made(&self, made: Result<Message, atomos_dbus::message::Error>) -> Result<Message, Error> {
        made.map_err(|source| Error::Unmade {
            desktop_id: self.desktop_id.clone(),
            source,
        })
    }
}

/// The hand-over of `files` to `declared`'s app: each file checked as the
/// action declares, before the app is asked.
///
/// # Errors
///
/// [`Error::Relative`], [`Error::Unreadable`], [`Error::Unwritable`] or
/// [`Error::Unknown`] for a file the action may not be handed;
/// [`Error::Nameless`] where the app has no name on the bus.
pub fn handover(declared: &Declared, files: &[PathBuf]) -> Result<Handover, Error> {
    let mut uris = Vec::with_capacity(files.len());
    for path in files {
        let uri =
            atomos_uri::file::write(path).map_err(|_| Error::Relative { path: path.clone() })?;
        checked(path, &uri, declared.action.access())?;
        uris.push(uri);
    }
    let app = declaration::bus_name(&declared.app).ok_or_else(|| Error::Nameless {
        desktop_id: declared.app.clone(),
    })?;
    Ok(Handover {
        desktop_id: declared.app.clone(),
        app,
        action: declared.action.action().to_owned(),
        uris,
    })
}

/// How an app's action takes its parameter, as a provider's own tests
/// find it: `None` where the app has no such action, `Some(None)` where
/// it takes none, else the parameter's D-Bus signature.
pub type Parameter = Option<Option<String>>;

/// What keeps the file action that the desktop entry `template` declares
/// from being offered and run by the app the entry names, whose action
/// `name` takes the parameter `parameter(name)` says: one sentence each,
/// empty where nothing does or the entry declares none. A provider's own
/// tests hold it to this.
#[must_use]
pub fn violations(template: &Path, parameter: impl Fn(&str) -> Parameter) -> Vec<String> {
    let text = match std::fs::read_to_string(template) {
        Ok(text) => text,
        Err(error) => {
            return vec![format!(
                "the entry {} does not read: {}",
                template.display(),
                atomos_error::said(&error)
            )];
        }
    };
    let entry = match entry::read(&text) {
        Ok(entry) => entry,
        Err(error) => {
            return vec![format!(
                "the entry {} does not read: {}",
                template.display(),
                atomos_error::said(&error)
            )];
        }
    };
    if !entry
        .list(List::Implements)
        .iter()
        .any(|interface| interface == FILE_ACTION.word())
    {
        return Vec::new();
    }
    let mut found = Vec::new();
    if !entry.is(Flag::DBusActivatable) {
        found.push(format!(
            "the entry declares a file action and does not say {}=true: no launcher runs it",
            Flag::DBusActivatable.word()
        ));
    }
    let action = match group(entry.key_file(), None).map(|pairs| FileAction::read(&pairs)) {
        Ok(Ok(action)) => action,
        Ok(Err(malformed)) => {
            found.push(format!(
                "its file action is refused: {}",
                atomos_error::said(&malformed)
            ));
            return found;
        }
        Err(error) => {
            found.push(format!(
                "its {FILE_ACTION} group does not read: {}",
                atomos_error::said(&error)
            ));
            return found;
        }
    };
    let name = action.action();
    match parameter(name) {
        None => found.push(format!(
            "its file action's action {name} is no action of the app's (app.{name})"
        )),
        Some(taken) if taken.as_deref() != Some(URIS) => {
            found.push(format!(
                "its file action's action app.{name} takes no list of URIs ({URIS})"
            ));
        }
        Some(_) => {}
    }
    found
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_app_id::AppId;
    use atomos_dbus::message::Message;
    use atomos_dbus::specified::BUS;
    use atomos_syscall_process::Errno;

    use super::{Error, Handover, Unread};

    /// Verifies: R18.9. Technique: fault injection (a call atomos-dbus
    /// could not make: a path that breaks its grammar). Oracle:
    /// specification (a hand-over refused names the entry it is of, so
    /// that the journal says which app's action could not be asked).
    #[test]
    fn a_call_that_cannot_be_made_is_refused_naming_its_entry() {
        let app: AppId = "org.example.Viewer"
            .parse()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let handover = Handover {
            desktop_id: "org.example.Viewer.desktop".to_owned(),
            app,
            action: "open".to_owned(),
            uris: Vec::new(),
        };
        let unmade = Message::signal("no path", BUS, "Member");
        let Err(refused) = handover.made(unmade) else {
            panic!("a call of no path was made");
        };
        assert!(matches!(refused, Error::Unmade { .. }), "{refused:?}");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(
                "the file action of org.example.Viewer.desktop cannot be asked on the bus: "
            ),
            "{said}"
        );
        assert!(handover.message(None).is_ok());
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- a file unreadable,
    /// one unwritable, one whose access is unknown, one named by a
    /// relative path, and an entry that does not read. Oracle: the
    /// journal's content rule (CONTRIBUTING §12d): each says what kept the
    /// action from running, never the file's URI or path nor the entry's
    /// file; they stay the person's to read.
    #[test]
    fn a_refused_hand_over_never_names_the_file() {
        let uri = || String::from("file:///home/ada/Letters/to%20Bea.txt");
        let unreadable = Error::Unreadable { uri: uri() };
        assert_eq!(
            unreadable.to_string(),
            "a file handed to the action may not be read"
        );
        assert!(
            matches!(&unreadable, Error::Unreadable { uri: held } if held == &uri()),
            "{unreadable:?}"
        );
        assert_eq!(
            Error::Unwritable { uri: uri() }.to_string(),
            "a file handed to the action, which changes files, may not be written"
        );
        let unknown = Error::Unknown {
            uri: uri(),
            source: Errno::NOENT,
        };
        assert_eq!(
            unknown.to_string(),
            "whether a file handed to the action may be used could not be read"
        );
        let relative = Error::Relative {
            path: PathBuf::from("Letters/to Bea.txt"),
        };
        assert_eq!(
            relative.to_string(),
            "a file handed to the action names no one file: its path is relative"
        );
        let unread = Error::Unread {
            desktop_id: String::from("org.example.Reader.desktop"),
            file: PathBuf::from("/home/ada/.local/share/applications/org.example.Reader.desktop"),
            source: Unread::Groupless,
        };
        let said = atomos_error::said(&unread);
        assert!(!said.contains("/home/ada"), "{said}");
        assert!(
            said.starts_with("the file action of org.example.Reader.desktop could not be read"),
            "{said}"
        );
    }
}
