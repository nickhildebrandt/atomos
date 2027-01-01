// SPDX-License-Identifier: GPL-3.0-or-later

//! The actions apps offer on files (decision 0329), as Files and the
//! viewers read, show and run them: one catalogue of what the installed
//! entries declare ([`Catalogue`]), a menu's section of what fits a
//! selection ([`section`]), and the hand-over of the files chosen to the
//! app ([`run`]).
//!
//! The catalogue reads only what the image installed and declares by
//! `Implements=` ([`crate::declaration`]), of an app a launcher reaches by
//! D-Bus activation (`DBusActivatable=true`, decision 0239): the menu is
//! known without starting anything, and nothing an app answers can hold
//! it up. The installed apps are GIO's list, as the shell's providers
//! are; each declaring entry's file is read by GIO's asynchronous reading,
//! which holds no main thread (the rulebook, R12.4), its group by GLib's
//! key-file reader with every language's keys, its `Name` in the person's
//! language, and handed to the model's reader ([`FileAction::read`]); a
//! declaration that does not read is refused whole and said to the
//! caller, which says it to the journal. The catalogue is read again
//! whenever GIO says the installed apps changed.
//!
//! The hand-over is the person's choice in the menu: the app is asked, on
//! the session bus, to run its own action with the URIs of exactly the
//! files chosen (`org.freedesktop.Application.ActivateAction`, the
//! parameter an `as`), started by the bus in its own unit where it does
//! not run. Each file is checked against what the action declared -- that
//! the person may read it, and write it where the action `Changes` them --
//! and a file the person may not use so is refused before the app is
//! asked. Once a confined app
//! sees the person's files only through the document store (roadmap
//! M22.3 and M22.43), the grant is the store's for exactly these files,
//! and the URIs are the documents'.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use atomos_activation::{self as activation, Request};
use atomos_shell_model::file_action::{self, Access, Declared, FileAction, Malformed, Offer};
use atomos_shell_model::provided::{FILE_ACTION, Kind};
use gio::prelude::*;

use crate::declaration;

/// The desktop entry's main group.
const DESKTOP_ENTRY: &str = "Desktop Entry";

/// The attributes the hand-over reads of a file: whether the person may
/// read it and write it.
const ACCESS_ATTRIBUTES: &str = "access::can-read,access::can-write";

atomos_error::error! {
    /// Why a file action was not taken, or not run. A file handed to the
    /// action is the person's, and its URI -- below their home, naming their
    /// document -- is held as their content, which no text of the error says
    /// and no journal entry holds (CONTRIBUTING §12d); nor is the app's reply
    /// said, which may repeat it, but by the D-Bus error's name alone.
    #[derive(Debug)]
    pub enum Error {
        /// The entry's app is not reached by D-Bus activation, by which alone
        /// an action is run.
        #[error("{desktop_id} declares a file action and is not DBusActivatable=true")]
        Unreachable {
            /// The entry's desktop file ID.
            desktop_id: String,
        },
        /// The entry could not be read. Its file is held, never said: an
        /// entry of the person's own lies below the home.
        #[error("the file action of {desktop_id} could not be read")]
        Unread {
            /// The entry's desktop file ID.
            desktop_id: String,
            /// Its file.
            file: PathBuf,
            /// GLib's reason.
            #[source]
            source: glib::Error,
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
            /// GIO's reason.
            #[source]
            source: glib::Error,
        },
        /// The app's name makes no name on the bus.
        #[error("{desktop_id} names no app on the bus")]
        Nameless {
            /// The entry's desktop file ID.
            desktop_id: String,
        },
        /// The app refused the action, or was not reached. The reply is its
        /// source, which the desktop kit's journal says by the D-Bus error's
        /// name alone, never by its text, which may name a file handed to it.
        #[error("{desktop_id} did not run its file action")]
        Run {
            /// The entry's desktop file ID.
            desktop_id: String,
            /// The bus's reason.
            #[source]
            source: glib::Error,
        },
    }
}

/// An entry that declares a file action, as the main thread finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Found {
    /// Its desktop file ID.
    desktop_id: String,
    /// Its file.
    file: PathBuf,
}

/// The entries `apps` that declare a file action, beneath `installed`,
/// and the refusals of those whose app no launcher reaches.
fn found(apps: &[gio::AppInfo], installed: &Path) -> (Vec<Found>, Vec<Error>) {
    let mut entries = Vec::new();
    let mut refused = Vec::new();
    for info in apps {
        let Some(declared) = declaration::of(info, installed) else {
            continue;
        };
        if !declared.kinds.contains(&Kind::FileAction) {
            continue;
        }
        if activation::activatable(info).is_none() {
            refused.push(Error::Unreachable {
                desktop_id: declared.desktop_id,
            });
            continue;
        }
        entries.push(Found {
            desktop_id: declared.desktop_id,
            file: declared.file,
        });
    }
    (entries, refused)
}

/// The keys of the group `FILE_ACTION` of `key_file`, each with its value
/// unescaped -- `Name` in the person's language -- without the names of
/// another language (`Name[de]`), which GLib chose from. Any other key of
/// a language (`Action[de]`) stays, for the declaration to refuse: only
/// the name is translated.
///
/// # Errors
///
/// GLib's, where the entry has no such group or a value is no string.
pub fn group(key_file: &glib::KeyFile) -> Result<Vec<(String, String)>, glib::Error> {
    key_file
        .keys(FILE_ACTION.word())?
        .iter()
        .map(ToString::to_string)
        .filter(|key| !key.starts_with("Name["))
        .map(|key| {
            let value = if key == "Name" {
                key_file.locale_string(FILE_ACTION.word(), &key, None)?
            } else {
                key_file.string(FILE_ACTION.word(), &key)?
            };
            Ok((key, value.to_string()))
        })
        .collect()
}

/// The file action `entry`'s file declares, read by GIO's asynchronous
/// reading.
async fn read_one(entry: &Found) -> Result<Declared, Error> {
    let unread = |source| Error::Unread {
        desktop_id: entry.desktop_id.clone(),
        file: entry.file.clone(),
        source,
    };
    let (contents, _) = gio::File::for_path(&entry.file)
        .load_contents_future()
        .await
        .map_err(unread)?;
    let key_file = glib::KeyFile::new();
    key_file
        .load_from_bytes(
            &glib::Bytes::from_owned(contents),
            glib::KeyFileFlags::KEEP_TRANSLATIONS,
        )
        .map_err(unread)?;
    let pairs = group(&key_file).map_err(unread)?;
    let action = FileAction::read(&pairs).map_err(|source| Error::Refused {
        desktop_id: entry.desktop_id.clone(),
        source,
    })?;
    Ok(Declared {
        app: entry.desktop_id.clone(),
        action,
    })
}

/// What the entries beneath `installed` declare, and what was refused;
/// each entry's file read without holding the main thread.
pub async fn read(installed: &Path) -> (Vec<Declared>, Vec<Error>) {
    let (entries, mut refused) = found(&gio::AppInfo::all(), installed);
    let mut declared = Vec::new();
    for entry in &entries {
        match read_one(entry).await {
            Ok(one) => declared.push(one),
            Err(error) => refused.push(error),
        }
    }
    (declared, refused)
}

/// What a catalogue holds and asks.
struct Inner {
    /// Where the entries that declare lie: [`declaration::INSTALLED`], or
    /// a test's directory.
    installed: PathBuf,
    /// The actions taken at the last read.
    declared: RefCell<Rc<[Declared]>>,
    /// The reads begun.
    begun: Cell<u64>,
    /// The reads ended and taken.
    ended: Cell<u64>,
    /// What is told of each refusal.
    refused: Box<dyn Fn(&Error)>,
    /// GIO's watch of the installed apps.
    monitor: gio::AppInfoMonitor,
    /// The watch's handler, kept to be let go with the catalogue: one, once
    /// the catalogue is made.
    changed: RefCell<Vec<glib::SignalHandlerId>>,
    /// The apps whose action a menu withheld, each said once.
    withheld: RefCell<BTreeSet<String>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        for handler in self.changed.take() {
            self.monitor.disconnect(handler);
        }
    }
}

/// The file actions the installed entries declare, read at once and again
/// whenever the installed apps change. A clone is the same catalogue.
#[derive(Clone)]
pub struct Catalogue {
    inner: Rc<Inner>,
}

impl std::fmt::Debug for Catalogue {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Catalogue")
            .field("installed", &self.inner.installed)
            .field("declared", &self.inner.declared.borrow())
            .field("reads", &self.inner.ended.get())
            .finish_non_exhaustive()
    }
}

impl Catalogue {
    /// The catalogue of the entries beneath `installed` --
    /// [`declaration::INSTALLED`], or a test's directory; `refused` is told
    /// of each declaration not taken.
    #[must_use]
    pub fn follow(installed: PathBuf, refused: impl Fn(&Error) + 'static) -> Self {
        let monitor = gio::AppInfoMonitor::get();
        let inner = Rc::new(Inner {
            installed,
            declared: RefCell::new(Rc::from([])),
            begun: Cell::new(0),
            ended: Cell::new(0),
            refused: Box::new(refused),
            monitor,
            changed: RefCell::new(Vec::new()),
            withheld: RefCell::default(),
        });
        let handler = inner.monitor.connect_changed(glib::clone!(
            #[weak]
            inner,
            move |_| Self { inner }.read_again()
        ));
        inner.changed.borrow_mut().push(handler);
        let catalogue = Self { inner };
        catalogue.read_again();
        catalogue
    }

    /// Reads the entries again, as it does whenever GIO says the installed
    /// apps changed; a read begun before it ends unheeded. The read holds
    /// the catalogue until it ends.
    pub fn read_again(&self) {
        let number = self.inner.begun.get() + 1;
        self.inner.begun.set(number);
        let inner = Rc::clone(&self.inner);
        glib::spawn_future_local(async move {
            let (declared, refused) = read(&inner.installed).await;
            // A read begun since is the one that counts.
            if inner.begun.get() == number {
                for refusal in &refused {
                    (inner.refused)(refusal);
                }
                inner.declared.replace(Rc::from(declared));
                inner.ended.set(number);
            }
        });
    }

    /// The actions taken at the last read.
    #[must_use]
    pub fn declared(&self) -> Rc<[Declared]> {
        Rc::clone(&self.inner.declared.borrow())
    }

    /// How many reads have ended and been taken: the newest's number, 0
    /// before the first.
    #[must_use]
    pub fn reads(&self) -> u64 {
        self.inner.ended.get()
    }

    /// What a menu of `own` labels offers of `declared` -- the catalogue's
    /// actions -- for files of `types` (see [`file_action::offer`], GIO
    /// saying whether a type is of another), and the actions it withholds
    /// that no menu of the process withheld before, for the caller to say
    /// once.
    #[must_use]
    pub fn offered<'a>(
        &self,
        declared: &'a [Declared],
        types: &[String],
        own: &[String],
    ) -> (Offer<'a>, Vec<&'a Declared>) {
        let types: Vec<&str> = types.iter().map(String::as_str).collect();
        let own: Vec<&str> = own.iter().map(String::as_str).collect();
        let offer = file_action::offer(declared, &types, &own, |one, other| {
            gio::content_type_is_a(one, other)
        });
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
    pub fn chosen(&self, app: &str, types: &[String], own: &[String]) -> Option<Declared> {
        let declared = self.declared();
        let (offer, _) = self.offered(&declared, types, own);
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

/// `menu` with `section` inserted after its item `after`: a copy, each of
/// its items whole, links and attributes.
#[must_use]
pub fn inserted(menu: &gio::MenuModel, after: i32, section: &gio::MenuModel) -> gio::MenuModel {
    let whole = gio::Menu::new();
    for index in 0..menu.n_items() {
        whole.append_item(&gio::MenuItem::from_model(menu, index));
        if index == after {
            whole.append_section(None, section);
        }
    }
    whole.upcast()
}

/// The labels of every item of `menu`, its sections and submenus: the
/// menu's own names, which no action may take.
#[must_use]
pub fn labels(menu: &gio::MenuModel) -> Vec<String> {
    let mut found = Vec::new();
    for index in 0..menu.n_items() {
        if let Some(label) = menu
            .item_attribute_value(
                index,
                gio::MENU_ATTRIBUTE_LABEL,
                Some(glib::VariantTy::STRING),
            )
            .and_then(|label| label.str().map(str::to_owned))
        {
            found.push(label);
        }
        let links = menu.iterate_item_links(index);
        while let Some((_, linked)) = links.next() {
            found.extend(labels(&linked));
        }
    }
    found
}

/// A menu's section of `offer`: an item for each action shown, its name
/// with every `_` shown as it is rather than read as an access key's mark,
/// its icon where it names one, running the window's or application's
/// action `detailed` with the app's desktop file ID as its target; and
/// the rest under a submenu `more`.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "the actions other apps declare on a file, in those apps' own words, and the submenu's label the app hands it, its own translated command (ci/owners.tsv)"
)]
pub fn section(offer: &Offer<'_>, detailed: &str, more: &str) -> gio::Menu {
    let items = |declared: &[&Declared]| {
        let menu = gio::Menu::new();
        for declared in declared {
            let label = declared.action.name().replace('_', "__");
            let item = gio::MenuItem::new(Some(&label), None);
            item.set_action_and_target_value(Some(detailed), Some(&declared.app.to_variant()));
            if let Some(icon) = declared.action.icon() {
                item.set_icon(&gio::ThemedIcon::new(icon));
            }
            menu.append_item(&item);
        }
        menu
    };
    let section = items(&offer.shown);
    if !offer.more.is_empty() {
        section.append_submenu(Some(more), &items(&offer.more));
    }
    section
}

/// Whether the person may use `file` as `access` says: GIO's reading of
/// its access, off the main thread.
async fn checked(file: &gio::File, access: Access) -> Result<(), Error> {
    let uri = file.uri().to_string();
    let info = file
        .query_info_future(
            ACCESS_ATTRIBUTES,
            gio::FileQueryInfoFlags::NONE,
            glib::Priority::DEFAULT,
        )
        .await
        .map_err(|source| Error::Unknown {
            uri: uri.clone(),
            source,
        })?;
    if !info.boolean(gio::FILE_ATTRIBUTE_ACCESS_CAN_READ) {
        return Err(Error::Unreadable { uri });
    }
    if access == Access::Write && !info.boolean(gio::FILE_ATTRIBUTE_ACCESS_CAN_WRITE) {
        return Err(Error::Unwritable { uri });
    }
    Ok(())
}

/// Hands `files` to `declared`'s app, which runs its action on them, with
/// the activation token `token`: each file checked as the action declares,
/// then `ActivateAction` asked on the session bus with their URIs.
///
/// # Errors
///
/// [`Error::Unreadable`], [`Error::Unwritable`] or [`Error::Unknown`] for a
/// file the action may not be handed, before the app is asked;
/// [`Error::Nameless`] and [`Error::Run`] where the app is not reached or
/// refuses.
pub async fn run(
    declared: &Declared,
    files: &[gio::File],
    token: Option<&str>,
) -> Result<(), Error> {
    for file in files {
        checked(file, declared.action.access()).await?;
    }
    let bus_name = activation::bus_name(&declared.app).ok_or_else(|| Error::Nameless {
        desktop_id: declared.app.clone(),
    })?;
    let uris: Vec<String> = files.iter().map(|file| file.uri().to_string()).collect();
    let parameter = uris.to_variant();
    activation::ask(
        bus_name,
        Request::Action {
            name: declared.action.action(),
            parameter: Some(&parameter),
        },
        token,
    )
    .await
    .map_err(|source| Error::Run {
        desktop_id: declared.app.clone(),
        source,
    })
}

/// Hands `files` to `declared`'s app as [`run`] does, with the activation
/// `token` of `context` where it made one; where the action does not run,
/// the token is withdrawn, so that no window waits on it.
///
/// # Errors
///
/// [`run`]'s.
pub async fn launched(
    declared: &Declared,
    files: &[gio::File],
    context: &gio::AppLaunchContext,
    token: Option<&str>,
) -> Result<(), Error> {
    let ran = run(declared, files, token).await;
    if ran.is_err()
        && let Some(token) = token
    {
        context.launch_failed(token);
    }
    ran
}

/// What keeps the file action that the desktop entry `template` declares
/// from being offered and run by `application`, the app the entry names:
/// one sentence each, empty where nothing does or the entry declares
/// none. A provider's own tests hold it to this.
#[must_use]
pub fn violations(application: &impl IsA<gio::Application>, template: &Path) -> Vec<String> {
    let key_file = glib::KeyFile::new();
    if let Err(error) = key_file.load_from_file(template, glib::KeyFileFlags::KEEP_TRANSLATIONS) {
        return vec![format!(
            "the entry {} does not read: {}",
            template.display(),
            atomos_error::said(&error)
        )];
    }
    let declares = key_file
        .string_list(DESKTOP_ENTRY, declaration::IMPLEMENTS)
        .is_ok_and(|list| list.iter().any(|interface| interface == FILE_ACTION.word()));
    if !declares {
        return Vec::new();
    }
    let mut found = Vec::new();
    if !key_file
        .boolean(DESKTOP_ENTRY, activation::ACTIVATABLE)
        .unwrap_or(false)
    {
        found.push(format!(
            "the entry declares a file action and does not say {}=true: no launcher runs it",
            activation::ACTIVATABLE
        ));
    }
    let action = match group(&key_file).map(|pairs| FileAction::read(&pairs)) {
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
    match application.as_ref().lookup_action(name) {
        None => found.push(format!(
            "its file action's action {name} is no action of the app's (app.{name})"
        )),
        Some(found_action)
            if found_action.parameter_type().as_deref() != Some(glib::VariantTy::STRING_ARRAY) =>
        {
            found.push(format!(
                "its file action's action app.{name} takes no list of URIs (as)"
            ));
        }
        Some(_) => {}
    }
    found
}

#[cfg(test)]
mod tests {
    use super::Error;

    /// Verifies: REQ-SEC-250. Technique: partition -- a file unreadable,
    /// one unwritable, one whose access is unknown, and an app's refusal
    /// with a D-Bus error's name and without. Oracle: the journal's content
    /// rule (CONTRIBUTING §12d): each says what kept the action from
    /// running, never the file's URI nor the reply's text, which may
    /// repeat it; the URI stays the person's to read.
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
        assert_eq!(
            Error::Unknown {
                uri: uri(),
                source: glib::Error::new(
                    gio::IOErrorEnum::NotFound,
                    "Error when getting information for file /home/ada/to Bea.txt: No such file",
                ),
            }
            .to_string(),
            "whether a file handed to the action may be used could not be read"
        );
        let reply = || {
            gio::DBusError::new_for_dbus_error(
                "org.freedesktop.DBus.Error.Failed",
                "to Bea.txt is open elsewhere",
            )
        };
        // The refusal says what was not run; the reply, its source, is the
        // kit's journal's to say by its D-Bus error's name.
        let refused = Error::Run {
            desktop_id: String::from("org.example.Reader.desktop"),
            source: reply(),
        };
        assert_eq!(
            refused.to_string(),
            "org.example.Reader.desktop did not run its file action"
        );
        let source = std::error::Error::source(&refused)
            .and_then(|source| source.downcast_ref::<glib::Error>())
            .and_then(gio::DBusError::remote_error)
            .map(|name| name.to_string());
        assert_eq!(source.as_deref(), Some("org.freedesktop.DBus.Error.Failed"));
    }
}
