// SPDX-License-Identifier: Apache-2.0

//! An app's template, made from its sources as `xgettext` would make it: a
//! message keeps the place of its first occurrence and the notes of the
//! first occurrence that has any.

use std::collections::BTreeSet;
use std::path::Path;

use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::program::Program;
use atomos_desktop_kit::translation;
use atomos_gettext::{Catalogue, Entry, Message};

use super::xml::{self, Element};
use super::{Error, named, note_lines, unreadable};

/// The metainfo elements that are a message wherever they are, but under an
/// element marked `translate="no"`.
const METAINFO_ELEMENTS: [&str; 5] = ["name", "summary", "caption", "keyword", "developer_name"];

/// The metainfo elements that are a message inside a `description`.
const METAINFO_DESCRIPTION_ELEMENTS: [&str; 2] = ["p", "li"];

/// The header line `xgettext` adds to a template that has a plural message.
const PLURAL_FORMS: &str = "Plural-Forms: nplurals=INTEGER; plural=EXPRESSION;\n";

/// The template of a translation domain, as its sources are gathered in the
/// order the app lists them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    /// The translation domain, which names the template's file.
    domain: String,
    /// Each message once, at its first occurrence.
    entries: Vec<Entry>,
    /// The context and identifier of every message that is a command's
    /// label (R23.6): an interface definition's menu entry, command label or
    /// dialog response, the kit's labels and those given as [`Label`]s.
    commands: Vec<(Option<String>, String)>,
    /// The menus of the interface definitions.
    menus: Vec<Menu>,
    /// The labels of the standard group the kit adds to every primary
    /// menu of the program's windows (the rulebook, R23.2).
    standard: Vec<(Option<String>, String)>,
    /// Whether the kit's messages are among them: an app's on the kit.
    kits: bool,
    /// The program's own messages added, each with its source: none of
    /// them is one of the kit's, in an app on the kit.
    programs: Vec<(String, Message)>,
}

/// A menu, as one popover shows it: the labels of its items, every
/// section's together, each with its context -- a menu of an interface
/// definition, with the items the program adds to it in code, or one GTK
/// builds, with the items the program adds to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Menu {
    /// Where it is: its file, and its identifier or its place; or the GTK
    /// menu it is.
    pub name: String,
    /// Its identifier, where it has one.
    pub identifier: Option<String>,
    /// Its items' labels: context and identifier, in document order, then
    /// those added in code.
    pub labels: Vec<(Option<String>, String)>,
    /// Whether a window's primary menu button shows it, to which the kit
    /// adds the standard group.
    pub primary: bool,
    /// Whether GTK builds it -- a widget's own menu, such as
    /// `GtkTextView`'s context menu -- whose own items GTK's catalogues
    /// give their access keys, so that the program's items take none.
    pub gtk: bool,
}

impl Template {
    /// The template of `domain`, with no message yet.
    #[must_use]
    pub fn new(domain: &str) -> Self {
        Self {
            domain: domain.to_owned(),
            entries: Vec::new(),
            commands: Vec::new(),
            menus: Vec::new(),
            standard: Vec::new(),
            kits: false,
            programs: Vec::new(),
        }
    }

    /// The menus of its interface definitions, in the order they were
    /// read, with the items the program adds to them in code
    /// ([`Template::items`]) -- a primary one with the kit's standard group
    /// after its own items where [`Template::program`] named it -- then the
    /// menus GTK builds that it adds items to ([`Template::gtk_menu`]).
    #[must_use]
    pub fn menus(&self) -> Vec<Menu> {
        self.menus
            .iter()
            .cloned()
            .map(|mut menu| {
                if menu.primary {
                    menu.labels.extend(self.standard.iter().cloned());
                }
                menu
            })
            .collect()
    }

    /// The translation domain.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The template's file as the blessing writes it: the mark of a
    /// generated file, a comment that names the command blessing it, then
    /// [`Template::catalogue`]'s text.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        let mut written =
            super::generated_mark(&self.domain, "the app's sources and catalogues").into_bytes();
        written.extend(self.catalogue().po());
        written
    }

    /// The template as a catalogue: its header, as `xgettext` writes one
    /// without dates -- with the `Plural-Forms` line it adds where a message
    /// has a plural -- then its messages, each untranslated.
    #[must_use]
    pub fn catalogue(&self) -> Catalogue {
        let mut header = format!(
            "Project-Id-Version: {}\n\
             MIME-Version: 1.0\n\
             Content-Type: text/plain; charset=UTF-8\n\
             Content-Transfer-Encoding: 8bit\n",
            self.domain
        );
        if self.entries.iter().any(|entry| entry.plural.is_some()) {
            header.push_str(PLURAL_FORMS);
        }
        let mut entries = vec![Entry {
            translations: vec![header],
            ..Entry::default()
        }];
        entries.extend(self.entries.iter().cloned());
        Catalogue { entries }
    }

    /// Adds `messages`, a program's own, each with the note `note` gives
    /// it, a line of the template's for each line of the note; `origin`
    /// names them where one is refused. A list names each message once: a
    /// message another source gave before is one occurrence more, as
    /// `xgettext` takes it, and one the list itself names twice is a list
    /// written wrong.
    ///
    /// # Errors
    ///
    /// When a message is empty, said with another plural before, named
    /// twice by `messages`, or, in a template with the kit's messages, one
    /// of them written again.
    pub fn messages(
        &mut self,
        origin: &str,
        messages: impl IntoIterator<Item = Message>,
        note: impl Fn(Message) -> Option<&'static str>,
    ) -> Result<&mut Self, Error> {
        let messages: Vec<Message> = messages.into_iter().collect();
        self.programs
            .extend(messages.iter().map(|message| (origin.to_owned(), *message)));
        self.kits_once()?;
        self.listed(origin, messages, note)
    }

    /// Refuses a program's message that is one of the kit's, where the
    /// template has the kit's: the kit's is the one written definition
    /// (CONTRIBUTING's Q-339), so that every app says it alike.
    fn kits_once(&self) -> Result<(), Error> {
        let again = self.programs.iter().find(|(_, message)| {
            self.kits
                && atomos_desktop_kit::translation::MESSAGES.iter().any(|kit| {
                    kit.context == message.context && kit.identifier == message.identifier
                })
        });
        match again {
            Some((origin, message)) => Err(Error::Kits {
                origin: origin.clone(),
                message: named(message.context, message.identifier),
            }),
            None => Ok(()),
        }
    }

    /// Adds `messages`, each with the note `note` gives it; `origin` names
    /// them where one is refused, and a list that names one twice.
    fn listed(
        &mut self,
        origin: &str,
        messages: impl IntoIterator<Item = Message>,
        note: impl Fn(Message) -> Option<&'static str>,
    ) -> Result<&mut Self, Error> {
        let mut listed: BTreeSet<(Option<&str>, &str)> = BTreeSet::new();
        for message in messages {
            self.add(
                origin,
                message.context,
                message.identifier,
                message.plural,
                note(message).map_or_default(note_lines),
            )?;
            if !listed.insert((message.context, message.identifier)) {
                return Err(Error::Repeated {
                    origin: origin.to_owned(),
                    message: named(message.context, message.identifier),
                });
            }
        }
        Ok(self)
    }

    /// Adds the kit's messages, [`atomos_desktop_kit::translation::MESSAGES`],
    /// with their notes, its [`atomos_desktop_kit::translation::LABELS`]
    /// marked as commands' labels, for `program`, whose windows' primary
    /// menus the kit completes with the standard group: Preferences where the
    /// program has any, Keyboard Shortcuts, Help and its About item
    /// ([`atomos_desktop_kit::menu::standard`]).
    ///
    /// # Errors
    ///
    /// As [`Template::messages`].
    pub fn program(&mut self, program: &Program) -> Result<&mut Self, Error> {
        let label = |label: Label| {
            let message = label.message();
            (
                message.context.map(str::to_owned),
                message.identifier.to_owned(),
            )
        };
        self.standard = program
            .preferences
            .map(|_| label(translation::MENU_PREFERENCES))
            .into_iter()
            .chain([
                label(translation::MENU_SHORTCUTS),
                label(translation::MENU_HELP),
                label(program.about),
            ])
            .collect();
        self.kit_messages()
    }

    /// Adds `labels`, the items the program adds in code to the menu
    /// `identifier` of the interface definitions read before -- the kit's
    /// "More Actions" submenu of the actions other apps offer, say -- to
    /// that menu's labels; `origin` names them where they are refused.
    ///
    /// # Errors
    ///
    /// When no menu read is named `identifier`, or a label is no message
    /// of the template.
    pub fn items(
        &mut self,
        origin: &str,
        identifier: &str,
        labels: impl IntoIterator<Item = Message>,
    ) -> Result<&mut Self, Error> {
        let labels = self.known(origin, labels)?;
        let menu = self
            .menus
            .iter_mut()
            .find(|menu| menu.identifier.as_deref() == Some(identifier))
            .ok_or_else(|| Error::Menu {
                origin: origin.to_owned(),
                identifier: identifier.to_owned(),
            })?;
        menu.labels.extend(labels);
        Ok(self)
    }

    /// Adds the menu `name` that GTK builds -- a widget's own, such as
    /// `GtkTextView`'s context menu -- with `labels`, the items the program
    /// adds to it, which take no access key ([`Menu::gtk`]).
    ///
    /// # Errors
    ///
    /// When a label is no message of the template.
    pub fn gtk_menu(
        &mut self,
        name: &str,
        labels: impl IntoIterator<Item = Message>,
    ) -> Result<&mut Self, Error> {
        let labels = self.known(name, labels)?;
        self.menus.push(Menu {
            name: name.to_owned(),
            identifier: None,
            labels,
            primary: false,
            gtk: true,
        });
        Ok(self)
    }

    /// `labels` as a menu's, each a message of the template.
    fn known(
        &self,
        origin: &str,
        labels: impl IntoIterator<Item = Message>,
    ) -> Result<Vec<(Option<String>, String)>, Error> {
        labels
            .into_iter()
            .map(|label| {
                if self.entries.iter().any(|entry| {
                    entry.context.as_deref() == label.context
                        && entry.identifier == label.identifier
                }) {
                    Ok((
                        label.context.map(str::to_owned),
                        label.identifier.to_owned(),
                    ))
                } else {
                    Err(Error::Unknown {
                        origin: origin.to_owned(),
                        message: named(label.context, label.identifier),
                    })
                }
            })
            .collect()
    }

    /// Adds the kit's messages, [`atomos_desktop_kit::translation::MESSAGES`],
    /// with their notes, its [`atomos_desktop_kit::translation::LABELS`]
    /// marked as commands' labels.
    ///
    /// # Errors
    ///
    /// As [`Template::messages`].
    pub fn kit_messages(&mut self) -> Result<&mut Self, Error> {
        self.kits = true;
        self.kits_once()?;
        self.listed(
            "the kit's messages",
            atomos_desktop_kit::translation::MESSAGES,
            |message| atomos_desktop_kit::translation::note(&message),
        )
        .and_then(|template| {
            template.labels("the kit's labels", atomos_desktop_kit::translation::LABELS)
        })
    }

    /// Marks `labels` as commands' labels, whose translations end in no
    /// ellipsis ([`super::Catalogues::ellipsized_commands`]), each added
    /// where the template does not hold it yet; `origin` names them where
    /// one is refused.
    ///
    /// # Errors
    ///
    /// As [`Template::messages`].
    pub fn labels(
        &mut self,
        origin: &str,
        labels: impl IntoIterator<Item = Label>,
    ) -> Result<&mut Self, Error> {
        for label in labels {
            let message = label.message();
            self.add(
                origin,
                message.context,
                message.identifier,
                message.plural,
                Vec::new(),
            )?;
            self.command(message.context, message.identifier);
        }
        Ok(self)
    }

    /// The context and identifier of every message marked as a command's
    /// label.
    pub(crate) fn commands(&self) -> &[(Option<String>, String)] {
        &self.commands
    }

    /// Whether the message of `context` and `identifier` is a command's
    /// label.
    fn is_command(&self, context: Option<&str>, identifier: &str) -> bool {
        is_command(&self.commands, context, identifier)
    }

    /// Marks the message of `context` and `identifier` as a command's label.
    fn command(&mut self, context: Option<&str>, identifier: &str) {
        if !self.is_command(context, identifier) {
            self.commands
                .push((context.map(str::to_owned), identifier.to_owned()));
        }
    }

    /// Adds the messages of the interface definitions `directory/*.ui`, in
    /// the order of their names: each element marked `translatable="yes"`,
    /// in document order, its text exactly as GtkBuilder hands it to
    /// gettext, with its `context` and, besides the comment before it, its
    /// `comments`; a menu's entry, a command's label and a dialog's response
    /// marked as commands' labels ([`crate::label::declared`]).
    /// And their menus ([`Menu`]): each `<menu>` and
    /// `<submenu>` with the labels of its items, its sections' together --
    /// a submenu's own label is an item of the menu around it -- marked
    /// primary where a menu button whose `primary` property is true names it
    /// as its `menu-model`, or holds the popover menu that does.
    ///
    /// # Errors
    ///
    /// When a file cannot be read or is no XML, an element is marked
    /// translatable with a value neither `xgettext` nor GtkBuilder reads,
    /// a translatable element holds one, or a message is refused as
    /// [`Template::messages`] refuses one.
    pub fn interface_definitions(&mut self, directory: &Path) -> Result<&mut Self, Error> {
        for path in super::files(directory, "ui")? {
            let origin = path.display().to_string();
            let elements = xml::elements(&path)?;
            let mut menus: Vec<(usize, Menu)> = Vec::new();
            let mut primary_parents = Vec::new();
            let mut models = Vec::new();
            for element in &elements {
                if element.is("property") {
                    match element.attribute("name") {
                        Some("primary") if true_in_gtk_builder(&element.text) => {
                            primary_parents.extend(element.parent());
                        }
                        Some("menu-model") => {
                            models.push((shown_by(&elements, element), element.text.trim()));
                        }
                        _ => {}
                    }
                }
                match element.attribute("translatable") {
                    None | Some("no") => continue,
                    Some("yes") => {}
                    Some(other) => {
                        return Err(Error::Translatable {
                            path,
                            element: element.name.clone(),
                            value: other.to_owned(),
                        });
                    }
                }
                let mut notes = element.notes.clone();
                if let Some(comments) = element.attribute("comments") {
                    notes.extend(note_lines(comments));
                }
                let context = element.attribute("context").map(str::to_owned);
                let command = crate::label::command(element).is_some();
                let text = whole(&path, element)?;
                self.add(&origin, context.as_deref(), &text, None, notes)?;
                if command {
                    self.command(context.as_deref(), &text);
                }
                if element.is("attribute") && element.attribute("name") == Some("label") {
                    let mut around = element.around(&["menu", "submenu"]);
                    if element.in_parent("submenu") {
                        around.next();
                    }
                    if let Some(place) = around.next() {
                        let at = menus
                            .iter()
                            .position(|(known, _)| *known == place)
                            .unwrap_or_else(|| {
                                let named =
                                    elements.get(place).and_then(|menu| menu.attribute("id"));
                                menus.push((
                                    place,
                                    Menu {
                                        name: format!(
                                            "{origin}: {}",
                                            named.map_or_else(
                                                || format!("the submenu at element {place}"),
                                                |id| format!("the menu {id}")
                                            )
                                        ),
                                        identifier: named.map(str::to_owned),
                                        labels: Vec::new(),
                                        primary: false,
                                        gtk: false,
                                    },
                                ));
                                menus.len() - 1
                            });
                        menus[at].1.labels.push((context, text));
                    }
                }
            }
            for (_, mut menu) in menus {
                menu.primary = menu.identifier.as_deref().is_some_and(|identifier| {
                    models.iter().any(|(objects, model)| {
                        *model == identifier
                            && objects
                                .iter()
                                .any(|object| primary_parents.contains(object))
                    })
                });
                self.menus.push(menu);
            }
        }
        Ok(self)
    }

    /// Adds the messages of the desktop entry, the metainfo and the settings
    /// schema of the app `identifier`, which are `directory/<identifier>`
    /// followed by `.desktop.in`, `.metainfo.xml.in` and `.gschema.xml`, in
    /// that order.
    ///
    /// # Errors
    ///
    /// As [`Template::desktop_entry`], [`Template::metainfo`] and
    /// [`Template::schema`].
    pub fn descriptions(&mut self, directory: &Path, identifier: &str) -> Result<&mut Self, Error> {
        self.desktop_entry(&directory.join(format!("{identifier}.desktop.in")))?
            .metainfo(&directory.join(format!("{identifier}.metainfo.xml.in")))?
            .schema(&directory.join(format!("{identifier}.gschema.xml")))
    }

    /// Adds the messages of the desktop entry `path`, read by the one reader
    /// of desktop entries (`atomos_desktop_entry::entry`, decision 0342):
    /// each key `xgettext` extracts -- `Name`, `GenericName`, `Comment` and
    /// `Keywords`, the keywords as one message, the list whole -- its value
    /// as the message `msgfmt --desktop` looks it up by, the comment lines
    /// just before it its notes.
    ///
    /// # Errors
    ///
    /// When the file cannot be read or is no desktop entry the specification
    /// allows, or a message is refused as [`Template::messages`] refuses one.
    pub fn desktop_entry(&mut self, path: &Path) -> Result<&mut Self, Error> {
        let origin = path.display().to_string();
        let text = std::fs::read_to_string(path).map_err(unreadable(path))?;
        let entry = atomos_desktop_entry::entry::read(&text).map_err(|source| Error::Entry {
            path: path.to_owned(),
            source,
        })?;
        for message in entry.messages() {
            let comments = entry.key_file().comments_above(message.line);
            let notes = comments.into_iter().flat_map(note_lines).collect();
            self.add(&origin, None, &message.text, None, notes)?;
        }
        Ok(self)
    }

    /// Adds the messages of the metainfo `path`, as AppStream's rules for
    /// `xgettext` find them: its name, summary, captions, keywords and
    /// developer's name, and the paragraphs and items of its descriptions,
    /// their whitespace collapsed, what is marked `translate="no"` left
    /// out.
    ///
    /// # Errors
    ///
    /// When the file cannot be read or is no XML, a message holds markup,
    /// or a message is refused as [`Template::messages`] refuses one.
    pub fn metainfo(&mut self, path: &Path) -> Result<&mut Self, Error> {
        let origin = path.display().to_string();
        for element in xml::elements(path)? {
            let taken = METAINFO_ELEMENTS.iter().any(|name| element.is(name))
                || (METAINFO_DESCRIPTION_ELEMENTS
                    .iter()
                    .any(|name| element.is(name))
                    && element.within("description"));
            if !taken || element.untranslatable {
                continue;
            }
            let notes = element.notes.clone();
            let text = collapsed(&whole(path, &element)?);
            self.add(&origin, None, &text, None, notes)?;
        }
        Ok(self)
    }

    /// Adds the messages of the settings schema `path`: each key's summary
    /// and description, with its `context`, whitespace collapsed.
    ///
    /// # Errors
    ///
    /// When the file cannot be read or is no XML, a default is marked
    /// translated (`l10n`), which the template does not take, or a message
    /// is refused as [`Template::messages`] refuses one.
    pub fn schema(&mut self, path: &Path) -> Result<&mut Self, Error> {
        let origin = path.display().to_string();
        for element in xml::elements(path)? {
            if element.attribute("l10n").is_some() {
                return Err(Error::LocalisedDefault {
                    path: path.to_owned(),
                });
            }
            let taken =
                (element.is("summary") || element.is("description")) && element.in_parent("key");
            if !taken {
                continue;
            }
            let context = element.attribute("context").map(str::to_owned);
            let text = collapsed(&element.text);
            self.add(&origin, context.as_deref(), &text, None, element.notes)?;
        }
        Ok(self)
    }

    /// Adds a message where it first occurs; a later occurrence lends it
    /// its notes where it has none.
    fn add(
        &mut self,
        origin: &str,
        context: Option<&str>,
        identifier: &str,
        plural: Option<&str>,
        notes: Vec<String>,
    ) -> Result<(), Error> {
        if identifier.is_empty() {
            return Err(Error::Empty {
                origin: origin.to_owned(),
            });
        }
        let known = self
            .entries
            .iter_mut()
            .find(|entry| entry.context.as_deref() == context && entry.identifier == identifier);
        if let Some(known) = known {
            if known.plural.as_deref() != plural {
                return Err(Error::Plurals {
                    origin: origin.to_owned(),
                    message: named(context, identifier),
                });
            }
            if known.notes.is_empty() {
                known.notes = notes;
            }
            return Ok(());
        }
        let forms = if plural.is_some() { 2 } else { 1 };
        self.entries.push(Entry {
            context: context.map(str::to_owned),
            identifier: identifier.to_owned(),
            plural: plural.map(str::to_owned),
            translations: vec![String::new(); forms],
            fuzzy: false,
            comments: Vec::new(),
            notes,
        });
        Ok(())
    }
}

/// Whether `commands` holds the message of `context` and `identifier`.
pub(crate) fn is_command(
    commands: &[(Option<String>, String)],
    context: Option<&str>,
    identifier: &str,
) -> bool {
    commands
        .iter()
        .any(|(known, name)| known.as_deref() == context && name == identifier)
}

/// The text of an element that is a message, which holds no element.
fn whole(path: &Path, element: &Element) -> Result<String, Error> {
    if element.nested {
        return Err(Error::Nested {
            path: path.to_owned(),
            element: element.name.clone(),
        });
    }
    Ok(element.text.clone())
}

/// The objects that show the menu a `menu-model` property names: the
/// object the property is of, and, where that is a `GtkPopoverMenu` set
/// as an object's `popover`, that object -- a menu button showing its
/// menu through a popover menu of its own, as the kit reads one
/// ([`atomos_desktop_kit::menu`]).
fn shown_by(elements: &[Element], model: &Element) -> Vec<usize> {
    let object = model.parent();
    let held = object
        .and_then(|object| elements.get(object))
        .filter(|popover| popover.attribute("class") == Some("GtkPopoverMenu"))
        .and_then(Element::parent)
        .and_then(|property| elements.get(property))
        .filter(|property| property.is("property") && property.attribute("name") == Some("popover"))
        .and_then(Element::parent);
    object.into_iter().chain(held).collect()
}

/// Whether GtkBuilder reads `text` as a boolean property's true
/// (`gtk_builder_value_from_string`: `true`, `t`, `yes`, `y` or `1`, in
/// any case).
fn true_in_gtk_builder(text: &str) -> bool {
    ["true", "t", "yes", "y", "1"]
        .iter()
        .any(|word| text.trim().eq_ignore_ascii_case(word))
}

/// Text with its runs of XML whitespace collapsed to one space and trimmed,
/// as `xgettext` normalises an ITS rule's text.
fn collapsed(text: &str) -> String {
    text.split([' ', '\t', '\n', '\r'])
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_attribution::{Licence, Origin, Point, Upstream};
    use atomos_desktop_kit::label::Label;
    use atomos_desktop_kit::program::{self, Keyboard, Program};
    use atomos_gettext::{Entry, Message};
    use tempfile::TempDir;

    use super::{Menu, Template};
    use crate::translations::{Error, note_lines};

    /// A directory of the test's own, with `files` written in it.
    fn directory(files: &[(&str, &str)]) -> TempDir {
        let directory =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for (name, text) in files {
            let path = directory.path().join(name);
            std::fs::write(&path, text).unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            });
        }
        directory
    }

    /// The template's messages, each as its context, identifier and notes.
    fn messages(template: &Template) -> Vec<(Option<String>, String, Vec<String>)> {
        template
            .catalogue()
            .entries
            .into_iter()
            .skip(1)
            .map(|entry| (entry.context, entry.identifier, entry.notes))
            .collect()
    }

    fn message(
        context: Option<&str>,
        identifier: &str,
        notes: &[&str],
    ) -> (Option<String>, String, Vec<String>) {
        (
            context.map(str::to_owned),
            identifier.to_owned(),
            notes.iter().map(|note| (*note).to_owned()).collect(),
        )
    }

    fn failed<T: std::fmt::Debug>(result: Result<T, Error>) -> Error {
        match result {
            Ok(made) => panic!("made {made:?}"),
            Err(error) => error,
        }
    }

    #[test]
    fn the_header_is_xgettext_s_without_dates_with_plural_forms_where_a_message_has_a_plural() {
        let mut template = Template::new("atomos-example");
        assert_eq!(template.domain(), "atomos-example");
        let header = |template: &Template| template.catalogue().entries[0].translations.clone();
        assert_eq!(
            header(&template),
            ["Project-Id-Version: atomos-example\nMIME-Version: 1.0\n\
              Content-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 8bit\n"]
        );
        let counted = Message {
            context: None,
            identifier: "%d file",
            plural: Some("%d files"),
        };
        let made = template
            .messages("counted", [counted], |_| None)
            .map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        assert!(
            header(&template)[0].ends_with("Plural-Forms: nplurals=INTEGER; plural=EXPRESSION;\n"),
            "{:?}",
            header(&template)
        );
        let catalogue = template.catalogue();
        assert_eq!(
            catalogue.entries[1],
            Entry {
                identifier: "%d file".to_owned(),
                plural: Some("%d files".to_owned()),
                translations: vec![String::new(), String::new()],
                ..Entry::default()
            }
        );
    }

    #[test]
    fn a_message_keeps_its_first_place_and_the_first_notes_it_is_given_a_line_each() {
        let open = Message::new("Open");
        let save = Message::new("Save");
        let mut template = Template::new("atomos-example");
        let made = template
            .messages("first", [open], |_| None)
            .and_then(|template| {
                template.messages("second", [save, open], |message| {
                    (message == open).then_some("  Opens a file.\n\n  A verb.  ")
                })
            })
            .and_then(|template| template.messages("third", [open], |_| Some("Another note.")))
            .map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        assert_eq!(
            messages(&template),
            [
                message(None, "Open", &["Opens a file.", "A verb."]),
                message(None, "Save", &[]),
            ]
        );
    }

    #[test]
    fn an_empty_message_and_one_said_with_two_plurals_are_refused() {
        let mut template = Template::new("atomos-example");
        let empty = failed(
            template
                .messages("the sources", [Message::new("")], |_| None)
                .map(|_| ()),
        );
        assert_eq!(
            empty.to_string(),
            "the sources: an empty message is the catalogue's header, and gettext gives the header for it"
        );
        let singular = Message::new("%d file");
        let plural = Message {
            plural: Some("%d files"),
            ..singular
        };
        let twice = failed(
            template
                .messages("the sources", [singular, plural], |_| None)
                .map(|_| ()),
        );
        assert_eq!(
            twice.to_string(),
            "the sources: \"%d file\" is said with two plurals"
        );
    }

    /// The test program's command line: the program alone, with `--help`
    /// and `--version`.
    static LINE: atomos_arguments::Program = atomos_arguments::Program {
        root: &ROOT,
        usage: atomos_arguments::USAGE.status,
        exits: &[
            &atomos_arguments::SUCCESS,
            &atomos_arguments::FAILURE,
            &atomos_arguments::USAGE,
        ],
    };

    /// The command line's root: the program.
    static ROOT: atomos_arguments::Command = atomos_arguments::Command {
        exits: &[
            &atomos_arguments::SUCCESS,
            &atomos_arguments::FAILURE,
            &atomos_arguments::USAGE,
        ],
        ..atomos_arguments::Command::named(
            "atomos-template-test",
            "a program of the template's tests",
        )
    };

    /// A program of the tests' own, with Preferences.
    static PROGRAM: Program = Program {
        identifier: atomos_namespace::name!("KitTest", "Template"),
        name: "Template Test",
        summary: "Tests the template",
        about: Label::new("_About Template Test"),
        domain: "atomos-example",
        stylesheet: "",
        licence: Licence::Apache20,
        origin: Origin {
            upstream: Upstream {
                title: "Upstream",
                point: Point::Release("1.0"),
                licence: Licence::Gpl2OrLater,
            },
            copyright: "Copyright The Upstream Authors",
            authors: &["An Author"],
        },
        sources: &[],
        manual: "desktop/template-test",
        preferences: Some(|_| {}),
        close: program::CLOSE_WINDOW,
        keys: &[],
        keyboard: Keyboard::Application,
        command_line: &LINE,
    };

    /// Verifies: R9.4. Technique: partition (a message a list names twice,
    /// with and without its context; the same message in two lists).
    /// Oracle: specification -- a list of messages names each once, and a
    /// message of two sources is one occurrence more, as `xgettext` takes
    /// it.
    #[test]
    fn a_list_that_names_a_message_twice_is_refused_and_two_lists_may_share_one() {
        let open = Message::new("Open");
        let verb = Message {
            context: Some("verb"),
            ..open
        };
        let mut template = Template::new("atomos-example");
        let twice = failed(
            template
                .messages("the model's messages", [open, verb, open], |_| None)
                .map(|_| ()),
        );
        assert_eq!(
            twice.to_string(),
            "the model's messages: \"Open\" is listed twice; list each message once"
        );
        let mut template = Template::new("atomos-example");
        let in_context = failed(
            template
                .messages("the program's messages", [verb, open, verb], |_| None)
                .map(|_| ()),
        );
        assert_eq!(
            in_context.to_string(),
            "the program's messages: \"Open\" (context \"verb\") is listed twice; list each \
             message once"
        );
        let mut template = Template::new("atomos-example");
        let shared = template
            .messages("the model's messages", [open, verb], |_| None)
            .and_then(|template| template.messages("the program's messages", [verb], |_| None))
            .map(|_| ());
        assert!(shared.is_ok(), "{shared:?}");
        assert_eq!(
            messages(&template),
            [
                message(None, "Open", &[]),
                message(Some("verb"), "Open", &[])
            ]
        );
    }

    #[test]
    fn a_program_s_message_that_is_the_kit_s_is_refused_beside_the_kit_s() {
        let written = [
            Message::new("Save"),
            atomos_desktop_kit::translation::NO_RESULTS,
        ];
        let said = "the program's messages: \"No Results Found\" is the kit's message, written again: use atomos_desktop_kit::translation's";
        // The kit's first, then the program's.
        let mut template = Template::new("atomos-example");
        let kits = template.kit_messages().map(|_| ());
        assert!(kits.is_ok(), "{kits:?}");
        let again = failed(
            template
                .messages("the program's messages", written, |_| None)
                .map(|_| ()),
        );
        assert_eq!(again.to_string(), said);
        // The program's first, then the kit's.
        let mut template = Template::new("atomos-example");
        let program = template
            .messages("the program's messages", written, |_| None)
            .map(|_| ());
        assert!(program.is_ok(), "{program:?}");
        let again = failed(template.kit_messages().map(|_| ()));
        assert_eq!(again.to_string(), said);
        // Without the kit's -- a program not on the kit -- the message is
        // the program's own.
        let mut template = Template::new("atomos-example");
        let alone = template
            .messages("the program's messages", written, |_| None)
            .map(|_| ());
        assert!(alone.is_ok(), "{alone:?}");
    }

    #[test]
    fn the_kit_s_messages_come_with_their_notes() {
        let mut template = Template::new("atomos-example");
        let made = template.program(&PROGRAM).map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        let found = messages(&template);
        assert_eq!(found.len(), atomos_desktop_kit::translation::MESSAGES.len());
        for (kit, (context, identifier, notes)) in
            atomos_desktop_kit::translation::MESSAGES.iter().zip(&found)
        {
            assert_eq!(kit.context, context.as_deref());
            assert_eq!(kit.identifier, identifier);
            let note = atomos_desktop_kit::translation::note(kit);
            assert_eq!(*notes, note.map_or_default(note_lines), "{identifier}");
        }
    }

    #[test]
    fn interface_definitions_give_their_translatable_elements_in_the_order_of_their_names() {
        let ui = directory(&[
            (
                "b.ui",
                "<interface><!-- Second file. --><property name=\"label\" translatable=\"yes\" \
                 context=\"menu\" comments=\"A menu item.\">_Quit</property></interface>",
            ),
            (
                "a.ui",
                "<interface><property name=\"title\" translatable=\"yes\">Files &amp; Folders</property>\
                 <property name=\"icon\" translatable=\"no\">x</property><property name=\"id\">y</property>\
                 </interface>",
            ),
            ("notes.txt", "not an interface definition"),
        ]);
        let mut template = Template::new("atomos-example");
        let made = template.interface_definitions(ui.path()).map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        assert_eq!(
            messages(&template),
            [
                message(None, "Files & Folders", &[]),
                message(Some("menu"), "_Quit", &["Second file.", "A menu item."]),
            ]
        );
    }

    /// Verifies: R9.5. Technique: equivalence partitioning -- a primary menu,
    /// its submenu, a menu no primary button names. Oracle: GtkBuilder's menu
    /// model and the kit's standard group (`atomos_desktop_kit::menu::standard`).
    #[test]
    fn a_menu_is_its_items_labels_and_the_primary_one_ends_with_the_standard_group() {
        // Partition: a primary menu (by "primary" in any of GtkBuilder's
        // spellings of true), a submenu inside it, a menu no primary button
        // names, a menu a button names that is not primary, and a label in
        // no menu, which is a message and no menu's item.
        let sources = directory(&[(
            "window.ui",
            "<interface>\
             <menu id=\"primary_menu\"><section>\
             <item><attribute name=\"label\" translatable=\"yes\">_New</attribute></item>\
             <submenu><attribute name=\"label\" translatable=\"yes\">_Sort</attribute>\
             <section><item><attribute name=\"label\" translatable=\"yes\" context=\"sort\">By _Name</attribute></item></section>\
             </submenu></section>\
             <section><item><attribute name=\"label\" translatable=\"yes\">_Open</attribute></item></section></menu>\
             <menu id=\"other\"><section><item><attribute name=\"label\" translatable=\"yes\">_Copy</attribute>\
             <attribute name=\"action\">win.copy</attribute></item></section></menu>\
             <attribute name=\"label\" translatable=\"yes\">Stray</attribute>\
             <object class=\"GtkMenuButton\"><property name=\"menu-model\">primary_menu</property>\
             <property name=\"primary\">Yes</property></object>\
             <object class=\"GtkMenuButton\"><property name=\"menu-model\">other</property>\
             <property name=\"primary\">False</property></object>\
             </interface>",
        )]);
        let mut template = Template::new("atomos-example");
        let read = template
            .interface_definitions(sources.path())
            .and_then(|template| template.program(&PROGRAM))
            .map(|_| ());
        assert!(read.is_ok(), "{read:?}");
        let label = |context: Option<&str>, identifier: &str| {
            (context.map(str::to_owned), identifier.to_owned())
        };
        let origin = sources.path().join("window.ui").display().to_string();
        assert_eq!(
            template.menus(),
            [
                Menu {
                    name: format!("{origin}: the menu primary_menu"),
                    identifier: Some("primary_menu".to_owned()),
                    labels: vec![
                        label(None, "_New"),
                        label(None, "_Sort"),
                        label(None, "_Open"),
                        label(None, "_Preferences"),
                        label(None, "_Keyboard Shortcuts"),
                        label(None, "_Help"),
                        label(None, "_About Template Test"),
                    ],
                    primary: true,
                    gtk: false,
                },
                Menu {
                    name: format!("{origin}: the submenu at element 5"),
                    identifier: None,
                    labels: vec![label(Some("sort"), "By _Name")],
                    primary: false,
                    gtk: false,
                },
                Menu {
                    name: format!("{origin}: the menu other"),
                    identifier: Some("other".to_owned()),
                    labels: vec![label(None, "_Copy")],
                    primary: false,
                    gtk: false,
                },
            ]
        );
    }

    /// Verifies: R9.5. Technique: equivalence partitioning -- a primary
    /// menu button that shows its menu through a popover menu of its own,
    /// and a menu button inside a primary one's popover. Oracle: the kit's
    /// reading of a menu button's menu (`atomos_desktop_kit::menu`).
    #[test]
    fn a_primary_menu_a_popover_menu_shows_ends_with_the_standard_group() {
        let sources = directory(&[(
            "zoomed.ui",
            "<interface><menu id=\"held\"><section>\
             <item><attribute name=\"label\" translatable=\"yes\">_Print</attribute></item>\
             </section></menu>\
             <object class=\"GtkMenuButton\"><property name=\"primary\">1</property>\
             <property name=\"popover\"><object class=\"GtkPopoverMenu\">\
             <property name=\"menu-model\">held</property></object></property></object>\
             <menu id=\"inner\"><section>\
             <item><attribute name=\"label\" translatable=\"yes\">_Help Me</attribute></item>\
             </section></menu>\
             <object class=\"GtkMenuButton\"><property name=\"primary\">1</property>\
             <property name=\"popover\"><object class=\"GtkPopover\"><child>\
             <object class=\"GtkMenuButton\"><property name=\"menu-model\">inner</property>\
             </object></child></object></property></object>\
             </interface>",
        )]);
        let mut template = Template::new("atomos-example");
        let read = template
            .interface_definitions(sources.path())
            .and_then(|template| template.program(&PROGRAM))
            .map(|_| ());
        assert!(read.is_ok(), "{read:?}");
        let label = |context: Option<&str>, identifier: &str| {
            (context.map(str::to_owned), identifier.to_owned())
        };
        assert_eq!(
            template.menus(),
            [
                // A primary menu button that shows its menu through a
                // popover menu of its own.
                Menu {
                    name: format!(
                        "{}: the menu held",
                        sources.path().join("zoomed.ui").display()
                    ),
                    identifier: Some("held".to_owned()),
                    labels: vec![
                        label(None, "_Print"),
                        label(None, "_Preferences"),
                        label(None, "_Keyboard Shortcuts"),
                        label(None, "_Help"),
                        label(None, "_About Template Test"),
                    ],
                    primary: true,
                    gtk: false,
                },
                // A menu button inside a primary one's popover is a menu
                // button of its own, which shows no standard group.
                Menu {
                    name: format!(
                        "{}: the menu inner",
                        sources.path().join("zoomed.ui").display()
                    ),
                    identifier: Some("inner".to_owned()),
                    labels: vec![label(None, "_Help Me")],
                    primary: false,
                    gtk: false,
                },
            ]
        );
    }

    /// Items a program adds in code join the menu of the interface
    /// definitions they name, after its own; a menu GTK builds holds the
    /// program's items alone, marked GTK's; a menu no definition names, and
    /// an item that is no message of the template, are refused.
    /// Verifies: R9.5. Technique: example-based testing, with error
    /// guessing. Oracle: the menus written out by hand, the refusals'
    /// texts.
    #[test]
    fn items_added_in_code_join_their_menu_and_a_menu_gtk_builds_is_marked() {
        let sources = directory(&[(
            "window.ui",
            "<interface><menu id=\"main\"><section>\
             <item><attribute name=\"label\" translatable=\"yes\">_Open</attribute></item>\
             </section></menu>\
             <property name=\"label\" translatable=\"yes\">More _Actions</property>\
             <property name=\"label\" translatable=\"yes\" context=\"lines\">Trim</property>\
             </interface>",
        )]);
        let mut template = Template::new("atomos-example");
        let more = Message::new("More _Actions");
        let trim = Message::in_context("lines", "Trim");
        let read = template
            .interface_definitions(sources.path())
            .and_then(|template| template.items("the program's items", "main", [more]))
            .and_then(|template| template.gtk_menu("GtkTextView's context menu", [trim]))
            .map(|_| ());
        assert!(read.is_ok(), "{read:?}");
        let origin = sources.path().join("window.ui").display().to_string();
        assert_eq!(
            template.menus(),
            [
                Menu {
                    name: format!("{origin}: the menu main"),
                    identifier: Some("main".to_owned()),
                    labels: vec![
                        (None, "_Open".to_owned()),
                        (None, "More _Actions".to_owned())
                    ],
                    primary: false,
                    gtk: false,
                },
                Menu {
                    name: "GtkTextView's context menu".to_owned(),
                    identifier: None,
                    labels: vec![(Some("lines".to_owned()), "Trim".to_owned())],
                    primary: false,
                    gtk: true,
                },
            ]
        );
        let unnamed = failed(
            template
                .items("the program's items", "absent", [more])
                .map(|_| ()),
        );
        assert_eq!(
            unnamed.to_string(),
            "the program's items: no menu of the interface definitions read is named absent"
        );
        let unknown = failed(
            template
                .gtk_menu("GtkTextView's context menu", [Message::new("Trim")])
                .map(|_| ()),
        );
        assert_eq!(
            unknown.to_string(),
            "GtkTextView's context menu: \"Trim\" is no message of the template, whose catalogues translate it"
        );
        let unknown = failed(
            template
                .items("the program's items", "main", [Message::new("_Close")])
                .map(|_| ()),
        );
        assert!(matches!(unknown, Error::Unknown { .. }), "{unknown:?}");
    }

    #[test]
    fn an_interface_definition_s_translatable_markup_and_unknown_values_are_refused() {
        let maybe = directory(&[(
            "a.ui",
            "<interface><property translatable=\"maybe\">x</property></interface>",
        )]);
        let error = failed(
            Template::new("x")
                .interface_definitions(maybe.path())
                .map(|_| ()),
        );
        assert!(
            matches!(&error, Error::Translatable { element, value, .. } if element == "property" && value == "maybe"),
            "{}",
            atomos_error::said(&error)
        );
        let nested = directory(&[(
            "a.ui",
            "<interface><property translatable=\"yes\">x<b/></property></interface>",
        )]);
        let error = failed(
            Template::new("x")
                .interface_definitions(nested.path())
                .map(|_| ()),
        );
        assert!(
            matches!(&error, Error::Nested { element, .. } if element == "property"),
            "{}",
            atomos_error::said(&error)
        );
        let broken = directory(&[("a.ui", "<interface>")]);
        let error = failed(
            Template::new("x")
                .interface_definitions(broken.path())
                .map(|_| ()),
        );
        assert!(
            matches!(&error, Error::Markup { .. }),
            "{}",
            atomos_error::said(&error)
        );
        let absent = failed(
            Template::new("x")
                .interface_definitions(Path::new("/nonexistent/ui"))
                .map(|_| ()),
        );
        assert!(matches!(&absent, Error::Unreadable { .. }), "{absent:?}");
    }

    #[test]
    fn a_desktop_entry_gives_the_keys_xgettext_extracts_with_the_comments_before_them() {
        let data = directory(&[
            ("broken.desktop", "[Desktop Entry]\nnot a key line\n"),
            (
                "entry.desktop",
                "[Desktop Entry]\n# The app's name.\n#   Keep it short.\nName=Files\n\
             Type=Application\n# Not a note of Comment.\nExec=files\nComment= Browse\\sfiles \n\
             Keywords=folder;manager\\;tool;\nIcon=files\nActions=new;\n\n# A window.\n\n\
             [Desktop Action new]\n# Opens one.\nName=New Window\nExec=files --new\n",
            ),
        ]);
        let mut template = Template::new("x");
        let made = template
            .desktop_entry(&data.path().join("entry.desktop"))
            .map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        assert_eq!(
            messages(&template),
            [
                message(None, "Files", &["The app's name.", "Keep it short."]),
                // Blanks before a value are no part of it, after it they
                // are, as msgfmt looks the message up.
                message(None, "Browse files ", &[]),
                message(None, "folder;manager\\;tool;", &[]),
                message(None, "New Window", &["Opens one."]),
            ]
        );
        let refused = failed(
            Template::new("x")
                .desktop_entry(&data.path().join("broken.desktop"))
                .map(|_| ()),
        );
        assert!(matches!(&refused, Error::Entry { .. }), "{refused:?}");
        let absent = failed(
            template
                .desktop_entry(Path::new("/nonexistent.desktop"))
                .map(|_| ()),
        );
        assert!(matches!(&absent, Error::Unreadable { .. }), "{absent:?}");
    }

    #[test]
    fn a_metainfo_gives_its_names_and_descriptions_collapsed_without_what_is_not_translated() {
        let data = directory(&[(
            "app.metainfo.xml",
            "<component><id>x</id><name>Files</name><summary>Browse\n   files</summary>\
             <p>Outside a description.</p><description><!-- A paragraph. --><p>One\tparagraph.</p>\
             <ul><li>An item</li><li translate=\"no\">GNOME</li></ul></description>\
             <keywords translate=\"no\"><keyword>files</keyword></keywords>\
             <screenshots><screenshot><caption>The window</caption></screenshot></screenshots>\
             <developer_name>atomos</developer_name></component>",
        )]);
        let mut template = Template::new("x");
        let made = template
            .metainfo(&data.path().join("app.metainfo.xml"))
            .map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        assert_eq!(
            messages(&template),
            [
                message(None, "Files", &[]),
                message(None, "Browse files", &[]),
                message(None, "One paragraph.", &["A paragraph."]),
                message(None, "An item", &[]),
                message(None, "The window", &[]),
                message(None, "atomos", &[]),
            ]
        );
        let markup = directory(&[("m.xml", "<component><name>A <em>b</em></name></component>")]);
        let error = failed(template.metainfo(&markup.path().join("m.xml")).map(|_| ()));
        assert!(
            matches!(&error, Error::Nested { element, .. } if element == "name"),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_settings_schema_gives_each_key_s_summary_and_description() {
        let data = directory(&[(
            "app.gschema.xml",
            "<schemalist><schema id=\"x\"><summary>Not a key's</summary>\
             <key name=\"a\" type=\"b\"><default>true</default>\
             <!-- The summary. --><summary context=\"setting\">Show\n  hidden</summary>\
             <description>Whether hidden files are shown.</description></key></schema></schemalist>",
        )]);
        let mut template = Template::new("x");
        let made = template
            .schema(&data.path().join("app.gschema.xml"))
            .map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        assert_eq!(
            messages(&template),
            [
                message(Some("setting"), "Show hidden", &["The summary."]),
                message(None, "Whether hidden files are shown.", &[]),
            ]
        );
        let localised = directory(&[(
            "l.xml",
            "<schemalist><schema id=\"x\"><key name=\"a\" type=\"s\"><default l10n=\"messages\">'a'</default></key></schema></schemalist>",
        )]);
        let error = failed(template.schema(&localised.path().join("l.xml")).map(|_| ()));
        assert!(
            matches!(&error, Error::LocalisedDefault { .. }),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn an_app_s_descriptions_are_its_desktop_entry_metainfo_and_schema_in_that_order() {
        let data = directory(&[
            (
                "de.example.App.desktop.in",
                "[Desktop Entry]\nType=Application\nName=Entry\nExec=app\n",
            ),
            (
                "de.example.App.metainfo.xml.in",
                "<component><name>Metainfo</name></component>",
            ),
            (
                "de.example.App.gschema.xml",
                "<schemalist><schema><key><summary>Schema</summary></key></schema></schemalist>",
            ),
        ]);
        let mut template = Template::new("x");
        let made = template
            .descriptions(data.path(), "de.example.App")
            .map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        assert_eq!(
            messages(&template),
            [
                message(None, "Entry", &[]),
                message(None, "Metainfo", &[]),
                message(None, "Schema", &[]),
            ]
        );
    }
}
