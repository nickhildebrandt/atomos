// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/memmaps.cpp`, `src/openfiles.cpp`, `data/memmaps.ui`,
//! `data/openfiles.ui`; ported to Rust, both windows one dialog, its list read on a worker.
//!
//! A list a process holds, in a dialog: its memory maps (upstream's
//! `src/memmaps.cpp`) or its open files (`src/openfiles.cpp`). Upstream's
//! two windows differ only in their title and columns, so here they are
//! one dialog, told by a [`Listing`] which list it shows.
//!
//! The dialog reads the list on a worker as it opens and again every five
//! seconds while it is open, as upstream's did; the timer stops when it
//! closes. A row is its texts with the number each numeric column sorts
//! by; the columns sort texts in the desktop's one order of names
//! (`atomos_desktop_kit::order::names`, decision 0205), where upstream's
//! collate by the language, and numbers by value (`GtkNumericSorter`), as
//! upstream's do. Once the process has ended, or where its files cannot
//! be read, the banner says so and the last list stays.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::numbers;
use atomos_gettext::Message;
use atomos_system_monitor_model::open_files::OpenFile;
use atomos_system_monitor_model::proc::maps::Map;
use atomos_system_monitor_model::processes::Process as Value;
use atomos_system_monitor_model::reader;
use atomos_system_monitor_model::signal::Target;

use crate::messages;
use crate::process_dialog;
use crate::sampler::Sampler;

/// How often an open dialog reads its list again, in seconds (upstream's
/// `g_timeout_add_seconds (5, ...)`).
pub const INTERVAL: u32 = 5;

glib::wrapper! {
    /// A list a process holds, in a dialog.
    pub struct ProcessListing(ObjectSubclass<imp::ProcessListing>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

/// Which list a [`ProcessListing`] shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Listing {
    /// The process's memory maps.
    #[default]
    MemoryMaps,
    /// The process's open files.
    OpenFiles,
}

/// A column of a listing: its title, whether it is a number, and whether
/// it takes the room left.
#[derive(Debug, Clone, Copy)]
struct Heading {
    /// Its title.
    title: Message,
    /// Whether it is a number: aligned to the end, sorted by value.
    numeric: bool,
    /// Whether it takes the room the others leave.
    expand: bool,
}

/// The memory maps' columns, in upstream's order.
const MAP_HEADINGS: [Heading; 12] = [
    Heading {
        title: messages::FILENAME,
        numeric: false,
        expand: true,
    },
    Heading {
        title: messages::VM_START,
        numeric: true,
        expand: false,
    },
    Heading {
        title: messages::VM_END,
        numeric: true,
        expand: false,
    },
    Heading {
        title: messages::VM_SIZE,
        numeric: true,
        expand: false,
    },
    Heading {
        title: messages::FLAGS,
        numeric: false,
        expand: false,
    },
    Heading {
        title: messages::VM_OFFSET,
        numeric: true,
        expand: false,
    },
    Heading {
        title: messages::PRIVATE_CLEAN,
        numeric: true,
        expand: false,
    },
    Heading {
        title: messages::PRIVATE_DIRTY,
        numeric: true,
        expand: false,
    },
    Heading {
        title: messages::SHARED_CLEAN,
        numeric: true,
        expand: false,
    },
    Heading {
        title: messages::SHARED_DIRTY,
        numeric: true,
        expand: false,
    },
    Heading {
        title: messages::DEVICE,
        numeric: false,
        expand: false,
    },
    Heading {
        title: messages::INODE,
        numeric: true,
        expand: false,
    },
];

/// The open files' columns, in upstream's order.
const FILE_HEADINGS: [Heading; 3] = [
    Heading {
        title: messages::DESCRIPTOR,
        numeric: true,
        expand: false,
    },
    Heading {
        title: messages::KIND,
        numeric: false,
        expand: false,
    },
    Heading {
        title: messages::OBJECT,
        numeric: false,
        expand: true,
    },
];

impl Listing {
    /// The dialog's title.
    const fn title(self) -> Message {
        match self {
            Self::MemoryMaps => messages::MEMORY_MAPS,
            Self::OpenFiles => messages::OPEN_FILES,
        }
    }

    /// The dialog's width, upstream's window's.
    const fn width(self) -> i32 {
        match self {
            Self::MemoryMaps => 620,
            Self::OpenFiles => 575,
        }
    }

    /// Its columns.
    const fn headings(self) -> &'static [Heading] {
        match self {
            Self::MemoryMaps => &MAP_HEADINGS,
            Self::OpenFiles => &FILE_HEADINGS,
        }
    }
}

/// One field of a row: its text, and the number it sorts by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// What the cell shows.
    pub text: String,
    /// What a numeric column sorts by; nought in a column of text.
    pub number: u64,
}

impl Field {
    /// A field of text.
    fn text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            number: 0,
        }
    }

    /// A field of `number`, written as `text`.
    const fn number(text: String, number: u64) -> Self {
        Self { text, number }
    }
}

/// The rows of `maps`, as upstream writes them: addresses and offsets in
/// hexadecimal, eight digits where every map ends below 4 GiB and sixteen
/// otherwise; sizes in binary units by the one writer of memory (§5d rule
/// 54); the device as `major:minor`.
#[must_use]
pub fn mapped(maps: &[Map]) -> Vec<Vec<Field>> {
    let notation = numbers::notation();
    let narrow = maps.iter().all(|map| u32::try_from(map.end).is_ok());
    let address = |value: u64| {
        let text = if narrow {
            format!("{value:08x}")
        } else {
            format!("{value:016x}")
        };
        Field::number(text, value)
    };
    let size = |bytes: u64| Field::number(messages::memory(bytes, &notation), bytes);
    maps.iter()
        .map(|map| {
            vec![
                Field::text(map.path.clone()),
                address(map.start),
                address(map.end),
                size(map.size()),
                Field::text(map.permissions.clone()),
                address(map.offset),
                size(map.private_clean),
                size(map.private_dirty),
                size(map.shared_clean),
                size(map.shared_dirty),
                Field::text(map.device.clone()),
                Field::number(map.inode.to_string(), map.inode),
            ]
        })
        .collect()
}

/// The rows of `files`: the descriptor, what the file is in the person's
/// language, and the file itself.
#[must_use]
pub fn opened(files: &[OpenFile]) -> Vec<Vec<Field>> {
    files
        .iter()
        .map(|file| {
            vec![
                Field::number(file.descriptor.to_string(), file.descriptor.into()),
                Field::text(messages::translated(file.kind.title())),
                Field::text(file.object.clone()),
            ]
        })
        .collect()
}

impl ProcessListing {
    /// `listing` of `value`, read through `sampler` now and every
    /// [`INTERVAL`] seconds while the dialog is open.
    #[must_use]
    pub fn new(sampler: Sampler, value: &Value, listing: Listing) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        imp.listing.set(listing);
        let _ = imp.sampler.set(sampler);
        let _ = imp.target.set(Target::from(value));
        let title = messages::translated(listing.title());
        dialog.set_title(&title);
        dialog.set_content_width(listing.width());
        imp.window_title.set_title(&title);
        imp.window_title
            .set_subtitle(&process_dialog::subtitle(value));
        for heading in listing.headings().iter().enumerate() {
            imp.column_view.append_column(&column(heading));
        }
        imp.timer.replace(Some(glib::timeout_add_seconds_local(
            INTERVAL,
            glib::clone!(
                #[weak(rename_to = dialog)]
                dialog,
                #[upgrade_or]
                glib::ControlFlow::Break,
                move || {
                    dialog.refresh();
                    glib::ControlFlow::Continue
                }
            ),
        )));
        dialog.refresh();
        dialog
    }

    /// Reads the list again on a worker, unless a read runs.
    pub fn refresh(&self) {
        let imp = self.imp();
        let (Some(sampler), Some(target)) = (imp.sampler.get().cloned(), imp.target.get().cloned())
        else {
            return;
        };
        if imp.reading.replace(true) {
            return;
        }
        let listing = imp.listing.get();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = dialog)]
            self,
            async move {
                let read = match listing {
                    Listing::MemoryMaps => sampler
                        .memory_maps(target)
                        .await
                        .map(|maps| maps.map(|maps| mapped(&maps))),
                    Listing::OpenFiles => sampler
                        .open_files(target)
                        .await
                        .map(|files| files.map(|files| opened(&files))),
                };
                dialog.imp().reading.set(false);
                if let Some(read) = read {
                    dialog.shown(read);
                }
            }
        ));
    }

    /// Whether the list is being read: for the tests.
    #[must_use]
    pub fn is_reading(&self) -> bool {
        self.imp().reading.get()
    }

    /// Whether the timer runs: for the tests.
    #[must_use]
    pub fn is_timed(&self) -> bool {
        self.imp().timer.borrow().is_some()
    }

    /// What the banner says, where it shows: for the tests.
    #[must_use]
    pub fn banner(&self) -> Option<String> {
        let banner = &self.imp().banner;
        banner.is_revealed().then(|| banner.title().to_string())
    }

    /// The texts of the rows, in the order shown: for the tests.
    #[must_use]
    pub fn texts(&self) -> Vec<Vec<String>> {
        let shown = &self.imp().shown;
        (0..shown.n_items())
            .filter_map(|position| shown.item(position).and_downcast::<glib::BoxedAnyObject>())
            .map(|row| {
                row.borrow::<Vec<Field>>()
                    .iter()
                    .map(|field| field.text.clone())
                    .collect()
            })
            .collect()
    }

    /// The column view: for the tests, which sort it.
    #[must_use]
    pub fn column_view(&self) -> gtk::ColumnView {
        self.imp().column_view.get()
    }

    /// Shows what a read gave: the rows, or why there are none new.
    fn shown(&self, read: Result<Vec<Vec<Field>>, reader::Error>) {
        let imp = self.imp();
        match read {
            Ok(rows) => {
                let rows: Vec<glib::BoxedAnyObject> =
                    rows.into_iter().map(glib::BoxedAnyObject::new).collect();
                imp.rows.splice(0, imp.rows.n_items(), &rows);
                imp.banner.set_revealed(false);
            }
            Err(error) => {
                process_dialog::say(&imp.banner, &error, &mut atomos_journal::Process);
            }
        }
    }

    /// Stops the timer: the dialog is closed.
    fn stop(&self) {
        if let Some(timer) = self.imp().timer.take() {
            timer.remove();
        }
    }
}

/// The column of `heading`, the `index`th of its listing: a label of the
/// field's text, a number's aligned to the end; sorted by the field's
/// number or by its text in the desktop's one order of names.
fn column((index, heading): (usize, &Heading)) -> gtk::ColumnViewColumn {
    let numeric = heading.numeric;
    // A cell's label is bound to its row's field through a closure, as
    // GTK's own list factories bind theirs: an unbound cell, whose item is
    // none, shows the empty field.
    let scope = gtk::BuilderRustScope::new();
    scope.add_callback("text", move |values| {
        let row = values
            .get(1)
            .and_then(|value| value.get::<Option<glib::Object>>().ok())
            .flatten();
        Some(field(row.as_ref(), index).text.to_value())
    });
    let cell = format!(
        concat!(
            "<interface><template class=\"GtkListItem\"><property name=\"child\">",
            "<object class=\"GtkLabel\"><property name=\"xalign\">{}</property>",
            "<style><class name=\"numeric\"/></style><binding name=\"label\">",
            "<closure type=\"gchararray\" function=\"text\">",
            "<lookup name=\"item\">GtkListItem</lookup></closure></binding></object>",
            "</property></template></interface>"
        ),
        u8::from(numeric)
    );
    let factory =
        gtk::BuilderListItemFactory::from_bytes(Some(&scope), &glib::Bytes::from_owned(cell));
    let shown =
        gtk::ColumnViewColumn::new(Some(&messages::translated(heading.title)), Some(factory));
    shown.set_resizable(true);
    shown.set_expand(heading.expand);
    let sorter: gtk::Sorter = if numeric {
        gtk::NumericSorter::new(Some(gtk::ClosureExpression::with_callback(
            [] as [gtk::Expression; 0],
            move |values: &[glib::Value]| {
                field(
                    values.first().and_then(|value| value.get().ok()).as_ref(),
                    index,
                )
                .number
            },
        )))
        .upcast()
    } else {
        atomos_desktop_kit::order::names(gtk::ClosureExpression::with_callback(
            [] as [gtk::Expression; 0],
            move |values: &[glib::Value]| {
                field(
                    values.first().and_then(|value| value.get().ok()).as_ref(),
                    index,
                )
                .text
            },
        ))
    };
    shown.set_sorter(Some(&sorter));
    shown
}

/// The `index`th field of `row`; an empty one where `row` is none.
fn field(row: Option<&glib::Object>, index: usize) -> Field {
    row.and_then(|row| row.downcast_ref::<glib::BoxedAnyObject>())
        .and_then(|row| row.borrow::<Vec<Field>>().get(index).cloned())
        .unwrap_or_else(|| Field::text(""))
}
