// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `context` (its clip and group stacks) at upstream
// commit abc33a272 by Laurenz Stampfl and the hayro authors, under
// Apache-2.0 OR MIT (ATTRIBUTION.md); the tree of `atomos-paint`'s items
// built in place of a device's push and pop calls, the nesting bound and
// the bytes reserved of the budget as the list grows are atomos's own.

//! The display list as the interpreter builds it.
//!
//! A content stream sets a clip that lasts until the graphics state is
//! restored, and a transparency group that lasts until its form ends;
//! `atomos-paint`'s list says both as an item holding the items within.
//! The builder keeps the open ones as a stack of scopes: an item drawn
//! goes into the innermost, and closing a scope makes it an item of the
//! one around it.
//!
//! Scopes nest at most [`NESTING`] deep, `atomos-paint`'s own bound, past
//! which its rasteriser leaves a clip or group out: a scope opened deeper
//! is a scope whose items are left out here already, and the interpreter
//! says so once. The list's bytes are reserved of the document's budget
//! as it grows, each item's by what it holds, so that a page that would
//! build a list larger than the budget stops where it is.

use atomos_budget::{Exhausted, Reservation};
use atomos_paint::kurbo::{Affine, BezPath};
use atomos_paint::list::colour::ColourSpace;
use atomos_paint::list::{
    Blend, DisplayList, FillRule, Group, Item, Kind, NESTING, Provenance, SoftMask,
};

/// The bytes an item is reserved as beyond what its paths hold: its
/// record, its paint and its provenance.
pub(crate) const ITEM_BYTES: u64 = 256;

/// What opened a scope.
#[derive(Debug)]
enum Opening {
    /// A clip: its path, the rule of its inside, its space and the
    /// operation that set it.
    Clip {
        path: BezPath,
        rule: FillRule,
        transform: Affine,
        provenance: Provenance,
    },
    /// A transparency group.
    Group {
        header: GroupHeader,
        provenance: Provenance,
    },
    /// A clip or group past [`NESTING`]: its items are left out.
    TooDeep,
}

/// What a transparency group is, its items apart. A record.
#[derive(Debug, Clone)]
pub(crate) struct GroupHeader {
    pub(crate) blend: Blend,
    pub(crate) opacity: f32,
    pub(crate) mask: Option<SoftMask>,
    pub(crate) isolated: bool,
    pub(crate) knockout: bool,
    pub(crate) space: Option<ColourSpace>,
}

impl GroupHeader {
    /// A group that composites its items as one with `blend`, `opacity`
    /// and `mask`, neither isolated nor knockout: what a single object's
    /// blend mode or soft mask is in the list's terms.
    pub(crate) fn object(blend: Blend, opacity: f32, mask: Option<SoftMask>) -> Self {
        Self {
            blend,
            opacity,
            mask,
            isolated: false,
            knockout: false,
            space: None,
        }
    }
}

/// An open scope and the items drawn into it so far.
#[derive(Debug)]
struct Scope {
    opening: Opening,
    items: Vec<Item>,
}

/// The display list being built.
#[derive(Debug)]
pub(crate) struct Builder {
    /// The list's own items.
    root: Vec<Item>,
    /// The scopes open within it, innermost last.
    scopes: Vec<Scope>,
    reservation: Reservation,
}

impl Builder {
    /// An empty list, its bytes held by `reservation` as it grows.
    pub(crate) fn new(reservation: Reservation) -> Self {
        Self {
            root: Vec::new(),
            scopes: Vec::new(),
            reservation,
        }
    }

    /// How many scopes are open within the list.
    pub(crate) fn depth(&self) -> usize {
        self.scopes.len()
    }

    /// Whether what is drawn now is left out, inside a scope past
    /// [`NESTING`].
    pub(crate) fn too_deep(&self) -> bool {
        self.scopes
            .last()
            .is_some_and(|scope| matches!(scope.opening, Opening::TooDeep))
    }

    /// The items of the innermost open scope, or the list's own.
    fn innermost(&mut self) -> &mut Vec<Item> {
        match self.scopes.last_mut() {
            Some(scope) => &mut scope.items,
            None => &mut self.root,
        }
    }

    /// Draws `item` into the innermost scope, its bytes reserved first.
    /// The caller leaves out what is drawn inside a scope past [`NESTING`]
    /// ([`Builder::too_deep`]), and says so.
    ///
    /// # Errors
    ///
    /// The budget's refusal of its bytes; nothing is drawn then.
    pub(crate) fn push(&mut self, item: Item) -> Result<(), Exhausted> {
        self.reservation.grow(bytes(&item))?;
        self.innermost().push(item);
        Ok(())
    }

    /// Opens a clip to `path` by `rule` in the space `transform` takes to
    /// the list's; `false` where it is past [`NESTING`] and what it holds
    /// is left out.
    ///
    /// # Errors
    ///
    /// The budget's refusal of the clip's bytes.
    pub(crate) fn open_clip(
        &mut self,
        path: BezPath,
        rule: FillRule,
        transform: Affine,
        provenance: Provenance,
    ) -> Result<bool, Exhausted> {
        if self.depth() >= NESTING || self.too_deep() {
            self.scopes.push(Scope {
                opening: Opening::TooDeep,
                items: Vec::new(),
            });
            return Ok(false);
        }
        self.reservation
            .grow(ITEM_BYTES.saturating_add(path_bytes(&path)))?;
        self.scopes.push(Scope {
            opening: Opening::Clip {
                path,
                rule,
                transform,
                provenance,
            },
            items: Vec::new(),
        });
        Ok(true)
    }

    /// Opens a transparency group; `false` where it is past [`NESTING`]
    /// and what it holds is left out.
    ///
    /// # Errors
    ///
    /// The budget's refusal of the group's bytes.
    pub(crate) fn open_group(
        &mut self,
        header: GroupHeader,
        provenance: Provenance,
    ) -> Result<bool, Exhausted> {
        if self.depth() >= NESTING || self.too_deep() {
            self.scopes.push(Scope {
                opening: Opening::TooDeep,
                items: Vec::new(),
            });
            return Ok(false);
        }
        self.reservation.grow(ITEM_BYTES)?;
        self.scopes.push(Scope {
            opening: Opening::Group { header, provenance },
            items: Vec::new(),
        });
        Ok(true)
    }

    /// Closes the scopes opened past `depth`, innermost first, each made
    /// an item of the scope around it; a clip or group that holds nothing
    /// is no item.
    pub(crate) fn close_to(&mut self, depth: usize) {
        let mut closing = self.scopes.split_off(depth.min(self.scopes.len()));
        while let Some(scope) = closing.pop() {
            let item = match scope.opening {
                Opening::TooDeep => None,
                _ if scope.items.is_empty() => None,
                Opening::Clip {
                    path,
                    rule,
                    transform,
                    provenance,
                } => Some(Item {
                    kind: Kind::Clip {
                        path,
                        rule,
                        transform,
                        items: scope.items,
                    },
                    provenance,
                }),
                Opening::Group { header, provenance } => Some(Item {
                    kind: Kind::Group(Group {
                        items: scope.items,
                        blend: header.blend,
                        opacity: header.opacity,
                        mask: header.mask,
                        isolated: header.isolated,
                        knockout: header.knockout,
                        space: header.space,
                    }),
                    provenance,
                }),
            };
            if let Some(item) = item {
                match closing.last_mut() {
                    Some(around) => around.items.push(item),
                    None => self.innermost().push(item),
                }
            }
        }
    }

    /// Holds `bytes` more of the budget for the list: a list of its own
    /// it holds (a pattern's cell, a soft mask's group).
    ///
    /// # Errors
    ///
    /// The budget's refusal.
    pub(crate) fn hold(&mut self, bytes: u64) -> Result<(), Exhausted> {
        self.reservation.grow(bytes)
    }

    /// The list, every scope closed, and the reservation of its bytes.
    pub(crate) fn finish(mut self) -> (DisplayList, Reservation) {
        self.close_to(0);
        (DisplayList { items: self.root }, self.reservation)
    }
}

/// The bytes `item` is reserved as: its record and what its paths hold;
/// a clip's and a group's items are reserved as they are drawn.
pub(crate) fn bytes(item: &Item) -> u64 {
    let paths = match &item.kind {
        Kind::Fill { path, .. } | Kind::Stroke { path, .. } | Kind::Clip { path, .. } => {
            path_bytes(path)
        }
        Kind::Glyphs(run) => (run.glyphs.len() as u64)
            .saturating_mul(core::mem::size_of::<atomos_paint::list::glyph::Glyph>() as u64),
        Kind::Image(_) | Kind::Group(_) => 0,
    };
    ITEM_BYTES.saturating_add(paths)
}

/// The bytes `path`'s elements hold.
pub(crate) fn path_bytes(path: &BezPath) -> u64 {
    core::mem::size_of_val(path.elements()) as u64
}
