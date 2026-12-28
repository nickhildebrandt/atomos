// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `pattern` and its soft masks (`context`,
// `interpret::state`) at upstream commit abc33a272 by Laurenz Stampfl and
// the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md); the cell
// made a list of its own each time the pattern is set, its cells counted
// against a bound, and the soft mask's group made a list of the page's
// space are atomos's own.

//! What the interpreter paints beyond paths, images and glyphs: `sh`,
//! patterns -- tiling (section 8.7.3) and shading (section 8.7.4) -- and
//! soft masks (section 11.6.5.2).

use std::sync::Arc;

use atomos_paint::kurbo::{Affine, Rect, Shape as _};
use atomos_paint::list::colour::Colour;
use atomos_paint::list::paint::{Paint, Pattern};
use atomos_paint::list::{FillRule, Item, Kind, MaskKind, Provenance, SoftMask, Transfer};
use atomos_pdf_syntax::content::Operation;
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::object::{Array, Dictionary, Name, Object, ObjectIdentifier, Stream};

use crate::interpreter::{Colouring, Interpreter};
use crate::provenance::{Source, SourceKind};
use crate::shading::Unusable;
use crate::state::{GraphicsState, Painting};

/// `sh` and `BI`.
pub(crate) fn operate<'a>(
    interpreter: &mut Interpreter<'a>,
    operation: &Operation<'_, '_>,
    resources: &Dictionary<'a>,
    provenance: &Provenance,
) -> Option<()> {
    // `BI`'s one operand is the image the content reader read; `sh`'s a
    // name.
    match operation.last(1)? {
        [Object::Stream(stream)] => {
            crate::image::inline(interpreter, stream, resources, provenance);
        }
        [Object::Name(name)] => shading(interpreter, name.as_ref(), resources, provenance),
        _ => return None,
    }
    Some(())
}

/// `sh`: the shading the resources' `/Shading` names, painted over the
/// clip -- the page's box within it -- at the fill's opacity (section
/// 8.7.4.2).
fn shading<'a>(
    interpreter: &mut Interpreter<'a>,
    name: &[u8],
    resources: &Dictionary<'a>,
    provenance: &Provenance,
) {
    let Some(object) = resources
        .get::<Dictionary<'a>>(b"Shading")
        .and_then(|shadings| shadings.get::<Object<'a>>(name))
    else {
        interpreter.finding(Code::ResourceMissing, provenance, None);
        return;
    };
    let transform = interpreter.state().ctm;
    let Some(paint) = shading_paint(interpreter, &object, transform, resources, provenance) else {
        return;
    };
    let item = Item {
        kind: Kind::Fill {
            path: interpreter.page_box.to_path(0.1),
            rule: FillRule::NonZero,
            paint,
            transform: Affine::IDENTITY,
        },
        provenance: provenance.clone(),
    };
    interpreter.paint_image(item, provenance);
}

/// The paint of the shading `object`, its shading space taken into the
/// list's by `transform`; none, said, where it cannot be read.
fn shading_paint<'a>(
    interpreter: &mut Interpreter<'a>,
    object: &Object<'a>,
    transform: Affine,
    resources: &Dictionary<'a>,
    provenance: &Provenance,
) -> Option<Paint> {
    let dictionary = match object {
        Object::Dictionary(dictionary) => dictionary.clone(),
        Object::Stream(stream) => stream.dictionary().clone(),
        _ => {
            interpreter.finding(Code::ShadingUnreadable, provenance, None);
            return None;
        }
    };
    let space = dictionary
        .get::<Object<'a>>(b"ColorSpace")
        .and_then(|space| interpreter.spaces().object(&space, resources).ok())
        .filter(|space| !space.is_pattern());
    let Some(space) = space else {
        interpreter.finding(Code::ColourSpaceUnreadable, provenance, None);
        return None;
    };
    match crate::shading::paint(object, &space, transform, interpreter.context()) {
        Ok(paint) => Some(paint),
        Err(Unusable::Exhausted) => {
            interpreter.exhausted(provenance);
            None
        }
        Err(Unusable::Unreadable) => {
            interpreter.finding(Code::ShadingUnreadable, provenance, None);
            None
        }
    }
}

/// The most cells a tiling pattern repeats over the page's box: one of
/// steps so small that more would fall on the page is not drawn, said. A
/// cell is drawn once and repeated, so the bound is what the repetition
/// may cost, not the cell's content: 2^22 cells is a step of a third of
/// a point over an A3 page.
pub(crate) const MOST_CELLS: f64 = 4_194_304.0;

/// The entries a soft mask's transfer function is sampled at.
const TRANSFER_ENTRIES: usize = 256;

/// A graphics state's `/SMask` (section 11.6.5.2, Table 144): `/None`, or
/// a mask dictionary whose group is made a list in the space the CTM
/// gives now.
pub(crate) fn soft_mask<'a>(
    interpreter: &mut Interpreter<'a>,
    parameters: &Dictionary<'a>,
    resources: &Dictionary<'a>,
    provenance: &Provenance,
) {
    let mask = match parameters.get::<Object<'a>>(b"SMask") {
        Some(Object::Dictionary(mask)) => mask,
        Some(Object::Name(name)) if name.as_ref() == b"None" => {
            interpreter.state().mask = None;
            return;
        }
        _ => {
            interpreter.finding(Code::OperandsUnreadable, provenance, None);
            return;
        }
    };
    let kind = match mask.get::<Name<'_>>(b"S").as_ref().map(AsRef::as_ref) {
        Some(b"Alpha") => MaskKind::Alpha,
        Some(b"Luminosity") => MaskKind::Luminosity,
        _ => {
            interpreter.finding(Code::OperandsUnreadable, provenance, None);
            return;
        }
    };
    let identifier = mask.reference(b"G");
    let Some(group) = mask.get::<Stream<'a>>(b"G") else {
        interpreter.finding(Code::ResourceMissing, provenance, None);
        return;
    };
    let ctm = interpreter.state().ctm;
    let page_box = interpreter.page_box;
    let Some(list) = interpreter.sublist(
        GraphicsState::new(ctm),
        Colouring::Coloured,
        page_box,
        provenance,
        |inner| inner.form(&group, identifier, resources, provenance),
    ) else {
        return;
    };
    // The backdrop is a colour of the group's space (`/BC`); black, the
    // default, where none is given.
    let backdrop = mask.get::<Array<'_>>(b"BC").and_then(|values| {
        let space = group
            .dictionary()
            .get::<Dictionary<'_>>(b"Group")
            .and_then(|group| group.get::<Object<'_>>(b"CS"))
            .and_then(|space| interpreter.spaces().object(&space, resources).ok())?;
        let values: Vec<f32> = values.iter::<f32>().collect();
        Some(Colour {
            space: space.paint()?.clone(),
            components: space.normalise(&values),
            alpha: 1.0,
        })
    });
    let transfer = match mask.get::<Object<'_>>(b"TR") {
        Some(Object::Name(name)) if name.as_ref() == b"Identity" => Transfer::Identity,
        Some(object) => transfer(interpreter, &object, provenance),
        None => Transfer::Identity,
    };
    interpreter.state().mask = Some(SoftMask {
        kind,
        group: Arc::new(list),
        backdrop,
        transfer,
    });
}

/// A soft mask's transfer function, a function of one input and one
/// output, sampled; the identity, said, where it is none.
fn transfer(
    interpreter: &mut Interpreter<'_>,
    object: &Object<'_>,
    provenance: &Provenance,
) -> Transfer {
    let context = interpreter.context();
    let Ok(function) = crate::function::read(object, context) else {
        interpreter.finding(Code::OperandsUnreadable, provenance, None);
        return Transfer::Identity;
    };
    if function.inputs() != 1 || function.outputs() != 1 {
        interpreter.finding(Code::OperandsUnreadable, provenance, None);
        return Transfer::Identity;
    }
    let mut table = Vec::with_capacity(TRANSFER_ENTRIES);
    let mut output = [0.0_f32];
    for entry in 0..=u8::MAX {
        let input = f32::from(entry) / f32::from(u8::MAX);
        if function
            .evaluate(&[input], &mut output, context.budget())
            .is_err()
        {
            output[0] = input;
        }
        table.push(output[0]);
    }
    Transfer::Table(Arc::from(table))
}

/// The paint of the pattern `name` of `resources`, as `scn` sets it with
/// `painting` (an uncoloured pattern's colour in its underlying space);
/// none, said, where it cannot be made.
pub(crate) fn pattern<'a>(
    interpreter: &mut Interpreter<'a>,
    name: &[u8],
    painting: &Painting,
    resources: &Dictionary<'a>,
    provenance: &Provenance,
) -> Option<Paint> {
    let patterns = resources.get::<Dictionary<'a>>(b"Pattern");
    let identifier = patterns
        .as_ref()
        .and_then(|patterns| patterns.reference(name));
    let Some(object) = patterns.and_then(|patterns| patterns.get::<Object<'a>>(name)) else {
        interpreter.finding(Code::ResourceMissing, provenance, None);
        return None;
    };
    let dictionary = match &object {
        Object::Stream(stream) => stream.dictionary().clone(),
        Object::Dictionary(dictionary) => dictionary.clone(),
        _ => {
            interpreter.finding(Code::PatternUnreadable, provenance, identifier);
            return None;
        }
    };
    let matrix = dictionary
        .get::<[f64; 6]>(b"Matrix")
        .filter(|matrix| matrix.iter().all(|value| value.is_finite()))
        .map_or(Affine::IDENTITY, Affine::new);
    let transform = interpreter.base * matrix;
    match (dictionary.get::<u8>(b"PatternType"), object) {
        (Some(1), Object::Stream(stream)) => tiling(
            interpreter,
            &stream,
            identifier,
            painting,
            transform,
            provenance,
        ),
        (Some(2), _) => {
            let Some(shading) = dictionary.get::<Object<'a>>(b"Shading") else {
                interpreter.finding(Code::PatternUnreadable, provenance, identifier);
                return None;
            };
            shading_paint(interpreter, &shading, transform, resources, provenance)
        }
        _ => {
            interpreter.finding(Code::PatternUnreadable, provenance, identifier);
            None
        }
    }
}

/// A tiling pattern (section 8.7.3): its cell interpreted into a list of
/// its own in the pattern space, `transform` taking that into the list's;
/// an uncoloured one's cell drawn with `painting`'s colour, its own
/// colour operators ignored.
fn tiling<'a>(
    interpreter: &mut Interpreter<'a>,
    stream: &Stream<'a>,
    identifier: Option<ObjectIdentifier>,
    painting: &Painting,
    transform: Affine,
    provenance: &Provenance,
) -> Option<Paint> {
    if let Some(identifier) = identifier
        && interpreter.active().contains(&identifier)
    {
        interpreter.finding(Code::ContentSelfInvoking, provenance, Some(identifier));
        return None;
    }
    let dictionary = stream.dictionary();
    let bounds = dictionary
        .get::<[f64; 4]>(b"BBox")
        .map(|[x0, y0, x1, y1]| Rect::new(x0, y0, x1, y1).abs());
    let step = (
        dictionary.get::<f64>(b"XStep"),
        dictionary.get::<f64>(b"YStep"),
    );
    let (Some(bounds), (Some(across), Some(down))) = (bounds, step) else {
        interpreter.finding(Code::PatternUnreadable, provenance, identifier);
        return None;
    };
    // The cells that fall on the page's box: past the bound, or of a step
    // that is none, the pattern is not drawn.
    let area = transform
        .inverse()
        .transform_rect_bbox(interpreter.page_box);
    let cells = (area.width() / across.abs()).ceil() * (area.height() / down.abs()).ceil();
    if !across.is_finite()
        || !down.is_finite()
        || across == 0.0
        || down == 0.0
        || !cells.is_finite()
        || cells > MOST_CELLS
        || transform.determinant() == 0.0
    {
        interpreter.finding(Code::PatternUnreadable, provenance, identifier);
        return None;
    }
    let bytes = interpreter.content_of(stream, provenance)?;
    let resources = dictionary
        .get::<Dictionary<'a>>(b"Resources")
        .unwrap_or_default();
    let uncoloured = dictionary.get::<u8>(b"PaintType") == Some(2);
    let mut state = GraphicsState::new(Affine::IDENTITY);
    let colouring = if uncoloured {
        let Some(space) = painting.space.underlying().cloned() else {
            interpreter.finding(Code::PatternUnreadable, provenance, identifier);
            return None;
        };
        for target in [&mut state.fill, &mut state.stroke] {
            target.space = space.clone();
            target.colour = Arc::clone(&painting.colour);
        }
        Colouring::Uncoloured
    } else {
        Colouring::Coloured
    };
    let source = interpreter.provenances.source(Source {
        kind: SourceKind::Pattern,
        object: identifier,
    });
    let cell = interpreter.sublist(state, colouring, bounds, provenance, |inner| {
        let active = inner.active().len();
        inner.active().extend(identifier);
        inner.run(&bytes, &resources, source);
        inner.active().truncate(active);
    })?;
    Some(Paint::Pattern(Arc::new(Pattern {
        cell,
        bounds,
        step: (across, down),
        transform,
    })))
}
