// SPDX-License-Identifier: Apache-2.0

//! The renderer's fixed programs, written by hand in GLSL ES 3.00, and the
//! one instance every one of them reads.
//!
//! There is one program per kind of primitive, never one per widget or
//! effect, so that the programs a start links are the same few whatever an
//! application draws (Impeller's lesson; drawing §2.3): on the laptop's
//! iris each program more costs about 5-6 ms of a cold link (uigbmprobe,
//! design §4.1). [`Kind::ALL`] holds four:
//!
//! - [`Kind::Quad`]: a rectangle, a rounded rectangle and a border. A quad
//!   is a plain fill, or an edge band where a distance is computed: a
//!   rounded rectangle's corners and its border's are its bands, and its
//!   interior and straight sides plain fills (drawing §2.4: on llvmpipe a
//!   distance computed over the whole of a card took 10.7 ms of raster a
//!   frame, computed in its bands alone 3.1 ms);
//! - [`Kind::Shadow`]: a box's shadow, blurred by the closed form of a
//!   Gaussian over a rounded box (Evan Wallace's, as GSK's GPU renderer
//!   draws it), outset or inset;
//! - [`Kind::Picture`] and [`Kind::ExternalPicture`]: a texture, of a
//!   `sampler2D` -- pixels uploaded, a group drawn apart -- or of a
//!   `samplerExternalOES`, a client's buffer only the driver can sample (a
//!   camera's, a video's).
//!
//! The mask program of glyphs, symbolic icons and paths from the atlas is
//! uirenderer2's (roadmap M22.475), the fifth.
//!
//! Every distance, place and texture coordinate is `highp`: Mesa's llvmpipe
//! lowers `mediump` to 16-bit floats, where a 12,000-pixel card's distance
//! computed from its centre moved in steps of 4 pixels (uigbmprobe: up to
//! 38 off iris in a channel with `mediump`, 1 with `highp`; design C5).

use atomos_graphics::{Attribute, Component};

/// One of the renderer's programs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Plain fills and edge bands of rectangles, rounded rectangles and
    /// borders.
    Quad,
    /// A box's shadow.
    Shadow,
    /// A texture sampled as `sampler2D`.
    Picture,
    /// A texture sampled as `samplerExternalOES`.
    ExternalPicture,
}

impl Kind {
    /// Every program, in the order of their numbers.
    pub const ALL: [Self; 4] = [
        Self::Quad,
        Self::Shadow,
        Self::Picture,
        Self::ExternalPicture,
    ];

    /// Its number, its place in [`Kind::ALL`].
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Quad => 0,
            Self::Shadow => 1,
            Self::Picture => 2,
            Self::ExternalPicture => 3,
        }
    }

    /// Its fragment shader.
    pub(crate) const fn fragment(self) -> &'static str {
        match self {
            Self::Quad => QUAD,
            Self::Shadow => SHADOW,
            Self::Picture => PICTURE,
            Self::ExternalPicture => EXTERNAL_PICTURE,
        }
    }
}

/// The bytes of one instance: eleven vectors of four floats and two
/// colours of four bytes ([`crate::instance::Instance`]).
pub(crate) const STRIDE: usize = 11 * 16 + 2 * 4;

/// The attributes of an instance, as [`VERTEX`] reads them by location.
pub(crate) const ATTRIBUTES: [Attribute; 13] = [
    vector(0),
    vector(1),
    vector(2),
    vector(3),
    vector(4),
    vector(5),
    vector(6),
    vector(7),
    vector(8),
    vector(9),
    vector(10),
    Attribute {
        location: 11,
        components: 4,
        component: Component::Byte,
        offset: 11 * 16,
    },
    Attribute {
        location: 12,
        components: 4,
        component: Component::Byte,
        offset: 11 * 16 + 4,
    },
];

/// The attribute of four floats at `location`, the `location`-th vector of
/// an instance.
const fn vector(location: u32) -> Attribute {
    Attribute {
        location,
        components: 4,
        component: Component::Float,
        offset: location as usize * 16,
    }
}

/// The vertex shader every program shares. An instance is a quad in its
/// own space (`quad`, left, top, width, height), placed on the target by
/// its affine transform -- `linear`'s columns and `offsets.xy` -- and in the
/// space of the shape that clips it by another (`clip_linear`,
/// `offsets.zw`); a texture's part is `inner`, from its top left to its
/// bottom right.
pub(crate) const VERTEX: &str = "\
#version 300 es
precision highp float;
layout(location = 0) in vec4 quad;
layout(location = 1) in vec4 shape;
layout(location = 2) in vec4 radii;
layout(location = 3) in vec4 inner;
layout(location = 4) in vec4 inner_radii;
layout(location = 5) in vec4 parameters;
layout(location = 6) in vec4 linear;
layout(location = 7) in vec4 offsets;
layout(location = 8) in vec4 clip_shape;
layout(location = 9) in vec4 clip_radii;
layout(location = 10) in vec4 clip_linear;
layout(location = 11) in vec4 colour;
layout(location = 12) in vec4 second_colour;
uniform vec4 target;
out vec2 place;
out vec2 clip_place;
out vec2 sampled;
flat out vec4 v_shape;
flat out vec4 v_radii;
flat out vec4 v_inner;
flat out vec4 v_inner_radii;
flat out vec4 v_parameters;
flat out vec4 v_clip_shape;
flat out vec4 v_clip_radii;
flat out vec4 v_colour;
flat out vec4 v_second_colour;
flat out vec4 v_device;
flat out vec4 v_clip_device;
void main() {
    vec2 corner = vec2(float(gl_VertexID & 1), float(gl_VertexID >> 1));
    place = quad.xy + corner * quad.zw;
    vec2 device = mat2(linear.xy, linear.zw) * place + offsets.xy;
    clip_place = mat2(clip_linear.xy, clip_linear.zw) * place + offsets.zw;
    sampled = mix(inner.xy, inner.zw, corner);
    gl_Position = vec4(
        device.x / target.x * 2.0 - 1.0,
        target.z * (1.0 - device.y / target.y * 2.0),
        0.0,
        1.0
    );
    v_shape = shape;
    v_radii = radii;
    v_inner = inner;
    v_inner_radii = inner_radii;
    v_parameters = parameters;
    v_clip_shape = clip_shape;
    v_clip_radii = clip_radii;
    v_colour = colour;
    v_second_colour = second_colour;
    // How a gradient in the quad's space, or in the clip's, is one on the
    // target: the inverse transpose of the way there.
    mat2 normals = transpose(inverse(mat2(linear.xy, linear.zw)));
    mat2 clip_normals = normals * transpose(mat2(clip_linear.xy, clip_linear.zw));
    v_device = vec4(normals[0], normals[1]);
    v_clip_device = vec4(clip_normals[0], clip_normals[1]);
}
";

/// What every fragment shader shares, after its version line: the signed
/// distance from a point to a rectangle (`rect`: left, top, width, height)
/// whose corners are rounded by `radii` (top left, top right, bottom right,
/// bottom left), each corner its own quarter circle, and the direction it
/// grows in; a pixel's coverage by the side of a distance below nought, the
/// distance measured in device pixels by its gradient carried to the target
/// (`v_device`, or `v_clip_device` in the clip's space), so that an edge is
/// smoothed over one device pixel however a transform turns or stretches
/// it; and the coverage of a pixel by the shape that clips it, where
/// `v_parameters.z` is one.
macro_rules! shared {
    () => {
        "\
precision highp float;
in vec2 place;
in vec2 clip_place;
in vec2 sampled;
flat in vec4 v_shape;
flat in vec4 v_radii;
flat in vec4 v_inner;
flat in vec4 v_inner_radii;
flat in vec4 v_parameters;
flat in vec4 v_clip_shape;
flat in vec4 v_clip_radii;
flat in vec4 v_colour;
flat in vec4 v_second_colour;
flat in vec4 v_device;
flat in vec4 v_clip_device;
out vec4 painted;
vec3 rounded(vec2 point, vec4 rect, vec4 radii) {
    vec2 half_size = rect.zw * 0.5;
    vec2 from_centre = point - (rect.xy + half_size);
    float radius = from_centre.x < 0.0
        ? (from_centre.y < 0.0 ? radii.x : radii.w)
        : (from_centre.y < 0.0 ? radii.y : radii.z);
    vec2 beyond = abs(from_centre) - half_size + radius;
    float distance = length(max(beyond, 0.0)) + min(max(beyond.x, beyond.y), 0.0) - radius;
    vec2 axis = beyond.x > beyond.y ? vec2(1.0, 0.0) : vec2(0.0, 1.0);
    vec2 outward = max(beyond.x, beyond.y) > 0.0 ? normalize(max(beyond, 0.0)) : axis;
    return vec3(distance, outward * (step(0.0, from_centre) * 2.0 - 1.0));
}
float covered(vec3 shape, vec4 device) {
    float pixel = length(mat2(device.xy, device.zw) * shape.yz);
    return clamp(0.5 - shape.x / max(pixel, 0.0001), 0.0, 1.0);
}
float clipped() {
    if (v_parameters.z < 0.5) {
        return 1.0;
    }
    return covered(rounded(clip_place, v_clip_shape, v_clip_radii), v_clip_device);
}
"
    };
}

/// The quad program. `v_parameters`: x is 1 for an edge band, 0 for a
/// plain fill; y is 1 where the band is a border's, whose inner edge is
/// `v_inner` with `v_inner_radii`, painted in the second colour between the
/// edges and the first inside. A fill of a rounded rectangle paints the
/// first colour inside its shape.
const QUAD: &str = concat!(
    "#version 300 es\n",
    shared!(),
    "\
void main() {
    vec4 fill = v_colour;
    if (v_parameters.x > 0.5) {
        float outer = covered(rounded(place, v_shape, v_radii), v_device);
        if (v_parameters.y > 0.5) {
            float inside = covered(rounded(place, v_inner, v_inner_radii), v_device);
            fill = v_second_colour * (outer - inside) + v_colour * inside;
        } else {
            fill = v_colour * outer;
        }
    }
    painted = fill * clipped();
}
"
);

/// The shadow program: the shape a shadow is cast by (`v_shape`, the box
/// moved by its offset and grown by its spread, with its radii) blurred by
/// a Gaussian of standard deviation `v_parameters.x`, laid outside the
/// outline (`v_inner`, `v_inner_radii`) or, where `v_parameters.y` is 1,
/// inside it. The blur is exact across and summed in four steps down over
/// three standard deviations, as Evan Wallace's closed form does; a blur of
/// nought is the shape's own edge.
const SHADOW: &str = concat!(
    "#version 300 es\n",
    shared!(),
    "\
vec2 error_function(vec2 x) {
    vec2 sign_of = sign(x);
    vec2 size = abs(x);
    vec2 t = 1.0 + (0.278393 + (0.230389 + 0.078108 * (size * size)) * size) * size;
    t *= t;
    return sign_of - sign_of / (t * t);
}
float gaussian(float x, float sigma) {
    return exp(-(x * x) / (2.0 * sigma * sigma)) / (2.50662827463 * sigma);
}
float across(float x, float y, float sigma, float corner, vec2 half_size) {
    float below = min(half_size.y - corner - abs(y), 0.0);
    float curved = half_size.x - corner + sqrt(max(0.0, corner * corner - below * below));
    vec2 integral = 0.5 + 0.5 * error_function((x + vec2(-curved, curved)) * (0.70710678118 / sigma));
    return integral.y - integral.x;
}
float blurred(vec2 point, vec4 box, vec4 radii, float sigma) {
    vec2 half_size = box.zw * 0.5;
    vec2 from_centre = point - (box.xy + half_size);
    float corner = from_centre.x < 0.0
        ? (from_centre.y < 0.0 ? radii.x : radii.w)
        : (from_centre.y < 0.0 ? radii.y : radii.z);
    float low = from_centre.y - half_size.y;
    float high = from_centre.y + half_size.y;
    float start = clamp(-3.0 * sigma, low, high);
    float end = clamp(3.0 * sigma, low, high);
    float step = (end - start) / 4.0;
    float y = start + step * 0.5;
    float value = 0.0;
    for (int i = 0; i < 4; i++) {
        value += across(from_centre.x, from_centre.y - y, sigma, corner, half_size)
            * gaussian(y, sigma) * step;
        y += step;
    }
    return value;
}
void main() {
    float sigma = v_parameters.x;
    float thrown = sigma > 0.0
        ? blurred(place, v_shape, v_radii, sigma)
        : covered(rounded(place, v_shape, v_radii), v_device);
    float outline = covered(rounded(place, v_inner, v_inner_radii), v_device);
    float shade = v_parameters.y > 0.5 ? (1.0 - thrown) * outline : thrown * (1.0 - outline);
    painted = v_colour * (shade * clipped());
}
"
);

/// The picture program of a `sampler2D`: red and blue exchanged where its
/// bytes are blue first (`v_parameters.x`), its alpha taken as one where
/// its format has none (`v_parameters.y`), the whole multiplied by the
/// first colour's alpha -- a group's opacity -- since the pixels are
/// premultiplied.
const PICTURE: &str = concat!(
    "#version 300 es\n",
    shared!(),
    "\
uniform sampler2D image;
void main() {
    vec4 texel = texture(image, sampled);
    texel = mix(texel, texel.bgra, v_parameters.x);
    texel.a = mix(texel.a, 1.0, v_parameters.y);
    painted = texel * (v_colour.a * clipped());
}
"
);

/// The picture program of a `samplerExternalOES`: the driver turns the
/// buffer's layout into premultiplied RGBA as it samples it.
const EXTERNAL_PICTURE: &str = concat!(
    "#version 300 es\n#extension GL_OES_EGL_image_external_essl3 : require\n",
    shared!(),
    "\
uniform samplerExternalOES image;
void main() {
    painted = texture(image, sampled) * (v_colour.a * clipped());
}
"
);

#[cfg(test)]
mod tests {
    use super::{ATTRIBUTES, Kind, STRIDE, vector};

    /// Technique: boundary. Oracle: specification.
    #[test]
    fn every_attribute_lies_within_one_instance_in_its_own_place() {
        let mut end = 0;
        for (index, attribute) in ATTRIBUTES.iter().enumerate() {
            assert_eq!(attribute.location as usize, index);
            assert_eq!(
                attribute.offset, end,
                "attribute {index} follows the one before"
            );
            let bytes = match attribute.component {
                atomos_graphics::Component::Float => 4,
                atomos_graphics::Component::Byte => 1,
            };
            end = attribute.offset + attribute.components * bytes;
        }
        assert_eq!(end, STRIDE);
        assert_eq!(vector(10), ATTRIBUTES[10], "the last vector");
    }

    /// Technique: partition. Oracle: specification.
    #[test]
    fn each_program_has_its_number_and_its_own_shader() {
        for (index, kind) in Kind::ALL.into_iter().enumerate() {
            assert_eq!(kind.index(), index);
            assert!(kind.fragment().starts_with("#version 300 es\n"));
            assert!(kind.fragment().contains("precision highp float;"));
        }
    }

    /// Every program, the external picture's among them, compiles and
    /// links on the build machines' llvmpipe, all issued at once.
    /// Technique: partition. Oracle: specification (GLSL ES 3.00).
    #[test]
    fn every_program_links() {
        let display = atomos_graphics::Display::surfaceless().expect("the surfaceless display");
        let mut context = atomos_graphics::Context::new(&display).expect("a context");
        let programs: Vec<_> = Kind::ALL
            .into_iter()
            .map(|kind| {
                context
                    .program(super::VERTEX, kind.fragment())
                    .expect("issued")
            })
            .collect();
        for program in &programs {
            // A failure says the shader's log.
            context.link(program).expect("every program links");
        }
    }
}
