// SPDX-License-Identifier: Apache-2.0

//! The OpenGL ES 3 context the user interface's renderer draws through, on
//! the surfaceless display: its programs linked when a draw needs them, its
//! instance arrays read within their strides, its passes refusing what is
//! not theirs, and what of atomos's floor its display offers.

mod common;

use atomos_graphics::{
    Attribute, Blend, Colour, Component, Context, Display, Draw, Error, Format, GLES_FLOOR, Rect,
    Reset, Size,
};

use common::{pixel, renderer};

/// A context on the surfaceless display.
fn made() -> Context {
    Context::new(&Display::surfaceless().expect("the surfaceless display")).expect("a context")
}

/// A vertex shader that draws each instance as a quad over the rectangle
/// its one attribute names, in the target's pixels from the top left.
const VERTEX: &str = "\
#version 300 es
layout(location = 0) in vec4 quad;
layout(location = 1) in vec4 colour;
uniform vec4 target;
flat out vec4 painted_colour;
void main() {
    vec2 corner = vec2(float(gl_VertexID & 1), float(gl_VertexID >> 1));
    vec2 place = quad.xy + corner * quad.zw;
    gl_Position = vec4(place.x / target.x * 2.0 - 1.0, target.z * (1.0 - place.y / target.y * 2.0), 0.0, 1.0);
    painted_colour = colour;
}
";

/// A fragment shader that paints the instance's colour.
const FILL: &str = "\
#version 300 es
precision highp float;
flat in vec4 painted_colour;
out vec4 painted;
void main() {
    painted = painted_colour;
}
";

/// A fragment shader that paints the texture `image`.
const SAMPLED: &str = "\
#version 300 es
precision highp float;
uniform sampler2D image;
out vec4 painted;
void main() {
    painted = texture(image, vec2(0.5, 0.5));
}
";

/// An instance: four floats of its quad, four bytes of its colour.
const STRIDE: usize = 20;

/// The attributes of an instance of [`STRIDE`] bytes.
const ATTRIBUTES: [Attribute; 2] = [
    Attribute {
        location: 0,
        components: 4,
        component: Component::Float,
        offset: 0,
    },
    Attribute {
        location: 1,
        components: 4,
        component: Component::Byte,
        offset: 16,
    },
];

/// The bytes of an instance over `quad` in `colour`.
fn instance(quad: [f32; 4], colour: [u8; 4]) -> Vec<u8> {
    let mut bytes: Vec<u8> = quad.iter().flat_map(|value| value.to_ne_bytes()).collect();
    bytes.extend_from_slice(&colour);
    bytes
}

/// Verifies: GR-22. Technique: partition. Oracle: specification (`EGL_KHR_create_context`).
#[test]
fn a_context_is_of_opengl_es_3_or_newer_and_says_what_it_is() {
    let mut context = made();
    assert!(context.gles() >= GLES_FLOOR, "{:?}", context.gles());
    assert!(
        context.version().starts_with("OpenGL ES 3."),
        "{}",
        context.version()
    );
    assert!(!context.name().is_empty(), "GL names its renderer");
    // The build machines draw on llvmpipe (design C5).
    assert_eq!(
        context.is_software(),
        context.name().starts_with("llvmpipe")
    );
    assert!(context.maximum_texture() >= 2048);
    // llvmpipe's surfaceless display names no render node, so no buffer of
    // GBM with modifiers: below the floor an application presents on. A
    // display on a GPU's node is judged by its imports.
    if renderer().node().is_err() {
        assert!(!context.floor().modifiers);
        assert!(context.floor().shortfall().is_some());
    }
    // The compositor's renderer asks the same floor of the same display.
    assert_eq!(renderer().floor(), context.floor());
    // Mesa's surfaceless display offers robustness, llvmpipe's included,
    // and its context of 3.2 is asked: no reset happened.
    let reset = context.reset().expect("asked");
    assert_eq!(reset, Reset::None);
    println!(
        "{} {}: floor {:?}, reset {reset:?}, parallel compile {}",
        context.name(),
        context.version(),
        context.floor(),
        context.compiles_in_parallel()
    );
}

/// Verifies: GR-23. Technique: partition. Oracle: specification.
#[test]
fn instances_are_drawn_as_quads_each_under_the_draw_s_scissor_and_blend() {
    let mut context = made();
    let program = context.program(VERTEX, FILL).expect("issued");
    assert!(!program.is_linked(), "not waited for until needed");
    let instances = context.instances(STRIDE, &ATTRIBUTES).expect("an array");
    assert_eq!(instances.stride(), STRIDE);
    let size = Size {
        width: 8,
        height: 4,
    };
    let mut target = context.offscreen(size).expect("a target");
    let mut data = instance([0.0, 0.0, 4.0, 4.0], [255, 0, 0, 255]);
    data.extend(instance([4.0, 0.0, 4.0, 4.0], [0, 0, 128, 128]));
    let mut pass = context.pass(&mut target).expect("a pass");
    assert_eq!(pass.size(), size);
    pass.clear(Colour::opaque([0, 255, 0]), Rect::of(size));
    pass.draw(Draw {
        program: &program,
        instances: &instances,
        data: &data,
        texture: None,
        blend: Blend::Over,
        scissor: Rect {
            x: 0,
            y: 0,
            width: 8,
            height: 2,
        },
    });
    // No instance draws nothing.
    pass.draw(Draw {
        program: &program,
        instances: &instances,
        data: &[],
        texture: None,
        blend: Blend::Replace,
        scissor: Rect::of(size),
    });
    pass.draw(Draw {
        program: &program,
        instances: &instances,
        data: &instance([0.0, 3.0, 8.0, 1.0], [0, 0, 128, 128]),
        texture: None,
        blend: Blend::Replace,
        scissor: Rect::of(size),
    });
    pass.finish().expect("drawn");
    assert!(program.is_linked());
    let pixels = context.read(&target, Rect::of(size)).expect("read");
    assert_eq!(pixel(&pixels, 8, 1, 1), [255, 0, 0, 255]);
    // Blended over green: 128/255 of blue over 127/255 of green.
    assert_eq!(pixel(&pixels, 8, 5, 1), [0, 127, 128, 255]);
    assert_eq!(
        pixel(&pixels, 8, 1, 2),
        [0, 255, 0, 255],
        "outside the scissor"
    );
    // Replacing: what was there is gone.
    assert_eq!(pixel(&pixels, 8, 1, 3), [0, 0, 128, 128]);
}

/// Verifies: GR-23. Technique: partition, boundary. Oracle: specification.
#[test]
fn an_instance_array_is_refused_an_attribute_beyond_its_stride_or_gl_s_reach() {
    let mut context = made();
    for refused in [
        Attribute {
            location: 0,
            components: 4,
            component: Component::Float,
            offset: 8,
        },
        Attribute {
            location: 0,
            components: 0,
            component: Component::Byte,
            offset: 0,
        },
        Attribute {
            location: 0,
            components: 5,
            component: Component::Byte,
            offset: 0,
        },
        Attribute {
            location: 0,
            components: 1,
            component: Component::Byte,
            offset: usize::MAX,
        },
        Attribute {
            location: 4_096,
            components: 1,
            component: Component::Byte,
            offset: 0,
        },
    ] {
        assert!(
            matches!(
                context.instances(STRIDE, &[refused]),
                Err(Error::Attribute { location }) if location == refused.location
            ),
            "{refused:?}"
        );
    }
    // The last byte of a stride is within it.
    context
        .instances(
            STRIDE,
            &[Attribute {
                location: 3,
                components: 1,
                component: Component::Byte,
                offset: STRIDE - 1,
            }],
        )
        .expect("within one stride");
}

/// Verifies: GR-3, GR-23. Technique: decision-table. Oracle: specification.
#[test]
fn a_pass_refuses_what_is_not_its_own_or_not_whole() {
    let mut context = made();
    let mut other = made();
    let program = context.program(VERTEX, FILL).expect("issued");
    let instances = context.instances(STRIDE, &ATTRIBUTES).expect("an array");
    let foreign_program = other.program(VERTEX, FILL).expect("issued");
    let foreign_instances = other.instances(STRIDE, &ATTRIBUTES).expect("an array");
    let pixel_size = Size {
        width: 1,
        height: 1,
    };
    let foreign_texture = other
        .upload(Format::Abgr8888, pixel_size, 4, &[1, 2, 3, 4])
        .expect("uploaded");
    let mut foreign_target = other.offscreen(pixel_size).expect("a target");
    assert!(matches!(
        context.pass(&mut foreign_target),
        Err(Error::Foreign {
            what: "offscreen target"
        })
    ));
    let mut foreign_texture_target = other.texture_target(pixel_size).expect("a target");
    assert!(matches!(
        context.pass_into(&mut foreign_texture_target),
        Err(Error::Foreign {
            what: "texture target"
        })
    ));
    assert!(matches!(
        context.link(&foreign_program),
        Err(Error::Foreign { what: "program" })
    ));
    let mut target = context.offscreen(pixel_size).expect("a target");
    let data = instance([0.0, 0.0, 1.0, 1.0], [9; 4]);
    let whole = Rect::of(pixel_size);
    let draw = Draw {
        program: &program,
        instances: &instances,
        data: &data,
        texture: None,
        blend: Blend::Over,
        scissor: whole,
    };
    let cases = [
        (
            Draw {
                program: &foreign_program,
                ..draw
            },
            "program",
        ),
        (
            Draw {
                instances: &foreign_instances,
                ..draw
            },
            "instance array",
        ),
        (
            Draw {
                texture: Some(&foreign_texture),
                ..draw
            },
            "texture",
        ),
    ];
    for (refused, what) in cases {
        let mut pass = context.pass(&mut target).expect("a pass");
        pass.draw(refused);
        // A pass that failed draws nothing more, and clears nothing.
        pass.draw(draw);
        pass.clear(Colour::BLACK, whole);
        assert!(
            matches!(pass.finish(), Err(Error::Foreign { what: said }) if said == what),
            "{what}"
        );
    }
    let mut pass = context.pass(&mut target).expect("a pass");
    pass.draw(Draw {
        scissor: Rect {
            x: 0,
            y: 0,
            width: 2,
            height: 1,
        },
        ..draw
    });
    assert!(matches!(pass.finish(), Err(Error::Outside { .. })));
    let mut pass = context.pass(&mut target).expect("a pass");
    pass.draw(Draw {
        data: &data[..STRIDE - 1],
        ..draw
    });
    assert!(matches!(
        pass.finish(),
        Err(Error::Instances {
            length: 19,
            stride: STRIDE
        })
    ));
    context.link(&program).expect("linked");
}

/// Verifies: GR-8. Technique: decision-table. Oracle: specification.
#[test]
fn a_program_says_why_it_does_not_link_and_keeps_saying_it() {
    let mut context = made();
    let unparsed = context
        .program(VERTEX, "#version 300 es\nnot a shader")
        .expect("issued");
    assert!(matches!(context.link(&unparsed), Err(Error::Shader { log }) if !log.is_empty()));
    assert!(
        matches!(context.link(&unparsed), Err(Error::Link { .. })),
        "failed once, failed"
    );
    let vertex_unparsed = context
        .program("#version 300 es\nnot a shader", FILL)
        .expect("issued");
    assert!(matches!(
        context.link(&vertex_unparsed),
        Err(Error::Shader { .. })
    ));
    // Each compiles; the fragment shader reads what the vertex shader does
    // not write.
    let unmatched = context
        .program(
            VERTEX,
            "#version 300 es\nprecision highp float;\nflat in vec4 elsewhere;\nout vec4 painted;\nvoid main() { painted = elsewhere; }\n",
        )
        .expect("issued");
    assert!(matches!(context.link(&unmatched), Err(Error::Link { .. })));
    // A program never waited for is deleted with its shaders.
    drop(context.program(VERTEX, FILL).expect("issued"));
}

/// Verifies: GR-24. Technique: partition. Oracle: specification.
#[test]
fn a_texture_target_is_drawn_into_and_then_sampled() {
    let mut context = made();
    assert!(matches!(
        context.texture_target(Size {
            width: 0,
            height: 4
        }),
        Err(Error::Empty { .. })
    ));
    let beyond = context.maximum_texture() + 1;
    assert!(matches!(
        context.texture_target(Size {
            width: beyond,
            height: 1
        }),
        Err(Error::TooLarge { .. })
    ));
    let size = Size {
        width: 2,
        height: 2,
    };
    let mut layer = context.texture_target(size).expect("a texture target");
    let fill = context.program(VERTEX, FILL).expect("issued");
    let sampled = context.program(VERTEX, SAMPLED).expect("issued");
    let instances = context.instances(STRIDE, &ATTRIBUTES).expect("an array");
    let mut pass = context.pass_into(&mut layer).expect("a pass");
    pass.draw(Draw {
        program: &fill,
        instances: &instances,
        data: &instance([0.0, 0.0, 2.0, 2.0], [10, 20, 30, 255]),
        texture: None,
        blend: Blend::Replace,
        scissor: Rect::of(size),
    });
    pass.finish().expect("drawn into the texture");
    let mut target = context.offscreen(size).expect("a target");
    let mut pass = context.pass(&mut target).expect("a pass");
    pass.draw(Draw {
        program: &sampled,
        instances: &instances,
        data: &instance([0.0, 0.0, 2.0, 2.0], [0; 4]),
        texture: Some(layer.texture()),
        blend: Blend::Replace,
        scissor: Rect::of(size),
    });
    pass.finish().expect("sampled");
    let pixels = context.read(&target, Rect::of(size)).expect("read");
    assert_eq!(pixel(&pixels, 2, 1, 1), [10, 20, 30, 255]);
    assert!(!layer.texture().is_external());
    assert!(!layer.texture().is_y_inverted());
    context.finish().expect("finished");
}
