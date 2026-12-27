// SPDX-License-Identifier: Apache-2.0

//! What the scene's tests share: scenes of every kind generated, the
//! drawing strand's list window built as the runtime would build it, and a
//! scene's totals counted again from its fragments alone.

#![allow(
    dead_code,
    reason = "each test target uses its own part of the shared helpers"
)]

use std::collections::BTreeSet;

use atomos_display_scale::Scale;
use atomos_scene::{
    Affine, Area, Border, Clip, ClipShape, Colour, Fragment, Item, Layer, Mask, MaskKind, MaskRun,
    Node, Opacity, Outline, Radii, Rectangle, RoundedRectangle, Scene, Shadow, Texture,
    TextureHandle, TextureKind, Totals, Transform, Widths,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any, prop_oneof};

/// A coordinate: mostly a window's, now and then any.
fn coordinate() -> BoxedStrategy<i32> {
    prop_oneof![4 => -4_000..4_000_i32, 1 => any::<i32>()].boxed()
}

/// A length in sixty-fourths: mostly a window's radius, now and then any.
fn sixty_fourths() -> BoxedStrategy<u32> {
    prop_oneof![4 => 0..2_000_u32, 1 => any::<u32>()].boxed()
}

/// Any area.
pub(crate) fn area() -> BoxedStrategy<Area> {
    (coordinate(), coordinate(), coordinate(), coordinate())
        .prop_map(|(a, b, c, d)| {
            Area::new(a.min(b), c.min(d), a.max(b), c.max(d)).expect("ordered by construction")
        })
        .boxed()
}

/// Any colour.
fn colour() -> BoxedStrategy<Colour> {
    any::<[u8; 4]>()
        .prop_map(|[red, green, blue, alpha]| Colour::straight(red, green, blue, alpha))
        .boxed()
}

/// Any outline, its radii fitted.
fn outline() -> BoxedStrategy<Outline> {
    (
        area(),
        sixty_fourths(),
        sixty_fourths(),
        sixty_fourths(),
        sixty_fourths(),
    )
        .prop_map(|(area, top_left, top_right, bottom_right, bottom_left)| {
            Outline::new(
                area,
                Radii {
                    top_left,
                    top_right,
                    bottom_right,
                    bottom_left,
                },
            )
        })
        .boxed()
}

/// `share` of 510ths of `length`: two shares of one side never exceed it.
fn share(length: u32, share: u8) -> u32 {
    u32::try_from(u64::from(length) * u64::from(share) / 510).expect("below the length")
}

/// Every primitive, never a group or a reference.
fn primitive() -> BoxedStrategy<Item> {
    prop_oneof![
        (area(), colour()).prop_map(|(area, colour)| Item::Rectangle(Rectangle { area, colour })),
        (outline(), colour()).prop_map(|(outline, colour)| Item::RoundedRectangle(
            RoundedRectangle { outline, colour }
        )),
        (outline(), any::<[u8; 4]>(), colour()).prop_map(|(outline, shares, colour)| {
            let area = outline.area();
            let widths = Widths {
                top: share(area.height(), shares[0]),
                right: share(area.width(), shares[1]),
                bottom: share(area.height(), shares[2]),
                left: share(area.width(), shares[3]),
            };
            Item::Border(Border::new(outline, widths, colour).expect("widths that fit"))
        }),
        (
            outline(),
            colour(),
            coordinate(),
            coordinate(),
            coordinate(),
            sixty_fourths(),
            any::<bool>()
        )
            .prop_map(|(outline, colour, x, y, spread, blur, inset)| {
                Item::Shadow(Shadow {
                    outline,
                    colour,
                    x,
                    y,
                    spread,
                    blur,
                    inset,
                })
            }),
        (
            prop_oneof![
                (any::<u32>(), any::<u32>())
                    .prop_map(|(face, size)| MaskKind::Glyph { face, size }),
                any::<u32>().prop_map(|size| MaskKind::Icon { size }),
                Just(MaskKind::Path),
            ],
            colour(),
            collection::vec(
                (any::<u32>(), coordinate(), coordinate()).prop_map(|(key, x, y)| Mask {
                    key,
                    x,
                    y
                }),
                0..6
            )
        )
            .prop_map(|(kind, colour, masks)| Item::Masks(MaskRun {
                kind,
                colour,
                masks
            })),
        (
            prop_oneof![
                Just(TextureKind::Picture),
                Just(TextureKind::DmaBuffer),
                Just(TextureKind::Tile)
            ],
            any::<u32>(),
            area()
        )
            .prop_map(|(kind, number, area)| Item::Texture(Texture {
                handle: TextureHandle { kind, number },
                area,
            })),
    ]
    .boxed()
}

/// Any item but a reference: primitives, and groups of them nested a few
/// deep. Layers' keys are made unique by [`scene`].
fn item() -> BoxedStrategy<Item> {
    primitive()
        .prop_recursive(3, 24, 4, |inner| {
            let items = collection::vec(inner, 0..4);
            prop_oneof![
                (
                    prop_oneof![
                        area().prop_map(ClipShape::Rectangle),
                        outline().prop_map(ClipShape::RoundedRectangle)
                    ],
                    items.clone()
                )
                    .prop_map(|(shape, items)| Item::Clip(Clip { shape, items })),
                (any::<[i32; 6]>(), items.clone()).prop_map(|([xx, yx, xy, yy, x, y], items)| {
                    Item::Transform(Transform {
                        affine: Affine {
                            xx,
                            yx,
                            xy,
                            yy,
                            x,
                            y,
                        },
                        items,
                    })
                }),
                (any::<u8>(), items.clone())
                    .prop_map(|(alpha, items)| Item::Opacity(Opacity { alpha, items })),
                (area(), items).prop_map(|(area, items)| Item::Layer(Layer {
                    key: 0,
                    area,
                    items
                })),
            ]
        })
        .boxed()
}

/// Any scale: mostly a screen's, now and then any from 1 to 4.
fn scale() -> BoxedStrategy<Scale> {
    prop_oneof![
        3 => prop_oneof![Just(120_u32), Just(150), Just(180), Just(240)],
        1 => 120..=480_u32,
    ]
    .prop_map(|value| Scale::from_120ths(value).expect("from 1 to 4"))
    .boxed()
}

/// Gives every layer in `items` a key of its own, counting from `next`.
fn number_layers(items: &mut [Item], next: &mut u32) {
    for item in items {
        match item {
            Item::Layer(layer) => {
                layer.key = *next;
                *next = next.wrapping_add(1);
                number_layers(&mut layer.items, next);
            }
            Item::Clip(Clip { items, .. })
            | Item::Transform(Transform { items, .. })
            | Item::Opacity(Opacity { items, .. }) => number_layers(items, next),
            _ => {}
        }
    }
}

/// Any scene: up to six fragments, each drawing primitives and groups and
/// some of the fragments made before it that none draws yet, at a place
/// of its own; the root the last fragment's node, or a node without one;
/// nodes no fragment draws among them.
pub(crate) fn scene() -> BoxedStrategy<Scene> {
    (
        scale(),
        collection::vec((area(), collection::vec(item(), 0..4)), 0..7),
        collection::btree_set(any::<u32>(), 8),
        collection::vec(any::<u8>(), 8),
        any::<u32>(),
        any::<bool>(),
    )
        .prop_map(|(scale, made, numbers, choices, keys, rootless)| {
            let numbers: Vec<Node> = numbers.into_iter().map(Node).collect();
            let mut next_key = keys;
            let mut undrawn: Vec<Node> = Vec::new();
            let mut fragments = Vec::new();
            for (index, (bounds, mut items)) in made.into_iter().enumerate() {
                number_layers(&mut items, &mut next_key);
                let choice = usize::from(choices[index]);
                let adopted = choice % (undrawn.len() + 1);
                for child in undrawn.drain(..adopted) {
                    let at = choice % (items.len() + 1);
                    match items.get_mut(at) {
                        Some(Item::Clip(Clip { items: inner, .. })) if choice % 2 == 0 => {
                            inner.push(Item::Node(child));
                        }
                        _ => items.insert(at, Item::Node(child)),
                    }
                }
                undrawn.push(numbers[index]);
                fragments.push((numbers[index], bounds, items));
            }
            let root = match fragments.last() {
                Some(&(node, ..)) if !rootless => node,
                _ => numbers[7],
            };
            let mut scene = Scene::new(scale, root);
            for (node, bounds, items) in fragments {
                let fragment = Fragment::new(bounds, items).expect("a fragment within the bounds");
                scene
                    .insert(node, fragment)
                    .expect("children first, each drawn once");
            }
            scene
        })
        .boxed()
}

/// A scene's totals counted again from its fragments alone, as a renderer
/// walks them, never from what the scene keeps.
pub(crate) fn recount(scene: &Scene) -> Totals {
    /// The items, masks and height of `items` at `depth`.
    fn walk(scene: &Scene, items: &[Item], depth: u32, totals: &mut Totals) -> u32 {
        let mut height = 0;
        for item in items {
            totals.items += 1;
            height = height.max(depth);
            let inner = match item {
                Item::Masks(run) => {
                    totals.masks += run.masks.len();
                    continue;
                }
                Item::Node(node) => {
                    let child = scene.fragment(*node).expect("a node drawn has a fragment");
                    let mut ignored = Totals::default();
                    height = height.max(depth + 1 + walk(scene, child.items(), 0, &mut ignored));
                    continue;
                }
                Item::Clip(Clip { items, .. })
                | Item::Transform(Transform { items, .. })
                | Item::Opacity(Opacity { items, .. })
                | Item::Layer(Layer { items, .. }) => items,
                Item::Rectangle(_)
                | Item::RoundedRectangle(_)
                | Item::Border(_)
                | Item::Shadow(_)
                | Item::Texture(_) => continue,
            };
            height = height.max(walk(scene, inner, depth + 1, totals));
        }
        height
    }
    let mut totals = Totals::default();
    for (_, fragment) in scene.fragments() {
        totals.fragments += 1;
        let height = walk(scene, fragment.items(), 0, &mut totals);
        totals.depth = totals.depth.max(height);
    }
    totals
}

/// The drawing strand's list window (the user interface library's study,
/// drawing §1): 800 by 600 at a scale of one, a header bar with its
/// title, an entry with its placeholder and caret, and a scrolled view --
/// a layer of its own -- holding a boxed list of `rows` rows of 60 pixels,
/// each a title and a subtitle, as the prototype that measured GTK drew it.
/// The root is node 0, the list node 1, the rows nodes 2 on. Text is laid
/// out as a stand-in for shaping: each character but a space a glyph, its
/// key in 200 to 326 -- two bytes each, as most of a Latin face's glyphs
/// in Adwaita Sans -- its advance by its class.
pub(crate) fn list_window(rows: u32) -> Scene {
    let scale = Scale::ONE;
    let colour = |hex: u32| {
        let [_, red, green, blue] = hex.to_be_bytes();
        Colour::straight(red, green, blue, 255)
    };
    let area = |left: i32, top: i32, width: u32, height: u32| {
        Area::sized(left, top, width, height).expect("within a coordinate")
    };
    let mut scene = Scene::new(scale, Node(0));
    let mut list = vec![
        Item::RoundedRectangle(RoundedRectangle {
            outline: Outline::new(area(12, 105, 776, rows * 60), Radii::uniform(12 * 64)),
            colour: colour(0x00ff_ffff),
        }),
        Item::Border(
            Border::new(
                Outline::new(area(12, 105, 776, rows * 60), Radii::uniform(12 * 64)),
                Widths::uniform(1),
                colour(0x00d8_d8dc),
            )
            .expect("a border within its card"),
        ),
    ];
    for row in 0..rows {
        let top = 105 + i32::try_from(row).expect("a row's number") * 60;
        let mut items = Vec::new();
        if row > 0 {
            items.push(Item::Rectangle(Rectangle {
                area: area(13, top, 774, 1),
                colour: colour(0x00e8_e8ea),
            }));
        }
        items.push(text(
            &format!("Row {row}: a title of ordinary length"),
            14.67,
            (24.0, top + 26),
            colour(0x001e_1e22),
        ));
        items.push(text(
            &format!("The subtitle of row {row}, which says a little more"),
            13.0,
            (24.0, top + 46),
            colour(0x005e_5e66),
        ));
        let node = Node(row + 2);
        scene
            .insert(
                node,
                Fragment::new(area(12, top, 776, 60), items).expect("a row"),
            )
            .expect("a row's fragment");
        list.push(Item::Node(node));
    }
    scene
        .insert(
            Node(1),
            Fragment::new(area(12, 105, 776, rows * 60), list).expect("the list"),
        )
        .expect("the list's fragment");
    let window = vec![
        Item::Rectangle(Rectangle {
            area: area(0, 0, 800, 47),
            colour: colour(0x00eb_ebed),
        }),
        text("Bench", 14.67, (383.0, 29), colour(0x001e_1e22)),
        Item::Rectangle(Rectangle {
            area: area(0, 47, 800, 46),
            colour: colour(0x00fa_fafb),
        }),
        Item::RoundedRectangle(RoundedRectangle {
            outline: Outline::new(area(12, 53, 776, 34), Radii::uniform(6 * 64)),
            colour: colour(0x00e6_e6e8),
        }),
        text("Search", 14.67, (22.0, 75), colour(0x005e_5e66)),
        Item::Rectangle(Rectangle {
            area: area(21, 61, 1, 18),
            colour: colour(0x001e_1e22),
        }),
        Item::Layer(Layer {
            key: 1,
            area: area(0, 93, 800, 507),
            items: vec![
                Item::Rectangle(Rectangle {
                    area: area(0, 93, 800, 507),
                    colour: colour(0x00fa_fafb),
                }),
                Item::Transform(Transform {
                    affine: Affine::translation(0, 0),
                    items: vec![Item::Node(Node(1))],
                }),
            ],
        }),
    ];
    scene
        .insert(
            Node(0),
            Fragment::new(area(0, 0, 800, 600), window).expect("the window"),
        )
        .expect("the window's fragment");
    scene
}

/// `line` as a run of glyphs of face 0 at `size` pixels, from `x` on the
/// baseline `y`.
fn text(line: &str, size: f32, (x, y): (f32, i32), colour: Colour) -> Item {
    let scale = Scale::ONE;
    let mut pen = x;
    let mut masks = Vec::new();
    for character in line.chars() {
        let advance = match character {
            ' ' | 'i' | 'l' | '.' | ',' | ':' => 0.28,
            'm' | 'w' => 0.82,
            'A'..='Z' => 0.66,
            '0'..='9' => 0.56,
            _ => 0.52,
        };
        if character != ' ' {
            masks.push(Mask {
                key: 200 + u32::from(character),
                x: scale
                    .physical_in_parts(pen, 4)
                    .expect("within a coordinate"),
                y,
            });
        }
        pen += advance * size;
    }
    Item::Masks(MaskRun {
        kind: MaskKind::Glyph {
            face: 0,
            size: scale
                .physical_in_parts(size, 64)
                .and_then(|size| u32::try_from(size).ok())
                .expect("a size"),
        },
        colour,
        masks,
    })
}

/// The nodes of `scene` that have a fragment.
pub(crate) fn nodes(scene: &Scene) -> BTreeSet<Node> {
    scene.fragments().map(|(node, _)| node).collect()
}
