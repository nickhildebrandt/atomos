# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| kurbo | crates.io | 0.13.2 | 0.13.2 | Apache-2.0 OR MIT |

This crate, atomos's one plane geometry (decision 0423 point 5), is adopted
code: **kurbo** 0.13.2 by the Kurbo Authors (repository
<https://github.com/linebender/kurbo>, crates.io's `kurbo-0.13.2.crate`,
SHA-256 `d81955189231c3ba88324091588384f55ff31b2b651958892675a852cc0237ed`),
taken in, trimmed to what atomos calls and held to atomos's rules. The code
is atomos's own from here on, held to atomos's whole standard and compatible
with nothing upstream. Upstream is watched: the CI driver (`cargo xtask
adopted`) fails the `deps` stage where an advisory names the version
followed, and a newer kurbo release that changes a file named below is a
dated work item. The crate's origin is declared in its manifest's
`[package.metadata.atomos.origin]`, the upstream files it follows are hashed
in `ci/adopted/kurbo.sha256`, kurbo's units are listed in
`ci/adopted/kurbo.units`, and stage 1's conformance rule C-ORIGIN-1 holds
them equal.

kurbo's endpoint arcs (`src/svg.rs`) say of themselves that they are
"heavily adapted from" **lyon** (<https://github.com/nical/lyon>, licensed
MIT OR Apache-2.0); the arithmetic of `SvgArc` to `Arc` in `src/arc.rs` is
that adaptation, as kurbo has it, taken under the Apache License, Version
2.0 as kurbo's is.

## Licence

kurbo is licensed "Apache-2.0 OR MIT", at the recipient's option. atomos
takes it under the **Apache License, Version 2.0**, atomos's own licence
(the text is in `LICENSES/Apache-2.0.txt`). The MIT notice travels with the
crate all the same, word for word from `LICENSE-MIT` in that release:

    Copyright (c) 2018 Raph Levien

    Permission is hereby granted, free of charge, to any
    person obtaining a copy of this software and associated
    documentation files (the "Software"), to deal in the
    Software without restriction, including without
    limitation the rights to use, copy, modify, merge,
    publish, distribute, sublicense, and/or sell copies of
    the Software, and to permit persons to whom the Software
    is furnished to do so, subject to the following
    conditions:

    The above copyright notice and this permission notice
    shall be included in all copies or substantial portions
    of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
    ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
    TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
    PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
    SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
    CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
    OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
    IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
    DEALINGS IN THE SOFTWARE.

Every file of `src/` opens its documentation with the files of kurbo it
follows and what atomos changed in them; atomos's changes are licensed
Apache-2.0.

## What atomos changed

atomos took the types the display list, the PDF engine's fonts, the scene
and the SVG reader call, and nothing else: `Point`, `Vec2`, `Rect`,
`RoundedRect`, `Circle`, `Ellipse`, `Arc` and `SvgArc`, `Line`, `QuadBez`,
`CubicBez`, `BezPath` and `PathEl` with the segments of a path, `Affine`,
the `Shape` answers a caller draws by (its path, its area, its bounds), the
parametric curve answers the stroker needs (points, pieces, derivative, arc
length, signed area, extrema), the root solvers and quadrature tables of
`src/common.rs`, the stroker with its joins, caps and miter limit, the dash,
and the offset curves of a cubic the stroker draws its sides with. What it
changed in them:

- **Bounds on everything input reaches.** An arc is cut into at most 1024
  segments, a circle into at most 414, the ITP method takes at most 128
  steps and an arc length subdivides at most 16 deep; a stroke and a dash
  take an output bound (at most 2^22 elements) and the caller's budget, and
  refuse naming the bound (`Refusal`), where kurbo grows without end.
- **No panic on any input.** A path that does not begin with a move, a
  close before any point, a curve of a non-finite point and an endpoint arc
  of no finite centre are each read without a panic; kurbo's `arrayvec`
  lists are bounded lists of the crate's own.
- **The scene's fixed point.** `Affine::from_fixed` and `Affine::to_fixed`,
  the one conversion between the scene's fixed-point transform and this
  geometry (the coordinator's ruling R5).
- **An endpoint arc of no finite centre taken as a line**, as one of a
  radius within 1e-5 of nought already is in kurbo; SVG's appendix F.6.6
  would scale a radius above nought up, and draw an arc of radii past what
  the centre's arithmetic holds -- not yet done (roadmap M22.708).
- **An ellipse's path closed**, as a circle's is; a rounded rectangle of
  one radius for its four corners.
- **A dash array ISO 32000-2 makes none refused**: one of nought sum,
  which kurbo strokes undashed, and one of a negative entry, which kurbo
  takes as nought.
- **British spelling** of the names atomos calls: `centre`, `normalise`,
  `regularise` (`## Names`).

kurbo's tests are inline, a `mod tests` at the end of each file; each file
here ports those of the file it follows that exercise what was kept
(`## Upstream tests`), and adds its own until every line is covered. Of
atomos's own: `tests/geometry.rs` holds an affine's composition and inverse,
a stroked rectangle's outline area and a dash's phase as properties;
`tests/stroke_differential.rs` holds the stroker and the dash to kurbo
0.13.2's own output for 240 cases, frozen as the goldens of
`tests/golden/stroke/` while kurbo was a development dependency, and read
without it since; `tests/stroke_hostile.rs` gives inputs that would grow
without end, each refused within its bound, with the times measured.

## Changes taken

- `kurbo` issue 51 -> `src/arc.rs` -- a pie's endpoint arc drawn as kurbo 0.13.2 draws it; the regression its test ports
- `kurbo` issue 344 -> `src/stroke/offset/mod.rs` -- an older report of a vanishing end derivative giving non-finite points, which kurbo 0.13.2's offset holds finite; the case its test ports
- `kurbo` issue 477 -> `src/quadbez.rs` -- the test for the closed form of a nearly straight segment's length made scale-invariant, as in kurbo 0.13.2; the regression its test ports
- `kurbo` issue 482 -> `tests/stroke.rs` -- a dash across a miter join keeps the join, as in kurbo 0.13.2; the regression its test ports
- `kurbo` issue 519 -> `tests/stroke.rs` -- a vanishing derivative giving a stroke non-finite points, which kurbo 0.13.2 strokes finite; the case its test ports
- `kurbo` issue 602 -> `src/cubicbez.rs`, `src/roots.rs` -- a large curve's tiny epsilon no longer failing the ITP method, as in kurbo 0.13.2; the regressions their tests port
- `kurbo` issue 615 -> `src/cubicbez.rs`, `src/stroke/offset/mod.rs`, `tests/stroke.rs` -- an exact cusp at the midpoint found and regularised, as in kurbo 0.13.2; the case its tests port
- `kurbo` issue 617 -> `src/stroke/offset/mod.rs`, `tests/stroke.rs` -- a vanishing end derivative giving non-finite points, which kurbo 0.13.2 offsets and strokes finite; the case its tests port
- `kurbo` issue 627 -> `src/stroke/offset/mod.rs` -- the design of kurbo 0.13.2's offset curves and its origins, which the file follows

## Upstream tests

- `kurbo:src/affine.rs` `affine_basic` -> `src/affine.rs` `each_transform_moves_a_point_as_it_says`
- `kurbo:src/affine.rs` `affine_mul` -> `src/affine.rs` `a_product_applies_its_right_factor_first`
- `kurbo:src/affine.rs` `affine_inv` -> `src/affine.rs` `the_inverse_undoes_the_transform_both_ways`
- `kurbo:src/affine.rs` `reflection` -- not ported: `Affine::reflect` was not taken
- `kurbo:src/affine.rs` `svd` -> `src/affine.rs` `the_decomposition_ignores_the_translation`
- `kurbo:src/affine.rs` `svd_singular_values` -> `src/affine.rs` `the_singular_values_are_the_scales_of_the_transform`
- `kurbo:src/affine.rs` `rotate_about_composition` -> `src/affine.rs` `a_rotation_about_a_centre_keeps_the_centre_and_composes_in_order`
- `kurbo:src/arc.rs` `reversed_arc` -- not ported: `Arc::reversed` was not taken
- `kurbo:src/arc.rs` `eval_endpoints_and_midpoint` -- not ported: `ParamCurve` of an `Arc` was not taken, an arc being drawn by its cubic segments alone
- `kurbo:src/arc.rs` `eval_rotated_ellipse` -- not ported: `ParamCurve` of an `Arc` was not taken, an arc being drawn by its cubic segments alone
- `kurbo:src/arc.rs` `eval_reversed_arc` -- not ported: `ParamCurve` of an `Arc` was not taken, an arc being drawn by its cubic segments alone
- `kurbo:src/arc.rs` `subsegment_matches_original` -- not ported: `ParamCurve` of an `Arc` was not taken, an arc being drawn by its cubic segments alone
- `kurbo:src/arc.rs` `subsegment_negative_sweep_matches_original` -- not ported: `ParamCurve` of an `Arc` was not taken, an arc being drawn by its cubic segments alone
- `kurbo:src/arc.rs` `subsegment_tiny_sweep_matches_original` -- not ported: `ParamCurve` of an `Arc` was not taken, an arc being drawn by its cubic segments alone
- `kurbo:src/svg.rs` `test_parse_svg` -- not ported: the path data reader is `atomos-svg`'s own
- `kurbo:src/svg.rs` `test_parse_svg2` -- not ported: the path data reader is `atomos-svg`'s own
- `kurbo:src/svg.rs` `test_parse_svg_arc` -> `src/arc.rs` `radii_too_small_to_join_the_ends_are_scaled_up` -- its endpoint arc alone
- `kurbo:src/svg.rs` `test_parse_svg_arc_pie` -> `src/arc.rs` `a_pie_s_area_and_perimeter_are_kurbo_s` -- its endpoint arc alone
- `kurbo:src/svg.rs` `test_parse_svg_uninitialized` -- not ported: the path data reader is `atomos-svg`'s own
- `kurbo:src/svg.rs` `test_parse_scientific_notation` -- not ported: the path data reader is `atomos-svg`'s own
- `kurbo:src/svg.rs` `test_write_svg_single` -- not ported: a path is not written as SVG, nor serialised
- `kurbo:src/svg.rs` `test_write_svg_two_nomove` -- not ported: a path is not written as SVG, nor serialised
- `kurbo:src/svg.rs` `test_write_svg_two_move` -- not ported: a path is not written as SVG, nor serialised
- `kurbo:src/svg.rs` `test_serialize_deserialize` -- not ported: a path is not written as SVG, nor serialised
- `kurbo:src/bezpath.rs` `test_elements_to_segments_starts_on_closepath` -> `src/bezpath.rs` `a_path_not_begun_by_a_move_is_read_without_a_panic` -- held otherwise: kurbo panicked, atomos reads the path
- `kurbo:src/bezpath.rs` `test_elements_to_segments_closepath_refers_to_last_moveto` -> `src/bezpath.rs` `a_close_returns_to_the_last_move`
- `kurbo:src/bezpath.rs` `test_must_not_start_on_quad` -> `src/bezpath.rs` `a_path_not_begun_by_a_move_is_read_without_a_panic` -- held otherwise: kurbo panicked, atomos reads the path
- `kurbo:src/bezpath.rs` `test_intersect_line` -- not ported: the intersection of a segment and a line was not taken
- `kurbo:src/bezpath.rs` `test_intersect_qad` -- not ported: the intersection of a segment and a line was not taken
- `kurbo:src/bezpath.rs` `test_intersect_cubic` -- not ported: the intersection of a segment and a line was not taken
- `kurbo:src/bezpath.rs` `test_contains` -- not ported: `Shape::winding` and `Shape::contains` were not taken
- `kurbo:src/bezpath.rs` `test_get_seg` -- not ported: `BezPath::get_seg` was not taken
- `kurbo:src/bezpath.rs` `test_control_box` -- not ported: `BezPath::control_box` was not taken
- `kurbo:src/bezpath.rs` `test_subpaths` -- not ported: `BezPath::subpaths` was not taken
- `kurbo:src/bezpath.rs` `test_reverse_unclosed` -> `src/bezpath.rs` `subpaths_reverse_as_kurbo_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_closed_triangle` -> `src/bezpath.rs` `subpaths_reverse_as_kurbo_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_closed_shape` -> `src/bezpath.rs` `subpaths_reverse_as_kurbo_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_multiple_subpaths` -> `src/bezpath.rs` `subpaths_reverse_as_kurbo_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_lines` -> `src/bezpath.rs` `subpaths_reverse_as_kurbo_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_multiple_moves` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_closed_last_line_not_on_move` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_closed_last_line_overlaps_move` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_closed_duplicate_line_following_move` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_closed_two_lines` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_closed_last_curve_overlaps_move` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_closed_last_curve_not_on_move` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_closed_line_curve_line` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_closed_last_quad_overlaps_move` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_closed_last_quad_not_on_move` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_closed_line_quad_line` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_empty` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_single_point` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_single_point_closed` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_single_line_open` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_single_curve_open` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_curve_line_open` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_line_curve_open` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_duplicate_point_after_move` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_reverse_duplicate_point_at_end` -> `src/bezpath.rs` `contours_reverse_as_fonttools_s_do`
- `kurbo:src/bezpath.rs` `test_rect_segments` -> `src/rect.rs` `a_rectangle_s_path_runs_clockwise_from_its_first_corner` -- held otherwise: a rectangle has no segments of its own, its path holds them
- `kurbo:src/bezpath.rs` `test_current_position` -- not ported: `BezPath::current_position` was not taken
- `kurbo:src/bezpath.rs` `winding_endpoints` -- not ported: `Shape::winding` was not taken
- `kurbo:src/bezpath.rs` `check_close_subpaths` -- not ported: kurbo's `close_subpaths` was not taken
- `kurbo:src/bezpath.rs` `close_subpaths_does_not_duplicate_existing_closepath` -- not ported: kurbo's `close_subpaths` was not taken
- `kurbo:src/circle.rs` `area_sign` -> `src/circle.rs` `a_circle_s_area_is_its_path_s_whatever_the_radius_sign`
- `kurbo:src/cubicbez.rs` `cubicbez_deriv` -> `src/cubicbez.rs` `the_derivative_is_the_limit_of_the_difference_quotient`
- `kurbo:src/cubicbez.rs` `cubicbez_arclen` -> `src/cubicbez.rs` `the_arc_length_meets_each_accuracy_asked`
- `kurbo:src/cubicbez.rs` `cubicbez_inv_arclen` -> `src/cubicbez.rs` `the_parameter_of_a_length_measures_that_length`
- `kurbo:src/cubicbez.rs` `cubicbez_inv_arclen_accuracy` -> `src/cubicbez.rs` `a_coarser_accuracy_finds_the_parameter_within_it`
- `kurbo:src/cubicbez.rs` `cubicbez_inv_arclen_large_curve` -> `src/cubicbez.rs` `a_large_curve_finds_its_parameters_within_its_relative_accuracy`
- `kurbo:src/cubicbez.rs` `cubicbez_signed_area_linear` -> `src/cubicbez.rs` `the_signed_area_is_that_under_the_curve_and_moves_with_it`
- `kurbo:src/cubicbez.rs` `cubicbez_signed_area` -> `src/cubicbez.rs` `the_signed_area_is_that_under_the_curve_and_moves_with_it`
- `kurbo:src/cubicbez.rs` `cubicbez_nearest` -- not ported: the nearest point of a curve was not taken
- `kurbo:src/cubicbez.rs` `degenerate_to_quads` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/cubicbez.rs` `cubicbez_extrema` -> `src/cubicbez.rs` `the_extrema_are_where_a_coordinate_turns_in_order`
- `kurbo:src/cubicbez.rs` `cubicbez_toquads` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/cubicbez.rs` `cubicbez_approx_spline` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/cubicbez.rs` `cubicbez_cubics_to_quadratic_splines` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/cubicbez.rs` `cubicbez_approx_spline_div_exact` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/cubicbez.rs` `cubicbez_inflections` -- not ported: the inflections of a cubic were not taken
- `kurbo:src/cubicbez.rs` `cubic_to_quadratic_matches_python` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/cubicbez.rs` `cubicbez_approx_spline_computes_n` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/cubicbez.rs` `cubicbez_approx_spline_third_difference_at_the_limit` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/cubicbez.rs` `cubicbez_approx_spline_more_quadratics_fit_too` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/cubicbez.rs` `cubics_to_quadratic_splines_same_number_of_quadratics` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/cubicbez.rs` `cubic_to_quadratic_all_points_equal` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/cubicbez.rs` `cubic_to_quadratic_3_points_equal_single_quad_within_tolerance` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/cubicbez.rs` `slow_points_finds_every_slow_minimum` -> `src/cubicbez.rs` `every_slow_minimum_of_the_speed_is_found`
- `kurbo:src/cubicbez.rs` `regularize_exact_cusp` -> `src/cubicbez.rs` `an_exact_cusp_is_regularised_by_at_most_the_dimension`
- `kurbo:src/cubicbez.rs` `cubic_to_quadratic_3_points_equal_exceeding_tolerance` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/cubicbez.rs` `cubicbez_approx_spline_halves_as_cu2qu` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/cubicbez.rs` `cubicbez_approx_spline_at_the_limit` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/cubicbez.rs` `cubicbez_approx_spline_nan` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/cubicbez.rs` `cubics_to_quadratic_splines_matches_python` -- not ported: the approximation of cubics by quadratics was not taken, with `src/quadspline.rs`
- `kurbo:src/common.rs` `test_solve_cubic` -> `src/roots.rs` `a_cubic_has_its_one_two_or_three_real_roots`
- `kurbo:src/common.rs` `test_solve_quadratic` -> `src/roots.rs` `a_quadratic_has_two_one_or_no_real_roots`
- `kurbo:src/common.rs` `test_solve_quartic` -- not ported: the quartic solver was not taken
- `kurbo:src/common.rs` `test_solve_itp` -> `src/roots.rs` `the_itp_method_finds_the_zero_of_a_monotonic_function`
- `kurbo:src/common.rs` `test_solve_itp_tiny_epsilon` -> `src/roots.rs` `an_epsilon_too_small_zero_negative_or_nan_still_converges`
- `kurbo:src/common.rs` `test_solve_itp_subnormal` -> `src/roots.rs` `the_epsilon_floor_stays_within_what_subnormals_attain`
- `kurbo:src/common.rs` `test_inv_arclen` -> `src/cubicbez.rs` `the_parameter_of_a_length_measures_that_length` -- held otherwise: the inverse arc length by the ITP method is the cubic's
- `kurbo:src/ellipse.rs` `circular_perimeter` -- not ported: an ellipse's perimeter was not taken
- `kurbo:src/ellipse.rs` `compare_perimeter_with_bez` -- not ported: an ellipse's perimeter was not taken
- `kurbo:src/ellipse.rs` `known_perimeter` -- not ported: an ellipse's perimeter was not taken
- `kurbo:src/ellipse.rs` `area_sign` -> `src/ellipse.rs` `an_ellipse_s_area_is_its_path_s_whatever_the_radius_sign`
- `kurbo:src/line.rs` `line_reversed` -- not ported: `Line::reversed` was not taken
- `kurbo:src/line.rs` `line_arclen` -> `src/line.rs` `a_line_s_length_and_the_parameter_of_a_length_are_its_share`
- `kurbo:src/line.rs` `line_midpoint` -- not ported: `Line::midpoint` was not taken
- `kurbo:src/line.rs` `line_is_finite` -- not ported: `Line::is_finite` was not taken
- `kurbo:src/line.rs` `line_nearest` -- not ported: the nearest point of a curve was not taken
- `kurbo:src/point.rs` `point_arithmetic` -> `src/point.rs` `a_point_moves_by_a_vector_and_two_points_differ_by_one`
- `kurbo:src/point.rs` `distance` -> `src/point.rs` `the_distance_of_two_points_is_their_euclidean_one`
- `kurbo:src/point.rs` `display` -- not ported: `Display` of a point was not taken; its `Debug` is held by `a_point_is_written_as_kurbo_wrote_it`
- `kurbo:src/quadbez.rs` `quadbez_deriv` -> `src/quadbez.rs` `the_derivative_is_the_limit_of_the_difference_quotient`
- `kurbo:src/quadbez.rs` `quadbez_arclen` -> `src/quadbez.rs` `the_arc_length_is_the_closed_form_s_within_any_accuracy`
- `kurbo:src/quadbez.rs` `quadbez_arclen_pathological` -> `src/quadbez.rs` `the_arc_length_is_the_closed_form_s_within_any_accuracy`
- `kurbo:src/quadbez.rs` `quadbez_subsegment` -> `src/quadbez.rs` `a_piece_runs_through_the_points_of_its_range`
- `kurbo:src/quadbez.rs` `quadbez_raise` -> `src/quadbez.rs` `the_raised_cubic_is_the_same_curve`
- `kurbo:src/quadbez.rs` `quadbez_signed_area` -> `src/quadbez.rs` `the_signed_area_is_that_under_the_parabola_and_moves_with_it`
- `kurbo:src/quadbez.rs` `quadbez_nearest` -- not ported: the nearest point of a curve was not taken
- `kurbo:src/quadbez.rs` `quadbez_nearest_low_order` -- not ported: the nearest point of a curve was not taken
- `kurbo:src/quadbez.rs` `quadbez_nearest_rounding_panic` -- not ported: the nearest point of a curve was not taken
- `kurbo:src/quadbez.rs` `quadbez_extrema` -> `src/quadbez.rs` `the_extrema_are_where_a_coordinate_turns_in_order`
- `kurbo:src/quadbez.rs` `perimeter_not_nan` -> `src/quadbez.rs` `a_segment_with_its_control_point_on_its_end_has_a_finite_length`
- `kurbo:src/rect.rs` `area_sign` -> `src/rect.rs` `a_rectangle_s_area_and_its_path_s_agree_in_sign`
- `kurbo:src/rect.rs` `display` -- not ported: `Display` of a rectangle was not taken; its `Debug` is held by `a_rectangle_is_written_as_kurbo_wrote_it`
- `kurbo:src/rect.rs` `rect_from_center_size` -- not ported: `Rect::from_center_size` was not taken, with `src/size.rs`
- `kurbo:src/rect.rs` `inscribed_rect_with_aspect_ratio` -- not ported: the aspect ratio of a rectangle was not taken, with `src/size.rs`
- `kurbo:src/rect.rs` `aspect_ratio` -- not ported: the aspect ratio of a rectangle was not taken, with `src/size.rs`
- `kurbo:src/rect.rs` `aspect_ratio_width` -- not ported: the aspect ratio of a rectangle was not taken, with `src/size.rs`
- `kurbo:src/rect.rs` `contained_rect_overlaps` -- not ported: `Rect::overlaps` was not taken
- `kurbo:src/rect.rs` `overlapping_rect_overlaps` -- not ported: `Rect::overlaps` was not taken
- `kurbo:src/rect.rs` `disjoint_rect_overlaps` -- not ported: `Rect::overlaps` was not taken
- `kurbo:src/rect.rs` `sharing_edge_overlaps` -- not ported: `Rect::overlaps` was not taken
- `kurbo:src/rect.rs` `disjoint_rect_overlaps_negative` -- not ported: `Rect::overlaps` was not taken
- `kurbo:src/rect.rs` `contained_rectangle_contains` -- not ported: `Rect::contains_rect` was not taken
- `kurbo:src/rect.rs` `overlapping_rectangle_contains` -- not ported: `Rect::contains_rect` was not taken
- `kurbo:src/rect.rs` `disjoint_rectangle_contains` -- not ported: `Rect::contains_rect` was not taken
- `kurbo:src/rect.rs` `rect_intersect_zero` -> `src/rect.rs` `rectangles_that_do_not_meet_intersect_in_an_empty_one`
- `kurbo:src/rounded_rect.rs` `area` -> `src/rounded_rect.rs` `a_rounded_rect_spans_a_rectangle_to_a_circle`
- `kurbo:src/rounded_rect.rs` `winding` -- not ported: `Shape::winding` was not taken
- `kurbo:src/rounded_rect.rs` `bez_conversion` -> `src/rounded_rect.rs` `a_rounded_rect_s_area_is_its_path_s`
- `kurbo:src/vec2.rs` `display` -- not ported: `Display` of a vector was not taken; its `Debug` is held by `a_vector_is_written_as_kurbo_wrote_it`
- `kurbo:src/vec2.rs` `cross_sign` -> `src/vec2.rs` `the_cross_product_of_x_and_y_is_one`
- `kurbo:src/vec2.rs` `turn_90` -> `src/vec2.rs` `a_quarter_turn_keeps_the_length_and_adds_a_right_angle`
- `kurbo:src/vec2.rs` `rotate_scale` -- not ported: `Vec2::rotate_scale` was not taken
- `kurbo:src/stroke.rs` `pathological_stroke` -> `tests/stroke.rs` `a_cusp_at_the_end_strokes_finite`
- `kurbo:src/stroke.rs` `dash_miter_join` -> `tests/stroke.rs` `a_dash_keeps_its_miter_join`
- `kurbo:src/stroke.rs` `broken_strokes` -> `tests/stroke.rs` `broken_cubics_stroke_finite`
- `kurbo:src/stroke.rs` `zero_length_subpaths` -> `tests/stroke.rs` `subpaths_of_no_length_stroke_their_caps`
- `kurbo:src/stroke.rs` `dashed_zero_length_closed_subpaths` -> `tests/stroke.rs` `a_dashed_closed_subpath_of_no_length_is_one_dot_or_none`
- `kurbo:src/stroke.rs` `zero_length_dashes` -> `tests/stroke.rs` `dashes_of_no_length_are_dots_along_the_path`
- `kurbo:src/stroke.rs` `zero_length_dash_square_caps_follow_path` -> `tests/stroke.rs` `square_caps_of_dots_follow_the_path`
- `kurbo:src/stroke.rs` `zero_length_first_dash_at_closed_seam` -> `tests/stroke.rs` `a_dot_at_the_seam_keeps_its_caps`
- `kurbo:src/stroke.rs` `dash_output` -> `tests/stroke.rs` `the_dash_s_pieces_are_as_specified`
- `kurbo:src/stroke.rs` `dash_keeps_tiny_pieces` -> `tests/stroke.rs` `the_dash_keeps_pieces_below_its_accuracy`
- `kurbo:src/stroke.rs` `degenerate_dash_patterns_are_undashed` -> `tests/stroke.rs` `a_dash_array_of_no_meaning_is_refused` -- held otherwise: a dash array of nought sum is refused, as ISO 32000-2 makes it none
- `kurbo:src/stroke.rs` `negative_dash_lengths_are_zero` -> `tests/stroke.rs` `a_dash_array_of_no_meaning_is_refused` -- held otherwise: a negative entry is refused, as ISO 32000-2 makes it none
- `kurbo:src/stroke.rs` `dash_sequence` -> `tests/stroke.rs` `a_dash_sequence_is_cut_by_hand_s_figures`
- `kurbo:src/stroke.rs` `dash_sequence_closed_path` -> `tests/stroke.rs` `a_closed_path_joins_its_last_dash_to_its_first`
- `kurbo:src/stroke.rs` `dash_sequence_stable_order` -> `tests/stroke.rs` `a_dash_sequence_is_cut_by_hand_s_figures` -- held otherwise: atomos holds the first dash of a closed subpath back for its seam
- `kurbo:src/stroke.rs` `dash_sequence_closed_path_stable_order` -> `tests/stroke.rs` `a_closed_path_joins_its_last_dash_to_its_first` -- held otherwise: atomos holds the first dash of a closed subpath back for its seam
- `kurbo:src/stroke.rs` `dash_sequence_offset` -> `tests/stroke.rs` `a_dash_phase_cuts_into_the_pattern`
- `kurbo:src/stroke.rs` `dash_stable_order_multi_subpath` -> `tests/stroke.rs` `a_closed_path_joins_its_last_dash_to_its_first` -- held otherwise: atomos holds the first dash of a closed subpath back for its seam
- `kurbo:src/stroke.rs` `dash_negative_offset` -> `tests/stroke.rs` `a_negative_phase_is_taken_modulo_the_period`
- `kurbo:src/stroke.rs` `dash_odd_length_matches_doubled` -> `tests/stroke.rs` `an_odd_array_dashes_as_itself_doubled`
- `kurbo:src/stroke.rs` `dash_three_element_matches_doubled` -> `tests/stroke.rs` `an_odd_array_dashes_as_itself_doubled`
- `kurbo:src/stroke.rs` `stroke_is_finite_fields` -> `tests/stroke.rs` `a_pen_of_no_meaning_is_refused` -- held otherwise: a pen not finite is refused
- `kurbo:src/stroke.rs` `stroke_is_nan_fields` -> `tests/stroke.rs` `a_pen_of_no_meaning_is_refused` -- held otherwise: a pen not finite is refused
- `kurbo:src/stroke.rs` `strokes_from_open_issues` -> `tests/stroke.rs` `strokes_from_kurbo_s_open_issues_hold`
- `kurbo:src/offset.rs` `hull_and_hairline_bounds_are_strict` -> `src/stroke/offset/mod.rs` `hull_and_hairline_bounds_are_strict`
- `kurbo:src/offset.rs` `small_piece_bound_is_strict` -> `src/stroke/offset/mod.rs` `small_piece_bound_is_strict`
- `kurbo:src/offset.rs` `near_cusp_depth_survey` -- not ported: a survey kurbo ignores, which prints its measurements and asserts nothing
- `kurbo:src/offset.rs` `draw_arc_matches_offset` -> `src/stroke/offset/mod.rs` `draw_arc_matches_its_trigonometric_form`
- `kurbo:src/offset.rs` `default_result_with_hidden_cusp_pair` -> `src/stroke/offset/mod.rs` `a_hidden_pair_of_cusps_is_within_the_tolerance`
- `kurbo:src/offset.rs` `find_cusp_adversarial` -- not ported: a survey kurbo ignores, which prints its measurements and asserts nothing
- `kurbo:src/offset.rs` `results_near_cusps_of_the_offset` -> `src/stroke/offset/mod.rs` `results_near_cusps_of_the_offset_are_within_the_tolerance`
- `kurbo:src/offset.rs` `vanishing_end_derivative_survey` -- not ported: a survey kurbo ignores, which prints its measurements and asserts nothing
- `kurbo:src/offset.rs` `results_with_tips` -> `src/stroke/offset/mod.rs` `results_with_tips_are_within_the_tolerance`
- `kurbo:src/offset.rs` `sharp_turn_survey` -- not ported: a survey kurbo ignores, which prints its measurements and asserts nothing
- `kurbo:src/offset.rs` `results_with_sharp_turns` -> `src/stroke/offset/mod.rs` `results_with_sharp_turns_are_within_the_tolerance`
- `kurbo:src/offset.rs` `tips_do_not_exhaust_the_depth` -> `src/stroke/offset/mod.rs` `tips_do_not_exhaust_the_depth`
- `kurbo:src/offset.rs` `default_result_with_vanishing_end_derivative` -> `src/stroke/offset/mod.rs` `a_vanishing_end_derivative_is_within_the_tolerance`
- `kurbo:src/offset.rs` `offset_of_a_point_is_asserted` -- not ported: it expects a debug assertion to panic, and the stroker hands the offset no point
- `kurbo:src/offset.rs` `offset_pair_of_a_point_is_asserted` -- not ported: it expects a debug assertion to panic, and the stroker hands the offset no point
- `kurbo:src/offset.rs` `small_curves_are_not_regularized` -> `src/stroke/offset/mod.rs` `small_curves_are_not_regularised`
- `kurbo:src/offset.rs` `offsets_from_open_issues` -> `src/stroke/offset/mod.rs` `offsets_from_kurbo_s_open_issues_are_within_the_tolerance`
- `kurbo:src/offset.rs` `osculating_estimate_at_cusp_ends` -- not ported: a survey kurbo ignores, which prints its measurements and asserts nothing
- `kurbo:src/offset.rs` `pair_matches_one_side_at_a_time` -- not ported: atomos keeps the recursion of both sides at once alone, so there is no one side to match
- `kurbo:src/offset.rs` `osculating_estimate_ratios` -- not ported: a survey kurbo ignores, which prints its measurements and asserts nothing
- `kurbo:src/offset.rs` `rounding_allowance_covers_large_coordinates` -> `src/stroke/offset/mod.rs` `the_rounding_allowance_covers_large_coordinates`
- `kurbo:src/offset.rs` `straight_line` -> `src/stroke/offset/mod.rs` `a_straight_line_is_offset_whole`
- `kurbo:src/offset.rs` `degenerate_input_is_survived` -> `src/stroke/offset/mod.rs` `degenerate_input_is_survived`
- `kurbo:src/offset.rs` `pathological_curves` -> `src/stroke/offset/mod.rs` `a_pathological_curve_is_offset`
- `kurbo:src/offset.rs` `infinite_recursion` -> `src/stroke/offset/mod.rs` `a_flat_cubic_turning_back_ends`
- `kurbo:src/offset.rs` `tiger_is_within_tolerance` -- not ported: it compares against `src/offset_oracle.rs`, which was not taken, on a drawing kurbo's tests read from a file
- `kurbo` documentation examples: 33 -- not ported: each shows a call of kurbo's interface; what they show of the parts kept is held by the tests above

## Names

- `kurbo:src/arc.rs` `Arc::center` -> `src/arc.rs` `Arc::centre`
- `kurbo:src/circle.rs` `Circle::center` -> `src/circle.rs` `Circle::centre`
- `kurbo:src/rect.rs` `Rect::center` -> `src/rect.rs` `Rect::centre`
- `kurbo:src/vec2.rs` `Vec2::normalize` -> `src/vec2.rs` `Vec2::normalise`
- `kurbo:src/cubicbez.rs` `CubicBez::regularize_cusp_at` -> `src/cubicbez.rs` `CubicBez::regularise_cusp_at`
- `kurbo:src/cubicbez.rs` `CubicBez::regularize_cusp` -> `src/cubicbez.rs` `CubicBez::regularise_cusp`
- `kurbo:src/offset.rs` `regularize_and_split_tips` -> `src/stroke/offset/mod.rs` `regularise_and_split_tips`

## Not taken

- `kurbo:src/axis.rs` -- an axis of a rectangle; no caller needs one.
- `kurbo:src/expand.rs` -- a rectangle's expansion to integers; the card's
  scan converter bins on its own grid.
- `kurbo:src/fit.rs` -- curve fitting; no caller fits curves.
- `kurbo:src/insets.rs` -- insets of a rectangle; no caller insets one.
- `kurbo:src/interop_euclid.rs` -- conversions to `euclid`, which atomos
  does not use.
- `kurbo:src/measured_curve.rs` -- curves measured by arc length for
  fitting; goes with `fit.rs`.
- `kurbo:src/mindist.rs` -- the minimum distance of two curves; no caller.
- `kurbo:src/moments.rs` -- the moments of an area; no caller.
- `kurbo:src/offset_oracle.rs` -- a slow reference offset kurbo's own
  tests compare against; the differential against kurbo's output takes its
  place.
- `kurbo:src/quadspline.rs` -- quadratic splines of font outlines; the
  engine's fonts write their outlines as paths.
- `kurbo:src/rounded_rect_radii.rs` -- four radii of a rounded rectangle;
  every caller draws one radius.
- `kurbo:src/simplify.rs` -- path simplification; no caller.
- `kurbo:src/size.rs` -- a width and a height as a type; the callers use
  `Rect` and `Vec2`.
- `kurbo:src/translate_scale.rs` -- a transform of translation and uniform
  scale; `Affine` is the one transform.
- `kurbo:src/triangle.rs` -- a triangle; no caller.

## Files

- `kurbo:src/lib.rs` -> `src/lib.rs` -- the crate's description and its re-exports alone, with the bounds of a stroke and a dash and the scene's fixed point: the rest of kurbo's root serves what was not taken
- `kurbo:src/affine.rs` -> `src/affine.rs` -- trimmed, with `from_fixed` and `to_fixed`: atomos calls no more, and the scene's transform is fixed-point
- `kurbo:src/arc.rs` -> `src/arc.rs` -- trimmed, `center` named `centre`, the segments of an arc and the tolerance bounded: atomos calls no more, and an arc of a hostile radius or tolerance would cut without end
- `kurbo:src/svg.rs` -> `src/arc.rs` -- `SvgArc` and its conversion to `Arc` alone (SVG 1.1's F.6.5 and F.6.6.2), an endpoint arc of no finite centre taken as a line: the path data reader is `atomos-svg`'s own, and the centre's arithmetic holds no such arc
- `kurbo:src/bezpath.rs` -> `src/bezpath.rs` -- trimmed, a path without a first move and a close before any point read without a panic: atomos calls no more, and input reaches a path unchecked; not-needed: kurbo states the panic as its precondition and tests it
- `kurbo:src/circle.rs` -> `src/circle.rs` -- trimmed, `center` named `centre`, its segments bounded: atomos calls no more, and a hostile tolerance would cut without end
- `kurbo:src/cubicbez.rs` -> `src/cubicbez.rs` -- trimmed, its subdivision bounded and a curve of a non-finite point answered: atomos calls no more, and input reaches a curve unchecked
- `kurbo:src/common.rs` -> `src/cubicbez.rs` -- the Gauss-Legendre quadrature tables alone: the arc length is the one caller
- `kurbo:src/common.rs` -> `src/roots.rs` -- the quadratic and cubic solvers and the ITP method alone, their roots a bounded list and the ITP method's steps bounded: atomos calls no more, and `arrayvec` is not taken
- `kurbo:src/ellipse.rs` -> `src/ellipse.rs` -- trimmed, its path closed: atomos calls no more, and a filled ellipse's path is closed as a circle's is
- `kurbo:src/line.rs` -> `src/line.rs` -- trimmed, its inverse arc length bounded to the line: atomos calls no more, and a length past the line has no parameter on it
- `kurbo:src/param_curve.rs` -> `src/param_curve.rs` -- trimmed, the extrema held without `arrayvec`: atomos calls no more, and `arrayvec` is not taken
- `kurbo:src/point.rs` -> `src/point.rs` -- trimmed: atomos calls no more
- `kurbo:src/quadbez.rs` -> `src/quadbez.rs` -- trimmed, the extrema held without `arrayvec`: atomos calls no more, and `arrayvec` is not taken
- `kurbo:src/rect.rs` -> `src/rect.rs` -- trimmed, `center` named `centre`, its alternate `Debug` written without `Size`: atomos calls no more, and `src/size.rs` is not taken
- `kurbo:src/rounded_rect.rs` -> `src/rounded_rect.rs` -- trimmed to one radius: every caller draws one, and `src/rounded_rect_radii.rs` is not taken
- `kurbo:src/shape.rs` -> `src/shape.rs` -- trimmed, its iterator returned as `impl Iterator`: atomos calls no more, and no caller names the iterator
- `kurbo:src/vec2.rs` -> `src/vec2.rs` -- trimmed, `normalize` named `normalise`: atomos calls no more
- `kurbo:src/stroke.rs` -> `src/stroke/mod.rs` -- the stroker, its joins and caps, with an output bound, refusals and the caller's budget: a hostile path, pen or tolerance would grow the stroke without end
- `kurbo:src/stroke.rs` -> `src/stroke/dash.rs` -- the dash iterator, with an output bound, refusals and the caller's budget, a dash array ISO 32000-2 makes none refused: a hostile array would grow the dash without end, and PDF's dash is ISO 32000-2's
- `kurbo:src/offset.rs` -> `src/stroke/offset/mod.rs` -- the offset of a cubic on both sides and its recursion, stopped by the stroke's bound: a stroke's sides are drawn together, and the bound is the stroke's
- `kurbo:src/offset.rs` -> `src/stroke/offset/estimate.rs` -- its error estimate alone, in a file of its own: the offset's parts each read on their own
- `kurbo:src/offset.rs` -> `src/stroke/offset/fits.rs` -- its fits and geometric bounds alone, the hull's directions without a fixed-capacity vector, in a file of its own: `arrayvec` is not taken, and the offset's parts each read on their own
