# Specification: the compositor

The requirements of atomos's compositor (`atomos-compositor`) -- each
once, with a stable identifier that is never reused (decision 0259: the
test strategy's specification, a page per area). A test names the
requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-COMPOSITOR-<n>`. This page begins with the privileged
interfaces' name on the session's bus; the rest of the compositor's
decisions yield theirs with phase 2a of the test strategy (roadmap
M0.129).

| Id | Requirement | Source | Status | Characteristic | Integrity | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-COMPOSITOR-1 | Where the session's bus does not give the compositor its name -- the bus refuses it, or another connection holds it -- the compositor shall serve none of its privileged interfaces, and shall say why as the bus answered: the bus's own error, or its answer to `RequestName`. | Decision 0219; decision 0150; CONTRIBUTING §5d rule 39 | In force | Reliability: fault tolerance | Major | Tests: `a_bus_that_refuses_the_name_is_said_as_it_refused_it`, `the_name_is_held_once_and_a_bus_that_ends_ends_the_interfaces_in_the_loop` (atomos-compositor, `tests/interfaces.rs`) |
| REQ-COMPOSITOR-2 | When the last descriptor of a client's connection is closed, the compositor shall draw the first frame after it has read the end without any picture of that client's surfaces, whatever their roles: windows and their subsurfaces, parts of the shell, layer surfaces, popups, lock surfaces, a cursor's image and a drag's icon. | Roadmap M22.320 (block ghostframe, 2026-12-24); measurement 0329 | In force | Functional suitability: correctness | Major | Tests: `a_window_and_its_subsurface_go_with_the_first_frame_after_their_client_ends`, `a_part_of_the_shell_goes_with_the_first_frame_after_its_component_ends`, `a_layer_surface_goes_with_the_first_frame_after_its_component_ends`, `a_popup_goes_with_its_window_in_the_first_frame_after_their_client_ends`, `a_lock_surface_goes_with_the_first_frame_after_its_component_ends_and_the_session_stays_locked`, `a_cursor_s_image_goes_with_the_first_frame_after_its_client_ends`, `a_drag_s_icon_goes_with_the_first_frame_after_its_client_ends`, `a_client_whose_connection_a_copy_still_holds_keeps_its_picture_until_the_copy_closes`, `the_diagnosis_says_an_end_its_pictures_and_the_frame_only_while_it_is_on` (atomos-compositor, `tests/ended.rs`); `desktop_session::a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws` (atomos-cli, `tests/qemu/desktop_session.rs`) |
