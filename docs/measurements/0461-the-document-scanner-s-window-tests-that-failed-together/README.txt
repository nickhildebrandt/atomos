Document Scanner window tests: two tests failing together under load, a race apart from line J's picture fault (95b8eac4de).
Lab: measurement 0226's scannerload lab verbatim (instrumented window binary, 4 workers, workspace build loop beside), atomos-build15, 2026-12-24 ~09:06-10:08Z, both trees at once.
hcbase/w1-r39: tree 752ae8786d (refs/lanes/foldo-752ae8786d), run 39 of worker 1, load 236 at its end; failed a_name_given_its_extension_is_asked_about_where_taken (window.rs:570, "the file chooser closes did not happen in time") and the_session_s_end_is_held_off_while_unsaved (window/document.rs:601, assertion). 1 of 306 runs.
hc/w3-r62: tree 752ae8786d + 95b8eac4de picked, run 62 of worker 3, load 194 at its end; the same two tests. 1 of 306 runs.
