# RUN: %fish %s
# REQUIRES: command -v diff

status get-file help_sections | grep -v ^cmds/ >expected

status get-file completions/help.fish |
    awk '
        / case / && $2 != "'\''cmds/*'\''" {
            sub(/^introduction/, "index", $2);
            print $2
        }
    ' >actual

diff -u expected actual
# Modified for atomos (the atomos Shell, aosh) on 2026-12-29: fish's
# help_sections is written by its manual's build, which needs Sphinx, so
# fish requires Sphinx for this check; the Shell carries help_sections in
# its share/ and builds no manual with Sphinx, so the check requires it
# no more (GPLv2 2(a) notice).
