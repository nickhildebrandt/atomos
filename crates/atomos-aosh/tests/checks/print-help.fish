# RUN: %fish %s
# Modified for atomos (the atomos Shell, aosh) on 2026-12-31: the help is
# each command's page compiled in, on standard output (GPLv2 2(a) notice).

# Test redirecting builtin help with a pipe
# help should be redirected to head instead of appearing on STDOUT
builtin and --help | head -n1
# CHECK: and - conditionally execute a command

# Test a page that is none.
__fish_print_help no-such-page
echo $status
# CHECKERR: __fish_print_help: no help for 'no-such-page'
# CHECK: 2
