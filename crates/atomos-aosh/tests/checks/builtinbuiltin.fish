#RUN: %fish %s
# Modified for atomos (the atomos Shell, aosh) on 2026-12-31: the help a
# message names is the command's --help, its page printed on standard output
# (GPLv2 2(a) notice).
# Tests for the "builtin" builtin/keyword.
builtin -q string; and echo String exists
#CHECK: String exists
builtin -q; and echo None exists
builtin -q string echo banana; and echo Some of these exist
#CHECK: Some of these exist
builtin -nq string
#CHECKERR: builtin: invalid option combination, --query and --names are mutually exclusive
echo $status
#CHECK: 2

builtin builtin -- -q | grep -q "builtin - run a builtin command"
echo $status
#CHECK: 0

exit 0
