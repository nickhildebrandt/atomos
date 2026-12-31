# RUN: %fish %s
#
# These lines left around because we need the line numbers.
# This file in general requires careful editing in the middle, I recommend appending.
function t --on-event linenumber
    status line-number
    status line-number
    status line-number
end

emit linenumber
# CHECK: 6
# CHECK: 7
# CHECK: 8

type --nonexistent-option-so-we-get-a-backtrace
# CHECKERR: type: --nonexistent-option-so-we-get-a-backtrace: unknown option

type --short=cd
# CHECKERR: type: --short=cd: option does not take an argument

function line-number
    status line-number
end

line-number
# CHECK: 23

bind -M
# CHECKERR: bind: -M: option requires an argument
# CHECKERR: {{.*}} (line 29):
# CHECKERR: {{^}}bind -M
# CHECKERR: {{^}}^
# CHECKERR: (Type 'bind --help' for related documentation)

# Modified for atomos (the atomos Shell, aosh) on 2026-12-31: the help a
# message names is the command's --help, its page printed on standard output
# (GPLv2 2(a) notice); this notice stands last, where it moves no line.
