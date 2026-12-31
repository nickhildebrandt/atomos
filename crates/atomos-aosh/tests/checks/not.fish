#RUN: %fish %s
# Modified for atomos (the atomos Shell, aosh) on 2026-12-31: the help a
# message names is the command's --help, its page printed on standard output
# (GPLv2 2(a) notice).

not true
echo $status
# CHECK: 1

# Two "not" prefixes on a single job cancel each other out.
not not sh -c 'exit 34'
echo $status
# CHECK: 34

! -h | head -n1
# CHECK: not - negate the exit status of a job

function !
    echo overridden! $argv
end
! -h
# CHECK: overridden! -h
