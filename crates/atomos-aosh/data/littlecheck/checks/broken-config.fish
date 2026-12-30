#RUN: fish=%fish %fish %s
begin
    set -l dir $TMPDIR
    cp -R (dirname (status -f))/broken-config $dir/
    set -gx XDG_CONFIG_HOME $dir/broken-config/
    set -gx HOME $dir/broken-config/
    $fish -l -c 'echo but still going'
    # CHECK: broken
    # CHECK: but still going
    # CHECKERR: aosh: Unknown command: syntax-error
    # CHECKERR: ~//aosh/config.fish (line {{\d+}}):
    # CHECKERR: {{^}}    syntax-error
    # CHECKERR: {{^}}    ^~~~~~~~~~~^
    # CHECKERR: from sourcing file ~//aosh/config.fish
    # CHECKERR: called during startup

    $fish -c "echo normal command" -C "echo init"
    # CHECK: broken
    # CHECK: init
    # CHECK: normal command
end

# should not crash or segfault in the presence of an invalid locale
LC_ALL=hello echo hello world
# CHECK: hello world

# Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the Shell's
# configuration is read from its own place, aosh, where fish's is read from
# fish (the coordinator's ruling 7 of 2026-12-29); the configuration this
# check reads moved with it, to broken-config/aosh/config.fish (GPLv2 2(a)
# notice).
# And on 2026-12-29: the configuration is copied into the check's own
# temporary directory and read from there, so that what the Shell writes
# into a configuration's directory -- its template config.fish, where it
# finds none -- never lands in the source tree (GPLv2 2(a) notice).
# And on 2026-12-29: the Shell says
# its name, aosh, where fish's says fish, as the checks above now hold it
# (the coordinator's ruling 7 of 2026-12-29): the message of a command not found (GPLv2 2(a) notice).
