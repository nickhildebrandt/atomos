#RUN: fish=%fish %fish %s
__fish_theme_migrate # make sure the interactive fish doesn't need mkdir in PATH
if __fish_is_cygwin
    # The Cygwin/MSYS DLLs must be in the path, otherwise fish cannot be
    # executed
    set -g PATH /usr/bin
else
    set -g PATH
end

$fish -c "nonexistent-command-1234 banana rama"
#CHECKERR: aosh: Unknown command: nonexistent-command-1234
#CHECKERR: aosh:
#CHECKERR: {{^}}nonexistent-command-1234 banana rama
#CHECKERR: {{^}}^~~~~~~~~~~~~~~~~~~~~~~^
$fish -C 'function fish_command_not_found; echo cmd-not-found; end' -ic "nonexistent-command-1234 1 2 3 4"
#CHECKERR: cmd-not-found
#CHECKERR: aosh:
#CHECKERR: {{^}}nonexistent-command-1234 1 2 3 4
#CHECKERR: {{^}}^~~~~~~~~~~~~~~~~~~~~~~^
$fish -C 'function fish_command_not_found; echo command-not-found $argv; end' -c "nonexistent-command-abcd foo bar baz"
#CHECKERR: command-not-found nonexistent-command-abcd foo bar baz
#CHECKERR: aosh:
#CHECKERR: {{^}}nonexistent-command-abcd foo bar baz
#CHECKERR: {{^}}^~~~~~~~~~~~~~~~~~~~~~~^

$fish -C 'functions --erase fish_command_not_found' -c 'nonexistent-command apple friday'
#CHECKERR: aosh: Unknown command: nonexistent-command
#CHECKERR: {{^}}nonexistent-command apple friday
#CHECKERR: {{^}}^~~~~~~~~~~~~~~~~~^

command -v nonexistent-command-1234
echo $status
#CHECK: 127

set -g PATH .
echo banana >foobar
foobar --banana
# CHECKERR: {{.*}}checks/command-not-found.fish (line {{\d+}}): Unknown command. './foobar' exists but is not an executable file.
# CHECKERR: {{^}}foobar --banana
# CHECKERR: {{^}}^~~~~^

exit 0

# Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the program says
# its name, aosh, where fish's says fish, as the checks above now hold it
# (the coordinator's ruling 7 of 2026-12-29) (GPLv2 2(a) notice).
