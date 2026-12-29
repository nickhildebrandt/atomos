# Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the program
# completed is aosh (GPLv2 2(a) notice).
complete -c aosh -s c -l command -d "Run specified command instead of interactive session" -x -a "(__fish_complete_command)"
complete -c aosh -s C -l init-command -d "Run specified command before session" -x -a "(__fish_complete_command)"
complete -c aosh -s h -l help -d "Display help and exit"
complete -c aosh -s v -l version -d "Display version and exit"
complete -c aosh -s N -l no-config -d "Do not read configuration files"
complete -c aosh -s n -l no-execute -d "Only parse input, do not execute"
complete -c aosh -s i -l interactive -d "Run in interactive mode"
complete -c aosh -s l -l login -d "Run as a login shell"
complete -c aosh -s p -l profile -d "Output profiling information (excluding startup) to a file" -r
complete -c aosh -l profile-startup -d "Output startup profiling information to a file" -r
complete -c aosh -s d -l debug -d "Specify debug categories" -x -a "(aosh --print-debug-categories | string replace ' ' \t)"
complete -c aosh -s o -l debug-output -d "Where to direct debug output to" -rF
complete -c aosh -s P -l private -d "Do not persist history"

function __fish_complete_features
    set -l arg_comma (commandline -tc | string replace -rf '(.*,)[^,]*' '$1' | string replace -r -- '--.*=' '')
    set -l features (status features | string replace -rf '^([\w-]+).*\t(.*)$' '$1\t$2')
    printf "%s\n" "$arg_comma"$features #TODO: remove existing args
end
complete -c aosh -s f -l features -d "Run with comma-separated feature flags enabled" -a "(__fish_complete_features)" -x
complete -c aosh -l print-rusage-self -d "Print stats from getrusage at exit" -f
complete -c aosh -l print-debug-categories -d "Print the debug categories aosh knows" -f

complete -c aosh -k -x -a "(__fish_complete_suffix .fish)"
