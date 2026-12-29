# localization: skip(private)
# Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the language's
# files are on disk in $__fish_data_dir, so the command is given their
# directory itself (GPLv2 2(a) notice).
function __fish_data_with_directory
    set -l relative_directory $argv[1]
    set -l cmd $argv[3..]
    $cmd $__fish_data_dir/$relative_directory
end
