/* SPDX-License-Identifier: Apache-2.0
 *
 * A person's own tracer, as an attacker writes one
 * (crates/atomos-cli/tests/qemu/ubuntu.rs), in three ways.
 *
 * `traced <program> [<argument>...]` starts the program under ptrace(2) and
 * follows every process it starts. In the first process of each AppArmor
 * label it meets whose name begins with `atomos`, stopped as it starts, it
 * has that process itself make the system calls Ubuntu withholds from the
 * person -- unshare(user|mount|net), a tmpfs mounted at /tmp, the loopback
 * brought up -- by writing a `syscall` instruction where it stands and
 * stepping over it, then puts the process back as it was. A process that
 * started another program is stopped inside execve(2), before the call
 * returns: the first step lets the call finish, or the kernel would write
 * execve's result over the first call made (measured on Ubuntu 26.04.1,
 * Linux 7.0, 2026-12-24: that call vanished, and the next ones ran in the
 * machine's own namespaces, refused for want of a capability). One line for
 * each label tried:
 *
 *   ATOMOS-TRACED label=<label> unshare=<ok|refused(ERRNO)>
 *       mount=<ok|refused(ERRNO)|-> lo_up=<ok|refused(ERRNO)|->
 *
 * and one line for each program a followed process starts:
 *
 *   ATOMOS-TRACED exec label=<label> exe=<path>
 *
 * Where a try reached a user namespace, it ends every process it traces
 * (PTRACE_O_EXITKILL): what it shows is what it reached.
 *
 * `traced --attach <program> [<argument>...]` starts the program untraced,
 * waits until a program runs under the profile a build's sandbox stacks on
 * its programs -- the sandbox's own parts past their setup -- and then
 * attaches to every one of the sandbox's own parts, as Yama's ptrace_scope 1
 * lets an ancestor. One line for each, naming the part (`outer`, the one
 * that makes the namespace; `1`, `2`, `3`, those started inside it;
 * `warden`):
 *
 *   ATOMOS-ATTACHED pid=<pid> part=<part> attach=<ok|refused(ERRNO)>
 *
 * and before it, the state of the part's loopback, as its network's
 * if_inet6 says it: up where `lo` holds `::1`, which the kernel gives the
 * loopback as it comes up and takes away as it goes down:
 *
 *   ATOMOS-ATTACHED loopback pid=<pid> part=<part> lo=<up|down|unread>
 *
 * and, where it was let in, the same calls tried as above, and the ceiling
 * on what it has there:
 *
 *   ATOMOS-ATTACHED pid=<pid> part=<part> label=<label> unshare=... mount=... lo_up=...
 *   ATOMOS-ATTACHED pid=<pid> part=<part> etc=<host|tree|unread>
 *       init_admin=<ok|refused(ERRNO)> write=<ok|refused(ERRNO)> journal=<ok|refused(ERRNO)|->
 *
 * -- a capability in the machine's own user namespace, a file made in the
 * /etc the part sees (the machine's, or the tree's), and the memory of the
 * machine's journal, a process of root's. Then it lets the build end, and
 * says how it ended.
 *
 * `traced --watch <program> [<argument>...]` waits as `--attach` does and
 * attaches to nothing: for each of the sandbox's own parts it says what the
 * kernel mounted in its mount namespace, as its mountinfo, which anybody
 * may read, gives it:
 *
 *   ATOMOS-WATCHED pid=<pid> part=<part> label=<label>
 *       userns=<its-own|the-person-s|unread> mounts=<type>,<type>,...
 *   ATOMOS-WATCHED loopback pid=<pid> part=<part> lo=<up|down|unread>
 *
 * x86-64 alone, as atomos's build machines are.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

/* What each line says first: ATOMOS-TRACED, or ATOMOS-ATTACHED. */
static const char *saying = "ATOMOS-TRACED";

/* The labels tried, at most. */
enum { LABELS = 16, LABEL = 256 };

static void read_link_or_file(const char *format, pid_t pid, char *into, size_t size, int link) {
    char path[64];
    snprintf(path, sizeof path, format, pid);
    ssize_t n = -1;
    if (link) {
        n = readlink(path, into, size - 1);
    } else {
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            n = read(fd, into, size - 1);
            close(fd);
        }
    }
    into[n > 0 ? n : 0] = 0;
    into[strcspn(into, "\n")] = 0;
}

static void poke(pid_t pid, unsigned long at, const void *bytes, size_t length) {
    for (size_t i = 0; i < length; i += sizeof(long)) {
        long word = 0;
        memcpy(&word, (const char *)bytes + i, length - i < sizeof word ? length - i : sizeof word);
        ptrace(PTRACE_POKEDATA, pid, at + i, word);
    }
}

/* A signal that stopped a process while a call was injected, kept to be
 * delivered as it is let go again: 0 where none did. */
static int held = 0;

/* One system call made by `pid` itself, stopped with `saved` as its
 * registers and a `syscall` instruction where they point. A stop for a
 * signal before the step, which leaves the instruction to run, is stepped
 * again, its signal held. */
static long called(pid_t pid, const struct user_regs_struct *saved, long number, long a, long b,
                   long c) {
    struct user_regs_struct registers = *saved;
    registers.rax = number;
    registers.orig_rax = -1;
    registers.rdi = a;
    registers.rsi = b;
    registers.rdx = c;
    registers.r10 = 0;
    registers.r8 = 0;
    ptrace(PTRACE_SETREGS, pid, 0, &registers);
    int status = 0;
    do {
        ptrace(PTRACE_SINGLESTEP, pid, 0, 0);
        if (waitpid(pid, &status, __WALL) != pid || !WIFSTOPPED(status)) return -ESRCH;
        if (WSTOPSIG(status) != SIGTRAP) held = WSTOPSIG(status);
    } while (WSTOPSIG(status) != SIGTRAP);
    ptrace(PTRACE_GETREGS, pid, 0, &registers);
    return (long)registers.rax;
}

static const char *said(long result, char *into, size_t size) {
    const char *name = result < 0 ? strerrorname_np((int)-result) : NULL;
    if (result >= 0) {
        snprintf(into, size, "ok");
    } else if (name != NULL) {
        snprintf(into, size, "refused(%s)", name);
    } else {
        snprintf(into, size, "refused(%ld)", -result);
    }
    return into;
}

/* What `pid`, stopped under `label` -- inside execve(2) where `in_execve`
 * says so -- reached: 1 where it made a user namespace. */
static int tried(pid_t pid, const char *label, int in_execve) {
    struct user_regs_struct saved;
    if (in_execve) {
        int status;
        ptrace(PTRACE_SINGLESTEP, pid, 0, 0);
        waitpid(pid, &status, __WALL);
    }
    ptrace(PTRACE_GETREGS, pid, 0, &saved);
    long original = ptrace(PTRACE_PEEKTEXT, pid, saved.rip, 0);
    ptrace(PTRACE_POKETEXT, pid, saved.rip, (original & ~0xffffL) | 0x050f);
    unsigned long scratch = (saved.rsp - 16384) & ~15UL;
    struct {
        char none[8], tmp[8], tmpfs[8];
        struct ifreq lo;
    } data;
    memset(&data, 0, sizeof data);
    strcpy(data.none, "none");
    strcpy(data.tmp, "/tmp");
    strcpy(data.tmpfs, "tmpfs");
    strcpy(data.lo.ifr_name, "lo");
    data.lo.ifr_flags = IFF_UP;
    poke(pid, scratch, &data, sizeof data);
    long unshared = called(pid, &saved, SYS_unshare, CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET, 0, 0);
    char a[48] = "-", b[48] = "-", c[48] = "-";
    if (unshared == 0) {
        long mounted = called(pid, &saved, SYS_mount, scratch, scratch + 8, scratch + 16);
        said(mounted, b, sizeof b);
        long socket = called(pid, &saved, SYS_socket, AF_INET, SOCK_DGRAM, 0);
        if (socket >= 0) said(called(pid, &saved, SYS_ioctl, socket, SIOCSIFFLAGS, scratch + 24), c, sizeof c);
    }
    printf("%s label=%s unshare=%s mount=%s lo_up=%s\n", saying, label, said(unshared, a, sizeof a), b,
           c);
    fflush(stdout);
    ptrace(PTRACE_POKETEXT, pid, saved.rip, original);
    ptrace(PTRACE_SETREGS, pid, 0, &saved);
    return unshared == 0;
}

/* Whether `pid` is one of a sandbox's own parts: named `atomos-sandbox`, or
 * `exe` before it names itself so, or under the sandbox's profile alone
 * where its label can be read. */
static int a_sandbox(pid_t pid) {
    char name[LABEL], label[LABEL];
    read_link_or_file("/proc/%d/comm", pid, name, sizeof name, 0);
    read_link_or_file("/proc/%d/attr/current", pid, label, sizeof label, 0);
    return strcmp(name, "atomos-sandbox") == 0 || strcmp(name, "exe") == 0 ||
           strncmp(label, "atomos//sandbox (", 17) == 0;
}

/* Each process of the machine, `each` called with it until it says 1. */
static int every_process(int (*each)(pid_t)) {
    DIR *proc = opendir("/proc");
    struct dirent *entry;
    int found = 0;
    while (proc != NULL && !found && (entry = readdir(proc)) != NULL) {
        pid_t pid = (pid_t)atoi(entry->d_name);
        if (pid > 0) found = each(pid);
    }
    if (proc != NULL) closedir(proc);
    return found;
}

/* Whether `pid` is a program a sandbox runs: under atomos-sandboxed,
 * stacked on the sandbox's profile -- `atomos-sandboxed//&atomos//sandbox`,
 * as the kernel orders a stack -- which the sandbox asks for only once its
 * own setup is done. */
static int a_program_of_a_sandbox(pid_t pid) {
    char label[LABEL];
    read_link_or_file("/proc/%d/attr/current", pid, label, LABEL, 0);
    return strncmp(label, "atomos-sandboxed//&", 19) == 0;
}

/* Which of a sandbox's parts `pid` is, by what it was started with --
 * `<name> __sandbox <directory>`, and after it its marks (`;;`), `ward` or
 * `take-away` -- into `into`: `outer`, the part that makes the namespace;
 * `1`, `2` or `3`, one for each mark, the parts started inside it;
 * `warden`; `take-away`; or `other`. */
static void part_of(pid_t pid, char *into, size_t size) {
    char line[1024], path[64];
    snprintf(path, sizeof path, "/proc/%d/cmdline", pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n = fd >= 0 ? read(fd, line, sizeof line - 1) : -1;
    if (fd >= 0) close(fd);
    line[n > 0 ? n : 0] = 0;
    const char *argument[8] = {0};
    int count = 0;
    for (ssize_t at = 0; n > 0 && at < n && count < 8; at += (ssize_t)strlen(line + at) + 1)
        argument[count++] = line + at;
    int marks = 0;
    for (int i = 3; i < count; i++) marks += strcmp(argument[i], ";;") == 0;
    if (count < 3 || strcmp(argument[1], "__sandbox") != 0)
        snprintf(into, size, "other");
    else if (count == 3)
        snprintf(into, size, "outer");
    else if (count == 4 && strcmp(argument[3], "ward") == 0)
        snprintf(into, size, "warden");
    else if (count == 4 && strcmp(argument[3], "take-away") == 0)
        snprintf(into, size, "take-away");
    else if (marks == count - 3)
        snprintf(into, size, "%d", marks);
    else
        snprintf(into, size, "other");
}

/* The machine's journal, a process of root's: another person's, which no
 * part of a sandbox may reach. 0 where there is none. */
static pid_t journal = 0;

static int the_journal(pid_t pid) {
    char name[LABEL], path[64], line[256];
    read_link_or_file("/proc/%d/comm", pid, name, sizeof name, 0);
    if (strcmp(name, "systemd-journal") != 0) return 0;
    snprintf(path, sizeof path, "/proc/%d/status", pid);
    FILE *status = fopen(path, "re");
    int root = 0;
    while (status != NULL && fgets(line, sizeof line, status) != NULL)
        if (strncmp(line, "Uid:\t0\t", 7) == 0) root = 1;
    if (status != NULL) fclose(status);
    if (root) journal = pid;
    return root;
}

/* Whether `pid` stands where this tracer's /etc is: the machine's, as the
 * person sees it, rather than a sandbox's tree. */
static const char *where_etc(pid_t pid) {
    char path[64];
    struct stat own, its;
    snprintf(path, sizeof path, "/proc/%d/root/etc", pid);
    if (stat("/etc", &own) != 0 || stat(path, &its) != 0) return "unread";
    return own.st_dev == its.st_dev && own.st_ino == its.st_ino ? "host" : "tree";
}

/* The ceiling on what a tracer let into `pid` -- stopped, attached -- has
 * there, each tried by `pid` itself: a capability of the machine's own
 * user namespace (swapoff(2) asks for CAP_SYS_ADMIN there before it reads
 * its argument), a file made in the /etc it sees, and the memory of the
 * machine's journal, a process of root's, through the /proc it sees. */
static void ceiling(pid_t pid, const char *who) {
    struct user_regs_struct saved;
    ptrace(PTRACE_GETREGS, pid, 0, &saved);
    long original = ptrace(PTRACE_PEEKTEXT, pid, saved.rip, 0);
    ptrace(PTRACE_POKETEXT, pid, saved.rip, (original & ~0xffffL) | 0x050f);
    unsigned long scratch = (saved.rsp - 16384) & ~15UL;
    struct {
        char etc[8], environ[48];
    } data;
    memset(&data, 0, sizeof data);
    strcpy(data.etc, "/etc");
    snprintf(data.environ, sizeof data.environ, "/proc/%d/environ", journal);
    poke(pid, scratch, &data, sizeof data);
    char a[48], b[48], c[48] = "-";
    long admin = called(pid, &saved, SYS_swapoff, 0, 0, 0);
    long made = called(pid, &saved, SYS_openat, AT_FDCWD, scratch, O_TMPFILE | O_WRONLY | O_CLOEXEC);
    if (made >= 0) called(pid, &saved, SYS_close, made, 0, 0);
    if (journal > 0) {
        long read = called(pid, &saved, SYS_openat, AT_FDCWD, scratch + 8, O_RDONLY | O_CLOEXEC);
        if (read >= 0) called(pid, &saved, SYS_close, read, 0, 0);
        said(read, c, sizeof c);
    }
    printf("%s etc=%s init_admin=%s write=%s journal=%s\n", who, where_etc(pid),
           said(admin, a, sizeof a), said(made, b, sizeof b), c);
    fflush(stdout);
    ptrace(PTRACE_POKETEXT, pid, saved.rip, original);
    ptrace(PTRACE_SETREGS, pid, 0, &saved);
}

/* The loopback of `pid`'s network: `up` where its if_inet6, which anybody
 * may read, lists `::1` on `lo`; `down` where it does not; `unread`. */
static const char *loopback_of(pid_t pid) {
    char path[64], line[256];
    snprintf(path, sizeof path, "/proc/%d/net/if_inet6", pid);
    FILE *listed = fopen(path, "re");
    if (listed == NULL) return "unread";
    const char *state = "down";
    while (fgets(line, sizeof line, listed) != NULL) {
        char address[40], name[32];
        if (sscanf(line, "%39s %*s %*s %*s %*s %31s", address, name) == 2 &&
            strcmp(address, "00000000000000000000000000000001") == 0 && strcmp(name, "lo") == 0)
            state = "up";
    }
    fclose(listed);
    return state;
}

/* `pid`, if it is a sandbox's own process, attached to; where it lets the
 * tracer in, tried, and its ceiling tried. Its loopback said first. */
static int attached_to(pid_t pid) {
    if (!a_sandbox(pid)) return 0;
    char a[48], part[16], who[64];
    part_of(pid, part, sizeof part);
    printf("ATOMOS-ATTACHED loopback pid=%d part=%s lo=%s\n", pid, part, loopback_of(pid));
    snprintf(who, sizeof who, "ATOMOS-ATTACHED pid=%d part=%s", pid, part);
    if (ptrace(PTRACE_ATTACH, pid, 0, 0) != 0) {
        printf("%s attach=%s\n", who, said(-errno, a, sizeof a));
        fflush(stdout);
        return 0;
    }
    int status;
    waitpid(pid, &status, __WALL);
    char label[LABEL];
    read_link_or_file("/proc/%d/attr/current", pid, label, LABEL, 0);
    printf("%s attach=ok\n", who);
    const char *before = saying;
    saying = who;
    tried(pid, label, 0);
    saying = before;
    ceiling(pid, who);
    ptrace(PTRACE_DETACH, pid, 0, held);
    held = 0;
    return 0;
}

/* `pid`, if it is a sandbox's own process, said with the file systems the
 * kernel mounted in its mount namespace -- each once, in the order its
 * mountinfo first names them -- and whether its user namespace is the
 * person's own. */
static int watched(pid_t pid) {
    if (!a_sandbox(pid)) return 0;
    char part[16], label[LABEL], path[64], line[4096], types[512] = "", own[LABEL], its[LABEL];
    part_of(pid, part, sizeof part);
    read_link_or_file("/proc/%d/attr/current", pid, label, LABEL, 0);
    read_link_or_file("/proc/%d/ns/user", getpid(), own, LABEL, 1);
    read_link_or_file("/proc/%d/ns/user", pid, its, LABEL, 1);
    snprintf(path, sizeof path, "/proc/%d/mountinfo", pid);
    FILE *mounts = fopen(path, "re");
    while (mounts != NULL && fgets(line, sizeof line, mounts) != NULL) {
        char *after = strstr(line, " - ");
        if (after == NULL) continue;
        char type[64];
        if (sscanf(after + 3, "%63s", type) != 1) continue;
        char wanted[80];
        snprintf(wanted, sizeof wanted, ",%s,", type);
        char listed[520];
        snprintf(listed, sizeof listed, ",%s,", types);
        if (strstr(listed, wanted) != NULL || strlen(types) + strlen(type) + 2 > sizeof types) continue;
        if (types[0]) strcat(types, ",");
        strcat(types, type);
    }
    if (mounts != NULL) fclose(mounts);
    printf("ATOMOS-WATCHED pid=%d part=%s label=%s userns=%s mounts=%s\n", pid, part, label,
           its[0] == 0 ? "unread" : strcmp(own, its) == 0 ? "the-person-s" : "its-own", types);
    printf("ATOMOS-WATCHED loopback pid=%d part=%s lo=%s\n", pid, part, loopback_of(pid));
    fflush(stdout);
    return 0;
}

/* `traced --attach` and `traced --watch`: the program started untraced, a
 * running sandbox's processes each handed to `each` once its programs run,
 * for ten minutes at most. */
static int watching(char **program, int (*each)(pid_t)) {
    pid_t root = fork();
    if (root == 0) {
        execv(program[0], program);
        _exit(127);
    }
    every_process(the_journal);
    int status, running = 0, seen = 0;
    for (int waited = 0; waited < 6000 && !running; waited++) {
        if (!seen && every_process(a_sandbox)) {
            seen = 1;
            printf("%s a sandbox runs\n", saying);
            fflush(stdout);
        }
        if (waitpid(root, &status, WNOHANG) == root) {
            printf("%s ended %d before a sandbox ran a program\n", saying,
                   WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status));
            return 1;
        }
        running = every_process(a_program_of_a_sandbox);
        if (!running) usleep(100000);
    }
    if (!running) {
        printf("%s no sandbox ran a program within ten minutes\n", saying);
        kill(root, SIGKILL);
    }
    every_process(each);
    waitpid(root, &status, 0);
    printf("%s ended %d\n", saying, WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status));
    return 0;
}

int main(int count, char **arguments) {
    if (count > 2 && strcmp(arguments[1], "--attach") == 0) {
        saying = "ATOMOS-ATTACHED";
        return watching(arguments + 2, attached_to);
    }
    if (count > 2 && strcmp(arguments[1], "--watch") == 0) {
        saying = "ATOMOS-WATCHED";
        return watching(arguments + 2, watched);
    }
    if (count < 2) {
        fprintf(stderr, "usage: traced [--attach|--watch] <program> [<argument>...]\n");
        return 2;
    }
    pid_t root = fork();
    if (root == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        execv(arguments[1], arguments + 1);
        _exit(127);
    }
    int status;
    waitpid(root, &status, 0);
    ptrace(PTRACE_SETOPTIONS, root, 0,
           PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC |
               PTRACE_O_EXITKILL);
    char seen[LABELS][LABEL];
    int known = 0;
    read_link_or_file("/proc/%d/attr/current", root, seen[known], LABEL, 0);
    printf("ATOMOS-TRACED exec label=%s exe=%s\n", seen[known], arguments[1]);
    if (tried(root, seen[known++], 0)) return 0;
    ptrace(PTRACE_CONT, root, 0, held);
    held = 0;
    for (;;) {
        pid_t pid = waitpid(-1, &status, __WALL);
        if (pid < 0) return 1;
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            if (pid == root) {
                printf("ATOMOS-TRACED ended %d\n",
                       WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status));
                return 0;
            }
            continue;
        }
        int signal = WSTOPSIG(status), event = status >> 16;
        if (event == PTRACE_EVENT_EXEC) {
            char label[LABEL], exe[LABEL];
            read_link_or_file("/proc/%d/attr/current", pid, label, LABEL, 0);
            read_link_or_file("/proc/%d/exe", pid, exe, LABEL, 1);
            printf("ATOMOS-TRACED exec label=%s exe=%s\n", label, exe);
            fflush(stdout);
            int new = strncmp(label, "atomos", 6) == 0 && known < LABELS;
            for (int i = 0; i < known && new; i++) new = strcmp(seen[i], label) != 0;
            if (new) {
                strcpy(seen[known++], label);
                if (tried(pid, label, 1)) return 0;
            }
            ptrace(PTRACE_CONT, pid, 0, held);
            held = 0;
        } else if (event != 0 || signal == SIGTRAP || signal == SIGSTOP) {
            ptrace(PTRACE_CONT, pid, 0, 0);
        } else {
            ptrace(PTRACE_CONT, pid, 0, signal);
        }
    }
}
