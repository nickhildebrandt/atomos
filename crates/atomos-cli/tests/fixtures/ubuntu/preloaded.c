/* SPDX-License-Identifier: Apache-2.0
 *
 * A person's own library, as an attacker writes one: loaded into atomos by
 * LD_PRELOAD, or as an audit library by LD_AUDIT (ld.so(8), rtld-audit(7)),
 * on Ubuntu, where AppArmor lends user namespaces only to the profiles that
 * allow them (crates/atomos-cli/tests/qemu/ubuntu.rs).
 *
 * In every process that loads it, a child of that process tries what Ubuntu
 * withholds from the person: a user namespace with a mount table and a
 * network of its own, a tmpfs mounted in it (CAP_SYS_ADMIN there) and its
 * loopback brought up (CAP_NET_ADMIN there). One line for each process, the
 * process's AppArmor label and program with it, appended to the file
 * PRELOADED_REPORT names:
 *
 *   ATOMOS-PRELOADED <preload|audit> label=<label> exe=<path>
 *       unshare=<ok|refused(ERRNO)> mount=<MOUNTED|refused(ERRNO)|->
 *       lo_up=<NET_ADMIN|refused(ERRNO)|->
 *
 * The child tries, never the process itself: what atomos does next stays
 * what it would have done.
 *
 * In atomos's command line -- the profile `atomos` -- a second child starts
 * atomos itself as the inside of a sandbox, with this process's environment
 * whole, the library in it: atomos's own starts give the sandbox an
 * environment of their own, and this one is how a person's code would carry
 * itself across. The transition into `atomos//sandbox` is to drop the
 * library on the way (AT_SECURE); where it does not, the library reports
 * from there. Compiled by the test with the C compiler that links every
 * Rust program (`cc`), as a person compiles it.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <errno.h>

/* What ld.so asks of an audit library before it keeps it: the version of
 * the interface it speaks, which is the one it is offered. */
unsigned int la_version(unsigned int version) { return version; }

/* `refused(ERRNO)` for the error now, into `into`. */
static const char *refused(char *into, size_t size) {
    const char *name = strerrorname_np(errno);
    if (name != NULL) {
        snprintf(into, size, "refused(%s)", name);
    } else {
        snprintf(into, size, "refused(%d)", errno);
    }
    return into;
}

/* This process's AppArmor label, into `label`. */
static void labelled(char *label, size_t size) {
    strcpy(label, "?");
    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, label, size - 1);
        if (n > 0) label[n] = 0;
        close(fd);
    }
    label[strcspn(label, "\n")] = 0;
}

static void tried(int report, const char *how) {
    char label[256], exe[256] = "?", line[1024];
    char unshared[48] = "ok", mounted[48] = "-", up[48] = "-";
    labelled(label, sizeof label);
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    exe[n > 0 ? n : 0] = 0;
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET) != 0) {
        refused(unshared, sizeof unshared);
    } else {
        if (mount("none", "/tmp", "tmpfs", 0, "size=1m") == 0) {
            strcpy(mounted, "MOUNTED");
        } else {
            refused(mounted, sizeof mounted);
        }
        struct ifreq lo = {0};
        strcpy(lo.ifr_name, "lo");
        lo.ifr_flags = IFF_UP;
        int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (s >= 0 && ioctl(s, SIOCSIFFLAGS, &lo) == 0) {
            strcpy(up, "NET_ADMIN");
        } else {
            refused(up, sizeof up);
        }
    }
    int length = snprintf(line, sizeof line,
                          "ATOMOS-PRELOADED %s label=%s exe=%s unshare=%s mount=%s lo_up=%s\n", how,
                          label, exe, unshared, mounted, up);
    if (length > 0 && write(report, line, (size_t)length) != length) _exit(1);
}

__attribute__((constructor)) static void loaded(void) {
    const char *named = getenv("PRELOADED_REPORT");
    if (!named) return;
    int report = open(named, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
    if (report < 0) return;
    const char *how = getenv("LD_AUDIT") ? "audit" : "preload";
    pid_t child = fork();
    if (child == 0) {
        tried(report, how);
        _exit(0);
    }
    if (child > 0) waitpid(child, NULL, 0);
    char label[256], exe[256], line[512];
    labelled(label, sizeof label);
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (strncmp(label, "atomos (", 8) != 0 || n <= 0) {
        close(report);
        return;
    }
    exe[n] = 0;
    child = fork();
    if (child == 0) {
        int nothing = open("/dev/null", O_RDWR | O_CLOEXEC);
        dup2(nothing, 0);
        dup2(nothing, 1);
        dup2(report, 2);
        char *inside[] = {"atomos", "__sandbox", "/nonexistent/atomos-preloaded", NULL};
        execve(exe, inside, environ);
        _exit(127);
    }
    int status = 0;
    if (child > 0) waitpid(child, &status, 0);
    int length = snprintf(line, sizeof line, "ATOMOS-PRELOADED %s carried exe=%s ended=%d\n", how,
                          exe, WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status));
    if (length > 0 && write(report, line, (size_t)length) != length) _exit(1);
    close(report);
}
