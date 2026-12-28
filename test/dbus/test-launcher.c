/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: D-Bus Broker Developers */

/*
 * Test Launcher Shutdown
 *
 * The launcher is connected to two buses: a private one to its broker, and a
 * regular one to the message bus. These tests stop the launcher and verify that
 * it exits, regardless of whether the regular bus ever answered.
 *
 * SIGTERM is blocked in the launcher until its event loop runs, and `READY=1`
 * is sent before that. A SIGTERM sent on `READY=1` is thus always handled in the
 * first iterations of the event loop, so none of this depends on timing.
 */

#undef NDEBUG
#include <c-stdaux.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <systemd/sd-id128.h>

/* Must be shorter than the 90s after which sd-bus gives up on a connection. */
#define TEST_TIMEOUT_SEC (20)

static const char test_config[] =
        "<!DOCTYPE busconfig PUBLIC "
        "\"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\" "
        "\"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n"
        "<busconfig>\n"
        "  <policy context=\"default\">\n"
        "    <allow user=\"*\"/>\n"
        "    <allow send_destination=\"*\"/>\n"
        "    <allow receive_sender=\"*\"/>\n"
        "    <allow own=\"*\"/>\n"
        "  </policy>\n"
        "</busconfig>\n";

/* Create a socket on an address picked by the kernel, and return its name. */
static int test_socket(int type, char **namep) {
        struct sockaddr_un address = { .sun_family = AF_UNIX };
        socklen_t n_address = sizeof(address);
        int r, fd;

        fd = socket(AF_UNIX, type | SOCK_CLOEXEC, 0);
        c_assert(fd >= 0);

        r = bind(fd, (struct sockaddr *)&address, offsetof(struct sockaddr_un, sun_path));
        c_assert(!r);

        r = getsockname(fd, (struct sockaddr *)&address, &n_address);
        c_assert(!r);

        *namep = strndup(address.sun_path + 1,
                         n_address - offsetof(struct sockaddr_un, sun_path) - 1);
        c_assert(*namep);

        return fd;
}

static void test_setenv(const char *key, const char *format, const char *value) {
        _c_cleanup_(c_freep) char *str = NULL;
        int r;

        r = asprintf(&str, format, value);
        c_assert(r >= 0);

        r = setenv(key, str, true);
        c_assert(!r);
}

_Noreturn static void test_exec(int fd_listen, const char *bus, const char *notify) {
        _c_cleanup_(c_freep) char *config = NULL, *pid = NULL;
        const char *bin;
        ssize_t n;
        int r, fd;

        r = prctl(PR_SET_PDEATHSIG, SIGKILL);
        c_assert(!r);

        /* the listener has to end up as SD_LISTEN_FDS_START, without FD_CLOEXEC */
        fd = fcntl(fd_listen, F_DUPFD_CLOEXEC, 4);
        c_assert(fd >= 4);
        r = dup2(fd, 3);
        c_assert(r == 3);

        /* the config is read through procfs, so keep it across execve(2) */
        fd = memfd_create("dbus-broker-launch-config", 0);
        c_assert(fd >= 0);
        n = write(fd, test_config, strlen(test_config));
        c_assert(n == (ssize_t)strlen(test_config));
        r = asprintf(&config, "/proc/self/fd/%d", fd);
        c_assert(r >= 0);

        r = asprintf(&pid, "%d", (int)getpid());
        c_assert(r >= 0);
        test_setenv("LISTEN_PID", "%s", pid);
        test_setenv("LISTEN_FDS", "%s", "1");
        test_setenv("NOTIFY_SOCKET", "@%s", notify);
        test_setenv("DBUS_SESSION_BUS_ADDRESS", "unix:abstract=%s", bus);
        test_setenv("LISTEN_FDNAMES", "%s", "dbus.socket");

        bin = getenv("DBUS_BROKER_TEST_LAUNCHER") ?: "/usr/bin/dbus-broker-launch";
        execl(bin, bin, "--scope", "user", "--config-file", config, (char *)NULL);
        /* execl(2) only returns on error */
        c_assert(false);
        abort();
}

/* Wait for READY=1, and fail right away if the launcher exits before that. */
static void test_wait_ready(pid_t pid, int fd_notify) {
        struct pollfd pfd = { .fd = fd_notify, .events = POLLIN };
        char buffer[4096];
        siginfo_t info;
        ssize_t n;
        size_t i;
        int r;

        for (i = 0; i < TEST_TIMEOUT_SEC * 10; ++i) {
                r = poll(&pfd, 1, 100);
                c_assert(r >= 0);

                if (r > 0) {
                        n = recv(fd_notify, buffer, sizeof(buffer) - 1, 0);
                        c_assert(n >= 0);
                        buffer[n] = 0;
                        if (strstr(buffer, "READY=1"))
                                return;
                } else {
                        info = (siginfo_t){};
                        r = waitid(P_PID, pid, &info, WEXITED | WNOHANG | WNOWAIT);
                        c_assert(!r);
                        c_assert(!info.si_pid);
                }
        }

        c_assert(false);
}

static void test_wait_exit(pid_t pid) {
        const struct timespec timeout = { .tv_sec = TEST_TIMEOUT_SEC };
        sigset_t mask;
        int r, status;

        sigemptyset(&mask);
        sigaddset(&mask, SIGCHLD);

        r = sigtimedwait(&mask, NULL, &timeout);
        if (r < 0) {
                c_assert(errno == EAGAIN);
                fprintf(stderr, "Launcher did not exit on SIGTERM\n");
                kill(pid, SIGKILL);
        }

        r = waitpid(pid, &status, 0);
        c_assert(r == pid);
        c_assert(WIFEXITED(status));
        c_assert(!WEXITSTATUS(status));
}

/*
 * Start a launcher and stop it again. If @answered is true, its regular bus is
 * the one it provides itself. Otherwise, it is a socket which accepts
 * connections into its backlog, but never answers. This is what the launcher
 * sees if the broker is stopped before it accepted the connection, while
 * something else keeps the listening socket open.
 */
static void test_stop(bool answered) {
        _c_cleanup_(c_freep) char *name_listen = NULL, *name_silent = NULL, *name_notify = NULL;
        _c_cleanup_(c_closep) int fd_listen = -1, fd_silent = -1, fd_notify = -1;
        sigset_t mask_new, mask_old;
        pid_t pid;
        int r;

        fd_listen = test_socket(SOCK_STREAM | SOCK_NONBLOCK, &name_listen);
        r = listen(fd_listen, 16);
        c_assert(!r);

        fd_silent = test_socket(SOCK_STREAM, &name_silent);
        r = listen(fd_silent, 16);
        c_assert(!r);

        fd_notify = test_socket(SOCK_DGRAM, &name_notify);

        sigemptyset(&mask_new);
        sigaddset(&mask_new, SIGCHLD);
        r = sigprocmask(SIG_BLOCK, &mask_new, &mask_old);
        c_assert(!r);

        pid = fork();
        c_assert(pid >= 0);
        if (!pid) {
                r = sigprocmask(SIG_SETMASK, &mask_old, NULL);
                c_assert(!r);
                test_exec(fd_listen, answered ? name_listen : name_silent, name_notify);
        }

        test_wait_ready(pid, fd_notify);
        r = kill(pid, SIGTERM);
        c_assert(!r);
        test_wait_exit(pid);

        r = sigprocmask(SIG_SETMASK, &mask_old, NULL);
        c_assert(!r);
}

/* The launcher refuses to run without journald, which containers often lack. */
static bool test_have_journal(void) {
        static const struct sockaddr_un address = {
                .sun_family = AF_UNIX,
                .sun_path = "/run/systemd/journal/socket",
        };
        _c_cleanup_(c_closep) int fd = -1;

        fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        c_assert(fd >= 0);

        return !connect(fd, (const struct sockaddr *)&address, sizeof(address));
}

int main(void) {
        sd_id128_t id;

        /* the launcher also needs a machine-id, which some build roots lack */
        if (!test_have_journal() || sd_id128_get_machine(&id) < 0)
                return 77;

        test_stop(true);
        test_stop(false);

        return 0;
}
