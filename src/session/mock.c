/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: D-Bus Broker Developers */

/*
 * Session Systemd Mock
 *
 * The launcher requires an org.freedesktop.systemd1 service on its regular
 * bus for service activation. This implements the subset of the systemd
 * manager API the launcher uses, and spawns services directly.
 *
 * StartUnit resolves the unit through the SystemdService= key of the D-Bus
 * service files and spawns their Exec= line. StartTransientUnit spawns the
 * passed ExecStart= command-line. Failing services are reported via the
 * ActiveState property. Like dbus-daemon(1) on a session bus, User= is
 * ignored.
 */

#include <c-ini.h>
#include <c-shquote.h>
#include <c-stdaux.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <systemd/sd-bus.h>
#include <systemd/sd-event.h>
#include "launch/config.h"
#include "launch/nss-cache.h"
#include "session/mock.h"
#include "util/dirwatch.h"

typedef struct Mock Mock;

struct Mock {
        bool booted;
        sd_bus *bus;
        sd_event *event;
        char *address;
        char **environment;
        size_t n_environment;
        uint32_t n_jobs;
        int32_t launcher_pid;
        int32_t controller_pid;
        int32_t controller_status;
        bool system_bus;
        char *config_file;
        char **servicedirs;
        size_t n_servicedirs;
};

static Mock mock = {
        .launcher_pid = -1,
        .controller_pid = -1,
};

static int mock_read_argv(sd_bus_message *message, char ***argvp) {
        _c_cleanup_(c_freep) char **argv = NULL;
        size_t n = 0;
        int r;

        r = sd_bus_message_enter_container(message, 'a', "s");
        if (r < 0)
                return r;

        while ((r = sd_bus_message_at_end(message, false)) == 0) {
                const char *arg;
                char **t;

                r = sd_bus_message_read(message, "s", &arg);
                if (r < 0)
                        return r;

                t = realloc(argv, (n + 2) * sizeof(*t));
                if (!t)
                        return -ENOMEM;
                argv = t;

                argv[n] = strdup(arg);
                if (!argv[n])
                        return -ENOMEM;
                argv[n + 1] = NULL;
                ++n;
        }
        if (r < 0)
                return r;

        r = sd_bus_message_exit_container(message);
        if (r < 0)
                return r;

        *argvp = argv;
        argv = NULL;
        return 0;
}

static void mock_environment_store(char **entries) {
        char **t;
        size_t n = 0, i;

        while (entries[n])
                ++n;

        if (!n) {
                free(entries);
                return;
        }

        t = realloc(mock.environment, (mock.n_environment + n) * sizeof(*t));
        if (!t) {
                for (i = 0; entries[i]; ++i)
                        free(entries[i]);
                free(entries);
                return;
        }

        for (i = 0; i < n; ++i)
                t[mock.n_environment + i] = entries[i];
        mock.environment = t;
        mock.n_environment += n;
        free(entries);
}

static int mock_servicedirs_add(const char *format, ...) {
        char **t;
        char *dir;
        va_list args;
        int r;

        va_start(args, format);
        r = vasprintf(&dir, format, args);
        va_end(args);
        if (r < 0)
                return -ENOMEM;

        t = realloc(mock.servicedirs, (mock.n_servicedirs + 1) * sizeof(*t));
        if (!t) {
                free(dir);
                return -ENOMEM;
        }

        t[mock.n_servicedirs++] = dir;
        mock.servicedirs = t;
        return 0;
}

static int mock_servicedirs_add_standard_session(void) {
        const char *runtime_dir, *data_home, *data_dirs;
        int r;

        /*
         * This follows the search-path of dbus-daemon(1) and the launcher
         * for standard session service directories.
         */

        runtime_dir = getenv("XDG_RUNTIME_DIR");
        if (!runtime_dir) {
                fprintf(stderr, "dbus-broker-session: WARNING: Cannot figure out service runtime directory\n");
        } else {
                r = mock_servicedirs_add("%s/dbus-1/services", runtime_dir);
                if (r)
                        return r;
        }

        data_home = getenv("XDG_DATA_HOME");
        if (data_home) {
                r = mock_servicedirs_add("%s/dbus-1/services", data_home);
                if (r)
                        return r;
        } else {
                data_home = getenv("HOME");
                if (data_home) {
                        r = mock_servicedirs_add("%s/.local/share/dbus-1/services", data_home);
                        if (r)
                                return r;
                }
        }

        data_dirs = getenv("XDG_DATA_DIRS") ?: "/usr/local/share:/usr/share";
        for (const char *sep = data_dirs, *cur = data_dirs; ; ++sep) {
                if (*sep == ':' || *sep == 0) {
                        r = mock_servicedirs_add("%.*s/dbus-1/services", (int)(sep - cur), cur);
                        if (r)
                                return r;

                        if (!*sep)
                                break;
                        cur = sep + 1;
                }
        }

        return 0;
}

static int mock_servicedirs_add_standard_system(void) {
        static const char *default_data_dirs[] = {
                "/usr/local/share",
                "/usr/share",
                "/lib",
                NULL,
        };
        int r;

        /*
         * This follows the search-path of dbus-daemon(1) and the launcher
         * for standard system service directories.
         */

        for (size_t i = 0; default_data_dirs[i]; ++i) {
                r = mock_servicedirs_add("%s/dbus-1/system-services", default_data_dirs[i]);
                if (r)
                        return r;
        }

        return 0;
}

static int mock_load_servicedirs(void) {
        _c_cleanup_(config_parser_deinit) ConfigParser parser = CONFIG_PARSER_NULL(parser);
        _c_cleanup_(config_root_freep) ConfigRoot *root = NULL;
        _c_cleanup_(nss_cache_deinit) NSSCache nss_cache = NSS_CACHE_INIT;
        _c_cleanup_(dirwatch_freep) Dirwatch *dirwatch = NULL;
        ConfigNode *cnode;
        int r;

        /*
         * The service directories are the ones the launcher uses. Hence,
         * parse the very same configuration file.
         */

        r = nss_cache_populate(&nss_cache);
        if (r)
                return r;

        r = dirwatch_new(&dirwatch);
        if (r)
                return r;

        config_parser_init(&parser);

        r = config_parser_read(&parser, &root, mock.config_file, &nss_cache, dirwatch);
        if (r)
                return r;

        c_list_for_each_entry(cnode, &root->node_list, root_link) {
                switch (cnode->type) {
                case CONFIG_NODE_SERVICEDIR:
                        r = mock_servicedirs_add("%s", cnode->servicedir.path);
                        if (r)
                                return r;
                        break;
                case CONFIG_NODE_STANDARD_SESSION_SERVICEDIRS:
                        r = mock_servicedirs_add_standard_session();
                        if (r)
                                return r;
                        break;
                case CONFIG_NODE_STANDARD_SYSTEM_SERVICEDIRS:
                        r = mock_servicedirs_add_standard_system();
                        if (r)
                                return r;
                        break;
                default:
                        /* ignored */
                        break;
                }
        }

        return 0;
}

static int mock_parse_service_file(const char *path, CIniGroup **groupp) {
        _c_cleanup_(c_closep) int fd = -1;
        _c_cleanup_(c_ini_reader_freep) CIniReader *reader = NULL;
        _c_cleanup_(c_ini_domain_unrefp) CIniDomain *domain = NULL;
        CIniGroup *group;
        int r;

        fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
                return -errno;

        r = c_ini_reader_new(&reader);
        if (r)
                return r;

        c_ini_reader_set_mode(reader,
                              C_INI_MODE_EXTENDED_WHITESPACE |
                              C_INI_MODE_MERGE_GROUPS |
                              C_INI_MODE_OVERRIDE_ENTRIES);

        for (;;) {
                uint8_t buf[1024];
                ssize_t len;

                len = read(fd, buf, sizeof(buf));
                if (len < 0)
                        return -errno;
                else if (len == 0)
                        break;

                r = c_ini_reader_feed(reader, buf, len);
                if (r)
                        return r;
        }

        r = c_ini_reader_seal(reader, &domain);
        if (r)
                return r;

        group = c_ini_domain_find(domain, "D-BUS Service", -1);
        if (!group)
                return -ENOENT;

        *groupp = c_ini_group_ref(group);
        return 0;
}

/*
 * Resolve a unit-name through the D-Bus service files, and return the
 * command-line of the Exec= line of the matching service file.
 *
 * Returns 0 and the command-line on success, -ENOENT if no service file
 * refers to the unit, or -ENOEXEC if it does but has no Exec= line.
 */
static int mock_find_unit(const char *unit, char ***argvp) {
        size_t n_unit = strlen(unit);
        int r;

        for (size_t i = 0; i < mock.n_servicedirs; ++i) {
                _c_cleanup_(c_closedirp) DIR *dir = NULL;
                struct dirent *de;

                dir = opendir(mock.servicedirs[i]);
                if (!dir)
                        continue;

                while ((de = readdir(dir))) {
                        _c_cleanup_(c_ini_group_unrefp) CIniGroup *group = NULL;
                        _c_cleanup_(c_freep) char *path = NULL;
                        _c_cleanup_(c_freep) char **exec_argv = NULL;
                        CIniEntry *entry;
                        const char *value;
                        size_t n_value, n_argc, n_name;

                        n_name = strlen(de->d_name);

                        if (n_name <= 8 || strcmp(de->d_name + n_name - 8, ".service") != 0)
                                continue;

                        if (asprintf(&path, "%s/%s", mock.servicedirs[i], de->d_name) < 0)
                                return -ENOMEM;

                        /* Skip files we cannot parse, like dbus-daemon(1) does. */
                        r = mock_parse_service_file(path, &group);
                        if (r)
                                continue;

                        entry = c_ini_group_find(group, "SystemdService", -1);
                        if (!entry)
                                continue;

                        value = c_ini_entry_get_value(entry, &n_value);
                        if (n_value != n_unit || strncmp(value, unit, n_value) != 0)
                                continue;

                        entry = c_ini_group_find(group, "Exec", -1);
                        if (!entry)
                                return -ENOEXEC;

                        value = c_ini_entry_get_value(entry, &n_value);
                        r = c_shquote_parse_argv(&exec_argv, &n_argc, value, n_value);
                        if (r)
                                return -ENOEXEC;

                        if (!exec_argv || !n_argc)
                                return -ENOEXEC;

                        *argvp = exec_argv;
                        exec_argv = NULL;
                        return 0;
                }
        }

        return -ENOENT;
}

static int mock_unit_path(char **pathp, const char *unit) {
        static const char hex[] = "0123456789abcdef";
        _c_cleanup_(c_freep) char *escaped = NULL;
        size_t n, i, j;

        /*
         * Escape the unit-name into a valid object-path element, similar to
         * what systemd does. The path is only used to match our own
         * PropertiesChanged signals, so any valid unique escaping works.
         */

        n = strlen(unit);
        escaped = malloc(3 * n + 1);
        if (!escaped)
                return -ENOMEM;

        for (i = 0, j = 0; i < n; ++i) {
                char c = unit[i];

                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
                        escaped[j++] = c;
                } else {
                        escaped[j++] = '_';
                        escaped[j++] = hex[(c >> 4) & 0xf];
                        escaped[j++] = hex[c & 0xf];
                }
        }
        escaped[j] = 0;

        if (asprintf(pathp, "/org/freedesktop/systemd1/unit/%s", escaped) < 0)
                return -ENOMEM;

        return 0;
}

static pid_t mock_spawn(char **argv) {
        sigset_t mask;
        size_t i;
        pid_t pid;

        pid = fork();
        if (pid < 0)
                return -errno;

        if (pid > 0)
                return pid;

        /*
         * The activated service must look like a cleanly spawned process.
         * Reset any signal modifications, and make sure it is cleaned up
         * when the session initiator exits.
         */
        signal(SIGPIPE, SIG_DFL);
        sigemptyset(&mask);
        sigprocmask(SIG_SETMASK, &mask, NULL);
        if (prctl(PR_SET_PDEATHSIG, SIGTERM) < 0)
                _exit(127);

        /*
         * Point the service at the private bus, and apply the activation
         * environment, as configured via SetEnvironment.
         */
        if (mock.system_bus) {
                setenv("DBUS_SYSTEM_BUS_ADDRESS", mock.address, 1);
                setenv("DBUS_STARTER_ADDRESS", mock.address, 1);
                setenv("DBUS_STARTER_BUS_TYPE", "system", 1);
        } else {
                setenv("DBUS_SESSION_BUS_ADDRESS", mock.address, 1);
                setenv("DBUS_STARTER_ADDRESS", mock.address, 1);
                setenv("DBUS_STARTER_BUS_TYPE", "session", 1);
        }

        for (i = 0; i < mock.n_environment; ++i) {
                char *sep = strchr(mock.environment[i], '=');

                if (sep) {
                        *sep = 0;
                        setenv(mock.environment[i], sep + 1, 1);
                        *sep = '=';
                }
        }

        execv(argv[0], argv);
        _exit(127);
}

static int mock_on_service_exit(sd_event_source *source, const siginfo_t *si, void *userdata) {
        _c_cleanup_(c_freep) char *unit_path = userdata;
        int r;

        if (si->si_code == CLD_KILLED || si->si_code == CLD_DUMPED ||
            (si->si_code == CLD_EXITED && si->si_status != 0)) {
                /*
                 * The service failed. Report this to the launcher, so it can
                 * fail all pending activations on it. Note that the launcher
                 * requires the property to be included with its value.
                 */
                r = sd_bus_emit_signal(
                        mock.bus,
                        unit_path,
                        "org.freedesktop.DBus.Properties",
                        "PropertiesChanged",
                        "sa{sv}as",
                        "org.freedesktop.systemd1.Unit",
                        1,
                        "ActiveState",
                        "s",
                        "failed",
                        0
                );
                if (r < 0)
                        fprintf(stderr, "dbus-broker-session: WARNING: cannot report service failure: %s\n", strerror(-r));
        }

        return 0;
}

static int mock_method_subscribe(sd_bus_message *message, void *userdata, sd_bus_error *error) {
        return sd_bus_reply_method_return(message, NULL);
}

static int mock_method_set_environment(sd_bus_message *message, void *userdata, sd_bus_error *error) {
        _c_cleanup_(c_freep) char **entries = NULL;
        int r;

        r = sd_bus_message_read_strv(message, &entries);
        if (r < 0)
                return r;

        mock_environment_store(entries);
        entries = NULL;

        return sd_bus_reply_method_return(message, NULL);
}

static int mock_method_load_unit(sd_bus_message *message, void *userdata, sd_bus_error *error) {
        _c_cleanup_(c_freep) char *path = NULL;
        const char *name;
        int r;

        r = sd_bus_message_read(message, "s", &name);
        if (r < 0)
                return r;

        r = mock_unit_path(&path, name);
        if (r)
                return r;

        return sd_bus_reply_method_return(message, "o", path);
}

/*
 * Spawn a service for the given unit, and reply with a job-path, followed
 * by a JobRemoved signal, like systemd does for a successful start job.
 */
static int mock_start_job(sd_bus_message *message, const char *name, char **argv, sd_bus_error *error) {
        _c_cleanup_(c_freep) char *job_path = NULL;
        _c_cleanup_(c_freep) char *unit_path = NULL;
        pid_t pid;
        int r;

        r = mock_unit_path(&unit_path, name);
        if (r)
                return r;

        pid = mock_spawn(argv);
        if (pid < 0) {
                return sd_bus_error_setf(
                        error,
                        SD_BUS_ERROR_FAILED,
                        "Cannot spawn service: %s",
                        strerror(-pid)
                );
        }

        r = sd_event_add_child(mock.event, NULL, pid, WEXITED, mock_on_service_exit, unit_path);
        if (r < 0) {
                kill(pid, SIGKILL);
                return r;
        }
        unit_path = NULL; /* owned by the child-source, now */

        if (asprintf(&job_path, "/org/freedesktop/systemd1/job/%"PRIu32, ++mock.n_jobs) < 0)
                return -ENOMEM;

        /*
         * Reply first, then signal. The launcher only matches the
         * JobRemoved signal after it processed the method reply, so the
         * signal must not overtake it.
         */
        r = sd_bus_reply_method_return(message, "o", job_path);
        if (r < 0)
                return r;

        r = sd_bus_emit_signal(
                mock.bus,
                "/org/freedesktop/systemd1",
                "org.freedesktop.systemd1.Manager",
                "JobRemoved",
                "uoss",
                mock.n_jobs,
                job_path,
                name,
                "done"
        );
        if (r < 0)
                return r;

        return 1; /* the reply was sent already */
}

static int mock_method_start_unit(sd_bus_message *message, void *userdata, sd_bus_error *error) {
        _c_cleanup_(c_freep) char **argv = NULL;
        const char *name, *mode;
        int r;

        r = sd_bus_message_read(message, "ss", &name, &mode);
        if (r < 0)
                return r;

        /*
         * There are no unit files in a mocked environment. Resolve the
         * requested unit through the D-Bus service files, like dbus-daemon(1)
         * does when it does not run as part of a systemd session, and spawn
         * the Exec= line of the matching service file.
         */
        r = mock_find_unit(name, &argv);
        if (r == -ENOENT) {
                return sd_bus_error_setf(
                        error,
                        "org.freedesktop.systemd1.NoSuchUnit",
                        "No such unit: No D-Bus service file refers to it"
                );
        }
        if (r == -ENOEXEC) {
                return sd_bus_error_setf(
                        error,
                        "org.freedesktop.systemd1.NoSuchUnit",
                        "No Exec= in the D-Bus service file of the unit"
                );
        }
        if (r)
                return r;

        return mock_start_job(message, name, argv, error);
}

static int mock_method_start_transient_unit(sd_bus_message *message, void *userdata, sd_bus_error *error) {
        _c_cleanup_(c_freep) char **argv = NULL;
        const char *name, *mode;
        bool have_user = false;
        int r;

        r = sd_bus_message_read(message, "ss", &name, &mode);
        if (r < 0)
                return r;

        /*
         * Parse the transient-unit properties. Only ExecStart and User are
         * relevant, everything else is ignored.
         */
        r = sd_bus_message_enter_container(message, 'a', "(sv)");
        if (r < 0)
                return r;

        while ((r = sd_bus_message_at_end(message, false)) == 0) {
                const char *key;

                r = sd_bus_message_enter_container(message, 'r', "sv");
                if (r < 0)
                        return r;

                r = sd_bus_message_read(message, "s", &key);
                if (r < 0)
                        return r;

                if (!strcmp(key, "ExecStart") && !argv) {
                        r = sd_bus_message_enter_container(message, 'v', "a(sasb)");
                        if (r < 0)
                                return r;

                        r = sd_bus_message_enter_container(message, 'a', "(sasb)");
                        if (r < 0)
                                return r;

                        while ((r = sd_bus_message_at_end(message, false)) == 0) {
                                r = sd_bus_message_enter_container(message, 'r', "sasb");
                                if (r < 0)
                                        return r;

                                if (!argv) {
                                        r = sd_bus_message_skip(message, "s");
                                        if (r < 0)
                                                return r;

                                        r = mock_read_argv(message, &argv);
                                        if (r < 0)
                                                return r;

                                        r = sd_bus_message_skip(message, "b");
                                        if (r < 0)
                                                return r;
                                } else {
                                        r = sd_bus_message_skip(message, "sasb");
                                        if (r < 0)
                                                return r;
                                }

                                r = sd_bus_message_exit_container(message);
                                if (r < 0)
                                        return r;
                        }
                        if (r < 0)
                                return r;

                        r = sd_bus_message_exit_container(message);
                        if (r < 0)
                                return r;

                        r = sd_bus_message_exit_container(message);
                        if (r < 0)
                                return r;
                } else {
                        if (!strcmp(key, "User"))
                                have_user = true;

                        r = sd_bus_message_skip(message, "v");
                        if (r < 0)
                                return r;
                }

                r = sd_bus_message_exit_container(message);
                if (r < 0)
                        return r;
        }
        if (r < 0)
                return r;

        r = sd_bus_message_exit_container(message);
        if (r < 0)
                return r;

        if (have_user)
                fprintf(stderr, "dbus-broker-session: WARNING: User= in service file is ignored\n");

        if (!argv) {
                return sd_bus_error_setf(
                        error,
                        "org.freedesktop.systemd1.InvalidName",
                        "No ExecStart= in transient unit"
                );
        }

        return mock_start_job(message, name, argv, error);
}

static const sd_bus_vtable mock_manager_vtable[] = {
        SD_BUS_VTABLE_START(0),

        SD_BUS_METHOD("Subscribe", NULL, NULL, mock_method_subscribe, 0),
        SD_BUS_METHOD("SetEnvironment", "as", NULL, mock_method_set_environment, 0),
        SD_BUS_METHOD("LoadUnit", "s", "o", mock_method_load_unit, 0),
        SD_BUS_METHOD("StartUnit", "ss", "o", mock_method_start_unit, 0),
        SD_BUS_METHOD("StartTransientUnit", "ssa(sv)a(sa(sv))", "o", mock_method_start_transient_unit, 0),

        SD_BUS_VTABLE_END,
};

static int mock_on_launcher_exit(sd_event_source *source, const siginfo_t *si, void *userdata) {
        /*
         * If the message broker exits, we continue tracking the session
         * controller and allow the session to exit gracefully. In most
         * cases, the session controller will notice the missing bus and
         * initiate termination itself.
         */

        if (si->si_code == CLD_EXITED) {
                fprintf(stderr, "dbus-broker-session: WARNING: message broker exited unexpectedly with %d\n", si->si_status);
        } else if (si->si_code == CLD_KILLED || si->si_code == CLD_DUMPED) {
                fprintf(stderr, "dbus-broker-session: WARNING: message broker was terminated by signal %d\n", si->si_status);
        } else {
                fprintf(stderr, "dbus-broker-session: WARNING: message broker was terminated unexpectedly\n");
        }

        /* The pid was reaped and must not be signalled again. */
        mock.launcher_pid = -1;

        /*
         * In daemon mode there is no session controller, so there is
         * nothing left to wait for.
         */
        if (mock.controller_pid < 0) {
                mock.controller_status = 1 << 8;
                sd_event_exit(mock.event, 0);
        }

        return 0;
}

static int mock_on_signal(sd_event_source *source, const struct signalfd_siginfo *si, void *userdata) {
        /*
         * In daemon mode, SIGTERM and SIGINT tear down the bus and exit
         * cleanly, like dbus-daemon(1) does.
         */
        mock.controller_status = 0;

        if (mock.launcher_pid >= 0)
                kill(mock.launcher_pid, SIGTERM);

        sd_event_exit(mock.event, 0);
        return 0;
}

static int mock_on_controller_exit(sd_event_source *source, const siginfo_t *si, void *userdata) {
        if (si->si_code == CLD_EXITED) {
                mock.controller_status = si->si_status << 8;
        } else if (si->si_code == CLD_KILLED || si->si_code == CLD_DUMPED) {
                mock.controller_status = si->si_status;
        } else {
                mock.controller_status = -1;
        }

        /* The session is done, tear down the message broker. */
        if (mock.launcher_pid >= 0)
                kill(mock.launcher_pid, SIGTERM);

        sd_event_exit(mock.event, 0);
        return 0;
}

/**
 * session_mock_boot() - boot the systemd mock on a bus
 * @bus_address:         address of the bus to serve
 * @system_bus:          whether the bus is a system bus
 * @config_file:         configuration file of the bus, or NULL for default
 *
 * This connects to the specified bus and acquires the well-known name
 * org.freedesktop.systemd1. It blocks until the name is acquired, and thus
 * requires the bus to be up and running.
 *
 * The service files for unit resolution are read from the service
 * directories of the given configuration file, like the launcher does.
 *
 * The mock is served from the event loop that session_mock_supervise()
 * runs. It must be called before the session controller is spawned, so no
 * activation can race the name acquisition.
 *
 * Return: 0 on success, negative error code on failure.
 */
int session_mock_boot(const char *bus_address, bool system_bus, const char *config_file) {
        int r;

        if (mock.booted)
                return 0;

        r = sd_bus_new(&mock.bus);
        if (r < 0)
                return r;

        r = sd_bus_set_bus_client(mock.bus, true);
        if (r < 0)
                goto error;

        r = sd_bus_set_address(mock.bus, bus_address);
        if (r < 0)
                goto error;

        r = sd_bus_start(mock.bus);
        if (r < 0)
                goto error;

        r = sd_bus_request_name(mock.bus, "org.freedesktop.systemd1", 0);
        if (r < 0)
                goto error;

        r = sd_event_new(&mock.event);
        if (r < 0)
                goto error;

        r = sd_bus_attach_event(mock.bus, mock.event, SD_EVENT_PRIORITY_NORMAL);
        if (r < 0)
                goto error;

        r = sd_bus_add_object_vtable(
                mock.bus,
                NULL,
                "/org/freedesktop/systemd1",
                "org.freedesktop.systemd1.Manager",
                mock_manager_vtable,
                NULL
        );
        if (r < 0)
                goto error;

        mock.address = strdup(bus_address);
        if (!mock.address) {
                r = -ENOMEM;
                goto error;
        }

        mock.system_bus = system_bus;

        /*
         * The service files are resolved from the service directories of
         * the very same configuration file the launcher uses. If none was
         * given, the launcher falls back to the standard configuration.
         */
        mock.config_file = strdup(config_file ?: (system_bus ? "/usr/share/dbus-1/system.conf"
                                                             : "/usr/share/dbus-1/session.conf"));
        if (!mock.config_file) {
                r = -ENOMEM;
                goto error;
        }

        r = mock_load_servicedirs();
        if (r > 0)
                fprintf(stderr, "dbus-broker-session: WARNING: Invalid configuration file '%s'\n", mock.config_file);
        else if (r < 0)
                fprintf(stderr, "dbus-broker-session: WARNING: Cannot resolve service directories: %s\n", strerror(-r));

        mock.booted = true;
        return 0;

error:
        mock.event = sd_event_unref(mock.event);
        mock.bus = sd_bus_unref(mock.bus);
        return r;
}

/**
 * session_mock_supervise() - serve the mock and supervise the session
 * @launcher_pid:        pid of the message broker launcher
 * @controller_pid:      pid of the session controller
 * @wait_status:         output for the wait-status of the controller
 *
 * This runs the event loop serving the systemd mock, until the session
 * controller exits. The exit of the session controller is reported in
 * @wait_status, in the format of waitpid(2). When it exits, the message
 * broker is torn down.
 *
 * The exit of the message broker is reported as warning, but the session
 * controller is still tracked, and its exit reported normally.
 *
 * Return: 0 on success, negative error code on failure.
 */
int session_mock_supervise(int32_t launcher_pid, int32_t controller_pid, int32_t *wait_status) {
        int r;

        if (!mock.booted)
                return -EINVAL;

        mock.launcher_pid = launcher_pid;
        mock.controller_pid = controller_pid;

        r = sd_event_add_child(mock.event, NULL, launcher_pid, WEXITED, mock_on_launcher_exit, NULL);
        if (r < 0)
                return r;

        if (controller_pid < 0) {
                /*
                 * Daemon mode: there is no session controller, so the loop
                 * ends on SIGTERM/SIGINT, or when the launcher exits. The
                 * signals must be blocked for the signal sources, and are
                 * reset by the spawned services.
                 */
                sigset_t mask;

                sigemptyset(&mask);
                sigaddset(&mask, SIGTERM);
                sigaddset(&mask, SIGINT);
                sigprocmask(SIG_BLOCK, &mask, NULL);

                r = sd_event_add_signal(mock.event, NULL, SIGTERM, mock_on_signal, NULL);
                if (r < 0)
                        return r;

                r = sd_event_add_signal(mock.event, NULL, SIGINT, mock_on_signal, NULL);
                if (r < 0)
                        return r;
        } else {
                r = sd_event_add_child(mock.event, NULL, controller_pid, WEXITED, mock_on_controller_exit, NULL);
                if (r < 0)
                        return r;
        }

        r = sd_event_loop(mock.event);
        if (r < 0)
                return r;

        *wait_status = mock.controller_status;
        return 0;
}
