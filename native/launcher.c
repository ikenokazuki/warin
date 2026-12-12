#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t g_shutdown_requested = 0;

static void handle_signal(int sig) {
    (void)sig;
    g_shutdown_requested = 1;
}

static int drop_all_caps(void) {
    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct data[2];
    memset(&hdr, 0, sizeof(hdr));
    memset(data, 0, sizeof(data));
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    if (syscall(SYS_capset, &hdr, data) != 0) {
        return -1;
    }
    return 0;
}

static pid_t spawn_isolated_bun(
    const char *role,
    uid_t uid,
    gid_t gid,
    const char *entrypoint,
    int shutdown_read_fd
) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return -1;
    }
    if (pid == 0) {
        if (setgroups(0, NULL) != 0) {
            fprintf(stderr, "[launcher] %s setgroups failed: %s\n", role, strerror(errno));
            _exit(111);
        }
        if (setgid(gid) != 0) {
            fprintf(stderr, "[launcher] %s setgid(%u) failed: %s\n", role, (unsigned)gid, strerror(errno));
            _exit(112);
        }
        if (setuid(uid) != 0) {
            fprintf(stderr, "[launcher] %s setuid(%u) failed: %s\n", role, (unsigned)uid, strerror(errno));
            _exit(113);
        }
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            fprintf(stderr, "[launcher] %s prctl(PR_SET_NO_NEW_PRIVS) failed: %s\n", role, strerror(errno));
            _exit(114);
        }
        if (drop_all_caps() != 0) {
            fprintf(stderr, "[launcher] %s capset(0) failed: %s\n", role, strerror(errno));
            _exit(115);
        }

        if (shutdown_read_fd != 3) {
            if (dup2(shutdown_read_fd, 3) < 0) {
                _exit(116);
            }
            close(shutdown_read_fd);
        } else {
            if (fcntl(3, F_SETFD, 0) != 0) {
                _exit(116);
            }
        }
        if (setenv("LAUNCHER_SHUTDOWN_FD", "3", 1) != 0) {
            _exit(118);
        }

        char *const argv[] = {
            "/usr/local/bin/bun",
            "run",
            (char *)entrypoint,
            NULL
        };
        execv("/usr/local/bin/bun", argv);
        fprintf(stderr, "[launcher] %s execv failed: %s\n", role, strerror(errno));
        _exit(117);
    }
    return pid;
}

int main(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    int worker_pipe[2];
    int app_pipe[2];
    if (pipe2(worker_pipe, O_CLOEXEC) != 0 || pipe2(app_pipe, O_CLOEXEC) != 0) {
        perror("pipe2");
        return 1;
    }

    const uid_t app_uid = 10001;
    const gid_t app_gid = 10001;
    const uid_t worker_uid = 10002;
    const gid_t worker_gid = 10002;

    const char *worker_entry = getenv("WORKER_ENTRYPOINT");
    if (!worker_entry) worker_entry = "/app/src/signer-worker.ts";
    const char *app_entry = getenv("APP_ENTRYPOINT");
    if (!app_entry) app_entry = "/app/src/server.ts";
    const char *sock_path = getenv("UDS_SOCKET_PATH");
    if (!sock_path) sock_path = "/run/ipc/signer.sock";

    fprintf(stderr, "[launcher] PID=%d starting signer-worker (uid=%u) and app (uid=%u)\n",
            getpid(), (unsigned)worker_uid, (unsigned)app_uid);

    pid_t worker_pid = spawn_isolated_bun("signer-worker", worker_uid, worker_gid, worker_entry, worker_pipe[0]);
    close(worker_pipe[0]);
    int worker_pipe_write_fd = worker_pipe[1];
    if (worker_pid < 0) {
        close(worker_pipe_write_fd);
        close(app_pipe[0]);
        close(app_pipe[1]);
        return 1;
    }

    // Wait up to 5 seconds for UDS socket creation before launching app
    for (int i = 0; i < 100 && !g_shutdown_requested; i++) {
        if (access(sock_path, F_OK) == 0) break;
        usleep(50000);
    }

    pid_t app_pid = spawn_isolated_bun("app-process", app_uid, app_gid, app_entry, app_pipe[0]);
    close(app_pipe[0]);
    int app_pipe_write_fd = app_pipe[1];
    if (app_pid < 0) {
        close(app_pipe_write_fd);
        close(worker_pipe_write_fd);
        return 1;
    }

    int exit_code = 0;
    int worker_restarts = 0;

    while (!g_shutdown_requested) {
        int status = 0;
        pid_t exited = waitpid(-1, &status, 0);
        if (exited < 0) {
            if (errno == EINTR) continue;
            break;
        }
        int code = WIFEXITED(status) ? WEXITSTATUS(status) : (WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 1);

        if (exited == worker_pid) {
            fprintf(stderr, "[launcher] signer-worker exited code=%d (restarts=%d)\n", code, worker_restarts);
            if (worker_pipe_write_fd >= 0) {
                close(worker_pipe_write_fd);
                worker_pipe_write_fd = -1;
            }
            if (!g_shutdown_requested && worker_restarts < 5) {
                worker_restarts++;
                usleep((unsigned)(100000 * worker_restarts));
                int wp[2];
                if (pipe2(wp, O_CLOEXEC) == 0) {
                    worker_pid = spawn_isolated_bun("signer-worker", worker_uid, worker_gid, worker_entry, wp[0]);
                    close(wp[0]);
                    if (worker_pid >= 0) {
                        worker_pipe_write_fd = wp[1];
                        continue;
                    }
                    close(wp[1]);
                }
            }
            worker_pid = -1;
            exit_code = code != 0 ? code : 1;
            break;
        }
        if (exited == app_pid) {
            fprintf(stderr, "[launcher] app-process exited code=%d\n", code);
            app_pid = -1;
            exit_code = code;
            break;
        }
    }

    if (app_pipe_write_fd >= 0) close(app_pipe_write_fd);
    if (worker_pipe_write_fd >= 0) close(worker_pipe_write_fd);
    for (int i = 0; i < 30; i++) {
        int st = 0;
        pid_t p = waitpid(-1, &st, WNOHANG);
        if (p <= 0) {
            if (errno == ECHILD) break;
            usleep(50000);
        }
    }
    return exit_code;
}
