#define _GNU_SOURCE
#include <errno.h>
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
    const char *script_path,
    int shutdown_read_fd
) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return -1;
    }
    if (pid == 0) {
        // Clear supplementary groups first while still privileged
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

        // Duplicate shutdown pipe read end to FD 3 if needed
        if (shutdown_read_fd != 3) {
            if (dup2(shutdown_read_fd, 3) < 0) {
                _exit(116);
            }
            close(shutdown_read_fd);
        }

        char *const argv[] = {
            "/usr/local/bin/bun",
            "run",
            (char *)script_path,
            NULL
        };
        execv("/usr/local/bin/bun", argv);
        fprintf(stderr, "[launcher] %s execv failed: %s\n", role, strerror(errno));
        _exit(117);
    }
    return pid;
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    int pipe_fds[2];
    if (pipe(pipe_fds) != 0) {
        perror("pipe");
        return 1;
    }

    const uid_t app_uid = 10001;
    const gid_t app_gid = 10001;
    const uid_t worker_uid = 10002;
    const gid_t worker_gid = 10002;

    const char *run_intruder = getenv("POC_RUN_INTRUDER");
    int intruder_enabled = (run_intruder && strcmp(run_intruder, "1") == 0);

    const char *worker_script = getenv("POC_WORKER_SCRIPT");
    if (!worker_script) worker_script = "/app/poc-worker.ts";
    const char *app_script = getenv("POC_APP_SCRIPT");
    if (!app_script) app_script = "/app/poc-app.ts";

    fprintf(stderr, "[launcher] PID=%d starting signer-worker (uid=%u) and app (uid=%u)\n",
            getpid(), (unsigned)worker_uid, (unsigned)app_uid);

    pid_t worker_pid = spawn_isolated_bun("signer-worker", worker_uid, worker_gid, worker_script, pipe_fds[0]);
    if (worker_pid < 0) return 1;

    // Give worker a moment to bind UDS socket before starting app
    usleep(200000);

    pid_t app_pid = spawn_isolated_bun("app-process", app_uid, app_gid, app_script, pipe_fds[0]);
    if (app_pid < 0) return 1;

    // Optional 3rd UID probe process for negative UDS SO_PEERCRED testing
    pid_t intruder_pid = -1;
    if (intruder_enabled) {
        const char *intruder_script = getenv("POC_INTRUDER_SCRIPT");
        if (!intruder_script) intruder_script = "/app/poc-intruder.ts";
        intruder_pid = spawn_isolated_bun("intruder-probe", 10003, 10003, intruder_script, pipe_fds[0]);
    }

    // Close read end in parent; keep write end to signal shutdown on EOF
    close(pipe_fds[0]);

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
        if (exited == intruder_pid) {
            fprintf(stderr, "[launcher] intruder-probe exited code=%d\n", code);
            intruder_pid = -1;
            continue;
        }
        if (exited == worker_pid) {
            fprintf(stderr, "[launcher] signer-worker exited code=%d (restarts=%d)\n", code, worker_restarts);
            if (!g_shutdown_requested && code != 0 && worker_restarts < 2) {
                worker_restarts++;
                // Respawn worker to validate crash recovery + journal consistency
                int p2[2];
                if (pipe(p2) == 0) {
                    worker_pid = spawn_isolated_bun("signer-worker", worker_uid, worker_gid, worker_script, p2[0]);
                    close(p2[0]);
                    // Intentionally leak/keep p2[1] until exit
                    (void)p2[1];
                    continue;
                }
            }
            worker_pid = -1;
            if (code != 0) exit_code = code;
            break;
        }
        if (exited == app_pid) {
            fprintf(stderr, "[launcher] app-process exited code=%d\n", code);
            app_pid = -1;
            exit_code = code;
            break;
        }
    }

    // Trigger graceful shutdown via shutdown pipe EOF
    close(pipe_fds[1]);

    // Reap remaining children briefly
    for (int i = 0; i < 20; i++) {
        int st = 0;
        pid_t p = waitpid(-1, &st, WNOHANG);
        if (p <= 0) {
            if (errno == ECHILD) break;
            usleep(50000);
        }
    }

    return exit_code;
}
