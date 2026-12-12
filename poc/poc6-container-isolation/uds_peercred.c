#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

int uds_listen(const char *path, uint32_t mode) {
    if (!path || strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return -EINVAL;
    }
    unlink(path);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -errno;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    if (chmod(path, (mode_t)mode) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    if (listen(fd, 32) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    return fd;
}

/**
 * Polls listen_fd for up to timeout_ms, accepts one client, checks SO_PEERCRED.
 * Returns:
 *   >= 0 : accepted client fd (caller must close)
 *   -EAGAIN : no pending connection within timeout
 *   -EACCES : peer UID != expected_uid (connection closed immediately)
 *   < 0 : other -errno
 */
int uds_accept_verified(
    int listen_fd,
    uint32_t expected_uid,
    uint32_t *out_uid,
    uint32_t *out_gid,
    int32_t *out_pid,
    int timeout_ms
) {
    struct pollfd pfd;
    pfd.fd = listen_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;

    int pr = poll(&pfd, 1, timeout_ms);
    if (pr == 0) return -EAGAIN;
    if (pr < 0) return -errno;

    int cfd = accept(listen_fd, NULL, NULL);
    if (cfd < 0) return -errno;

    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
        int err = -errno;
        close(cfd);
        return err;
    }

    if (out_uid) *out_uid = (uint32_t)cred.uid;
    if (out_gid) *out_gid = (uint32_t)cred.gid;
    if (out_pid) *out_pid = (int32_t)cred.pid;

    if ((uint32_t)cred.uid != expected_uid) {
        close(cfd);
        return -EACCES;
    }

    return cfd;
}

int uds_connect(const char *path) {
    if (!path || strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return -EINVAL;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -errno;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    return fd;
}

int uds_write_all(int fd, const uint8_t *buf, uint32_t len) {
    uint32_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        sent += (uint32_t)n;
    }
    return 0;
}

int uds_read_exact(int fd, uint8_t *buf, uint32_t len) {
    uint32_t recvd = 0;
    while (recvd < len) {
        ssize_t n = read(fd, buf + recvd, len - recvd);
        if (n == 0) return -EPIPE;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        recvd += (uint32_t)n;
    }
    return 0;
}

int uds_close(int fd) {
    return close(fd);
}
