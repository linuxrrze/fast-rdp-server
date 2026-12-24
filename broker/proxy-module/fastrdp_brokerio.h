/* SPDX-License-Identifier: Apache-2.0
 * SPDX-FileCopyrightText: 2026 Marcel Ritter <marcel@linux-ng.de> */
/* Reaching fastrdp-brokerd's Unix socket within a deadline (fastrdp_plugin.c broker_call()):
 * connect and the request's bytes on a non-blocking socket, each wait bounded by the
 * deadline (CLOCK_MONOTONIC) and ended early by the caller's abort descriptors (the proxy's
 * abort event, the front client's socket). A blocking connect() to an AF_UNIX stream socket
 * waits without limit while the listener's backlog is full (a broker that hangs or is
 * stopped), and a blocking send() while its receive buffer is: the proxy's thread would
 * stay there whatever [FastRDP] Timeout says and although the client is gone. libc only
 * (tests/proxy-module/test_brokerio.c). */
#ifndef FASTRDP_BROKERIO_H
#define FASTRDP_BROKERIO_H

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define FASTRDP_BROKERIO_OK 1
#define FASTRDP_BROKERIO_FAILED 0     /* errno tells why */
#define FASTRDP_BROKERIO_TIMED_OUT -1 /* the deadline passed */
#define FASTRDP_BROKERIO_ABORTED -2   /* an abort descriptor reported an event */

#define FASTRDP_BROKERIO_MAX_ABORT 8 /* abort descriptors watched, at most */
#define FASTRDP_BROKERIO_RETRY_MS 50 /* between connects while the backlog is full */

/* Milliseconds until the deadline; <= 0 once it passed. */
static long fastrdp_brokerio_ms_left(const struct timespec* deadline)
{
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return (long)(deadline->tv_sec - now.tv_sec) * 1000 +
	       (deadline->tv_nsec - now.tv_nsec) / 1000000;
}

/* Waits until fd reports one of `events` (or an error); with fd < 0 and max_ms > 0 it only
 * waits max_ms milliseconds (a pause that the deadline and the abort descriptors still
 * end). abort[0..nabort): descriptors with their own events set; any event on one of them
 * ends the wait. */
static int fastrdp_brokerio_wait(int fd, short events, const struct pollfd* abort, nfds_t nabort,
                                 const struct timespec* deadline, long max_ms)
{
	struct pollfd fds[1 + FASTRDP_BROKERIO_MAX_ABORT];
	if (!abort)
		nabort = 0;
	if (nabort > FASTRDP_BROKERIO_MAX_ABORT)
		nabort = FASTRDP_BROKERIO_MAX_ABORT;
	for (;;)
	{
		long left = fastrdp_brokerio_ms_left(deadline);
		if (left <= 0)
			return FASTRDP_BROKERIO_TIMED_OUT;
		if (max_ms > 0 && left > max_ms)
			left = max_ms;
		fds[0] = (struct pollfd){ .fd = fd, .events = events };
		for (nfds_t i = 0; i < nabort; i++)
		{
			fds[1 + i] = abort[i];
			fds[1 + i].revents = 0;
		}
		const int pr = poll(fds, 1 + nabort, (int)left);
		if (pr < 0 && errno == EINTR)
			continue;
		if (pr < 0)
			return FASTRDP_BROKERIO_FAILED;
		for (nfds_t i = 0; i < nabort; i++)
			if (fds[1 + i].revents)
				return FASTRDP_BROKERIO_ABORTED;
		if (pr > 0 || max_ms > 0)
			return FASTRDP_BROKERIO_OK;
	}
}

/* Connects a new non-blocking AF_UNIX stream socket (close-on-exec) to `path`. On
 * FASTRDP_BROKERIO_OK *out_fd is the connected socket, otherwise -1. */
static int fastrdp_brokerio_connect(const char* path, const struct pollfd* abort, nfds_t nabort,
                                    const struct timespec* deadline, int* out_fd)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	*out_fd = -1;
	if (!path || strlen(path) >= sizeof(addr.sun_path))
	{
		errno = ENAMETOOLONG;
		return FASTRDP_BROKERIO_FAILED;
	}
	strcpy(addr.sun_path, path);
	const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0)
		return FASTRDP_BROKERIO_FAILED;
	for (;;)
	{
		int rc = FASTRDP_BROKERIO_FAILED;
		if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) == 0 || errno == EISCONN)
			break;
		if (errno == EINTR)
			continue;
		if (errno == EAGAIN)
		{
			/* the listener's backlog is full: nothing to poll for, try again shortly */
			rc = fastrdp_brokerio_wait(-1, 0, abort, nabort, deadline, FASTRDP_BROKERIO_RETRY_MS);
			if (rc == FASTRDP_BROKERIO_OK)
				continue;
		}
		else if (errno == EINPROGRESS || errno == EALREADY)
		{
			rc = fastrdp_brokerio_wait(fd, POLLOUT, abort, nabort, deadline, 0);
			if (rc == FASTRDP_BROKERIO_OK)
			{
				int err = 0;
				socklen_t len = sizeof(err);
				if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0)
					break;
				if (err != 0)
					errno = err;
				rc = FASTRDP_BROKERIO_FAILED;
			}
		}
		const int saved = errno;
		(void)close(fd);
		errno = saved;
		return rc;
	}
	*out_fd = fd;
	return FASTRDP_BROKERIO_OK;
}

/* Sends all of buf on the (non-blocking or blocking) socket fd, never raising SIGPIPE. */
static int fastrdp_brokerio_send(int fd, const char* buf, size_t len, const struct pollfd* abort,
                                 nfds_t nabort, const struct timespec* deadline)
{
	while (len > 0)
	{
		const ssize_t n = send(fd, buf, len, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (n >= 0)
		{
			buf += n;
			len -= (size_t)n;
			continue;
		}
		if (errno == EINTR)
			continue;
		if (errno != EAGAIN && errno != EWOULDBLOCK)
			return FASTRDP_BROKERIO_FAILED;
		const int rc = fastrdp_brokerio_wait(fd, POLLOUT, abort, nabort, deadline, 0);
		if (rc != FASTRDP_BROKERIO_OK)
			return rc;
	}
	return FASTRDP_BROKERIO_OK;
}

/* Back to a blocking socket (the reply is read after poll(), short lines written as they
 * are); 0 if that failed. */
static int fastrdp_brokerio_blocking(int fd)
{
	const int flags = fcntl(fd, F_GETFL);
	return flags >= 0 && fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) == 0;
}

#endif /* FASTRDP_BROKERIO_H */
