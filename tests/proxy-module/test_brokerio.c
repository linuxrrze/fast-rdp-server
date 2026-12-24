/* SPDX-License-Identifier: Apache-2.0
 * SPDX-FileCopyrightText: 2026 Marcel Ritter <marcel@linux-ng.de> */
/* Reaching the broker's socket within a deadline (broker/proxy-module/fastrdp_brokerio.h):
 * a request reaches a listening broker; a broker that does not accept (full backlog) or
 * does not read (full buffer) costs the deadline, not more; an abort descriptor ends
 * either wait at once; a missing socket or a path that is too long fails. libc only.
 * Build and run: make test-proxy-module */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../broker/proxy-module/fastrdp_brokerio.h"

static int failures;

#define CHECK(cond, ...)                \
	do                                  \
	{                                   \
		if (!(cond))                    \
		{                               \
			printf("FAIL %s: ", #cond); \
			printf(__VA_ARGS__);        \
			printf("\n");               \
			failures++;                 \
		}                               \
	} while (0)

static struct timespec in_ms(long ms)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	t.tv_nsec += (ms % 1000) * 1000000L;
	t.tv_sec += ms / 1000 + t.tv_nsec / 1000000000L;
	t.tv_nsec %= 1000000000L;
	return t;
}

static long ms_since(const struct timespec* start)
{
	return -fastrdp_brokerio_ms_left(start);
}

static int listener(const char* path, int backlog)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	strcpy(addr.sun_path, path);
	const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0 || bind(fd, (struct sockaddr*)&addr, sizeof(addr)) != 0 || listen(fd, backlog) != 0)
	{
		perror("listener");
		exit(1);
	}
	return fd;
}

int main(void)
{
	char dir[] = "/tmp/fastrdp-brokerio.XXXXXX";
	if (!mkdtemp(dir))
	{
		perror("mkdtemp");
		return 1;
	}
	char path[64], full[64], none[64];
	(void)snprintf(path, sizeof(path), "%s/broker.sock", dir);
	(void)snprintf(full, sizeof(full), "%s/full.sock", dir);
	(void)snprintf(none, sizeof(none), "%s/none.sock", dir);
	int fd = -1;
	struct timespec dl, start;

	/* a broker that listens: connected without waiting, the request arrives whole */
	const int ls = listener(path, 8);
	dl = in_ms(2000);
	CHECK(fastrdp_brokerio_connect(path, NULL, 0, &dl, &fd) == FASTRDP_BROKERIO_OK, "%s",
	      strerror(errno));
	CHECK(fd >= 0, "%d", fd);
	CHECK(fastrdp_brokerio_send(fd, "{\"op\":\"login\"}", 14, NULL, 0, &dl) == FASTRDP_BROKERIO_OK &&
	          fastrdp_brokerio_send(fd, "\n", 1, NULL, 0, &dl) == FASTRDP_BROKERIO_OK,
	      "%s", strerror(errno));
	const int peer = accept(ls, NULL, NULL);
	char got[32] = { 0 };
	CHECK(peer >= 0 && recv(peer, got, sizeof(got) - 1, 0) == 15, "%s", got);
	CHECK(strcmp(got, "{\"op\":\"login\"}\n") == 0, "%s", got);
	/* the socket is non-blocking until the caller asks for a blocking one */
	CHECK((fcntl(fd, F_GETFL) & O_NONBLOCK) != 0, "non-blocking");
	CHECK(fastrdp_brokerio_blocking(fd), "%s", strerror(errno));
	CHECK((fcntl(fd, F_GETFL) & O_NONBLOCK) == 0, "blocking");
	CHECK((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0, "close-on-exec");

	/* a broker that does not read: once its buffer is full the deadline ends the send */
	char* big = calloc(1, 4 * 1024 * 1024);
	if (!big)
		return 1;
	memset(big, 'x', 4 * 1024 * 1024 - 1);
	dl = in_ms(300);
	clock_gettime(CLOCK_MONOTONIC, &start);
	CHECK(fastrdp_brokerio_send(fd, big, 4 * 1024 * 1024, NULL, 0, &dl) == FASTRDP_BROKERIO_TIMED_OUT,
	      "send to a full buffer");
	CHECK(ms_since(&start) >= 250 && ms_since(&start) < 2000, "%ld ms", ms_since(&start));

	/* ... and an abort descriptor ends it at once */
	int ab[2];
	if (pipe(ab) != 0)
		return 1;
	const struct pollfd abort_fd = { .fd = ab[0], .events = POLLIN };
	(void)!write(ab[1], "x", 1);
	dl = in_ms(5000);
	clock_gettime(CLOCK_MONOTONIC, &start);
	CHECK(fastrdp_brokerio_send(fd, big, 4 * 1024 * 1024, &abort_fd, 1, &dl) == FASTRDP_BROKERIO_ABORTED,
	      "send aborted");
	CHECK(ms_since(&start) < 1000, "%ld ms", ms_since(&start));

	/* the broker closed: an error, not a signal */
	(void)close(peer);
	dl = in_ms(2000);
	CHECK(fastrdp_brokerio_send(fd, big, 4 * 1024 * 1024, NULL, 0, &dl) == FASTRDP_BROKERIO_FAILED,
	      "send to a closed peer");
	(void)close(fd);
	free(big);

	/* a broker that does not accept: fill its backlog, then the deadline ends the connect
	 * (a blocking connect() would wait without limit) */
	const int stuck = listener(full, 0);
	int fillers[16];
	int nfill = 0;
	for (; nfill < 16; nfill++)
	{
		dl = in_ms(120);
		if (fastrdp_brokerio_connect(full, NULL, 0, &dl, &fillers[nfill]) != FASTRDP_BROKERIO_OK)
			break;
	}
	CHECK(nfill >= 1 && nfill < 16, "%d connections before the backlog was full", nfill);
	dl = in_ms(300);
	clock_gettime(CLOCK_MONOTONIC, &start);
	fd = 7;
	CHECK(fastrdp_brokerio_connect(full, NULL, 0, &dl, &fd) == FASTRDP_BROKERIO_TIMED_OUT,
	      "connect to a full backlog");
	CHECK(fd == -1, "%d", fd);
	CHECK(ms_since(&start) >= 250 && ms_since(&start) < 2000, "%ld ms", ms_since(&start));

	/* the abort descriptor ends that wait at once; one that is quiet does not */
	dl = in_ms(5000);
	clock_gettime(CLOCK_MONOTONIC, &start);
	CHECK(fastrdp_brokerio_connect(full, &abort_fd, 1, &dl, &fd) == FASTRDP_BROKERIO_ABORTED,
	      "connect aborted");
	CHECK(ms_since(&start) < 1000, "%ld ms", ms_since(&start));
	char c = 0;
	(void)!read(ab[0], &c, 1);
	dl = in_ms(200);
	CHECK(fastrdp_brokerio_connect(full, &abort_fd, 1, &dl, &fd) == FASTRDP_BROKERIO_TIMED_OUT,
	      "connect with a quiet abort descriptor");

	/* the broker accepts again: the next try gets through within the deadline */
	const int taken = accept(stuck, NULL, NULL);
	dl = in_ms(2000);
	CHECK(fastrdp_brokerio_connect(full, &abort_fd, 1, &dl, &fd) == FASTRDP_BROKERIO_OK, "%s",
	      strerror(errno));
	(void)close(fd);
	(void)close(taken);
	for (int i = 0; i < nfill; i++)
		(void)close(fillers[i]);

	/* no broker: an error with errno, at once */
	dl = in_ms(2000);
	errno = 0;
	CHECK(fastrdp_brokerio_connect(none, NULL, 0, &dl, &fd) == FASTRDP_BROKERIO_FAILED, "no socket");
	CHECK(errno == ENOENT && fd == -1, "%s", strerror(errno));
	(void)close(stuck);
	errno = 0;
	CHECK(fastrdp_brokerio_connect(full, NULL, 0, &dl, &fd) == FASTRDP_BROKERIO_FAILED,
	      "nobody listens");
	CHECK(errno == ECONNREFUSED, "%s", strerror(errno));
	char longpath[200];
	memset(longpath, 'a', sizeof(longpath) - 1);
	longpath[0] = '/';
	longpath[sizeof(longpath) - 1] = '\0';
	CHECK(fastrdp_brokerio_connect(longpath, NULL, 0, &dl, &fd) == FASTRDP_BROKERIO_FAILED &&
	          errno == ENAMETOOLONG,
	      "%s", strerror(errno));

	/* a deadline that passed: nothing waits */
	dl = in_ms(0);
	CHECK(fastrdp_brokerio_wait(-1, 0, NULL, 0, &dl, 50) == FASTRDP_BROKERIO_TIMED_OUT, "passed");

	(void)close(ls);
	(void)close(ab[0]);
	(void)close(ab[1]);
	(void)unlink(path);
	(void)unlink(full);
	(void)rmdir(dir);
	if (failures)
		return 1;
	printf("test_brokerio: ok\n");
	return 0;
}
