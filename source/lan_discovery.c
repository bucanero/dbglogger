/*
*   dbglogger LAN discovery: see lan_discovery.h
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "lan_discovery.h"

#if defined(__PPU__)
#  include <net/socket.h>       // SO_NBIO: PSL1GHT's fcntl() doesn't handle sockets
#  include <net/net.h>          // net_errno
#else
#  include <fcntl.h>
#endif

// ps2sdk and pspsdk have no poll(), but select() works on sockets (as in
// dbglogger's web_port.h); the other platforms use poll()
#if defined(_EE) || defined(__PS2__) || defined(__PSP__)
#  define LAN_DISC_HAVE_POLL  0
#  include <sys/select.h>
#else
#  define LAN_DISC_HAVE_POLL  1
#  if defined(__PPU__)
#    include <net/poll.h>
#  else
#    include <poll.h>
#  endif
#endif

static int disc_port = LAN_DISC_DEFAULT_PORT;
static char probe_tag[LAN_DISC_TAG_LEN] = LAN_DISC_DEFAULT_PROBE_TAG;
static char reply_tag[LAN_DISC_TAG_LEN] = LAN_DISC_DEFAULT_REPLY_TAG;

void lan_disc_setup(int port, const char* probe, const char* reply)
{
	disc_port = (port > 0 && port < 65536) ? port : LAN_DISC_DEFAULT_PORT;
	snprintf(probe_tag, sizeof(probe_tag), "%s", (probe && probe[0]) ? probe : LAN_DISC_DEFAULT_PROBE_TAG);
	snprintf(reply_tag, sizeof(reply_tag), "%s", (reply && reply[0]) ? reply : LAN_DISC_DEFAULT_REPLY_TAG);
}

int lan_disc_port(void)
{
	return disc_port;
}

static int wait_fd(int fd, int timeout_ms, int write)
{
#if LAN_DISC_HAVE_POLL
	struct pollfd pfd = { .fd = fd, .events = write ? POLLOUT : POLLIN, .revents = 0 };

	return poll(&pfd, 1, timeout_ms);
#else
	fd_set fds;
	struct timeval tv = { .tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000 };

	FD_ZERO(&fds);
	FD_SET(fd, &fds);
	return select(fd + 1, write ? NULL : &fds, write ? &fds : NULL, NULL, &tv);
#endif
}

static int wait_readable(int fd, int timeout_ms)
{
	return wait_fd(fd, timeout_ms, 0);
}


/*
 * recvfrom() that always fills in the sender's address. PSL1GHT's recvfrom()
 * hands the kernel its own uninitialized length variable instead of *fromlen,
 * so on a real PS3 the address can come back empty (0.0.0.0) and replies go
 * nowhere: there, call the lv2 syscall with the length set.
 */
static int recv_from(int fd, char* buf, size_t len, struct sockaddr_in* from)
{
	socklen_t flen = sizeof(*from);

	memset(from, 0, sizeof(*from));
#if defined(__PPU__)
	{
		s32 ret = sysNetRecvfrom(fd & ~SOCKET_FD_MASK, buf, len, 0, (struct sockaddr*)from, &flen);
		return (ret < 0) ? -1 : ret;
	}
#else
	return recvfrom(fd, buf, len, 0, (struct sockaddr*)from, &flen);
#endif
}

static long long now_ms(void)
{
	struct timeval tv;

	gettimeofday(&tv, NULL);
	return (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

// Dotted quad <-> host-order address, without inet_* (not on every SDK)
static int parse_ip(const char* s, unsigned int* out)
{
	unsigned int a, b, c, d;

	if (!s || sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4 || a > 255 || b > 255 || c > 255 || d > 255)
		return 0;

	*out = (a << 24) | (b << 16) | (c << 8) | d;
	return 1;
}

static void format_ip(unsigned int ip, char* out)
{
	snprintf(out, 16, "%u.%u.%u.%u", (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
}

static void make_addr(struct sockaddr_in* sa, unsigned int ip, unsigned short port)
{
	memset(sa, 0, sizeof(*sa));
	sa->sin_family = AF_INET;
	sa->sin_port = htons(port);
	sa->sin_addr.s_addr = htonl(ip);
}

// The value of "key=" in a message, copied to out (up to the next space)
static int get_field(const char* msg, const char* key, char* out, size_t len)
{
	size_t klen = strlen(key);
	const char* p = msg;

	while ((p = strstr(p, key)) != NULL)
	{
		if (p == msg || p[-1] == ' ')
		{
			size_t n = 0;

			p += klen;
			while (p[n] && p[n] != ' ' && n + 1 < len)
				n++;
			memcpy(out, p, n);
			out[n] = 0;
			return 1;
		}
		p += klen;
	}
	return 0;
}

// After a non-blocking connect() fails: is the connection still being made?
// Any other error is final. errno 0 means a stack that doesn't report one:
// wait, and let SO_ERROR tell.
static int connect_pending(void)
{
#if defined(__PPU__)
	// PSL1GHT reports socket errors in net_errno, with its own codes
	int e = net_errno;

	if (e == NET_EINPROGRESS || e == NET_EALREADY || e == NET_EWOULDBLOCK)
		return 1;
#endif
	return (errno == 0 || errno == EINPROGRESS || errno == EALREADY || errno == EWOULDBLOCK || errno == EAGAIN);
}

int lan_disc_tcp_check(const char* ip, int port, int timeout_ms)
{
	struct sockaddr_in sa;
	unsigned int addr;
	int fd, on = 1, ok = 0;

	if (!parse_ip(ip, &addr) || (fd = socket(AF_INET, SOCK_STREAM, 0)) < 0)
		return 0;

	// non-blocking, so the wait below bounds the connect: a blocking one can
	// wait for the system's TCP timeout, or forever (RPCS3)
#if defined(__PPU__)
	setsockopt(fd, SOL_SOCKET, SO_NBIO, &on, sizeof(on));
#else
	(void) on;
	fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
#endif

	make_addr(&sa, addr, (unsigned short) port);
	errno = 0;
	if (connect(fd, (struct sockaddr*)&sa, sizeof(sa)) == 0)
		ok = 1;
	// failed at once (no route, refused, ...): don't wait. Some stacks then
	// report the socket writable with no error in SO_ERROR (Linux, for
	// 255.255.255.255), which would read as connected.
	else if (connect_pending() && wait_fd(fd, timeout_ms, 1) > 0)
	{
		int err = -1;
		socklen_t len = sizeof(err);

		// writable: connected, or the connection failed (refused)
		ok = (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char*)&err, &len) == 0 && err == 0);
	}

	close(fd);
	return ok;
}

int lan_disc_get_field(const char* info, const char* key, char* out, size_t len)
{
	char k[32];
	const char* p;

	if (!info || !len)
		return 0;

	snprintf(k, sizeof(k), "%s=", key);
	if (strcmp(key, "name") != 0)
		return get_field(info, k, out, len);

	// name= is the last field, and its value runs to the end (it may have spaces)
	for (p = strstr(info, k); p && p != info && p[-1] != ' '; p = strstr(p + 1, k))
		;
	if (!p)
		return 0;

	snprintf(out, len, "%s", p + strlen(k));
	return 1;
}

static void send_probe(int fd, unsigned int dest, const char* via, const char* id, const char* info)
{
	char msg[256];
	struct sockaddr_in sa;
	int len = snprintf(msg, sizeof(msg), "%sid=%s via=%s %s", probe_tag, id, via, info);

	if (len >= (int) sizeof(msg))
		len = sizeof(msg) - 1;

	make_addr(&sa, dest, (unsigned short) disc_port);
	sendto(fd, msg, len, 0, (struct sockaddr*)&sa, sizeof(sa));
}

// A reply to our probes: adds its sender to `hosts` (once per IP). Returns the new count.
static int add_reply(const char* msg, const struct sockaddr_in* from, lan_disc_host_t* hosts, int n, int max)
{
	const char* info;
	char src[16];

	if (strncmp(msg, reply_tag, strlen(reply_tag)) != 0 || n >= max)
		return n;

	format_ip(ntohl(from->sin_addr.s_addr), src);
	for (int i = 0; i < n; i++)
		if (strcmp(hosts[i].ip, src) == 0)
			return n;

	// skip "id=<hex> " to keep only the info part
	info = msg + strlen(reply_tag);
	if (strncmp(info, "id=", 3) == 0 && strchr(info, ' '))
		info = strchr(info, ' ') + 1;

	strcpy(hosts[n].ip, src);
	snprintf(hosts[n].info, LAN_DISC_INFO_LEN, "%.*s", LAN_DISC_INFO_LEN - 1, info);
	return n + 1;
}

int lan_disc_search(const char* info, const char* my_ip, const char* netmask,
                    int duration_ms, int interval_ms, lan_disc_host_t* hosts, int max_hosts)
{
	unsigned int ip = 0, mask = 0xFFFFFF00, bcast;
	struct sockaddr_in sa;
	char id[20];
	int fd, on = 1, count = 0;
	long long start, next_probe;

	parse_ip(my_ip, &ip);
	if (netmask)
		parse_ip(netmask, &mask);
	bcast = (ip & mask) | ~mask;

	start = now_ms();
	snprintf(id, sizeof(id), "%08x", (unsigned int)(ip ^ (unsigned int)(start * 2654435761u) ^ (unsigned int)rand()));

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return -1;

	// KOS doesn't have SO_BROADCAST everywhere (and lets broadcasts through anyway)
#ifdef SO_BROADCAST
	setsockopt(fd, SOL_SOCKET, SO_BROADCAST, (const char*)&on, sizeof(on));
#else
	(void) on;
#endif

	// any free port: hosts answer to the port the probe came from
	make_addr(&sa, 0 /* INADDR_ANY */, 0);
	if (bind(fd, (struct sockaddr*)&sa, sizeof(sa)) < 0)
	{
		close(fd);
		return -1;
	}

	next_probe = start;
	for (;;)
	{
		long long now = now_ms();
		int wait;

		if (now - start >= duration_ms)
			break;

		if (now >= next_probe)
		{
			send_probe(fd, 0xFFFFFFFF, "global", id, info ? info : "");
			send_probe(fd, bcast, "subnet", id, info ? info : "");
			next_probe = now + interval_ms;
		}

		wait = (int)(next_probe - now);
		if (wait > (int)(start + duration_ms - now))
			wait = (int)(start + duration_ms - now);
		if (wait > 200)
			wait = 200;
		if (wait < 1)
			wait = 1;

		if (wait_readable(fd, wait) > 0)
		{
			char msg[512];
			struct sockaddr_in from;
			int n = recv_from(fd, msg, sizeof(msg) - 1, &from);

			if (n > 0)
			{
				msg[n] = 0;
				count = add_reply(msg, &from, hosts, count, max_hosts);
			}
		}
	}

	close(fd);
	return count;
}

int lan_disc_responder_open(void)
{
	struct sockaddr_in sa;
	int fd, on = 1;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return -1;

#ifdef SO_REUSEADDR
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char*)&on, sizeof(on));
#else
	(void) on;
#endif
	make_addr(&sa, 0 /* INADDR_ANY */, (unsigned short) disc_port);
	if (bind(fd, (struct sockaddr*)&sa, sizeof(sa)) < 0)
	{
		close(fd);
		return -1;
	}

	return fd;
}

int lan_disc_responder_poll(int fd, const char* info, int timeout_ms)
{
	static char id[20];
	char msg[512], reply[256];
	struct sockaddr_in from;
	int n, len;

	if (!id[0])
		snprintf(id, sizeof(id), "%08x", (unsigned int)(now_ms() * 2654435761u) ^ (unsigned int)rand());

	n = wait_readable(fd, timeout_ms);
	if (n <= 0)
		return n;

	n = recv_from(fd, msg, sizeof(msg) - 1, &from);
	if (n < 0)
		return -1;
	if (n == 0)
		return 0;

	msg[n] = 0;
	if (strncmp(msg, probe_tag, strlen(probe_tag)) != 0)
		return 0;

	// answer the prober directly (unicast), at the port it sent from
	len = snprintf(reply, sizeof(reply), "%sid=%s %s", reply_tag, id, info);
	if (len >= (int) sizeof(reply))
		len = sizeof(reply) - 1;
	// a failed or partial send is an error too
	return (sendto(fd, reply, len, 0, (const struct sockaddr*)&from, sizeof(from)) == len) ? 1 : -1;
}

void lan_disc_responder_close(int fd)
{
	if (fd >= 0)
		close(fd);
}

#ifdef LAN_DISC_STANDALONE
// A computer build, to look for hosts (or test against lan_discovery.py):
//   cc -DLAN_DISC_STANDALONE -I../include lan_discovery.c -o lan_discovery
//   ./lan_discovery <my-ip> [netmask] [seconds] [port] [probe-tag] [reply-tag]
// e.g. Apollo's hosts: ./lan_discovery 192.168.1.10 255.255.255.0 4 8099 "APOLLO? 1 " "APOLLO! 1 "
int main(int argc, char** argv)
{
	lan_disc_host_t hosts[16];
	int n, secs = (argc > 3) ? atoi(argv[3]) : 4;

	if (argc < 2)
	{
		fprintf(stderr, "usage: %s <my-ip> [netmask] [seconds] [port] [probe-tag] [reply-tag]\n", argv[0]);
		return 1;
	}

	lan_disc_setup((argc > 4) ? atoi(argv[4]) : 0, (argc > 5) ? argv[5] : NULL, (argc > 6) ? argv[6] : NULL);

	srand((unsigned int)now_ms());
	n = lan_disc_search("plat=PC name=lan_discovery.c", argv[1], (argc > 2) ? argv[2] : NULL, secs * 1000, 1000, hosts, 16);
	if (n < 0)
	{
		perror("socket");
		return 1;
	}

	printf("%d host(s)\n", n);
	for (int i = 0; i < n; i++)
		printf("  %-15s  %s\n", hosts[i].ip, hosts[i].info);
	return 0;
}
#endif
