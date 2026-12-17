/*
*   Platform layer for the dbglogger web server (source/webserver.c)
*
*   Each platform sets:
*     WEB_WORKERS          request threads (0 = the listener thread serves requests itself)
*     WEB_STACK_SIZE       thread stack size in bytes (0 = system default)
*     WEB_HAVE_POLL        1 if poll() works on sockets, else select() is used
*     WEB_DEFAULT_DEVICES  devices listed at "/" by web_simple_handler (NULL = use opendir("/"))
*     WEB_DEVICE_OK(dev)   optional: 1 if a root device is there (default: opendir() works on it)
*     WEB_CLIENT_SNDBUF    send buffer size for each client socket (0 = system default)
*     WEB_DIRENT_DIR(d)    1 if the directory entry is a folder, 0 if not, -1 if the
*                          entry doesn't say (the server then calls stat())
*
*   and the web_thread_* / web_mutex_* / web_cond_* functions: pthreads, except
*   on PS3 (lv2 threads: Apollo PS3 doesn't link PSL1GHT's pthreads port).
*
*   The generic POSIX settings at the end also build on Linux and macOS, for
*   testing the server on a computer.
*
*   Several Makefiles also define __PS4__ (dbglogger.c and systhread.c use it for
*   "has pthreads"), so the real PS4 is checked after every other platform.
*/

#ifndef _DBG_WEB_PORT_H_
#define _DBG_WEB_PORT_H_

#include <errno.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/types.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#if defined(_arch_dreamcast)
// KOS: one SH-4 core and 16 MB of RAM. Two workers, so one slow client (or a
// browser's spare connection that never sends a request) can't hold up the rest.
#define WEB_WORKERS          2
#define WEB_STACK_SIZE       (128*1024)
#define WEB_HAVE_POLL        1
#define WEB_DEFAULT_DEVICES  NULL
// KOS sends up to the whole send buffer (64 KB by default) in one burst, and a
// lost packet then waits for its 2 s retransmit timer: smaller bursts lose less
#define WEB_CLIENT_SNDBUF    (8*1024)
// KOS bind() fails while any socket still holds the port, and ignores
// SO_REUSEADDR: a connection we closed keeps it 30 s (TIME_WAIT), longer with
// unsent data. Keep the listening socket after a stop, so a restart on the same
// port needs no bind().
#define WEB_KEEP_LISTENER    1

#elif defined(__PS2__)
// ps2sdk: lwIP sockets through newlib's fd glue; no poll()
#define WEB_WORKERS          2
#define WEB_STACK_SIZE       (256*1024)
#define WEB_HAVE_POLL        0
#define WEB_CLIENT_SNDBUF    0
static const char* web_ps2_devices[] = { "mc0:", "mc1:", "mass:", NULL };
#define WEB_DEFAULT_DEVICES  web_ps2_devices
// ps2sdk doesn't fill in d_type
#define WEB_DIRENT_DIR(d)    (-1)

#elif defined(__PSP__)
// pspsdk: no poll(), but select() works on sockets. Thread stacks come from
// the memory the app's heap leaves (512 KB by default: see
// PSP_HEAP_THRESHOLD_SIZE_KB). If the workers can't be created there, the
// listener serves the requests itself, as dbglogger's first PSP server did.
#define WEB_WORKERS          2
#define WEB_STACK_SIZE       (64*1024)
#define WEB_HAVE_POLL        0
#define WEB_CLIENT_SNDBUF    0
static const char* web_psp_devices[] = { "ms0:", "ef0:", NULL };
#define WEB_DEFAULT_DEVICES  web_psp_devices
// opendir("ef0:/") can succeed on models without internal storage (every PSP
// but the Go), and reading that folder then crashes: ask the device itself
#include <string.h>
#include <pspiofilemgr.h>
static inline int web_psp_device_ok(const char* dev)
{
	SceDevInf inf;
	SceDevctlCmd cmd = { .dev_inf = &inf };

	memset(&inf, 0, sizeof(SceDevInf));
	return (sceIoDevctl(dev, SCE_PR_GETDEV, &cmd, sizeof(SceDevctlCmd), NULL, 0) >= 0);
}
#define WEB_DEVICE_OK(dev)   web_psp_device_ok(dev)
// d_type isn't filled in by every file system: ask stat() (sceIoGetstat)
#define WEB_DIRENT_DIR(d)    (-1)

#elif defined(__PSVITA__)
#include <psp2/io/stat.h>
#define WEB_WORKERS          2
#define WEB_STACK_SIZE       (64*1024)
#define WEB_HAVE_POLL        1
#define WEB_CLIENT_SNDBUF    0
static const char* web_vita_devices[] = {
	"gro0:", "grw0:", "imc0:", "os0:", "pd0:", "sa0:", "sd0:", "tm0:",
	"ud0:", "uma0:", "ur0:", "ux0:", "vd0:", "vs0:", "xmc0:", "host0:", NULL };
#define WEB_DEFAULT_DEVICES  web_vita_devices
// a device is there if stat() works on it ("ux0:"), as the first Vita server did
#include <sys/stat.h>
static inline int web_vita_device_ok(const char* dev)
{
	struct stat st;
	return (stat(dev, &st) == 0);
}
#define WEB_DEVICE_OK(dev)   web_vita_device_ok(dev)
// no d_type: the entry has its SceIoStat
#define WEB_DIRENT_DIR(d)    (SCE_S_ISDIR((d)->d_stat.st_mode) ? 1 : 0)

#elif defined(__PPU__)
// PS3 (PSL1GHT): poll() is in <net/poll.h>; d_type is filled in, but there's no DT_UNKNOWN
#define WEB_WORKERS          4
#define WEB_STACK_SIZE       (64*1024)
#define WEB_HAVE_POLL        1
#define WEB_DEFAULT_DEVICES  NULL
#define WEB_CLIENT_SNDBUF    0
#define WEB_DIRENT_DIR(d)    (((d)->d_type == DT_DIR) ? 1 : 0)

#elif defined(__PS4__)
// PS4 (OpenOrbis)
#define WEB_WORKERS          4
#define WEB_STACK_SIZE       0
#define WEB_HAVE_POLL        1
#define WEB_DEFAULT_DEVICES  NULL
#define WEB_CLIENT_SNDBUF    0

#else
// other POSIX systems (Linux, macOS: for local testing)
#define WEB_WORKERS          4
#define WEB_STACK_SIZE       0
#define WEB_HAVE_POLL        1
#define WEB_DEFAULT_DEVICES  NULL
#ifndef WEB_CLIENT_SNDBUF
#  define WEB_CLIENT_SNDBUF  0
#endif
#endif

#ifndef WEB_KEEP_LISTENER
#define WEB_KEEP_LISTENER    0
#endif

// d_type when the platform has it, else stat()
#ifndef WEB_DIRENT_DIR
#  if defined(DT_DIR) && defined(DT_UNKNOWN)
#    define WEB_DIRENT_DIR(d)  (((d)->d_type == DT_UNKNOWN) ? -1 : ((d)->d_type == DT_DIR) ? 1 : 0)
#  else
#    define WEB_DIRENT_DIR(d)  (-1)
#  endif
#endif

static inline void web_close(int fd)
{
	shutdown(fd, SHUT_RDWR);
	close(fd);
}

// ---------------------------------------------------------------------------
// Threads
// ---------------------------------------------------------------------------
#if defined(__PPU__)
#include <stdlib.h>
#include <sys/thread.h>
#include <sys/mutex.h>
#include <sys/cond.h>

typedef sys_ppu_thread_t web_thread_t;
typedef sys_mutex_t      web_mutex_t;
typedef sys_cond_t       web_cond_t;

typedef struct {
	void* (*func)(void*);
	void* arg;
} web_ppu_start_t;

// lv2 threads return nothing and must end with sysThreadExit()
static void web_ppu_thread(void* arg)
{
	web_ppu_start_t start = *(web_ppu_start_t*) arg;

	free(arg);
	start.func(start.arg);
	sysThreadExit(0);
}

static inline int web_thread_create(web_thread_t* thread, void* (*func)(void*), void* arg)
{
	web_ppu_start_t* start = malloc(sizeof(web_ppu_start_t));

	if (!start)
		return 0;

	start->func = func;
	start->arg = arg;
	if (sysThreadCreate(thread, web_ppu_thread, start, 1002, WEB_STACK_SIZE, THREAD_JOINABLE, "web") != 0)
	{
		free(start);
		return 0;
	}

	return 1;
}

static inline void web_thread_join(web_thread_t thread)
{
	u64 ret;

	sysThreadJoin(thread, &ret);
}

static inline void web_mutex_init(web_mutex_t* m)
{
	sys_mutex_attr_t attr;

	sysMutexAttrInitialize(attr);
	sysMutexCreate(m, &attr);
}

// an lv2 condition variable is tied to its mutex when it's created
static inline void web_cond_init(web_cond_t* c, web_mutex_t* m)
{
	sys_cond_attr_t attr;

	sysCondAttrInitialize(attr);
	sysCondCreate(c, *m, &attr);
}

#define web_mutex_destroy(m)  sysMutexDestroy(*(m))
#define web_mutex_lock(m)     sysMutexLock(*(m), 0)
#define web_mutex_unlock(m)   sysMutexUnlock(*(m))
#define web_cond_destroy(c)   sysCondDestroy(*(c))
#define web_cond_wait(c, m)   sysCondWait(*(c), 0)
#define web_cond_signal(c)    sysCondSignal(*(c))
#define web_cond_broadcast(c) sysCondBroadcast(*(c))

#else
#include <pthread.h>

typedef pthread_t       web_thread_t;
typedef pthread_mutex_t web_mutex_t;
typedef pthread_cond_t  web_cond_t;

static inline int web_thread_create(web_thread_t* thread, void* (*func)(void*), void* arg)
{
	int ret;
	pthread_attr_t attr;

	pthread_attr_init(&attr);
	if (WEB_STACK_SIZE)
		pthread_attr_setstacksize(&attr, WEB_STACK_SIZE);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_JOINABLE);

	ret = pthread_create(thread, &attr, func, arg);
	pthread_attr_destroy(&attr);

	return (ret == 0);
}

static inline void web_thread_join(web_thread_t thread)
{
	pthread_join(thread, NULL);
}

#define web_mutex_init(m)     pthread_mutex_init(m, NULL)
#define web_mutex_destroy(m)  pthread_mutex_destroy(m)
#define web_mutex_lock(m)     pthread_mutex_lock(m)
#define web_mutex_unlock(m)   pthread_mutex_unlock(m)
#define web_cond_init(c, m)   pthread_cond_init(c, NULL)
#define web_cond_destroy(c)   pthread_cond_destroy(c)
#define web_cond_wait(c, m)   pthread_cond_wait(c, m)
#define web_cond_signal(c)    pthread_cond_signal(c)
#define web_cond_broadcast(c) pthread_cond_broadcast(c)
#endif

// ---------------------------------------------------------------------------
// Sockets
// ---------------------------------------------------------------------------
#if WEB_HAVE_POLL
#  if defined(__PPU__)
#    include <net/poll.h>
#  else
#    include <poll.h>
#  endif
#else
#  include <sys/time.h>
#  include <sys/select.h>
#endif

// Address to listen on: INADDR_ANY, or e.g. -DWEB_BIND_ADDR=INADDR_LOOPBACK for local tests
#ifndef WEB_BIND_ADDR
#  define WEB_BIND_ADDR  INADDR_ANY
#endif

#ifdef MSG_NOSIGNAL
#  define WEB_SEND_FLAGS  MSG_NOSIGNAL
#else
#  define WEB_SEND_FLAGS  0
#endif

// Non-blocking sends, so a stalled client can time out. Without MSG_DONTWAIT
// send() blocks as usual.
#ifdef MSG_DONTWAIT
#  define WEB_SEND_NOWAIT  MSG_DONTWAIT
#else
#  define WEB_SEND_NOWAIT  0
#endif

static inline int web_would_block(void)
{
	return (errno == EWOULDBLOCK || errno == EAGAIN);
}

// Waits until fd is readable: > 0 readable, 0 on timeout, < 0 on error
static inline int web_wait_readable(int fd, int timeout_ms)
{
#if WEB_HAVE_POLL
	struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };

	return poll(&pfd, 1, timeout_ms);
#else
	fd_set rfds;
	struct timeval tv = { .tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000 };

	FD_ZERO(&rfds);
	FD_SET(fd, &rfds);
	return select(fd + 1, &rfds, NULL, NULL, &tv);
#endif
}

// Waits until fd can take more data: > 0 writable, 0 on timeout, < 0 on error
static inline int web_wait_writable(int fd, int timeout_ms)
{
#if WEB_HAVE_POLL
	struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };

	return poll(&pfd, 1, timeout_ms);
#else
	fd_set wfds;
	struct timeval tv = { .tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000 };

	FD_ZERO(&wfds);
	FD_SET(fd, &wfds);
	return select(fd + 1, NULL, &wfds, NULL, &tv);
#endif
}

#endif /* !_DBG_WEB_PORT_H_ */
