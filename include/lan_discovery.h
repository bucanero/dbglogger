/*
*   dbglogger LAN discovery: find other systems running the same app on the
*   LAN, with a UDP broadcast probe and a responder.
*
*   Protocol (plain text, one datagram each, on the discovery port):
*     probe:  "<probe tag>id=<hex> via=<global|subnet> <info>"   sent to broadcast
*     reply:  "<reply tag>id=<hex> <info>"                       sent back to the prober
*   The port and the two tags are set with lan_disc_setup(), so each app
*   speaks its own protocol and ignores the others'. The defaults are UDP
*   port 18195 and the tags "DBGLOGGER? 1 " and "DBGLOGGER! 1 ".
*
*   <info> is up to the app: by convention key=value words, e.g.
*     "plat=PS3 port=8080 app=1.0 name=My PS3"
*   with name= (the system name) last: lan_disc_get_field() takes its value to
*   the end of the message, so it may have spaces. Other values are single words.
*   id is random per run. via= says which broadcast address a probe was sent to.
*
*   Each probe round goes to both 255.255.255.255 and the subnet broadcast:
*   some stacks (a computer with several network adapters, RPCS3) fail on one
*   of them. Hosts answer to the probe's source address and port, so a client
*   doesn't need the discovery port itself.
*
*   Only BSD sockets, select() or poll(), and gettimeofday() are used, so the
*   same file builds with ps2sdk, pspsdk, VitaSDK, PSL1GHT, OpenOrbis, KOS and
*   on a computer.
*/

#ifndef _DBGLOGGER_LAN_DISCOVERY_H_
#define _DBGLOGGER_LAN_DISCOVERY_H_

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Defaults, until lan_disc_setup() sets others
#define LAN_DISC_DEFAULT_PORT       18195   // next to the UDP logger's 18194
#define LAN_DISC_DEFAULT_PROBE_TAG  "DBGLOGGER? 1 "
#define LAN_DISC_DEFAULT_REPLY_TAG  "DBGLOGGER! 1 "

#define LAN_DISC_TAG_LEN    32      // longest tag, with its terminator
#define LAN_DISC_INFO_LEN   160

typedef struct
{
	char ip[16];
	char info[LAN_DISC_INFO_LEN];
} lan_disc_host_t;

/*
 * Sets the discovery port and the probe and reply tags (each message starts
 * with its tag, e.g. "MYAPP? 1 " and "MYAPP! 1 "). 0 or NULL (or "") keeps
 * that setting's default; a tag longer than LAN_DISC_TAG_LEN - 1 is cut.
 * Call it before the functions below, and not while they run on another
 * thread. Hosts and clients of one app must use the same values.
 */
void lan_disc_setup(int port, const char* probe_tag, const char* reply_tag);

// The discovery port in use
int lan_disc_port(void);

/*
 * Host side: answer other systems' probes. open() binds the discovery port and
 * returns the socket, or -1. poll() waits up to timeout_ms for one datagram
 * and answers it if it's a probe; it returns 1 if a reply was sent, 0 if not
 * (timeout, or a datagram that isn't a probe), or -1 on error (waiting,
 * receiving, or sending the reply). Call it in a loop (e.g. on a thread) while
 * hosting.
 */
int lan_disc_responder_open(void);
int lan_disc_responder_poll(int fd, const char* info, int timeout_ms);
void lan_disc_responder_close(int fd);

/*
 * Client side: probes the LAN for duration_ms, a round of probes every
 * interval_ms, and collects the hosts that answer (once each, by IP) in
 * `hosts`. my_ip and netmask are dotted quads; netmask may be NULL
 * (255.255.255.0 is assumed). `info` is sent in the probes (may be NULL).
 * Returns the number of hosts found, or -1 if the socket can't be set up.
 */
int lan_disc_search(const char* info, const char* my_ip, const char* netmask,
                    int duration_ms, int interval_ms, lan_disc_host_t* hosts, int max_hosts);

// Client side: 1 if a TCP connection to ip:port succeeds within timeout_ms (a
// host that answered discovery may still not serve: stopped since, another
// program, a firewall). Only waits up to timeout_ms, on every platform, and
// not at all when the connection fails at once (no route, refused).
int lan_disc_tcp_check(const char* ip, int port, int timeout_ms);

// Copies the value of `key` ("plat", "port", ...) from an info string. Returns 1 if found.
int lan_disc_get_field(const char* info, const char* key, char* out, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* _DBGLOGGER_LAN_DISCOVERY_H_ */
