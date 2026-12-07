#ifndef ATHENA_H
#define ATHENA_H

/*
    This file is part of NetGuard.

    NetGuard is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    NetGuard is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with NetGuard.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2015-2024 by Marcel Bokhorst (M66B)
*/

#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <setjmp.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <poll.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <dlfcn.h>
#include <sys/stat.h>
#include <sys/resource.h>

#include <netdb.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/in6.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>
#include <netinet/tcp.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>

#include <android/log.h>
#include <sys/system_properties.h>

#define TAG "NetGuard.JNI"

#define EPOLL_TIMEOUT 3600
#define EPOLL_EVENTS 20
#define EPOLL_MIN_CHECK 100

#define TUN_YIELD 10 // packets

#define ICMP4_MAXMSG (IP_MAXPACKET - 20 - 8) // bytes (socket)
#define ICMP6_MAXMSG (IPV6_MAXPACKET - 40 - 8) // bytes (socket)

#define ICMP_TIMEOUT 60 // seconds (RFC 5508 REQ-2)

#define UDP_YIELD 10 // packets
#define DNS_ANSWER_TIMEOUT 5 // seconds, a forwarded DNS query without answer by then counts as unanswered
#define DNS_RESEND_MS 1000 // ms, a forwarded DNS query without answer by then is sent again, at most DNS_RESENDS times
#define DNS_RESENDS 2
#define DNS_RETRY_MS 100 // ms, a forwarded DNS query that could not be sent (no network during a switch) is tried again
#define DNS_QUERY_MAX 1500 // bytes, a larger forwarded DNS query is not kept for a resend

#define TCP_IDLE_TIMEOUT 7440 // seconds (RFC 5382 REQ-5: 2 h 4 min)

#define SESSION_LIMIT 40 // percent
#define SESSION_MAX (1024 * SESSION_LIMIT / 100) // number
#define EVICT_IDLE 5 // seconds a session is idle at least before a new one may replace it when all are in use
#define EVICT_TCP_IDLE 3600 // seconds, the same for an open TCP connection

// TunnelManager.onTcpPacketReceived: the packet is dropped. Other values are the owner uid, -1 if unknown.
#define TCP_FILTER_DROP (-2)
#define RESET_UIDS_MAX 4096 // pending uids for reset_uid_sessions

// TCP goes through the device kernel, NATed to a listener on the tun address (protocols/tcp_nat.c), and UDP
// through protected sockets (protocols/udp_nat.c). Athena is not excluded from its own VPN, every upstream socket is
// protected.
#define NAT_MARK 0xFD // protocol of the NAT's epoll handles, first byte like ng_session.protocol, not an IP protocol here
#define NAT_PORT_MIN 10000 // NAT ports NAT_PORT_MIN..65535, the kernel connections' peer ports, round robin
#define NAT_HASH_SIZE 4096 // buckets of the app 4-tuple index
#define NAT_BACKLOG 4096 // listener backlog (the kernel caps it at net.core.somaxconn), bionic's SOMAXCONN 128 overflows on bursts of connects
#define NAT_BUF_SIZE 65536 // bytes, one relay read
#define NAT_CONNECT_TIMEOUT 240 // seconds (RFC 5382 REQ-5): upstream connect, then the kernel's handshake
#define NAT_SYN_RETRIES 7 // of an upstream connect, about 255 s: the kernel's 6 are less than RFC 9293 3.8.3's 3 minutes
#define NAT_CLOSED_TIMEOUT 10 // seconds a closed connection keeps its mapping for the last RST/FIN/ACK
#define NAT_POOL 32 // protected upstream TCP sockets kept ready
#define NAT_TUN_MTU 8192 // bytes, NetworkConstants.MAX_PACKET_LEN: larger datagrams to the tun are fragmented
#define NAT_REASM_MAX 16 // IPv4 datagrams being reassembled at once
#define NAT_REASM_RANGES 64 // received ranges per datagram
#define NAT_REASM_TIMEOUT 30 // seconds, then an incomplete datagram is discarded (RFC 1122 3.3.2)
#define NAT_REASM6_TIMEOUT 60 // seconds, the same for IPv6 (RFC 8200 4.5)
#define UNAT_MARK 0xFE // protocol of the UDP relay's epoll handles, first byte like ng_session.protocol
#define UNAT_PEERS 16 // remote endpoints per UDP mapping whose replies are let through
#define UNAT_TIMEOUT 300 // seconds a UDP mapping lives without traffic while few sessions are in use (RFC 4787 REQ-5), shorter as they fill up (unat_check)
#define UNAT_TIMEOUT_MIN 120 // seconds it lives however many are in use (RFC 4787 REQ-5)
#define UNAT_DNS_TIMEOUT 30 // seconds, a flow to the VPN's DNS address (RFC 4787 REQ-5a)
#define UNAT_SWITCH_TIMEOUT 60 // seconds after a clear in which the IPv6 flows of before are not refused for lack of a network
#define CAPTIVE_DNS_TTL 10 // seconds, the longest TTL of an answer from a captive network's DNS server, so its answers do not outlive the sign-in
#define NEGATIVE_DNS_TTL 30 // seconds, the longest TTL of a negative DNS answer (NXDOMAIN, no records), which stays cached across network changes
#define DNS_TCP_INIT 1024 // bytes, the first buffer of a DNS-over-TCP direction (tcp_dns.c), grown to the longest message
#define DNS_TCP_HIGH 65536 // bytes of whole DNS messages waiting for a socket, then the connection's sources are not read
#define DNS_TCP_FORWARD 0 // filter_tcp_dns: the query goes to the DNS server
#define DNS_TCP_ANSWER 1 // filter_tcp_dns: the app gets the answer the filter wrote (a blocked name)
#define DNS_TCP_DROP (-1) // filter_tcp_dns: the query is dropped

// TLS server names (protocols/sni.c): jni_set_server_names' bits
#define SNI_CHECK 1 // the TLS server name of an app's TCP connection is checked before its first bytes go upstream
#define SNI_EARLY 2 // a connection to port 443 that no DNS answer explains is accepted and checked before upstream connects
#define SNI_QUIC 4 // the server name of a QUIC Initial to UDP 443 is checked (quic.c); without one, an Initial to an address no DNS answer explains is refused, the app falls back to TCP
#define SNI_ADDRESSES 8 // connections without a usable name to addresses of blocked names are blocked (ipblock.c)
#define SNI_HELLO_MAX 16384 // bytes of a ClientHello handshake message, a larger one is let through unchecked
#define SNI_PEEK_MAX (SNI_HELLO_MAX + 1024) // bytes of the app's first data read for it, its record headers included
#define SNI_WAIT_MS 3000 // ms, a ClientHello begun but not complete by then is let through unchecked
#define SNI_EARLY_WAIT_MS 1000 // ms, an early-accepted connection without data by then connects upstream: the server may speak first
#define SNI_EARLY_SYN_RETRIES 3 // of the upstream connect of an early-accepted connection (about 15 s): its app already waits in the handshake
#define SNI_UP_FRESH 600 // seconds: connections are accepted early only while an upstream connect of their IP version worked this recently
#define SNI_NAMES 1024 // addresses of DNS answers kept, the DNS answers that explain a connection
#define SNI_NAMES_PROBE 8 // slots probed per address
#define SNI_NAME_LEN 48 // bytes of the looked-up name kept with an address, for the log
#define SNI_TTL_MIN 600 // seconds an address of a DNS answer explains connections at least: apps keep answers longer than their TTL
#define SNI_TTL_MAX 86400 // seconds at most
#define SNI_QUIC_ICMP 20 // ICMP errors for refused QUIC Initials per second at most
#define QUIC_V1 0x00000001 // RFC 9000
#define QUIC_V2 0x6b3343cf // RFC 9369
#define QUIC_FLOWS 16 // QUIC flows whose ClientHello is put together or whose verdict is kept, the oldest one makes room
#define QUIC_FLOW_TIMEOUT 30 // seconds a QUIC flow's ClientHello or verdict is kept without Initials: a handshake takes a few
#define QUIC_HELLO_MAX 8192 // bytes of a QUIC ClientHello, a larger one gives no name
#define QUIC_PLAIN_MAX 2048 // bytes of an Initial's payload decrypted, its frames after that are not read

// Addresses of blocked names (protocols/ipblock.c)
#define IPB_MARK 0xFC // protocol of its epoll handles, first byte like ng_session.protocol
#define IPB_ADDRS 1024 // addresses of blocked names kept
#define IPB_PROBE 8 // slots probed per address
#define IPB_TTL_MIN 600 // seconds an address of a blocked name is blocked at least: apps keep answers longer than their TTL
#define IPB_TTL_MAX 21600 // seconds at most: addresses of clouds go to other customers
#define IPB_QUEUE 32 // blocked queries waiting for their lookup
#define IPB_NAME_MAX 256 // bytes of a looked-up name as text, its 0 included
#define IPB_PENDING 32 // lookups waiting for their answer
#define IPB_TIMEOUT 5 // seconds a lookup waits for its answer
#define IPB_LOOKED 512 // slots of names looked up recently
#define IPB_RELOOK 600 // seconds a blocked name is not looked up again
#define IPB_RATE 10 // lookups per second at most
#define IPB_RECENT 32 // recent verdicts on UDP datagrams to addresses of blocked names
#define IPB_RECENT_TTL 10 // seconds a verdict on a UDP flow holds, so its datagrams do not ask TunnelManager each
#define IPB_ICMP 20 // ICMP errors for blocked UDP datagrams per second at most

// A blocked DNS query whose name the event thread looks up itself (ipblock.c)
struct ipb_query {
    uint16_t qtype; // 1 = A, 28 = AAAA
    char name[IPB_NAME_MAX]; // lowercase, without the trailing dot
};

struct context {
    pthread_mutex_t lock;
    int pipefds[2];
    int stopping;
    int tun; // atomic: the fd of the running loop's tun, -1 = none
    int refs; // atomic: the owner (until jni_done) plus a running jni_run; the last one frees the context
    int ipv6; // atomic: 1 = IPv6 is filtered and forwarded like IPv4, 0 = refused
    int clear_pending; // atomic: 1 = the event thread clears all sessions at the top of its loop
    long long reset_before; // atomic: the event thread resets the TCP sessions created before this get_ms(), 0 = none
    long long reset_before_requested; // get_ms() of the pending request, for the log
    long long clear_requested; // get_ms() of the pending clear, for the log
    pthread_mutex_t reset_lock; // guards reset_uids, reset_count, reset_requested, network_dns6 and ipb_queue
    jint *reset_uids; // pending: the event thread resets the TCP sessions of these uids, NULL = none
    int reset_count;
    long long reset_requested; // get_ms() of the first pending reset request, for the log
    int dns_unanswered; // event thread only: forwarded DNS queries without answer since the last answer
    long long dns_answered_at; // event thread only: get_ms() of the last answer to a forwarded DNS query
    uint32_t network_dns; // atomic, network notation: the underlying network's own DNS server (Automatic DNS, or a captive portal), used instead of dns_server_v4, 0 = none
    uint64_t network_dns_net; // atomic: that network's net_handle_t, the DNS sockets are bound to it
    struct sockaddr_in6 network_dns6; // under reset_lock: the network's own DNS server if it has only IPv6 ones, sin6_family 0 = none
    int network_dns_gen; // atomic: bumped by every change of network_dns, the event thread then moves the DNS flows (unat_dns_reroute)
    int network_dns_clamp; // atomic: 1 = the network is a captive portal, the TTLs of its answers are lowered to CAPTIVE_DNS_TTL
    struct nat_table *nat; // event thread only: the kernel TCP NAT and UDP relay of the running loop, NULL = not set up
    int server_names; // atomic: SNI_CHECK, SNI_EARLY and SNI_QUIC bits, 0 = no TLS server name checks
    struct sni_names *names; // under lock: the addresses of recent DNS answers (sni.c), NULL until the first one
    struct ipb_table *ipb; // under lock: the addresses of blocked names (ipblock.c), NULL until the first one
    struct ipb_query ipb_queue[IPB_QUEUE]; // under reset_lock: blocked queries to look up (jni_resolve_blocked)
    int ipb_queued;
    struct ng_session *ng_session;    char dns_server_v4[INET_ADDRSTRLEN];
};

struct arguments {
    JNIEnv *env;
    jobject instance;
    int tun;
    struct context *ctx;
};

struct icmp_session {
    time_t time;
    jint uid;
    int version;

    union {
        __be32 ip4; // network notation
        struct in6_addr ip6;
    } saddr;

    union {
        __be32 ip4; // network notation
        struct in6_addr ip6;
    } daddr;

    uint16_t id;

    uint8_t stop;
};

// A TCP packet that the engine writes to the tun itself (write_tcp), the RSTs of the kernel TCP NAT
struct tcp_session {
    int version;
    uint8_t recv_scale;
    uint32_t recv_window; // host notation, scaled

    uint32_t remote_seq; // confirmed bytes received, host notation
    uint32_t local_seq; // confirmed bytes sent, host notation

    union {
        __be32 ip4; // network notation
        struct in6_addr ip6;
    } saddr;
    __be16 source; // network notation

    union {
        __be32 ip4; // network notation
        struct in6_addr ip6;
    } daddr;
    __be16 dest; // network notation

    uint8_t state;
};

// An ICMP echo session (icmp.c)
struct ng_session {
    uint8_t protocol;
    struct icmp_session icmp;
    jint socket;
    struct epoll_event ev;
    struct ng_session *next;
};

// Kernel TCP (tcp_nat.c)

struct nat_handle {
    uint8_t protocol; // NAT_MARK
    uint8_t side; // NAT_APP, NAT_UP, NAT_LISTEN or NAT_LISTEN6
    struct nat_entry *entry;
};

struct nat_pend {
    uint8_t *data; // NAT_BUF_SIZE, allocated when a socket did not take everything
    uint32_t start;
    uint32_t end;
};

// DNS over TCP to port 53 (tcp_dns.c)
struct nat_dns_buf {
    uint8_t *data; // ng_malloc, NULL = none yet
    uint32_t start; // the first byte not sent yet (out only)
    uint32_t len;
    uint32_t cap;
};

struct nat_dns {
    struct nat_dns_buf in[2]; // read from fd[i]: the start of a message, or whole ones waiting for space in out
    struct nat_dns_buf out[2]; // whole messages with their length, still to send to fd[i]
    uint8_t vpn; // to the VPN's DNS address: it goes to Athena's DNS server, negative answers get NEGATIVE_DNS_TTL
    uint8_t sure; // it carries DNS: the VPN's DNS address, or the app's first message was a query (dns_probe)
    uint8_t clamp; // answers get their TTLs lowered to CAPTIVE_DNS_TTL (network_dns_clamp at the accept, VPN DNS only)
    uint32_t queries;
    uint32_t answered; // by the filter (a blocked name)
    uint32_t dropped;
};

struct nat_entry {
    struct nat_entry *hnext; // bucket chain of the 4-tuple index, while hashed
    struct nat_entry *next;
    struct nat_entry *prev;
    uint8_t version;

    union {
        __be32 ip4; // the app's connection, network notation
        struct in6_addr ip6;
    } saddr;

    union {
        __be32 ip4; // network notation
        struct in6_addr ip6;
    } daddr;
    __be16 source;
    __be16 dest;
    uint16_t port; // NAT port, host notation
    uint8_t state;
    uint8_t hashed;
    uint8_t fin_app;
    uint8_t fin_kernel;
    uint8_t rst;
    jint uid;
    long long created; // get_ms() of the app's SYN, see reset_sessions_before
    time_t time; // last packet or relayed data
    uint8_t *syn; // the app's SYN while the upstream socket connects
    uint16_t synlen;
    uint8_t synl4; // offset of its TCP header
    int fd[2]; // NAT_APP: the kernel connection accepted by the listener, NAT_UP: the upstream socket, -1 = none
    uint32_t events[2];
    uint8_t registered[2];
    uint8_t hup[2]; // hung up and no longer watched, the other side's events drive the relay
    uint8_t eof[2]; // recv() returned 0 on fd[i]
    uint8_t shut[2]; // shutdown(SHUT_WR) done on fd[i]
    struct nat_pend pend[2]; // read from the other side, still to send to fd[i]
    struct nat_handle h[2];
    uint64_t bytes[2]; // relayed to fd[i]
    struct nat_dns *dns; // DNS over TCP to port 53, relayed by message (tcp_dns.c); NULL = byte for byte
    uint8_t sniff; // SNIFF_TLS, SNIFF_HTTP: the app's first bytes are not relayed until the host name in them is checked
    uint8_t sniff_data; // some of them came, a ClientHello or HTTP request not complete yet
    uint8_t sniff_final; // the app half-closed or failed: what came is all there is
    uint8_t early; // accepted before its upstream connect (SNI_EARLY)
    uint8_t ipb; // the address belongs to a blocked name (ipblock.c): accepted early, a connection without a usable name is blocked; 2 = blocked
    long long sniff_until; // get_ms() when the sniff gives up, or when an early connection without data connects, 0 = none
};

union unat_addr {
    __be32 ip4; // network notation
    struct in6_addr ip6;
};

union unat_sock {
    struct sockaddr sa;
    struct sockaddr_in in4;
    struct sockaddr_in6 in6;
};

struct unat_peer {
    union unat_sock to; // where the datagrams go
    union unat_addr dst; // what the app addressed (the VPN DNS address for a redirected query)
    time_t time;
};

struct unat_flow {
    uint8_t protocol; // UNAT_MARK
    uint8_t version; // 4 or 6, of the app's datagrams
    uint8_t dns; // the app's datagrams to the VPN's DNS address, forwarded to the DNS server
    uint8_t family; // DNS flows: of the socket, AF_INET6 if the DNS server is an IPv6 one
    uint64_t net; // DNS flows: the net_handle_t the socket is bound to (network_dns_net when it was made), 0 = none
    uint8_t clamp; // DNS flows: answers get their TTLs lowered to CAPTIVE_DNS_TTL (network_dns_clamp)
    struct unat_flow *hnext;
    struct unat_flow *next;
    struct unat_flow *prev;
    union unat_addr saddr; // the app's address and port, network notation
    __be16 source;
    int fd;
    long long created; // get_ms()
    time_t time; // last datagram either way
    long long dns_sent; // get_ms() of the first query not answered yet, 0 = none
    uint8_t *dns_query; // the last forwarded query not answered yet (ng_malloc), for unat_resend, NULL = none
    uint16_t dns_qlen;
    uint8_t dns_resends; // sends of dns_query after DNS_RESEND_MS without answer
    uint8_t dns_unsent; // the last send of dns_query failed for lack of a network
    long long dns_resend_at; // get_ms() of the next send of dns_query, 0 = none
    struct unat_peer peers[UNAT_PEERS];
    int npeers;
    uint8_t alive; // a datagram went out, perhaps before the last clear
    uint8_t group; // one went to a multicast or broadcast address: any host of the LAN may answer
    uint64_t sent;
    uint64_t received;
};

struct nat_reasm {
    uint8_t *buf; // 65535 bytes of payload, NULL = free slot
    __be32 saddr;
    __be32 daddr;
    __be16 id;
    uint8_t proto;
    time_t time;
    uint8_t hdr[60]; // the first fragment's header
    uint8_t hl;
    size_t total; // payload length, known from the last fragment, 0 = not yet
    uint32_t rs[NAT_REASM_RANGES];
    uint32_t re[NAT_REASM_RANGES];
    int nranges;
};

struct nat_reasm6 {
    time_t time; // of the first-arriving fragment, 0 = free slot
    uint8_t *buf; // 65536 bytes of payload and a map of its 8-byte units, NULL = discarded, and so is the rest
    struct in6_addr saddr;
    struct in6_addr daddr;
    uint32_t id;
    uint8_t hdr[sizeof(struct ip6_hdr) + sizeof(struct ip6_frag)]; // the first fragment's headers
    size_t first; // the first fragment's payload, 0 = not yet
    size_t end; // of the last byte received
    size_t received;
    size_t total; // payload length, known from the last fragment, 0 = not yet
};

// The ClientHello of a QUIC flow, from the CRYPTO frames of its Initials, and the verdict on its name (quic.c)
struct quic_hello {
    uint8_t version; // 4 or 6, 0 = free slot
    uint8_t daddr[16]; // the server's address, network notation
    __be16 sport; // the app's port
    time_t time; // of the last Initial
    uint32_t qversion; // QUIC version of the Initial keys
    uint8_t dcid[20]; // the Destination Connection ID they come from
    uint8_t dlen;
    uint8_t verdict; // 0 = none yet, QUIC_ALLOWED, QUIC_BLOCKED, QUIC_UNREADABLE
    uint8_t *buf; // ng_malloc: QUIC_HELLO_MAX bytes of the ClientHello, then a bit per byte received, NULL = none
};

struct nat_table {
    int epoll_fd; // of the loop that runs the NAT
    int listen_fd;
    uint16_t listen_port; // host notation
    __be32 tun_addr; // network notation
    __be32 next_addr; // tun_addr + 1, the source of the rewritten app packets
    struct nat_handle hlisten;
    int has6; // the IPv6 listener is up, the fields below are set
    time_t tried6; // second of the last try to set it up
    int listen6_fd;
    uint16_t listen6_port; // host notation
    struct in6_addr tun6;
    struct in6_addr next6; // tun6 + 1
    struct nat_handle hlisten6;
    struct nat_entry **by_port; // 65536 slots, by NAT port
    struct nat_entry *hash[NAT_HASH_SIZE];
    struct nat_entry *all;
    uint16_t next_port;
    int entries;
    int active; // entries that are not NAT_CLOSED
    uint8_t *buf; // NAT_BUF_SIZE relay buffer
    struct unat_flow *uhash[NAT_HASH_SIZE];
    struct unat_flow *uall;
    struct unat_flow *udead; // ended, freed by unat_reap
    int uflows;
    __be16 live6[SESSION_MAX]; // source ports of the IPv6 flows alive at the last clear
    int nlive6;
    time_t cleared; // second of the last clear
    int dns_pending; // UDP flows with a dns_resend_at
    int dns_gen; // the network_dns_gen the DNS flows were moved for
    struct sockaddr_in6 dns6; // the network_dns6 of dns_gen
    time_t icmp_sent; // second of the last ICMP error for a blocked flow
    int pool[2][NAT_POOL]; // protected upstream TCP sockets, not connected yet, of IPv4 and of IPv6
    int npool[2];
    int used6; // an app connected over IPv6: its pool is filled too
    struct nat_reasm reasm[NAT_REASM_MAX];
    struct nat_reasm6 reasm6[NAT_REASM_MAX];
    const uint8_t *fragmented6; // the last packet of nat_reassemble6: the app's kernel fragmented it, upstream may too
    int sniff_due; // entries with a sniff_until
    time_t up_ok[2]; // second of the last upstream connect that worked, of IPv4 and of IPv6
    int probe[2]; // protected UDP sockets of IPv4 and IPv6, whose connect() looks up the upstream route, -1 = none yet
    time_t quic_sec; // second and number of the ICMP errors for refused QUIC Initials
    int quic_icmp;
    struct quic_hello quic[QUIC_FLOWS]; // the ClientHellos of new QUIC flows (quic.c)
};

// Addresses of recent DNS answers (sni.c)
struct sni_name {
    uint8_t addr[16];
    uint8_t version; // 0 = free slot
    time_t expires;
    char name[SNI_NAME_LEN];
};

struct sni_names {
    struct sni_name slot[SNI_NAMES];
};

// Addresses of blocked names (ipblock.c)
struct ipb_addr {
    uint8_t addr[16];
    uint8_t version; // 0 = free slot
    uint8_t shared; // an allowed name has the address too: never blocked while kept
    time_t expires;
    char name[SNI_NAME_LEN];
};

struct ipb_handle {
    uint8_t protocol; // IPB_MARK
    uint8_t family; // 0 = the IPv4 socket, 1 = the IPv6 one
};

struct ipb_pending {
    time_t sent; // 0 = free slot
    uint16_t id;
    uint16_t qtype;
    union unat_sock to; // the DNS server asked
    char name[IPB_NAME_MAX];
};

struct ipb_recent {
    time_t until; // 0 = free slot
    uint8_t version;
    uint8_t blocked;
    uint8_t daddr[16];
    __be16 source;
    __be16 dest;
};

struct ipb_table {
    struct ipb_addr slot[IPB_ADDRS];
    struct ipb_handle h[2];
    int fd[2]; // protected UDP sockets of the lookups, IPv4 and IPv6 DNS servers, -1 = none
    uint64_t net[2]; // the network each is bound to
    int epoll_fd; // the one they are registered with
    struct ipb_pending pending[IPB_PENDING];
    uint32_t looked[IPB_LOOKED]; // hashes of names and types looked up, at looked_at
    time_t looked_at[IPB_LOOKED];
    time_t rate_sec;
    int rate_n;
    uint32_t seed;
    struct ipb_recent recent[IPB_RECENT];
    int recent_next;
    time_t icmp_sec;
    int icmp_n;
    uint32_t learned; // counters, for the log
    uint32_t blocked;
};

// IPv6

struct ip6_hdr_pseudo {
    struct in6_addr ip6ph_src;
    struct in6_addr ip6ph_dst;
    u_int32_t ip6ph_len;
    u_int8_t ip6ph_zero[3];
    u_int8_t ip6ph_nxt;
} __packed;

void *handle_events(void *a);


void clear(struct context *ctx);
void clear_sessions(const struct arguments *args, long long requested);
void reset_uid_sessions(const struct arguments *args, const jint *uids, int count, long long requested);
void reset_sessions_before(const struct arguments *args, long long before, long long requested);

int check_icmp_session(const struct arguments *args, struct ng_session *s);

uint16_t get_mtu();

uint16_t get_default_mss(int version);

int check_tun(const struct arguments *args,
              const struct epoll_event *ev,
              const int epoll_fd,
              int sessions, int maxsessions);

void check_icmp_socket(const struct arguments *args, const struct epoll_event *ev);

void handle_ip(const struct arguments *args,
               const uint8_t *buffer, size_t length,
               const int epoll_fd,
               int sessions, int maxsessions);

jboolean handle_icmp(const struct arguments *args,
                     const uint8_t *pkt, size_t length,
                     const uint8_t *payload,
                     int uid,
                     const int epoll_fd);

int open_icmp_socket(const struct arguments *args, const struct icmp_session *cur);


ssize_t write_icmp(const struct arguments *args, const struct icmp_session *cur,
                   uint8_t *data, size_t datalen);

ssize_t write_tcp(const struct arguments *args, const struct tcp_session *cur,
                  const uint8_t *data, size_t datalen,
                  int syn, int ack, int fin, int rst);


uint16_t calc_checksum(uint16_t start, const uint8_t *buffer, size_t length);


void log_android(int prio, const char *fmt, ...);


int is_readable(int fd);


long long get_ms();

void ng_add_alloc(void *ptr, const char *tag);

void ng_delete_alloc(void *ptr, const char *file, int line);

void *ng_malloc(size_t __byte_count, const char *tag);

void *ng_calloc(size_t __item_count, size_t __item_size, const char *tag);

void ng_free(void *__ptr, const char *file, int line);
jint filter_tcp_packet(const struct arguments *args, const uint8_t *data, size_t length, const char *direction);
jboolean filter_udp_packet(const struct arguments *args, const uint8_t *data, size_t length, const char *direction);
int filter_tcp_dns(const struct arguments *args, const uint8_t *hdr, size_t hlen, const uint8_t *msg, size_t mlen,
                   uint8_t *answer, size_t max, size_t *alen);
jboolean filter_icmp_packet(const struct arguments *args, const uint8_t *data, size_t length, const char *direction);
void report_upstream_dns(const struct arguments *args, jboolean answered, long long sent);
jint check_dns_answer(const struct arguments *args, const char *names, jint uid, jint protocol, jint sport, jint id);
void report_reset_before(const struct arguments *args, long long before, int reset, long long done);
int protect_socket(const struct arguments *args, int sock);


int nat_init(const struct arguments *args, int epoll_fd);
void nat_init6(const struct arguments *args, int epoll_fd);
void nat_done(const struct arguments *args, int epoll_fd);
int nat_active(const struct arguments *args);
int nat_evict(const struct arguments *args);
void nat_handle_tcp(const struct arguments *args, uint8_t *pkt, size_t length, uint8_t *payload, int epoll_fd, int full);
void nat_event(const struct arguments *args, const struct epoll_event *ev, int epoll_fd);
int nat_check(const struct arguments *args, int epoll_fd);
int nat_reset(const struct arguments *args, const jint *uids, int count, long long before, int all);
void nat_finish(struct nat_table *t, struct nat_entry *e, int abort, int epoll_fd, const char *why);
int nat_set_events(struct nat_table *t, struct nat_entry *e, int i, uint32_t events, int epoll_fd);
int nat_dns_start(const struct arguments *args, struct nat_entry *e);
int nat_dns_pump(const struct arguments *args, struct nat_table *t, struct nat_entry *e, int epoll_fd);
uint32_t nat_dns_waiting(const struct nat_entry *e, int i);
void nat_dns_free(struct nat_entry *e);
int dns_clamp_ttl(uint8_t *msg, size_t len, uint32_t max);
int unat_active(const struct arguments *args);
void unat_handle_udp(const struct arguments *args, uint8_t *pkt, size_t length, uint8_t *payload, int epoll_fd, int full);
void unat_event(const struct arguments *args, const struct epoll_event *ev);
int unat_check(const struct arguments *args, int sessions, int maxsessions);
int unat_clear(const struct arguments *args, int keep_dns);
int unat_clear6(const struct arguments *args);
void unat_free(struct nat_table *t, struct unat_flow *f);
void unat_reap(struct nat_table *t);
int unat_resend(const struct arguments *args);
void unat_dns_reroute(const struct arguments *args);

// protocols/dns.c: checks an upstream DNS answer (msg, without the TCP length) before it goes to the app, see there.
// Returns its length, the length of the blocked answer written over it (at most cap bytes), or 0 = drop it. uid: the
// app's, -1 = TunnelManager finds it by sport and the DNS id. server: the address the app sent the query to (family).
size_t dns_check_answer(const struct arguments *args, uint8_t *msg, size_t len, size_t cap,
                        jint uid, int protocol, int family, const void *server, uint16_t sport);
// protocols/dns.c: takes the ECH keys out of the HTTPS and SVCB records of a DNS answer (msg, without the TCP length),
// in place. Returns its new length, at most len; len if nothing changed. Any thread, keeps no state.
size_t dns_strip_ech(uint8_t *msg, size_t len);
uint8_t *nat_reassemble(const struct arguments *args, const uint8_t *pkt, size_t length, size_t *outlen);
void nat_reasm_free(struct nat_table *t);
int nat_sniff_check(const struct arguments *args, int epoll_fd);

// The host name in an app's first bytes on a TCP connection (tcp_nat.c nat_sniff): the TLS server name of its
// ClientHello (protocols/sni.c) or the host of its plain-HTTP request (protocols/http_host.c), one state for both
#define SNIFF_TLS 1 // nat_entry.sniff: a ClientHello is checked (SNI_CHECK)
#define SNIFF_HTTP 2 // and a plain-HTTP request (always, as DNS queries are)
#define SNI_MORE 0 // a ClientHello or request so far, its rest (up to the name) is still to come
#define SNI_NONE 1 // not a ClientHello or HTTP/1.x request, or one without a host name: nothing to check
#define SNI_NAME 2 // one with this host name
#define HTTP_PEEK_MAX 8192 // bytes of an HTTP request read for it, a request whose name is not in them is let through unchecked
#define HTTP_WAIT_MS 1000 // ms, a request begun but not complete by then is let through unchecked
int http_host_name(const uint8_t *data, size_t len, char *name, size_t size);
int tls_server_name(const uint8_t *data, size_t len, char *name, size_t size);
int tls_hello_server_name(const uint8_t *b, size_t len, char *name, size_t size);
int quic_initial(const uint8_t *data, size_t len);

// QUIC server names (protocols/quic.c)
#define QUIC_ALLOWED 3 // the flow's server name was checked, allowed
#define QUIC_BLOCKED 4 // ... blocked
#define QUIC_UNREADABLE 5 // the flow's ClientHello has no name or is too large: as without a name
int quic_server_name(struct nat_table *t, int version, const void *daddr, __be16 sport, const uint8_t *data, size_t len,
                     char *name, size_t size);
void quic_decided(struct nat_table *t, int version, const void *daddr, __be16 sport, int verdict);
int quic_verdict(const struct nat_table *t, int version, const void *daddr, __be16 sport);
void quic_free(struct nat_table *t);
void sni_dns_answer(struct context *ctx, const uint8_t *msg, size_t len);
const char *sni_explained(struct context *ctx, int version, const void *addr);
void sni_names_free(struct context *ctx);
jboolean check_host_name(const struct arguments *args, int http, const char *name, jint uid, int version, const void *daddr, uint16_t dport, uint16_t sport);

// Addresses of blocked names (protocols/ipblock.c)
void ipb_run(const struct arguments *args, int epoll_fd);
void ipb_event(const struct arguments *args, const struct epoll_event *ev);
void ipb_close(const struct arguments *args);
void ipb_free(struct context *ctx);
int ipb_parse_query(const uint8_t *msg, size_t len, struct ipb_query *q);
void ipb_answer(struct context *ctx, const uint8_t *msg, size_t len, const char *name);
void ipb_learn(struct context *ctx, int version, const void *addr, const char *name);
void ipb_allowed(struct context *ctx, int version, const void *addr);
const char *ipb_check(const struct arguments *args, int version, const void *daddr, uint16_t dport);
int ipb_udp_blocked(const struct arguments *args, int version, const void *saddr, __be16 source, const void *daddr, __be16 dest, int *icmp);
jboolean check_blocked_address(const struct arguments *args, const char *name, jint uid, int protocol, int version,
                               const void *saddr, uint16_t sport, const void *daddr, uint16_t dport);
void unat_dns_target(const struct arguments *args, union unat_sock *to, uint64_t *net);

#endif
