/*
 * Copyright (C) 2025-2026 Vexzure
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

/*
 * Root mode's packet logger: an executable that NflogManager runs under su as
 * "libnflog.so -group 58 -pidfile <path>". It reads the packets of one NFLOG group
 * and prints, on stdout:
 *   PKT TIME:<ms> UID:<uid> <TCP|UDP|ICMPv4|ICMPv6|IGMP|IPv6HopByHop> SIP:<ip> SPT:<port> DIP:<ip> DPT:<port>
 *   DNS TIME:<ms> QNAME:<names> ANAME:<name> CNAME:<name> HINFO:<raw> RCODE:<code> IP:<ip>
 *   ERR <text>
 *   Process ID (PID): <pid>
 *
 * It replaces a Go program (go-nflog + gopacket) and prints the same lines for the
 * same packets, including that program's quirks, which are kept on purpose and
 * marked "as the Go helper" below. No allocation: all buffers are static and bounded.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <linux/netlink.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_log.h>

#define COPY_RANGE 1024 // bytes of each packet the kernel copies
#define NO_UID (-2)
#define RX_SIZE 65536 // a datagram is at most max(NLMSG_GOODSIZE, one packet message)
#define PKT_MAX 65535 // largest payload attribute kept
#define DECODED_MAX 64 // layers kept per packet; the copy range allows about 50
#define DEFRAG_SETS 2048 // IPv4 fragment flows remembered: sets of DEFRAG_WAYS, least recently used replaced
#define DEFRAG_WAYS 8
#define DEFRAG_LIST_MAX 8192
#define DNS_ANSWERS_MAX (PKT_MAX / 11 + 1) // an answer takes at least 11 bytes
#define DNS_ARENA 1048576 // bytes of decoded DNS names per packet
#define ERR_SIZE 512

// Layer types, after gopacket's decoding layer parser
enum layer {
    L_STOP, // LayerTypeZero or a type no decoder is registered for
    L_IPV4,
    L_IPV6,
    L_TCP,
    L_UDP,
    L_ICMP4,
    L_ICMP6,
    L_IGMP,
    L_PAYLOAD
};

struct options {
    int32_t own_uid;
    uint16_t dns_port;
    uint16_t tor_port;
    uint16_t group;
    const char *prefix; // "" = no prefix filter
    const char *pidfile; // "" = none
};

struct packet {
    int64_t time; // ms since the epoch
    int32_t uid;
    uint8_t protocol;
    char src[64];
    char dst[64];
    uint16_t sport;
    uint16_t dport;
};

struct ipv4_header {
    uint8_t ihl;
    uint8_t flags;
    uint8_t protocol;
    uint16_t length;
    uint16_t id;
    uint16_t frag_offset; // 8-byte units
    uint8_t src[4];
    uint8_t dst[4];
};

struct ipv6_header {
    uint8_t src[16];
    uint8_t dst[16];
};

struct defrag_flow {
    uint8_t src[4];
    uint8_t dst[4];
    uint16_t id;
    uint16_t highest;
    uint16_t current;
    uint8_t final;
    uint8_t used;
    uint32_t entries;
    uint64_t seen; // use counter, for replacement
};

struct dns_answer {
    uint16_t type;
    size_t name;
    size_t name_len;
    size_t cname;
    size_t cname_len;
    const uint8_t *txt;
    size_t txt_len;
    const uint8_t *ip;
    size_t ip_len;
    int has_ip;
};

static struct options opt = {NO_UID, 5354, 5400, 100, "", ""};

static char out[65536];
static size_t out_len;
static char err[ERR_SIZE];

static uint8_t rx[RX_SIZE] __attribute__((aligned(4)));
static uint8_t pkt[PKT_MAX];
static size_t pkt_len;

static enum layer decoded[DECODED_MAX];
static int decoded_n;
static struct ipv4_header ip4;
static struct ipv6_header ip6;
static uint16_t tcp_sport, tcp_dport, udp_sport, udp_dport;

// gopacket's Payload layer is kept between packets and handed out stale when a packet has none
static uint8_t payload[PKT_MAX];
static size_t payload_len;
static size_t payload_cap; // bytes up to the end of the packet it came from
static int payload_set;

static struct defrag_flow flows[DEFRAG_SETS][DEFRAG_WAYS];
static uint64_t flow_clock;

static struct dns_answer answers[DNS_ANSWERS_MAX];
static size_t answers_n;
static char arena[DNS_ARENA];
static size_t arena_len;
static char qnames[DNS_ARENA];
static size_t qnames_len;
static uint8_t dns_rcode;

static int32_t saved_uid;
static char saved_src[64];
static uint16_t saved_sport;

static int nl = -1;
static uint32_t nl_seq;

static void finish(int status);

// ---- output ----

static void out_flush(void) {
    size_t done = 0;
    while (done < out_len) {
        ssize_t n = write(STDOUT_FILENO, out + done, out_len - done);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && errno == EPIPE)
            finish(1); // NflogManager closed the pipe (SIGPIPE ignored, else it already ended us)
        if (n <= 0)
            break; // like the Go helper, other write errors are ignored
        done += (size_t) n;
    }
    out_len = 0;
}

static void out_bytes(const void *data, size_t n) {
    const char *p = data;
    while (n > 0) {
        if (out_len == sizeof(out))
            out_flush();
        size_t k = sizeof(out) - out_len;
        if (k > n)
            k = n;
        memcpy(out + out_len, p, k);
        out_len += k;
        p += k;
        n -= k;
    }
}

static void out_str(const char *s) {
    out_bytes(s, strlen(s));
}

static void out_fmt(const char *fmt, ...) {
    char line[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n > 0)
        out_bytes(line, (size_t) n < sizeof(line) ? (size_t) n : sizeof(line) - 1);
}

static void set_err(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, sizeof(err), fmt, ap);
    va_end(ap);
}

// Error texts as Go's syscall.Errno prints them
static const char *errno_text(int e) {
    static char text[128];
    switch (e) {
        case EAGAIN:
            return "resource temporarily unavailable";
        case ENOMEM:
            return "cannot allocate memory";
        case EOPNOTSUPP:
            return "operation not supported";
        default:
            break;
    }
    snprintf(text, sizeof(text), "%s", strerror(e));
    if (text[0] >= 'A' && text[0] <= 'Z' && !(text[1] >= 'A' && text[1] <= 'Z'))
        text[0] = (char) (text[0] - 'A' + 'a');
    return text;
}

// ---- addresses, as Go's net.IP.String ----

static void ip4_text(const uint8_t *a, char *s, size_t size) {
    snprintf(s, size, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
}

static void ip6_text(const uint8_t *a, char *s, size_t size) {
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (memcmp(a, mapped, 12) == 0) {
        ip4_text(a + 12, s, size);
        return;
    }
    int zero_start = -1, zero_end = -1;
    for (int i = 0; i < 8; i++) {
        int j = i;
        while (j < 8 && a[2 * j] == 0 && a[2 * j + 1] == 0)
            j++;
        if (j - i >= 2 && j - i > zero_end - zero_start) {
            zero_start = i;
            zero_end = j;
        }
    }
    size_t n = 0;
    s[0] = 0;
    for (int i = 0; i < 8; i++) {
        if (i == zero_start) {
            n += (size_t) snprintf(s + n, size - n, "::");
            i = zero_end - 1;
            continue;
        }
        if (i > 0 && i != zero_end)
            n += (size_t) snprintf(s + n, size - n, ":");
        n += (size_t) snprintf(s + n, size - n, "%x", (a[2 * i] << 8) | a[2 * i + 1]);
    }
}

static void ip_text(const uint8_t *a, size_t len, char *s, size_t size) {
    if (len == 0)
        snprintf(s, size, "<nil>");
    else if (len == 4)
        ip4_text(a, s, size);
    else if (len == 16)
        ip6_text(a, s, size);
    else {
        size_t n = (size_t) snprintf(s, size, "?");
        for (size_t i = 0; i < len && n + 3 < size; i++)
            n += (size_t) snprintf(s + n, size - n, "%02x", a[i]);
    }
}

static uint16_t be16(const uint8_t *p) {
    return (uint16_t) ((p[0] << 8) | p[1]);
}

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | p[3];
}

static uint64_t be64(const uint8_t *p) {
    return ((uint64_t) be32(p) << 32) | be32(p + 4);
}

static const char *protocol_name(uint8_t p) {
    switch (p) {
        case 0: return "IPv6HopByHop";
        case 1: return "ICMPv4";
        case 2: return "IGMP";
        case 4: return "IPv4";
        case 6: return "TCP";
        case 17: return "UDP";
        case 27: return "RUDP";
        case 41: return "IPv6";
        case 43: return "IPv6Routing";
        case 44: return "IPv6Fragment";
        case 47: return "GRE";
        case 50: return "IPSecESP";
        case 51: return "IPSecAH";
        case 58: return "ICMPv6";
        case 59: return "NoNextHeader";
        case 60: return "IPv6Destination";
        case 89: return "OSPF";
        case 94: return "IPv4";
        case 97: return "EtherIP";
        case 112: return "VRRP";
        case 132: return "SCTP";
        case 136: return "UDPLite";
        case 137: return "MPLS";
        default: return "UnknownIPProtocol";
    }
}

// ---- layers, as gopacket v1.1.19 decodes them ----

static enum layer protocol_layer(uint8_t p) {
    switch (p) {
        case 1: return L_ICMP4;
        case 2: return L_IGMP;
        case 4:
        case 94: return L_IPV4;
        case 6: return L_TCP;
        case 17: return L_UDP;
        case 41: return L_IPV6;
        case 58: return L_ICMP6;
        case 59: return L_PAYLOAD;
        default: return L_STOP;
    }
}

// Ports gopacket maps to an application layer (DNS, TLS, ...); the payload is then left undecoded
static int tcp_port_mapped(uint16_t port) {
    switch (port) {
        case 53: case 443: case 502: case 636: case 989: case 990:
        case 992: case 993: case 994: case 995: case 5061:
            return 1;
        default:
            return 0;
    }
}

static int udp_port_mapped(uint16_t port) {
    switch (port) {
        case 53: case 67: case 68: case 123: case 546: case 547: case 623:
        case 1812: case 2152: case 3784: case 4789: case 5060: case 6081: case 6343:
            return 1;
        default:
            return 0;
    }
}

// One layer at pkt[off..off+len); its payload is pkt[*poff..*poff+*plen). Returns -1 with err set.
static int decode_layer(enum layer type, size_t off, size_t len, size_t *poff, size_t *plen, enum layer *next) {
    const uint8_t *d = pkt + off;
    *poff = off;
    *plen = 0;
    *next = L_STOP;

    if (type == L_IPV4) {
        if (len < 20) {
            set_err("Invalid ip4 header. Length %zu less than 20", len);
            return -1;
        }
        uint16_t ff = be16(d + 6);
        ip4.ihl = d[0] & 0x0f;
        ip4.length = be16(d + 2);
        ip4.id = be16(d + 4);
        ip4.flags = (uint8_t) (ff >> 13);
        ip4.frag_offset = ff & 0x1fff;
        ip4.protocol = d[9];
        memcpy(ip4.src, d + 12, 4);
        memcpy(ip4.dst, d + 16, 4);
        if (ip4.length == 0)
            ip4.length = (uint16_t) len; // TSO
        if (ip4.length < 20) {
            set_err("Invalid (too small) IP length (%u < 20)", ip4.length);
            return -1;
        } else if (ip4.ihl < 5) {
            set_err("Invalid (too small) IP header length (%u < 5)", ip4.ihl);
            return -1;
        } else if (ip4.ihl * 4 > ip4.length) {
            set_err("Invalid IP header length > IP length (%u > %u)", ip4.ihl, ip4.length);
            return -1;
        }
        size_t dlen = len;
        if (len > ip4.length)
            dlen = ip4.length;
        else if (len < ip4.length && (size_t) ip4.ihl * 4 > len) {
            set_err("Not all IP header bytes available");
            return -1;
        }
        size_t hlen = (size_t) ip4.ihl * 4;
        *poff = off + hlen;
        *plen = dlen - hlen;
        const uint8_t *o = d + 20;
        size_t olen = hlen - 20;
        while (olen > 0) {
            if (o[0] == 0)
                break;
            if (o[0] == 1) {
                o++;
                olen--;
                continue;
            }
            if (olen < 2) {
                set_err("Invalid ip4 option length. Length %zu less than 2", olen);
                return -1;
            }
            if (olen < o[1]) {
                set_err("IP option length exceeds remaining IP header size, option type %u length %u", o[0], o[1]);
                return -1;
            }
            if (o[1] <= 2) {
                set_err("Invalid IP option type %u length %u. Must be greater than 2", o[0], o[1]);
                return -1;
            }
            olen -= o[1];
            o += o[1];
        }
        if ((ip4.flags & 1) || ip4.frag_offset != 0)
            *next = L_STOP; // LayerTypeFragment, which the parser has no decoder for
        else
            *next = protocol_layer(ip4.protocol);
        return 0;
    }

    if (type == L_IPV6) {
        if (len < 40) {
            set_err("Invalid ip6 header. Length %zu less than 40", len);
            return -1;
        }
        uint16_t length = be16(d + 4);
        uint8_t next_header = d[6];
        memcpy(ip6.src, d + 8, 16);
        memcpy(ip6.dst, d + 24, 16);
        size_t p = off + 40, n = len - 40;
        if (next_header == 0) {
            // The hop-by-hop header is decoded as part of the IPv6 layer
            const uint8_t *h = pkt + p;
            if (n < 2) {
                set_err("Invalid ip6-extension header. Length %zu less than 2", n);
                return -1;
            }
            size_t actual = (size_t) h[1] * 8 + 8;
            if (n < actual) {
                set_err("Invalid ip6-extension header. Length %zu less than specified length %zu", n, actual);
                return -1;
            }
            const uint8_t *jumbo = NULL;
            size_t jumbo_len = 0;
            for (size_t i = 2; i < actual;) {
                if (n - i < 2) {
                    set_err("IPv6 header option too small");
                    return -1;
                }
                if (h[i] == 0) {
                    i++;
                    continue;
                }
                size_t alen = (size_t) h[i + 1] + 2;
                if (n - i < alen) {
                    set_err("IPv6 header TLV option too small");
                    return -1;
                }
                if (h[i] == 0xc2 && jumbo == NULL) {
                    jumbo = h + i + 2;
                    jumbo_len = h[i + 1];
                }
                i += alen;
            }
            uint32_t jumbo_value = 0;
            if (jumbo != NULL) {
                if (jumbo_len != 4) {
                    set_err("Jumbo length TLV data must have length 4");
                    return -1;
                }
                jumbo_value = be32(jumbo);
                if (jumbo_value <= 65535) {
                    set_err("Jumbo length cannot be less than 65536");
                    return -1;
                }
            }
            *next = protocol_layer(h[0]);
            if (jumbo != NULL && length == 0) {
                // as the Go helper: the payload still starts at the hop-by-hop header
                *poff = p;
                *plen = jumbo_value < n ? jumbo_value : n;
                return 0;
            } else if (jumbo != NULL) {
                set_err("IPv6 has jumbo length and IPv6 length is not 0");
                return -1;
            } else if (length == 0) {
                set_err("IPv6 length 0, but HopByHop header does not have jumbogram option");
                return -1;
            }
            p += actual;
            n -= actual;
        } else {
            *next = protocol_layer(next_header);
        }
        if (length == 0) {
            set_err("IPv6 length 0, but next header is %s, not HopByHop", protocol_name(next_header));
            return -1;
        }
        *poff = p;
        *plen = length < n ? length : n;
        return 0;
    }

    if (type == L_TCP) {
        if (len < 20) {
            set_err("Invalid TCP header. Length %zu less than 20", len);
            return -1;
        }
        tcp_sport = be16(d);
        tcp_dport = be16(d + 2);
        uint8_t data_offset = d[12] >> 4;
        if (data_offset < 5) {
            set_err("Invalid TCP data offset %u < 5", data_offset);
            return -1;
        }
        size_t start = (size_t) data_offset * 4;
        if (start > len) {
            set_err("TCP data offset greater than packet length");
            return -1;
        }
        const uint8_t *o = d + 20;
        size_t olen = start - 20;
        while (olen > 0) {
            size_t step = 1;
            if (o[0] == 0)
                break;
            if (o[0] != 1) {
                if (olen < 2) {
                    set_err("Invalid TCP option length. Length %zu less than 2", olen);
                    return -1;
                }
                if (o[1] < 2) {
                    set_err("Invalid TCP option length %u < 2", o[1]);
                    return -1;
                } else if (o[1] > olen) {
                    set_err("Invalid TCP option length %u exceeds remaining %zu bytes", o[1], olen);
                    return -1;
                }
                step = o[1];
            }
            o += step;
            olen -= step;
        }
        *poff = off + start;
        *plen = len - start;
        *next = tcp_port_mapped(tcp_dport) || tcp_port_mapped(tcp_sport) ? L_STOP : L_PAYLOAD;
        return 0;
    }

    if (type == L_UDP) {
        if (len < 8) {
            set_err("Invalid UDP header. Length %zu less than 8", len);
            return -1;
        }
        udp_sport = be16(d);
        udp_dport = be16(d + 2);
        uint16_t length = be16(d + 4);
        if (length >= 8) {
            *plen = (length < len ? length : len) - 8;
        } else if (length == 0) {
            *plen = len - 8; // jumbogram
        } else {
            set_err("UDP packet too small: %u bytes", length);
            return -1;
        }
        *poff = off + 8;
        *next = udp_port_mapped(udp_dport) || udp_port_mapped(udp_sport) ? L_STOP : L_PAYLOAD;
        return 0;
    }

    if (type == L_ICMP4) {
        if (len < 8) {
            set_err("ICMP layer less then 8 bytes for ICMPv4 packet");
            return -1;
        }
        *poff = off + 8;
        *plen = len - 8;
        *next = L_PAYLOAD;
        return 0;
    }

    if (type == L_ICMP6) {
        if (len < 4) {
            set_err("ICMP layer less then 4 bytes for ICMPv6 packet");
            return -1;
        }
        *poff = off + 4;
        *plen = len - 4;
        switch (d[0]) {
            case 128: case 129: case 130: case 131: case 132:
            case 133: case 134: case 135: case 136: case 137: case 143:
                *next = L_STOP; // echo, router/neighbour discovery and MLD have their own layers
                break;
            default:
                *next = L_PAYLOAD;
        }
        return 0;
    }

    if (type == L_IGMP) {
        // len is never 0 here. Only queries and v3 reports decode; the layer has no payload
        if (d[0] != 0x11 && d[0] != 0x22) {
            set_err("unsupported IGMP type");
            return -1;
        }
        return 0;
    }

    // L_PAYLOAD
    memcpy(payload, d, pkt_len - off);
    payload_len = len;
    payload_cap = pkt_len - off;
    payload_set = 1;
    return 0;
}

static int in_parser(int v6, enum layer type) {
    switch (type) {
        case L_IPV4: return !v6;
        case L_IPV6: return v6;
        case L_ICMP4: return !v6;
        case L_ICMP6: return v6;
        case L_TCP:
        case L_UDP:
        case L_IGMP:
        case L_PAYLOAD: return 1;
        default: return 0;
    }
}

static int decode_layers(int v6) {
    enum layer type = v6 ? L_IPV6 : L_IPV4;
    size_t off = 0, len = pkt_len;
    decoded_n = 0;
    for (;;) {
        size_t poff, plen;
        enum layer next;
        if (decode_layer(type, off, len, &poff, &plen, &next))
            return -1;
        if (decoded_n == DECODED_MAX)
            break;
        decoded[decoded_n++] = type;
        if (plen == 0 || !in_parser(v6, next))
            break;
        type = next;
        off = poff;
        len = plen;
    }
    return 0;
}

// ---- IPv4 fragments, as gopacket's ip4defrag ----

/*
 * The Go helper passed the same IPv4 struct to the defragmenter for every packet, and
 * the defragmenter keeps pointers, so every entry of a flow's fragment list is the
 * current packet. What is left of it: a flow counts its entries, never completes (the
 * first entry always starts after offset 0, "hole found"), and is only forgotten when
 * its list overflows (its map never forgot flows; here the least recently used of a full set
 * is replaced). Unfragmented packets pass through.
 */
static int defrag(struct packet *p) {
    if ((ip4.flags & 2) || (!(ip4.flags & 1) && ip4.frag_offset == 0)) {
        ip4_text(ip4.src, p->src, sizeof(p->src));
        ip4_text(ip4.dst, p->dst, sizeof(p->dst));
        return 0;
    }
    uint16_t size = (uint16_t) (ip4.length - ip4.ihl * 4);
    if (size < 8) {
        set_err("defrag: fragment too small (handcrafted? %u < %d)", size, 8);
        return -1;
    }
    if (ip4.frag_offset > 8183) {
        set_err("defrag: fragment offset too big (handcrafted? %u > %d)", ip4.frag_offset, 8183);
        return -1;
    }

    uint32_t src, dst;
    memcpy(&src, ip4.src, 4);
    memcpy(&dst, ip4.dst, 4);
    uint32_t hash = (src * 0x9e3779b1u) ^ (dst * 0x85ebca77u) ^ (ip4.id * 0xc2b2ae3du);
    struct defrag_flow *set = flows[(hash ^ (hash >> 16)) % DEFRAG_SETS];
    struct defrag_flow *f = NULL, *oldest = &set[0];
    for (int i = 0; i < DEFRAG_WAYS && f == NULL; i++) {
        struct defrag_flow *c = &set[i];
        if (c->used && c->id == ip4.id && memcmp(c->src, ip4.src, 4) == 0 && memcmp(c->dst, ip4.dst, 4) == 0)
            f = c;
        else if (!c->used || (oldest->used && c->seen < oldest->seen))
            oldest = c;
    }
    if (f == NULL) {
        f = oldest;
        memset(f, 0, sizeof(*f));
        f->used = 1;
        memcpy(f->src, ip4.src, 4);
        memcpy(f->dst, ip4.dst, 4);
        f->id = ip4.id;
    }
    f->seen = ++flow_clock;

    int rc = 0;
    uint16_t offset = (uint16_t) (ip4.frag_offset * 8);
    if (offset >= f->highest) {
        f->entries++;
        uint16_t length = (uint16_t) (ip4.length - 20);
        if (f->highest < (uint16_t) (offset + length))
            f->highest = (uint16_t) (offset + length);
        f->current = (uint16_t) (f->current + length);
        if (!(ip4.flags & 1))
            f->final = 1;
        if (f->final && f->highest == f->current) {
            set_err("defrag: building - hole found");
            rc = -1;
        }
    } // else a "duplicate": the list's first entry is this packet
    if (f->entries + 1 > DEFRAG_LIST_MAX) {
        f->used = 0;
        set_err("defrag: Fragment List hits its maximumsize(%d), without success. Flushing the list", DEFRAG_LIST_MAX);
        rc = -1;
    }
    return rc;
}

// ---- DNS, as gopacket's DNS layer ----

struct dns_data {
    const uint8_t *d;
    size_t len;
    size_t cap; // a Go slice may be extended up to here
};

static int dns_panic_slice(size_t high, size_t cap) {
    set_err("panic: runtime error: slice bounds out of range [:%zu] with capacity %zu", high, cap);
    return -1;
}

// The name at offset; appends ".label" for each label to the arena. len is the slice length in use.
static int dns_name(const struct dns_data *x, size_t len, size_t offset, int level, size_t *end,
                    size_t *name, size_t *name_len) {
    const uint8_t *d = x->d;
    if (level > 255) {
        set_err("max DNS recursion level hit");
        return -1;
    } else if (offset >= len) {
        set_err("dns name offset too high");
        return -1;
    }
    size_t start = arena_len;
    size_t index = offset;
    if (d[index] == 0) {
        *name = start;
        *name_len = 0;
        *end = index + 1;
        return 0;
    }
    while (d[index] != 0) {
        uint8_t kind = d[index] & 0xc0;
        if (kind == 0) {
            size_t index2 = index + d[index] + 1;
            if (index2 - offset > 255) {
                set_err("dns name is too long");
                return -1;
            } else if (index2 > len) {
                set_err("dns name uncomputable: invalid index");
                return -1;
            }
            size_t n = index2 - index - 1;
            if (arena_len + 1 + n > sizeof(arena)) {
                set_err("dns names exceed %zu bytes", sizeof(arena));
                return -1;
            }
            arena[arena_len++] = '.';
            memcpy(arena + arena_len, d + index + 1, n);
            arena_len += n;
            index = index2;
        } else if (kind == 0xc0) {
            if (index + 2 > len) {
                set_err("dns offset pointer too high");
                return -1;
            }
            size_t target = be16(d + index) & 0x3fff;
            if (target > len) {
                set_err("dns offset pointer too high");
                return -1;
            }
            size_t e, s, l;
            if (dns_name(x, len, target, level + 1, &e, &s, &l))
                return -1;
            index++;
            break;
        } else if (kind == 0x40) {
            set_err("qname '0x40' - RFC 2673 unsupported yet (data=%x index=%zu)", d[index], index);
            return -1;
        } else {
            set_err("qname '0x80' unsupported yet (data=%x index=%zu)", d[index], index);
            return -1;
        }
        if (index >= len) {
            set_err("dns index walked out of range");
            return -1;
        }
    }
    if (arena_len <= start) {
        *name = start;
        *name_len = 0;
    } else {
        *name = start + 1;
        *name_len = arena_len - start - 1;
    }
    *end = index + 1;
    return 0;
}

// Reads n bytes at offset like data[offset:offset+n], which only panics past the slice's capacity
static int dns_field(const struct dns_data *x, size_t offset, size_t n, uint32_t *value) {
    if (offset + n > x->cap)
        return dns_panic_slice(offset + n, x->cap);
    *value = n == 2 ? be16(x->d + offset) : be32(x->d + offset);
    return 0;
}

static int dns_record(const struct dns_data *x, size_t offset, size_t *next, struct dns_answer *a, uint32_t *ttl) {
    size_t endq, name, name_len;
    uint32_t type, class, length;
    if (dns_name(x, x->len, offset, 1, &endq, &name, &name_len))
        return -1;
    if (dns_field(x, endq, 2, &type) || dns_field(x, endq + 2, 2, &class) ||
        dns_field(x, endq + 4, 4, ttl) || dns_field(x, endq + 8, 2, &length))
        return -1;
    size_t end = endq + 10 + length;
    if (end > x->len) {
        set_err("resource record length exceeds data");
        return -1;
    }
    const uint8_t *rdata = x->d + endq + 10;
    size_t rlen = length, at = endq + 10, e, s, l;
    memset(a, 0, sizeof(*a));
    a->type = (uint16_t) type;
    a->name = name;
    a->name_len = name_len;
    switch (type) {
        case 1: // A
        case 28: // AAAA
            a->ip = rdata;
            a->ip_len = rlen;
            a->has_ip = 1;
            break;
        case 13: // HINFO
        case 16: // TXT
            a->txt = rdata;
            a->txt_len = rlen;
            for (size_t i = 0; i != rlen;) {
                size_t i2 = i + 1 + rdata[i];
                if (i2 > rlen) {
                    set_err("Insufficient data for a <character-string>");
                    return -1;
                }
                i = i2;
            }
            break;
        case 2: // NS
        case 12: // PTR
            if (dns_name(x, end, at, 1, &e, &s, &l))
                return -1;
            break;
        case 5: // CNAME
            if (dns_name(x, end, at, 1, &e, &a->cname, &a->cname_len))
                return -1;
            break;
        case 6: // SOA
            if (dns_name(x, end, at, 1, &e, &s, &l) || dns_name(x, end, e, 1, &e, &s, &l))
                return -1;
            if (end < e + 20) {
                set_err("SOA too small");
                return -1;
            }
            break;
        case 15: // MX
            if (end < at + 2) {
                set_err("MX too small");
                return -1;
            }
            if (dns_name(x, end, at + 2, 1, &e, &s, &l))
                return -1;
            break;
        case 256: // URI
            if (rlen < 4) {
                set_err("URI too small");
                return -1;
            }
            break;
        case 33: // SRV
            if (end < at + 6) {
                set_err("SRV too small");
                return -1;
            }
            if (dns_name(x, end, at + 6, 1, &e, &s, &l))
                return -1;
            break;
        case 41: // OPT
            if (at == end)
                break;
            if (at + 4 > end) {
                set_err("DNSOPT record is of length %zu, it should be at least length 4", end - at);
                return -1;
            }
            for (size_t i = at; i < end;) {
                if (end < i + 4) {
                    set_err("Malformed DNSOPT record.  Length %zu < %zu", end, i + 4);
                    return -1;
                }
                uint16_t ol = be16(x->d + i + 2);
                if (i + 4 + ol > end) {
                    set_err("Malformed DNSOPT record. The length (%u) field implies a packet larger than the one received", ol);
                    return -1;
                }
                i += ol + 4u;
            }
            break;
        default:
            break;
    }
    *next = end;
    return 0;
}

static int dns_decode(void) {
    struct dns_data x = {payload, payload_len, payload_cap};
    const uint8_t *d = x.d;
    arena_len = 0;
    qnames_len = 0;
    answers_n = 0;
    if (x.len < 12) {
        set_err("DNS packet too short");
        return -1;
    }
    dns_rcode = d[3] & 0x0f;
    unsigned counts[4] = {be16(d + 4), be16(d + 6), be16(d + 8), be16(d + 10)};
    size_t offset = 12;
    for (unsigned i = 0; i < counts[0]; i++) {
        size_t endq, name, name_len;
        uint32_t v;
        if (dns_name(&x, x.len, offset, 1, &endq, &name, &name_len))
            return -1;
        if (dns_field(&x, endq, 2, &v) || dns_field(&x, endq + 2, 2, &v))
            return -1;
        if (qnames_len + name_len + 1 > sizeof(qnames)) {
            set_err("dns names exceed %zu bytes", sizeof(qnames));
            return -1;
        }
        if (i > 0)
            qnames[qnames_len++] = ',';
        memcpy(qnames + qnames_len, arena + name, name_len);
        qnames_len += name_len;
        offset = endq + 4;
    }
    for (int section = 1; section < 4; section++) {
        for (unsigned i = 0; i < counts[section]; i++) {
            struct dns_answer a;
            uint32_t ttl;
            if (dns_record(&x, offset, &offset, &a, &ttl))
                return -1;
            if (section == 1 && answers_n < DNS_ANSWERS_MAX)
                answers[answers_n++] = a;
            if (section == 3 && a.type == 41) // extended RCODE, RFC 6891 6.1.3
                dns_rcode = (uint8_t) (dns_rcode | (uint8_t) ((ttl >> 20) & 0xf0));
        }
    }
    return 0;
}

// ---- one packet ----

static void print_dns(int64_t time) {
    static char ip[2 * PKT_MAX + 2];
    for (size_t i = 0; i < answers_n; i++) {
        struct dns_answer *a = &answers[i];
        if (a->type == 12) // PTR
            continue;
        ip[0] = 0;
        if (a->has_ip)
            ip_text(a->ip, a->ip_len, ip, sizeof(ip));
        out_fmt("DNS TIME:%lld QNAME:", (long long) time);
        out_bytes(qnames, qnames_len);
        out_str(" ANAME:");
        out_bytes(arena + a->name, a->name_len);
        out_str(" CNAME:");
        out_bytes(arena + a->cname, a->cname_len);
        out_str(" HINFO:");
        out_bytes(a->txt, a->txt_len);
        out_fmt(" RCODE:%u IP:", dns_rcode);
        out_str(ip);
        out_str("\n");
    }
}

static void handle_packet(int64_t time, int32_t uid) {
    struct packet p;
    memset(&p, 0, sizeof(p));
    p.time = time;
    p.uid = uid;

    int failed = 0, dns = 0, has_payload = 0;
    int version = pkt[0] >> 4;
    if (version == 4 || version == 6) {
        int v6 = version == 6;
        if (decode_layers(v6)) {
            failed = 1;
        } else {
            int rc = 0;
            for (int i = 0; i < decoded_n; i++) {
                enum layer t = decoded[i];
                if (t == L_IPV4) {
                    rc = defrag(&p);
                } else if (t == L_IPV6) {
                    ip6_text(ip6.src, p.src, sizeof(p.src));
                    ip6_text(ip6.dst, p.dst, sizeof(p.dst));
                } else if (t == L_TCP || t == L_UDP) {
                    p.protocol = t == L_TCP ? 6 : 17;
                    p.sport = t == L_TCP ? tcp_sport : udp_sport;
                    p.dport = t == L_TCP ? tcp_dport : udp_dport;
                    has_payload = payload_set;
                    rc = 0; // as the Go helper: a TCP or UDP packet drops an earlier defrag error
                    break;
                } else if (t == L_ICMP4 || t == L_ICMP6 || t == L_IGMP) {
                    p.protocol = t == L_ICMP4 ? 1 : t == L_ICMP6 ? 58 : 2;
                    if (v6)
                        rc = 0;
                    break;
                }
            }
            failed = rc != 0;
        }
        if (!failed && has_payload && (p.sport == opt.dns_port || p.sport == opt.tor_port)) {
            if (dns_decode())
                failed = 1;
            else
                dns = 1;
        }
    }

    if (failed)
        out_fmt("ERR Error decoding some part of the packet: %s\n", err);

    if (dns && answers_n > 0) {
        print_dns(p.time);
    } else if ((opt.own_uid == NO_UID || p.uid != opt.own_uid) &&
               strcmp(p.src, "127.0.0.1") != 0 && strcmp(p.dst, "127.0.0.1") != 0 && p.dport != 53 &&
               (strcmp(p.src, p.dst) != 0 || p.sport != p.dport) &&
               (p.uid != saved_uid || strcmp(p.src, saved_src) != 0 || p.sport != saved_sport)) {
        out_fmt("PKT TIME:%lld UID:%d %s SIP:%s SPT:%u DIP:%s DPT:%u\n", (long long) p.time, p.uid,
                protocol_name(p.protocol), p.src, p.sport, p.dst, p.dport);
        saved_uid = p.uid;
        snprintf(saved_src, sizeof(saved_src), "%s", p.src);
        saved_sport = p.sport;
    }
}

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// time.Unix(sec, usec*1000).UnixMilli(), with Go's wrapping arithmetic
static int64_t timestamp_ms(uint64_t sec, uint64_t usec) {
    int64_t s = (int64_t) sec;
    int64_t ns = (int64_t) (usec * 1000u);
    if (ns < 0 || ns >= 1000000000) {
        int64_t n = ns / 1000000000;
        s = (int64_t) ((uint64_t) s + (uint64_t) n);
        ns -= n * 1000000000;
        if (ns < 0) {
            ns += 1000000000;
            s--;
        }
    }
    return (int64_t) ((uint64_t) s * 1000u + (uint64_t) (ns / 1000000));
}

// One NFULNL_MSG_PACKET (or any other message of the group): its attributes, then the packet
static void handle_message(const uint8_t *data, size_t len) {
    if (len < 2)
        return;
    size_t off = (data[0] == AF_INET || data[0] == AF_INET6 || data[0] == AF_BRIDGE) && data[1] == NFNETLINK_V0 ? 4 : 0;
    if (off > len)
        return;
    const uint8_t *a = data + off;
    size_t n = len - off;

    // A malformed attribute drops the message, as go-nflog does (or where it would panic)
    int has_time = 0, has_uid = 0, has_payload = 0, has_prefix = 0;
    uint64_t sec = 0, usec = 0;
    uint32_t uid = 0;
    const uint8_t *data_p = NULL, *prefix = NULL;
    size_t data_len = 0, prefix_len = 0;
    for (size_t i = 0; i < n;) {
        if (n - i < NLA_HDRLEN)
            return;
        uint16_t alen, type;
        memcpy(&alen, a + i, 2);
        memcpy(&type, a + i + 2, 2);
        if (alen > n - i || (alen != 0 && alen < NLA_HDRLEN))
            return;
        const uint8_t *v = a + i + NLA_HDRLEN;
        size_t vlen = alen == 0 ? 0 : alen - NLA_HDRLEN;
        switch (type & NLA_TYPE_MASK) {
            case NFULA_PACKET_HDR:
                if (vlen < 3)
                    return;
                break;
            case NFULA_MARK:
            case NFULA_IFINDEX_INDEV:
            case NFULA_IFINDEX_OUTDEV:
            case NFULA_IFINDEX_PHYSINDEV:
            case NFULA_IFINDEX_PHYSOUTDEV:
            case NFULA_SEQ:
            case NFULA_SEQ_GLOBAL:
            case NFULA_GID:
            case NFULA_CT_INFO:
                if (vlen != 4)
                    return;
                break;
            case NFULA_UID:
                if (vlen != 4)
                    return;
                uid = be32(v);
                has_uid = 1;
                break;
            case NFULA_TIMESTAMP:
                if (vlen < 16)
                    return;
                sec = be64(v);
                usec = be64(v + 8);
                has_time = 1;
                break;
            case NFULA_HWADDR:
                if (vlen < 2 || vlen < 4u + be16(v))
                    return;
                break;
            case NFULA_HWTYPE:
            case NFULA_HWLEN:
                if (vlen != 2)
                    return;
                break;
            case NFULA_PAYLOAD:
                data_p = v;
                data_len = vlen;
                has_payload = 1;
                break;
            case NFULA_PREFIX:
                prefix = v;
                prefix_len = vlen;
                while (prefix_len > 0 && prefix[prefix_len - 1] == 0)
                    prefix_len--;
                has_prefix = 1;
                break;
            case NFULA_VLAN: {
                // Nested PROTO/TCI: a bad one ends go-nflog's walk quietly, an unknown type drops the message
                for (size_t j = 0; j < vlen;) {
                    if (vlen - j < NLA_HDRLEN)
                        return;
                    uint16_t l;
                    memcpy(&l, v + j, 2);
                    j += l < NLA_HDRLEN ? NLA_HDRLEN : NLA_ALIGN(l);
                }
                for (size_t j = 0; j < vlen;) {
                    uint16_t l, t;
                    memcpy(&l, v + j, 2);
                    memcpy(&t, v + j + 2, 2);
                    if (l > vlen - j || (l != 0 && l < NLA_HDRLEN))
                        break;
                    t &= NLA_TYPE_MASK;
                    if (t != NFULA_VLAN_PROTO && t != NFULA_VLAN_TCI)
                        return;
                    if (l != NLA_HDRLEN + 2)
                        break;
                    j += NLA_ALIGN(l);
                }
                break;
            }
            default:
                break;
        }
        i += alen < NLA_HDRLEN ? NLA_HDRLEN : NLA_ALIGN(alen);
    }

    size_t want = strlen(opt.prefix);
    if (want > 0 && (!has_prefix || prefix_len != want || memcmp(prefix, opt.prefix, want) != 0))
        return;

    int64_t time = 0;
    if (has_time)
        time = timestamp_ms(sec, usec);
    if (time == 0)
        time = now_ms();

    if (!has_payload || data_len == 0) // the Go helper panicked on an empty payload
        return;
    pkt_len = data_len < sizeof(pkt) ? data_len : sizeof(pkt);
    memcpy(pkt, data_p, pkt_len);
    handle_packet(time, has_uid ? (int32_t) uid : -1);
}

static void report_receive_error(const char *text) {
    // ENOBUFS (packets dropped while the socket buffer was full) is not reported
    if (strstr(text, "no buffer space available") == NULL)
        out_fmt("ERR Received error on hook: netlink receive: %s\n", text);
}

// One datagram, read whole like mdlayher/netlink does: any error drops all of its messages
static void handle_datagram(const uint8_t *buf, size_t len) {
    size_t i = 0;
    while (len - i >= NLMSG_HDRLEN) {
        const struct nlmsghdr *h = (const struct nlmsghdr *) (buf + i);
        if (h->nlmsg_len < NLMSG_HDRLEN) {
            report_receive_error("netlink message header length incorrect");
            return;
        }
        size_t alen = NLMSG_ALIGN(h->nlmsg_len);
        if (alen > len - i) {
            report_receive_error("not enough data to create a netlink message");
            return;
        }
        int multi_done = h->nlmsg_type == NLMSG_DONE && (h->nlmsg_flags & NLM_F_MULTI);
        if (h->nlmsg_type == NLMSG_ERROR || (multi_done && h->nlmsg_len > NLMSG_HDRLEN)) {
            if (h->nlmsg_len - NLMSG_HDRLEN < 4) {
                report_receive_error("not enough data for netlink error code");
                return;
            }
            int32_t code;
            memcpy(&code, buf + i + NLMSG_HDRLEN, 4);
            if (code != 0) {
                report_receive_error(errno_text(-code));
                return;
            }
        }
        if (multi_done)
            break;
        i += alen;
    }
    for (i = 0; len - i >= NLMSG_HDRLEN; i += NLMSG_ALIGN(((const struct nlmsghdr *) (buf + i))->nlmsg_len)) {
        const struct nlmsghdr *h = (const struct nlmsghdr *) (buf + i);
        if (h->nlmsg_type == NLMSG_DONE)
            break;
        handle_message(buf + i + NLMSG_HDRLEN, h->nlmsg_len - NLMSG_HDRLEN);
    }
}

// ---- netlink setup, as go-nflog's Open and RegisterWithErrorFunc ----

// A config message with one attribute; waits for its ack. Returns 0, or -1 with err set.
static int nl_config(uint16_t group, uint16_t type, const void *value, uint16_t len) {
    uint8_t msg[64] __attribute__((aligned(4)));
    memset(msg, 0, sizeof(msg));
    struct nlmsghdr *h = (struct nlmsghdr *) msg;
    struct nfgenmsg *g = (struct nfgenmsg *) NLMSG_DATA(h);
    struct nlattr *a = (struct nlattr *) ((uint8_t *) g + NLMSG_ALIGN(sizeof(*g)));
    h->nlmsg_len = NLMSG_LENGTH(NLMSG_ALIGN(sizeof(*g)) + NLA_ALIGN(NLA_HDRLEN + len));
    h->nlmsg_type = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    h->nlmsg_seq = ++nl_seq;
    g->nfgen_family = AF_UNSPEC;
    g->version = NFNETLINK_V0;
    g->res_id = htons(group);
    a->nla_len = (uint16_t) (NLA_HDRLEN + len);
    a->nla_type = type;
    memcpy((uint8_t *) a + NLA_HDRLEN, value, len);

    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    while (sendto(nl, msg, h->nlmsg_len, 0, (struct sockaddr *) &kernel, sizeof(kernel)) < 0) {
        if (errno != EINTR) {
            set_err("netlink send: sendmsg: %s", errno_text(errno));
            return -1;
        }
    }
    for (;;) {
        ssize_t n = recv(nl, rx, sizeof(rx), 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            set_err("netlink receive: recvmsg: %s", errno_text(errno));
            return -1;
        }
        // Packets the group logged before its copy mode was set are skipped
        for (size_t i = 0; (size_t) n - i >= NLMSG_HDRLEN;) {
            const struct nlmsghdr *r = (const struct nlmsghdr *) (rx + i);
            if (r->nlmsg_len < NLMSG_HDRLEN || NLMSG_ALIGN(r->nlmsg_len) > (size_t) n - i)
                break;
            if (r->nlmsg_type == NLMSG_ERROR && r->nlmsg_seq == h->nlmsg_seq && r->nlmsg_len >= NLMSG_LENGTH(4)) {
                int32_t code;
                memcpy(&code, NLMSG_DATA(r), 4);
                if (code == 0)
                    return 0;
                set_err("netlink receive: %s", errno_text(-code));
                return -1;
            }
            i += NLMSG_ALIGN(r->nlmsg_len);
        }
    }
}

static int nl_open(void) {
    nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (nl < 0) {
        out_fmt("ERR Could not open nflog socket: socket: %s\n", errno_text(errno));
        return -1;
    }
    struct sockaddr_nl local = {.nl_family = AF_NETLINK};
    if (bind(nl, (struct sockaddr *) &local, sizeof(local)) < 0) {
        out_fmt("ERR Could not open nflog socket: bind: %s\n", errno_text(errno));
        return -1;
    }
    return 0;
}

static int nl_register(void) {
    uint8_t cmd = NFULNL_CFG_CMD_PF_UNBIND;
    if (nl_config(0, NFULA_CFG_CMD, &cmd, 1)) {
        out_fmt("ERR Failed to register hook function: could not unbind existing handlers from socket: %s\n", err);
        return -1;
    }
    cmd = NFULNL_CFG_CMD_PF_BIND;
    if (nl_config(0, NFULA_CFG_CMD, &cmd, 1)) {
        out_fmt("ERR Failed to register hook function: could not bind socket to family: %s\n", err);
        return -1;
    }
    cmd = NFULNL_CFG_CMD_BIND;
    if (nl_config(opt.group, NFULA_CFG_CMD, &cmd, 1)) {
        out_fmt("ERR Failed to register hook function: could not bind to requested group %u: %s\n", opt.group, err);
        return -1;
    }
    uint8_t mode[6] = {COPY_RANGE >> 24, (COPY_RANGE >> 16) & 0xff, (COPY_RANGE >> 8) & 0xff, COPY_RANGE & 0xff,
                       NFULNL_COPY_PACKET, 0};
    if (nl_config(opt.group, NFULA_CFG_MODE, mode, sizeof(mode))) {
        out_fmt("ERR Failed to register hook function: could not set copy mode %u and buffer size [%u %u %u %u]: %s\n",
                NFULNL_COPY_PACKET, mode[0], mode[1], mode[2], mode[3], err);
        return -1;
    }
    return 0;
}

// ---- pid file, as dchest/safefile's WriteFile and Go's os.MkdirAll / os.Remove ----

// Go's filepath.Clean
static void path_clean(const char *path, char *dst, size_t size) {
    size_t n = strlen(path), w = 0, r = 0;
    int rooted = n > 0 && path[0] == '/';
    char buf[PATH_MAX];
    if (n == 0 || n >= sizeof(buf)) {
        snprintf(dst, size, "%s", n == 0 ? "." : path);
        return;
    }
    if (rooted) {
        buf[w++] = '/';
        r = 1;
    }
    size_t dotdot = w;
    while (r < n) {
        if (path[r] == '/') {
            r++;
        } else if (path[r] == '.' && (r + 1 == n || path[r + 1] == '/')) {
            r++;
        } else if (path[r] == '.' && path[r + 1] == '.' && (r + 2 == n || path[r + 2] == '/')) {
            r += 2;
            if (w > dotdot) {
                w--;
                while (w > dotdot && buf[w] != '/')
                    w--;
            } else if (!rooted) {
                if (w > 0)
                    buf[w++] = '/';
                buf[w++] = '.';
                buf[w++] = '.';
                dotdot = w;
            }
        } else {
            if ((rooted && w != 1) || (!rooted && w != 0))
                buf[w++] = '/';
            for (; r < n && path[r] != '/'; r++)
                buf[w++] = path[r];
        }
    }
    if (w == 0)
        buf[w++] = '.';
    buf[w] = 0;
    snprintf(dst, size, "%s", buf);
}

// Go's filepath.Dir
static void path_dir(const char *path, char *dst, size_t size) {
    char part[PATH_MAX];
    const char *slash = strrchr(path, '/');
    size_t n = slash == NULL ? 0 : (size_t) (slash - path) + 1;
    if (n >= sizeof(part))
        n = sizeof(part) - 1;
    memcpy(part, path, n);
    part[n] = 0;
    path_clean(part, dst, size);
}

static int is_dir(const char *path, int follow) {
    struct stat st;
    return (follow ? stat(path, &st) : lstat(path, &st)) == 0 && S_ISDIR(st.st_mode);
}

static int mkdir_all(const char *path) {
    struct stat st;
    if (stat(path, &st) == 0) {
        if (S_ISDIR(st.st_mode))
            return 0;
        set_err("mkdir %s: %s", path, errno_text(ENOTDIR));
        return -1;
    }
    char parent[PATH_MAX];
    size_t i = strlen(path);
    while (i > 0 && path[i - 1] == '/')
        i--;
    while (i > 0 && path[i - 1] != '/')
        i--;
    if (i > 0)
        i--;
    if (i > 0 && i < sizeof(parent)) {
        memcpy(parent, path, i);
        parent[i] = 0;
        if (mkdir_all(parent))
            return -1;
    }
    if (mkdir(path, 0755) < 0) {
        int e = errno;
        if (is_dir(path, 0))
            return 0;
        set_err("mkdir %s: %s", path, errno_text(e));
        return -1;
    }
    return 0;
}

static int go_remove(const char *path) {
    if (unlink(path) == 0)
        return 0;
    int e = errno;
    if (rmdir(path) == 0)
        return 0;
    if (errno != ENOTDIR)
        e = errno;
    set_err("remove %s: %s", path, errno_text(e));
    return -1;
}

static int pidfile_create(void) {
    char clean[PATH_MAX], dir[PATH_MAX], temp[PATH_MAX + 32], pid[16];
    path_clean(opt.pidfile, clean, sizeof(clean));
    path_dir(opt.pidfile, dir, sizeof(dir));
    if (mkdir_all(dir))
        return -1;
    size_t n = strlen(clean);
    if (n == 0 || clean[n - 1] == '/') {
        set_err("invalid argument");
        return -1;
    }
    path_dir(clean, dir, sizeof(dir));
    int fd;
    for (;;) {
        static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz234567";
        uint8_t rnd[10];
        char name[17];
        arc4random_buf(rnd, sizeof(rnd));
        for (int i = 0; i < 16; i++) {
            int bit = i * 5, v = ((rnd[bit / 8] << 8 | (bit / 8 + 1 < 10 ? rnd[bit / 8 + 1] : 0)) >> (11 - bit % 8)) & 31;
            name[i] = alphabet[v];
        }
        name[16] = 0;
        if (strcmp(dir, ".") == 0)
            snprintf(temp, sizeof(temp), "sf-%s.tmp", name);
        else
            snprintf(temp, sizeof(temp), "%s/sf-%s.tmp", strcmp(dir, "/") == 0 ? "" : dir, name);
        fd = open(temp, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        if (fd >= 0)
            break;
        if (errno != EEXIST) {
            set_err("open %s: %s", temp, errno_text(errno));
            return -1;
        }
    }
    snprintf(pid, sizeof(pid), "%d", getpid());
    const char *op = NULL;
    int e = 0;
    if (write(fd, pid, strlen(pid)) != (ssize_t) strlen(pid))
        op = "write", e = errno;
    else if (fsync(fd) < 0)
        op = "sync", e = errno;
    if (close(fd) < 0 && op == NULL)
        op = "close", e = errno;
    if (op != NULL) {
        if (e == 0)
            set_err("short write");
        else
            set_err("%s %s: %s", op, temp, errno_text(e));
        unlink(temp);
        return -1;
    }
    if (is_dir(opt.pidfile, 0)) {
        set_err("rename %s %s: %s", temp, opt.pidfile, errno_text(EEXIST));
        unlink(temp);
        return -1;
    }
    if (rename(temp, opt.pidfile) < 0) {
        set_err("rename %s %s: %s", temp, opt.pidfile, errno_text(errno));
        unlink(temp);
        return -1;
    }
    return 0;
}

// The end, on SIGINT/SIGTERM/SIGQUIT or once stdout's reader is gone
static void finish(int pipe_closed) {
    static int finishing;
    if (!finishing) {
        finishing = 1;
        if (pipe_closed)
            out_len = 0;
        if (opt.pidfile[0] && go_remove(opt.pidfile) && !pipe_closed)
            out_fmt("ERR Failed to remove pid file: %s\n", err);
        out_flush();
    }
    if (nl >= 0)
        close(nl);
    _exit(0);
}

// ---- flags, as Go's flag package ----

static void usage(const char *argv0) {
    fprintf(stderr,
            "Usage of %s:\n"
            "  -dport int\n    \tDNSCrypt proxy port (default 5354)\n"
            "  -group int\n    \tNflog group (default 100)\n"
            "  -ouid int\n    \tHost Application UID (default -2)\n"
            "  -pidfile string\n    \tStore the PID into a file\n"
            "  -prefix string\n    \tNflog logs prefix\n"
            "  -tport int\n    \tTor DNS proxy port (default 5400)\n",
            argv0);
}

static void flag_fail(const char *argv0, const char *fmt, const char *a, const char *b) {
    fprintf(stderr, fmt, a, b);
    fputc('\n', stderr);
    usage(argv0);
    exit(2);
}

// strconv.ParseInt(s, 0, 64): sign, then 0x / 0o / 0b / 0 prefixes
static int parse_int(const char *s, long long *value, const char **why) {
    const char *p = s;
    int neg = 0, base = 10;
    if (*p == '+' || *p == '-')
        neg = *p++ == '-';
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        base = 16, p += 2;
    else if (p[0] == '0' && (p[1] == 'o' || p[1] == 'O'))
        base = 8, p += 2;
    else if (p[0] == '0' && (p[1] == 'b' || p[1] == 'B'))
        base = 2, p += 2;
    else if (p[0] == '0' && p[1] != 0)
        base = 8, p++;
    *why = "parse error";
    if (*p == 0)
        return -1;
    unsigned long long v = 0;
    for (; *p; p++) {
        int c = *p >= '0' && *p <= '9' ? *p - '0' : *p >= 'a' && *p <= 'z' ? *p - 'a' + 10 :
                *p >= 'A' && *p <= 'Z' ? *p - 'A' + 10 : 99;
        if (c >= base)
            return -1;
        if (v > (ULLONG_MAX - (unsigned) c) / (unsigned) base) {
            *why = "value out of range";
            return -1;
        }
        v = v * (unsigned) base + (unsigned) c;
    }
    if (v > (unsigned long long) LLONG_MAX + (neg ? 1u : 0u)) {
        *why = "value out of range";
        return -1;
    }
    *value = neg ? (long long) (0 - v) : (long long) v;
    return 0;
}

static void parse_flags(int argc, char **argv) {
    const char *argv0 = argc > 0 ? argv[0] : "nflog";
    for (int i = 1; i < argc; i++) {
        const char *s = argv[i];
        if (strlen(s) < 2 || s[0] != '-')
            return;
        int minuses = 1;
        if (s[1] == '-') {
            minuses = 2;
            if (s[2] == 0)
                return;
        }
        char name[256];
        snprintf(name, sizeof(name), "%s", s + minuses);
        if (name[0] == 0 || name[0] == '-' || name[0] == '=')
            flag_fail(argv0, "bad flag syntax: %s%s", s, "");
        const char *value = NULL;
        char *eq = strchr(name + 1, '=');
        if (eq != NULL) {
            *eq = 0;
            value = s + minuses + (eq - name) + 1;
        }
        int is_int = strcmp(name, "ouid") == 0 || strcmp(name, "dport") == 0 || strcmp(name, "tport") == 0 ||
                     strcmp(name, "group") == 0;
        int is_string = strcmp(name, "prefix") == 0 || strcmp(name, "pidfile") == 0;
        if (!is_int && !is_string) {
            if (strcmp(name, "help") == 0 || strcmp(name, "h") == 0) {
                usage(argv0);
                exit(0);
            }
            flag_fail(argv0, "flag provided but not defined: -%s%s", name, "");
        }
        if (value == NULL && i + 1 < argc)
            value = argv[++i];
        if (value == NULL)
            flag_fail(argv0, "flag needs an argument: -%s%s", name, "");
        if (is_string) {
            if (strcmp(name, "prefix") == 0)
                opt.prefix = value;
            else
                opt.pidfile = value;
            continue;
        }
        long long v;
        const char *why;
        if (parse_int(value, &v, &why)) {
            char text[512];
            snprintf(text, sizeof(text), "invalid value \"%s\" for flag -%s: %s", value, name, why);
            flag_fail(argv0, "%s%s", text, "");
        }
        if (strcmp(name, "ouid") == 0)
            opt.own_uid = (int32_t) v;
        else if (strcmp(name, "dport") == 0)
            opt.dns_port = (uint16_t) v;
        else if (strcmp(name, "tport") == 0)
            opt.tor_port = (uint16_t) v;
        else
            opt.group = (uint16_t) v;
    }
}

int main(int argc, char **argv) {
    parse_flags(argc, argv);

    // SIGINT/SIGTERM/SIGQUIT end the loop below; until then they wait, so the pid file is always removed
    sigset_t quit;
    sigemptyset(&quit);
    sigaddset(&quit, SIGINT);
    sigaddset(&quit, SIGTERM);
    sigaddset(&quit, SIGQUIT);
    sigprocmask(SIG_BLOCK, &quit, NULL);
    int sfd = signalfd(-1, &quit, SFD_CLOEXEC);
    if (sfd < 0)
        sigprocmask(SIG_UNBLOCK, &quit, NULL);

    if (nl_open()) {
        out_flush();
        if (nl >= 0)
            close(nl);
        return 1;
    }
    if (nl_register()) {
        out_flush();
        close(nl);
        return 0;
    }
    if (opt.pidfile[0] && pidfile_create())
        out_fmt("ERR Failed to create pid file: %s\n", err);
    out_fmt("Process ID (PID): %d\n", getpid());
    out_flush();

    struct pollfd fds[2] = {{.fd = nl, .events = POLLIN}, {.fd = sfd, .events = POLLIN}};
    for (;;) {
        if (poll(fds, sfd >= 0 ? 2 : 1, -1) < 0 && errno != EINTR)
            break;
        if (sfd >= 0 && (fds[1].revents & POLLIN))
            break;
        for (int batch = 0; batch < 64; batch++) {
            ssize_t n = recv(nl, rx, sizeof(rx), MSG_DONTWAIT | MSG_TRUNC);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                    break;
                if (errno != EINTR) {
                    char text[160];
                    snprintf(text, sizeof(text), "recvmsg: %s", errno_text(errno));
                    report_receive_error(text);
                }
                continue;
            }
            if ((size_t) n > sizeof(rx))
                report_receive_error("message truncated");
            else
                handle_datagram(rx, (size_t) n);
        }
        out_flush();
    }
    finish(0);
    return 0;
}
