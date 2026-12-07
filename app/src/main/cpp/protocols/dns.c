/*
    This file is part of Athena.

    Athena is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    Athena is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Athena.  If not, see <http://www.gnu.org/licenses/>.
*/

// DNS answers on their way to the app: CNAME uncloaking.
// A tracker behind a first-party name (metrics.shop.com CNAME shop.eulerian.net) passes the check of the queried name,
// and lists such as HaGeZi's leave such names out because their CNAME target is listed. So the names an upstream answer
// points at, the CNAME and DNAME targets (RFC 1034 3.6.2, RFC 6672) and the TargetName of HTTPS and SVCB records
// (RFC 9460 2.2), are checked with the same rules (TunnelManager.onDnsAnswer), and an answer that points at a blocked
// name is replaced by the answer Athena gives a blocked query (UDPSoar.kt): NOERROR, no records, the SOA of the name.
// Nothing is allocated. Compression pointers are followed at most DNS_HOPS times and a name is at most 255 bytes
// (RFC 1035 3.1), so a pointer loop ends; a part that runs past the message ends the check and the answer passes.

#include "../athena.h"

#define DNS_HOPS 32 // compression pointers followed in one name
#define DNS_NAME_TEXT 256 // a name as text and its separator
#define DNS_TARGETS 16 // names of one answer checked, the rest are not
#define DNS_SOA_TTL 5 // seconds, UDPSoar.kt's NEGATIVE_CACHE_TTL_SECONDS
#define DNS_EDNS_SIZE 1232 // UDPSoar.kt's EDNS_PAYLOAD_SIZE

// Skips the name at off without following pointers. The offset after it, 0 if it runs past the message.
static size_t dns_skip(const uint8_t *msg, size_t len, size_t off) {
    while (off < len) {
        uint8_t l = msg[off];
        if (l == 0)
            return off + 1;
        if ((l & 0xC0) == 0xC0)
            return (off + 2 <= len ? off + 2 : 0);
        if (l & 0xC0)
            return 0;
        off += 1 + (size_t) l;
    }
    return 0;
}

// Reads the name at off as text: lowercase, labels joined by '.', the root as "". A byte that is not printable ASCII,
// or a '.' inside a label, reads as '?', which no rule has. Returns the offset after the name where it starts, 0 if it is
// malformed (past the message, a label type other than 0 and 3, longer than 255 bytes, more than DNS_HOPS pointers).
static size_t dns_name(const uint8_t *msg, size_t len, size_t off, char text[DNS_NAME_TEXT], size_t *tlen) {
    size_t end = 0, n = 0, wire = 1;
    int hops = 0;
    for (;;) {
        if (off >= len)
            return 0;
        uint8_t l = msg[off];
        if (l == 0) {
            if (end == 0)
                end = off + 1;
            break;
        }
        if ((l & 0xC0) == 0xC0) {
            if (off + 2 > len || ++hops > DNS_HOPS)
                return 0;
            if (end == 0)
                end = off + 2;
            off = ((size_t) (l & 0x3F) << 8) | msg[off + 1];
            continue;
        }
        if ((l & 0xC0) || off + 1 + l > len)
            return 0;
        wire += 1 + (size_t) l;
        if (wire > 255)
            return 0;
        if (n > 0)
            text[n++] = '.';
        for (size_t i = 1; i <= l; i++) {
            uint8_t c = msg[off + i];
            if (c >= 'A' && c <= 'Z')
                c = (uint8_t) (c + 32);
            else if (c <= ' ' || c >= 0x7F || c == '.')
                c = '?';
            text[n++] = (char) c;
        }
        off += 1 + (size_t) l;
    }
    text[n] = 0;
    *tlen = n;
    return end;
}

// The name is one of the '\n'-ended names in list[0, n)
static int dns_listed(const char *list, size_t n, const char *name, size_t len) {
    for (size_t i = 0; i < n;) {
        const char *nl = memchr(list + i, '\n', n - i);
        size_t l = (size_t) (nl - (list + i));
        if (l == len && memcmp(list + i, name, len) == 0)
            return 1;
        i += l + 1;
    }
    return 0;
}

// Writes over msg (len bytes, cap available) the blocked answer to its question, which ends at qend. Returns its
// length, 0 if there is no room or the question name is compressed (which no valid message has).
static size_t dns_block(uint8_t *msg, size_t len, size_t cap, size_t qend) {
    size_t q = 12;
    while (q < len && msg[q] != 0 && !(msg[q] & 0xC0))
        q += 1 + (size_t) msg[q];
    if (q + 5 != qend)
        return 0;
    // The OPT record, if the answer has one: the app's query had one, and its DO bit is echoed (RFC 6891 7, RFC 3225 3)
    int an = (msg[6] << 8) | msg[7], ns = (msg[8] << 8) | msg[9], ar = (msg[10] << 8) | msg[11];
    int opt = 0;
    uint8_t dnssec = 0;
    size_t off = qend;
    for (int i = 0; i < an + ns + ar; i++) {
        off = dns_skip(msg, len, off);
        if (off == 0 || off + 10 > len)
            break;
        uint16_t type = (uint16_t) ((msg[off] << 8) | msg[off + 1]);
        uint16_t rdlen = (uint16_t) ((msg[off + 8] << 8) | msg[off + 9]);
        if (i >= an + ns && type == 41) {
            opt = 1;
            dnssec = msg[off + 6] & 0x80;
        }
        off += 10 + (size_t) rdlen;
    }
    size_t total = qend + 36 + (opt ? 11 : 0);
    if (total > cap)
        return 0;
    // The id stays, the question stays where it is
    msg[2] = (uint8_t) (0x80 | (msg[2] & 0x79)); // QR, opcode, RD
    msg[3] = (uint8_t) (0x80 | (msg[3] & 0x10)); // RA, CD, NOERROR
    msg[4] = 0;
    msg[5] = 1;
    msg[6] = msg[7] = 0;
    msg[8] = 0;
    msg[9] = 1;
    msg[10] = 0;
    msg[11] = (uint8_t) opt;
    uint8_t *p = msg + qend;
    // The SOA of the queried name itself (pointer to it at 12): mname and rname too, the numbers 0, minimum DNS_SOA_TTL
    static const uint8_t soa[36] = {0xC0, 12, 0, 6, 0, 1, 0, 0, 0, DNS_SOA_TTL, 0, 24,
                                    0xC0, 12, 0xC0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, DNS_SOA_TTL};
    memcpy(p, soa, sizeof(soa));
    p += sizeof(soa);
    if (opt) {
        // Athena's own OPT: version 0, its payload size, the DO bit
        p[0] = 0;
        p[1] = 0;
        p[2] = 41;
        p[3] = (uint8_t) (DNS_EDNS_SIZE >> 8);
        p[4] = (uint8_t) DNS_EDNS_SIZE;
        p[5] = p[6] = 0;
        p[7] = dnssec;
        p[8] = p[9] = p[10] = 0;
    }
    return total;
}

size_t dns_check_answer(const struct arguments *args, uint8_t *msg, size_t len, size_t cap,
                        jint uid, int protocol, int family, const void *server, uint16_t sport) {
    // A response to a standard query, with one question and records
    if (len < 12 || (msg[2] & 0xF8) != 0x80 || msg[4] != 0 || msg[5] != 1 || (msg[6] == 0 && msg[7] == 0))
        return len;

    // The names for TunnelManager.onDnsAnswer: the server the app asked, the queried name, then the targets, each ended
    // by '\n' and the last by 0. The server goes in front of the names once there are targets.
    char text[INET6_ADDRSTRLEN + 1 + (1 + DNS_TARGETS) * DNS_NAME_TEXT];
    char *names = text + INET6_ADDRSTRLEN + 1;
    size_t n, qlen;
    size_t off = dns_name(msg, len, 12, names, &qlen);
    if (off == 0 || off + 4 > len)
        return len;
    size_t qend = off + 4;
    n = qlen;
    names[n++] = '\n';

    int an = (msg[6] << 8) | msg[7];
    int targets = 0;
    off = qend;
    for (int i = 0; i < an && targets < DNS_TARGETS; i++) {
        off = dns_skip(msg, len, off);
        if (off == 0 || off + 10 > len)
            break;
        uint16_t type = (uint16_t) ((msg[off] << 8) | msg[off + 1]);
        uint16_t rdlen = (uint16_t) ((msg[off + 8] << 8) | msg[off + 9]);
        size_t rdata = off + 10;
        if (rdata + rdlen > len)
            break;
        size_t at = 0;
        if (type == 5 || type == 39) // CNAME, DNAME
            at = rdata;
        else if ((type == 64 || type == 65) && rdlen >= 3) // SVCB, HTTPS: SvcPriority, then TargetName
            at = rdata + 2;
        size_t tlen;
        if (at > 0 && dns_name(msg, len, at, names + n, &tlen) && tlen > 0 && !dns_listed(names, n, names + n, tlen)) {
            n += tlen;
            names[n++] = '\n';
            targets++;
        }
        off = rdata + rdlen;
    }
    if (targets == 0)
        return len;
    names[n - 1] = 0;

    char addr[INET6_ADDRSTRLEN];
    if (server == NULL || inet_ntop(family, server, addr, sizeof(addr)) == NULL)
        addr[0] = 0;
    size_t alen = strlen(addr);
    char *all = names - alen - 1;
    memcpy(all, addr, alen);
    all[alen] = '\n';

    jint id = (msg[0] << 8) | msg[1];
    jint blocked = check_dns_answer(args, all, uid, protocol, sport, id);
    if (blocked < 0 || blocked >= targets)
        return len;

    const char *target = names + qlen + 1;
    for (jint i = 0; i < blocked; i++)
        target = strchr(target, '\n') + 1;
    const char *tend = strchr(target, '\n');
    // The addresses of the answer belong to the blocked name: connections to them are blocked too (ipblock.c)
    char tname[SNI_NAME_LEN];
    size_t tl = (tend != NULL ? (size_t) (tend - target) : strlen(target));
    snprintf(tname, sizeof(tname), "%.*s", (int) tl, target);
    ipb_answer(args->ctx, msg, len, tname);
    size_t blen = dns_block(msg, len, cap, qend);
    log_android(ANDROID_LOG_DEBUG, "DNS answer for %.*s points at the blocked %.*s, %s", (int) qlen, names,
                (int) (tend != NULL ? (size_t) (tend - target) : strlen(target)), target, blen > 0 ? "blocked answer sent" : "dropped");
    return blen;
}
