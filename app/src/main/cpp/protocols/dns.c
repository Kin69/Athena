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

// DNS answers on their way to the app: CNAME uncloaking, and ECH keys taken out (dns_strip_ech, below).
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

// ECH keys. A client learns a server's Encrypted Client Hello configuration from the ech SvcParam (key 5, which the
// drafts called echconfig) of its HTTPS and SVCB records; with it the real name goes encrypted and the SNI shows only
// the provider's public name, which no SNI rule can block. So the ech parameter of every such record of an answer is
// cut out, its RDLENGTH and the compression pointers behind it adjusted, and the client connects without ECH (RFC 9849
// 10.2: whoever controls the DNS can strip ECH configurations). The other SvcParams stay in their order. A record that lists ech
// as mandatory (RFC 9460 8) is removed instead: a client without ECH must ignore it. This happens for every name:
// the answer came over plain DNS, so the network has seen the name in the query anyway, and SNI rules must work for
// apps that take the answer from the shared resolver cache. AD is cleared, as the answer is no longer the validated one;
// RRSIGs stay, and a client that validates itself (CD) finds the record bogus, as with Athena's blocked answers.
// An answer with a part that is malformed or past the message, or that a cut would break, is left as it is.

#define DNS_ECH_CUTS 32 // records changed in one answer, an answer with more is left as it is
#define DNS_ECH_FIX 64 // compression pointers that need a new offset, as many

struct dns_cut {
    uint16_t at, len; // the bytes [at, at + len) go
    uint16_t field; // the RDLENGTH that loses len, or below 12 the section count that loses the record
};

// The first cut with bytes in [from, to), -1 = none
static int dns_cut_in(const struct dns_cut *cuts, int n, size_t from, size_t to) {
    for (int i = 0; i < n; i++)
        if (cuts[i].at < to && from < (size_t) cuts[i].at + cuts[i].len)
            return i;
    return -1;
}

// The SvcParams of the SVCB or HTTPS RDATA [rdata, end): where the ech parameter is (*at, *plen; *plen 0 = none) and
// whether mandatory lists it. -1 if the RDATA is malformed (RFC 9460 2.2: keys in strictly increasing order, each value
// in the RDATA, nothing after the last one).
static int dns_ech_param(const uint8_t *msg, size_t rdata, size_t end, size_t *at, size_t *plen, int *mandatory) {
    *plen = 0;
    *mandatory = 0;
    size_t p = (end - rdata >= 3 ? dns_skip(msg, end, rdata + 2) : 0);
    if (p == 0)
        return -1;
    long prev = -1;
    while (p < end) {
        if (p + 4 > end)
            return -1;
        uint16_t key = (uint16_t) ((msg[p] << 8) | msg[p + 1]);
        size_t vlen = (size_t) ((msg[p + 2] << 8) | msg[p + 3]);
        if ((long) key <= prev || p + 4 + vlen > end)
            return -1;
        prev = key;
        if (key == 0) {
            if (vlen == 0 || (vlen & 1))
                return -1;
            for (size_t i = 0; i < vlen; i += 2)
                if (msg[p + 4 + i] == 0 && msg[p + 5 + i] == 5)
                    *mandatory = 1;
        } else if (key == 5) {
            *at = p;
            *plen = 4 + vlen;
        }
        p += 4 + vlen;
    }
    return 0;
}

// The cuts that take the ech parameters out of the message, in order. Their number, -1 if the message is malformed or
// needs more than DNS_ECH_CUTS.
static int dns_ech_cuts(const uint8_t *msg, size_t len, struct dns_cut cuts[DNS_ECH_CUTS]) {
    int qd = (msg[4] << 8) | msg[5];
    size_t off = 12;
    for (int i = 0; i < qd; i++) {
        off = dns_skip(msg, len, off);
        if (off == 0 || off + 4 > len)
            return -1;
        off += 4;
    }
    int n = 0;
    for (int s = 6; s <= 10; s += 2) {
        int count = (msg[s] << 8) | msg[s + 1];
        for (int i = 0; i < count; i++) {
            size_t rr = off;
            off = dns_skip(msg, len, off);
            if (off == 0 || off + 10 > len)
                return -1;
            uint16_t type = (uint16_t) ((msg[off] << 8) | msg[off + 1]);
            size_t end = off + 10 + (size_t) ((msg[off + 8] << 8) | msg[off + 9]);
            if (end > len)
                return -1;
            if ((type == 64 || type == 65) && msg[off + 2] == 0 && msg[off + 3] == 1) { // class IN (RFC 9460 2)
                size_t at, plen;
                int mandatory;
                if (dns_ech_param(msg, off + 10, end, &at, &plen, &mandatory))
                    return -1;
                if (plen > 0) {
                    if (n == DNS_ECH_CUTS)
                        return -1;
                    if (mandatory)
                        cuts[n++] = (struct dns_cut) {(uint16_t) rr, (uint16_t) (end - rr), (uint16_t) s};
                    else
                        cuts[n++] = (struct dns_cut) {(uint16_t) at, (uint16_t) plen, (uint16_t) (off + 8)};
                }
            }
            off = end;
        }
    }
    return n;
}

// [from, to) has bytes that the cuts take out or change: the header, an RDLENGTH, a pointer that gets a new offset
static int dns_ech_touches(const struct dns_cut *cuts, int n, const uint16_t *fix, int nfix, size_t from, size_t to) {
    if (from < 12 || dns_cut_in(cuts, n, from, to) >= 0)
        return 1;
    for (int i = 0; i < n; i++)
        if (cuts[i].field >= 12 && cuts[i].field < to && from < (size_t) cuts[i].field + 2)
            return 1;
    for (int i = 0; i < nfix; i++)
        if (fix[i] < to && from < (size_t) fix[i] + 2)
            return 1;
    return 0;
}

// The name at off, its labels up to lim (then the message): follow = 0 notes where its pointer is when the pointer
// needs a new offset (it points behind the first cut), follow = 1 follows the pointers and checks that each one that
// needs a new offset is noted and that no byte read as a label is taken out or changed. Returns the offset after the
// name where it starts, 0 if it is malformed, fails that check, or has more than DNS_ECH_FIX such pointers or DNS_HOPS
// pointers.
static size_t dns_ech_name(const uint8_t *msg, size_t len, size_t lim, size_t off, const struct dns_cut *cuts, int n,
                           uint16_t fix[DNS_ECH_FIX], int *nfix, int follow) {
    size_t end = 0;
    int hops = 0;
    for (;;) {
        if (off >= lim)
            return 0;
        uint8_t l = msg[off];
        int pointer = ((l & 0xC0) == 0xC0);
        if ((l & 0xC0) && (!pointer || off + 2 > lim))
            return 0;
        size_t to = (pointer ? ((size_t) (l & 0x3F) << 8) | msg[off + 1] : 0);
        int moves = (pointer && to >= cuts[0].at);
        if (follow) {
            int noted = 0;
            for (int i = 0; i < *nfix && !noted; i++)
                noted = (fix[i] == off);
            if (moves && !noted)
                return 0;
            if (noted ? dns_cut_in(cuts, n, off, off + 2) >= 0
                      : dns_ech_touches(cuts, n, fix, *nfix, off, off + (pointer ? 2 : 1 + (size_t) l)))
                return 0;
        }
        if (l == 0)
            return (end != 0 ? end : off + 1);
        if (!pointer) {
            off += 1 + (size_t) l;
            continue;
        }
        if (!follow) {
            if (moves) {
                if (*nfix == DNS_ECH_FIX)
                    return 0;
                fix[(*nfix)++] = (uint16_t) off;
            }
            return off + 2;
        }
        if (end == 0)
            end = off + 2;
        if (++hops > DNS_HOPS)
            return 0;
        off = to;
        lim = len;
    }
}

// Every name of the message through dns_ech_name: the questions, the owners, and the names in the RDATA of the types
// whose names may be compressed (RFC 1035 3.3, and RP, AFSDB, RT, PX, NAPTR, SRV, KX of RFC 3597 4) or that
// dns_check_answer reads (DNAME, SVCB, HTTPS). The records that go are skipped. 0, -1 if one fails.
static int dns_ech_names(const uint8_t *msg, size_t len, const struct dns_cut *cuts, int n,
                         uint16_t fix[DNS_ECH_FIX], int *nfix, int follow) {
    int qd = (msg[4] << 8) | msg[5];
    int rrs = ((msg[6] << 8) | msg[7]) + ((msg[8] << 8) | msg[9]) + ((msg[10] << 8) | msg[11]);
    size_t off = 12;
    for (int i = 0; i < qd; i++) {
        off = dns_ech_name(msg, len, len, off, cuts, n, fix, nfix, follow);
        if (off == 0)
            return -1;
        off += 4;
    }
    for (int i = 0; i < rrs; i++) {
        int c = dns_cut_in(cuts, n, off, off + 1);
        if (c >= 0) {
            off = (size_t) cuts[c].at + cuts[c].len;
            continue;
        }
        off = dns_ech_name(msg, len, len, off, cuts, n, fix, nfix, follow);
        if (off == 0)
            return -1;
        uint16_t type = (uint16_t) ((msg[off] << 8) | msg[off + 1]);
        size_t rdata = off + 10;
        size_t end = rdata + (size_t) ((msg[off + 8] << 8) | msg[off + 9]);
        size_t at = rdata, names = 1, tail = 0;
        switch (type) {
            case 2: case 3: case 4: case 5: case 7: case 8: case 9: case 12: case 39: // NS, MD, MF, CNAME, MB, MG, MR, PTR, DNAME
                break;
            case 6: // SOA: MNAME, RNAME, five numbers
                names = 2;
                tail = 20;
                break;
            case 14: case 17: // MINFO, RP
                names = 2;
                break;
            case 15: case 18: case 21: case 36: // MX, AFSDB, RT, KX: a preference first
                at += 2;
                break;
            case 26: // PX
                at += 2;
                names = 2;
                break;
            case 33: // SRV: priority, weight, port
                at += 6;
                break;
            case 35: // NAPTR: order, preference, flags, services, regexp, replacement
                at += 4;
                for (int k = 0; k < 3 && at < end; k++)
                    at += 1 + (size_t) msg[at];
                break;
            case 64: case 65: // SVCB, HTTPS: SvcPriority, TargetName, then the SvcParams
                at += 2;
                tail = SIZE_MAX;
                names = (msg[off + 2] == 0 && msg[off + 3] == 1);
                break;
            default:
                names = 0;
        }
        for (size_t k = 0; k < names; k++) {
            at = dns_ech_name(msg, len, end, at, cuts, n, fix, nfix, follow);
            if (at == 0)
                return -1;
        }
        if (names > 0 && tail != SIZE_MAX && at + tail != end)
            return -1;
        off = end;
    }
    return 0;
}

size_t dns_strip_ech(uint8_t *msg, size_t len) {
    // A response with records
    if (len < 12 || len > 0xFFFF || !(msg[2] & 0x80) || (msg[6] | msg[7] | msg[8] | msg[9] | msg[10] | msg[11]) == 0)
        return len;
    struct dns_cut cuts[DNS_ECH_CUTS];
    int n = dns_ech_cuts(msg, len, cuts);
    if (n <= 0)
        return len;

    // The pointers behind the first cut get the offset of their name after the cuts: they must all be known, so each
    // is noted on the names of the message and then every pointer followed must be one of them
    uint16_t fix[DNS_ECH_FIX];
    int nfix = 0;
    if (dns_ech_names(msg, len, cuts, n, fix, &nfix, 0) || dns_ech_names(msg, len, cuts, n, fix, &nfix, 1)) {
        log_android(ANDROID_LOG_DEBUG, "DNS answer with ECH keys in %d records left as it is: its names cannot be moved", n);
        return len;
    }

    char name[DNS_NAME_TEXT];
    size_t nlen = 0;
    if (((msg[4] << 8) | msg[5]) == 0 || dns_name(msg, len, 12, name, &nlen) == 0)
        nlen = 0;
    for (int i = 0; i < nfix; i++) {
        size_t to = ((size_t) (msg[fix[i]] & 0x3F) << 8) | msg[fix[i] + 1];
        size_t shift = 0;
        for (int c = 0; c < n && (size_t) cuts[c].at + cuts[c].len <= to; c++)
            shift += cuts[c].len;
        to -= shift;
        msg[fix[i]] = (uint8_t) (0xC0 | (to >> 8));
        msg[fix[i] + 1] = (uint8_t) to;
    }
    int removed = 0;
    for (int c = 0; c < n; c++) {
        uint16_t f = cuts[c].field;
        uint16_t v = (uint16_t) (((msg[f] << 8) | msg[f + 1]) - (f < 12 ? 1 : cuts[c].len));
        msg[f] = (uint8_t) (v >> 8);
        msg[f + 1] = (uint8_t) v;
        removed += (f < 12);
    }
    msg[3] &= (uint8_t) ~0x20; // AD
    size_t to = cuts[0].at;
    for (int c = 0; c < n; c++) {
        size_t from = (size_t) cuts[c].at + cuts[c].len;
        size_t until = (c + 1 < n ? cuts[c + 1].at : len);
        memmove(msg + to, msg + from, until - from);
        to += until - from;
    }
    log_android(ANDROID_LOG_DEBUG, "DNS answer for %.*s: ECH keys taken out of %d records, %d of them removed, %zu bytes left",
                (int) nlen, name, n, removed, to);
    return to;
}
