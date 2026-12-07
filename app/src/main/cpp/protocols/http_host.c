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

// Plain HTTP host names: the name an app's first request on a TCP connection asks for (RFC 9112 3.2: its Host header, or
// the host of an absolute-form or CONNECT target), which TunnelManager.onHttpHost checks with the DNS rules, as it checks
// a DNS query, for apps that skip the VPN's DNS (their own DoH, Private DNS, cached or built-in addresses). The kernel TCP
// relay (tcp_nat.c) holds the app's first bytes until then: they are only peeked at and stay in the accepted socket,
// where the kernel has put the segments together already. A blocked name gets an RST both ways before anything went
// upstream. Only the first request of a connection is checked, later ones of a keep-alive or pipelined connection are not.

#include "../athena.h"

#include <strings.h>

#define NAT_APP 0 // the sides of a nat_entry, as in tcp_nat.c

// The request methods of RFC 9110 9.3 and PATCH (RFC 5789): bytes that do not start with one of them are let through at
// once, so a protocol that is not HTTP does not wait for more of them
static const char *const http_methods[] = {"GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"};

static int http_lower(int c) {
    return (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c;
}

// The name in an authority (RFC 3986 3.2.2: [userinfo@]host[:port], userinfo only if at), lowercase and without a
// trailing dot. HTTP_NONE for an IP literal or anything but a DNS name.
static int http_authority(const uint8_t *p, size_t n, int at, char *name, size_t size) {
    if (at) {
        for (size_t i = n; i > 0; i--)
            if (p[i - 1] == '@') {
                p += i;
                n -= i;
                break;
            }
    }
    if (n == 0 || p[0] == '[') // an IPv6 literal has no name to check
        return HTTP_NONE;
    size_t len = 0;
    while (len < n && p[len] != ':')
        len++;
    if (len > 0 && p[len - 1] == '.')
        len--;
    if (len == 0 || len > 253 || len >= size)
        return HTTP_NONE;
    int letter = 0;
    for (size_t i = 0; i < len; i++) {
        int c = http_lower(p[i]);
        if ((c >= 'a' && c <= 'z') || c == '-' || c == '_')
            letter = 1;
        else if (!((c >= '0' && c <= '9') || (c == '.' && i > 0 && p[i - 1] != '.')))
            return HTTP_NONE;
        name[i] = (char) c;
    }
    name[len] = 0;
    // Digits and dots only: an IPv4 address
    return letter ? HTTP_NAME : HTTP_NONE;
}

// The end of the line that starts at off: the offset of its LF, its length without CR in *n. -1 if no LF came yet.
static ssize_t http_line(const uint8_t *data, size_t len, size_t off, size_t *n) {
    const uint8_t *lf = memchr(data + off, '\n', len - off);
    if (lf == NULL)
        return -1;
    size_t end = (size_t) (lf - data);
    *n = end - off;
    if (*n > 0 && data[end - 1] == '\r')
        (*n)--;
    return (ssize_t) end;
}

// The host name an HTTP/1.x request asks for, from the first len bytes of a connection: HTTP_MORE while the request
// line or the headers up to Host are not complete, HTTP_NAME with it in name, HTTP_NONE when the bytes are no HTTP/1.x
// request, or one without a name (no Host, an IP address, HTTP/2's preface).
int http_host_name(const uint8_t *data, size_t len, char *name, size_t size) {
    // The method and SP, or the start of them
    size_t m = 0;
    int prefix = 0;
    for (size_t i = 0; i < sizeof(http_methods) / sizeof(http_methods[0]) && m == 0; i++) {
        size_t ml = strlen(http_methods[i]);
        if (len <= ml)
            prefix |= (memcmp(data, http_methods[i], len) == 0);
        else if (memcmp(data, http_methods[i], ml) == 0 && data[ml] == ' ')
            m = ml;
    }
    if (m == 0)
        return prefix ? HTTP_MORE : HTTP_NONE;

    // The request line: method SP request-target SP HTTP-version
    size_t n;
    ssize_t end = http_line(data, len, 0, &n);
    for (size_t i = m + 1; i < (end < 0 ? len : (size_t) end); i++)
        if (data[i] < 0x20 && data[i] != '\r')
            return HTTP_NONE;
    if (end < 0)
        return HTTP_MORE;
    const uint8_t *target = data + m + 1;
    const uint8_t *sp = memchr(target, ' ', n - (m + 1));
    if (sp == NULL || sp == target)
        return HTTP_NONE;
    size_t tlen = (size_t) (sp - target);
    size_t vlen = n - (size_t) (sp + 1 - data);
    if (vlen < 8 || memcmp(sp + 1, "HTTP/", 5) != 0)
        return HTTP_NONE;

    // CONNECT host:port, and http://host/... to a proxy: the target names the host (RFC 9112 3.2.2, 3.2.3)
    if (m == 7 && memcmp(data, "CONNECT", 7) == 0)
        return http_authority(target, tlen, 0, name, size);
    size_t scheme = 0;
    if (tlen > 7 && strncasecmp((const char *) target, "http://", 7) == 0)
        scheme = 7;
    else if (tlen > 8 && strncasecmp((const char *) target, "https://", 8) == 0)
        scheme = 8;
    if (scheme > 0) {
        size_t a = scheme;
        while (a < tlen && target[a] != '/' && target[a] != '?' && target[a] != '#')
            a++;
        return http_authority(target + scheme, a - scheme, 1, name, size);
    }

    // The headers up to Host (RFC 9112 5, RFC 9110 7.2), names in any case
    size_t off = (size_t) end + 1;
    for (;;) {
        if (off >= len)
            return HTTP_MORE;
        end = http_line(data, len, off, &n);
        if (end < 0)
            return HTTP_MORE;
        if (n == 0) // the end of the headers, without Host
            return HTTP_NONE;
        const uint8_t *h = data + off;
        if (n > 5 && h[4] == ':' && strncasecmp((const char *) h, "host", 4) == 0) {
            size_t a = 5;
            while (a < n && (h[a] == ' ' || h[a] == '\t'))
                a++;
            size_t z = n;
            while (z > a && (h[z - 1] == ' ' || h[z - 1] == '\t'))
                z--;
            return http_authority(h + a, z - a, 0, name, size);
        }
        off = (size_t) end + 1;
    }
}

// Asks TunnelManager.onHttpHost whether the host name of an HTTP request on a connection of uid is blocked. A callback
// that cannot be called or throws lets it through: the connection was allowed already. Event thread only.
static jboolean check_http_host(const struct arguments *args, const char *name, const struct nat_entry *e) {
    if (args == NULL || args->env == NULL || args->instance == NULL)
        return JNI_FALSE;

    JNIEnv *env = args->env;
    jclass cls = (*env)->GetObjectClass(env, args->instance);
    jmethodID methodID = (cls == NULL ? NULL : (*env)->GetMethodID(env, cls, "onHttpHost", "(Ljava/lang/String;I[BII)Z"));
    jstring nameStr = (methodID == NULL ? NULL : (*env)->NewStringUTF(env, name));
    jsize alen = (e->version == 4 ? 4 : 16);
    jbyteArray addr = (nameStr == NULL ? NULL : (*env)->NewByteArray(env, alen));

    jboolean blocked = JNI_FALSE;
    if (addr != NULL) {
        (*env)->SetByteArrayRegion(env, addr, 0, alen, (const jbyte *) &e->daddr);
        blocked = (*env)->CallBooleanMethod(env, args->instance, methodID, nameStr, e->uid, addr, (jint) ntohs(e->dest), (jint) ntohs(e->source));
    }
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        blocked = JNI_FALSE;
        log_android(ANDROID_LOG_ERROR, "onHttpHost failed, %s let through", name);
    } else if (addr == NULL)
        log_android(ANDROID_LOG_ERROR, "onHttpHost could not be called, %s let through", name);

    if (addr != NULL)
        (*env)->DeleteLocalRef(env, addr);
    if (nameStr != NULL)
        (*env)->DeleteLocalRef(env, nameStr);
    if (cls != NULL)
        (*env)->DeleteLocalRef(env, cls);
    return blocked;
}

// The app half-closed or reset: no more of its request comes
static int http_app_done(int fd) {
    struct tcp_info info;
    socklen_t len = sizeof(info);
    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) < 0)
        return 0;
    return info.tcpi_state != TCP_ESTABLISHED;
}

// The app's bytes are relayed from now on
void nat_http_end(struct nat_entry *e) {
    e->http = 0;
    e->http_until = 0;
}

// Peeks at the app's first bytes on e (buf: HTTP_PEEK_MAX bytes) and checks the host name of the HTTP request in them:
// HTTP_MORE while it is not complete, HTTP_NAME when the name is blocked, HTTP_NONE when the bytes can be relayed
// (allowed, no HTTP, no name, too large, or incomplete when no more can come), -1 when the app's socket failed. A request
// begun but not complete gets e->http_until, then tcp_nat.c relays it unchecked. Event thread only.
int nat_http_inspect(const struct arguments *args, struct nat_entry *e, uint8_t *buf) {
    ssize_t r = recv(e->fd[NAT_APP], buf, HTTP_PEEK_MAX, MSG_PEEK | MSG_DONTWAIT);
    if (r < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            return -1;
        return HTTP_MORE; // nothing came yet, nothing waits to go upstream
    }
    char name[256];
    int res = (r == 0 ? HTTP_NONE : http_host_name(buf, (size_t) r, name, sizeof(name)));
    if (res == HTTP_MORE) {
        if (r < HTTP_PEEK_MAX && !http_app_done(e->fd[NAT_APP])) {
            if (e->http_until == 0)
                e->http_until = get_ms() + HTTP_WAIT_MS;
            return HTTP_MORE;
        }
        res = HTTP_NONE;
    }
    if (res == HTTP_NAME) {
        jboolean blocked = check_http_host(args, name, e);
        char d[INET6_ADDRSTRLEN];
        inet_ntop(e->version == 4 ? AF_INET : AF_INET6, &e->daddr, d, sizeof(d));
        log_android(blocked ? ANDROID_LOG_INFO : ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d: HTTP host %s of %s:%u %s after %lld ms",
                    e->port, e->uid, name, d, ntohs(e->dest), blocked ? "blocked" : "allowed", get_ms() - e->created);
        if (blocked)
            return HTTP_NAME;
    }
    nat_http_end(e);
    return HTTP_NONE;
}
