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

#include "athena.h"

int loglevel = ANDROID_LOG_WARN;

static void free_context(struct context *ctx);

jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env;
    if ((*vm)->GetEnv(vm, (void **) &env, JNI_VERSION_1_6) != JNI_OK) return -1;

    struct rlimit rlim;

    if (!getrlimit(RLIMIT_NOFILE, &rlim)) {
        rlim.rlim_cur = rlim.rlim_max;
        setrlimit(RLIMIT_NOFILE, &rlim);
    }

    return JNI_VERSION_1_6;
}

JNIEXPORT jlong JNICALL Java_com_kin_athena_service_vpn_service_TunnelManager_jni_1init(JNIEnv *env, jobject instance) {
    struct context *ctx = ng_calloc(1, sizeof(struct context), "init");
    ctx->refs = 1; // the owner, until jni_done
    ctx->tun = -1;
    if (pthread_mutex_init(&ctx->lock, NULL)) log_android(ANDROID_LOG_ERROR, "pthread_mutex_init failed");
    if (pthread_mutex_init(&ctx->reset_lock, NULL)) log_android(ANDROID_LOG_ERROR, "pthread_mutex_init reset_lock failed");
    if (pipe(ctx->pipefds)) log_android(ANDROID_LOG_ERROR, "Create pipe error %d: %s", errno, strerror(errno));
    // Wake-ups must never block the caller: a full pipe already holds a pending wake-up, and the event thread drains it
    for (int i = 0; i < 2; i++) {
        int flags = fcntl(ctx->pipefds[i], F_GETFL, 0);
        if (flags < 0 || fcntl(ctx->pipefds[i], F_SETFL, flags | O_NONBLOCK) < 0)
            log_android(ANDROID_LOG_ERROR, "fcntl pipefds[%d] O_NONBLOCK error %d: %s", i, errno, strerror(errno));
    }
    return (jlong) ctx;
}

JNIEXPORT void JNICALL Java_com_kin_athena_service_vpn_service_TunnelManager_jni_1start(JNIEnv *env, jobject instance, jlong context, jint loglevel_) {
struct context *ctx = (struct context *) context;
loglevel = loglevel_;
ctx->stopping = 0;
}

JNIEXPORT void JNICALL Java_com_kin_athena_service_vpn_service_TunnelManager_jni_1run(JNIEnv *env, jobject instance, jlong context, jint tun) {
struct context *ctx = (struct context *) context;
__atomic_store_n(&ctx->tun, tun, __ATOMIC_RELEASE);
struct arguments *args = ng_malloc(sizeof(struct arguments), "arguments");
args->env = env;
args->instance = instance;
args->tun = tun;
args->ctx = ctx;
// The event thread holds a reference, so jni_done cannot free the context while the loop still uses it
__atomic_add_fetch(&ctx->refs, 1, __ATOMIC_ACQ_REL);
handle_events(args);
__atomic_store_n(&ctx->tun, -1, __ATOMIC_RELEASE);  // The tunnel is closed after this, its fd number can be reused by any other file
if (__atomic_sub_fetch(&ctx->refs, 1, __ATOMIC_ACQ_REL) == 0) {
    log_android(ANDROID_LOG_INFO, "Event loop ended after jni_done, freeing the context now");
    free_context(ctx);
}
}

JNIEXPORT void JNICALL Java_com_kin_athena_service_vpn_service_TunnelManager_jni_1stop(JNIEnv *env, jobject instance, jlong context) {
struct context *ctx = (struct context *) context;
ctx->stopping = 1;
write(ctx->pipefds[1], "w", 1);
}

// Frees the context once nothing uses it anymore: no event loop runs and the owner called jni_done
static void free_context(struct context *ctx) {
    clear(ctx);
    sni_names_free(ctx);
    ipb_free(ctx);
    pthread_mutex_destroy(&ctx->lock);
    // A reset request that the event thread did not take anymore
    if (ctx->reset_uids != NULL)
        ng_free(ctx->reset_uids, __FILE__, __LINE__);
    pthread_mutex_destroy(&ctx->reset_lock);
    if (ctx->pipefds[0] >= 0) close(ctx->pipefds[0]);
    if (ctx->pipefds[1] >= 0) close(ctx->pipefds[1]);
    ng_free(ctx, __FILE__, __LINE__);
}

JNIEXPORT void JNICALL Java_com_kin_athena_service_vpn_service_TunnelManager_jni_1done(JNIEnv *env, jobject instance, jlong context) {
    if (context == 0) return;

    struct context *ctx = (struct context *) context;
    if (ctx == NULL) return;

    // The event loop may still be between its stop check and its next wake-up. Freeing the context (and destroying
    // its mutexes) under it crashed with "pthread_mutex_lock called on a destroyed mutex". Make sure it stops, and
    // let whoever drops the last reference free the context: here, or jni_run once the loop has ended.
    ctx->stopping = 1;
    write(ctx->pipefds[1], "d", 1);
    if (__atomic_sub_fetch(&ctx->refs, 1, __ATOMIC_ACQ_REL) == 0)
        free_context(ctx);
    else
        log_android(ANDROID_LOG_INFO, "jni_done while the event loop still runs, it frees the context when it ends");
}

// Wakes the event thread, which then handles pending clears and resets at the top of its loop
static void wake_event_thread(struct context *ctx, const char *why) {
    if (write(ctx->pipefds[1], "c", 1) < 0 && errno != EAGAIN)
        log_android(ANDROID_LOG_ERROR, "%s wake-up error %d: %s", why, errno, strerror(errno));
}

JNIEXPORT void JNICALL Java_com_kin_athena_service_vpn_service_TunnelManager_jni_1clear_1sessions(JNIEnv *env, jobject instance, jlong context) {
    if (context == 0) return;

    struct context *ctx = (struct context *) context;
    if (ctx == NULL) return;

    // Only record the request and return at once: the event thread clears at the top of its loop (clear_sessions),
    // where it uses no session pointer. Freeing sessions here, on the caller's thread, would race with the event
    // thread using them, and waiting for its lock blocked the main thread for up to a second.
    // Several requests before the event thread runs are one clear.
    if (!__atomic_load_n(&ctx->clear_pending, __ATOMIC_ACQUIRE))
        __atomic_store_n(&ctx->clear_requested, get_ms(), __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->clear_pending, 1, __ATOMIC_RELEASE);
    log_android(ANDROID_LOG_INFO, "Clear of all sessions requested, the event thread clears them");
    wake_event_thread(ctx, "Clear sessions");
}

JNIEXPORT void JNICALL Java_com_kin_athena_service_vpn_service_TunnelManager_jni_1reset_1sessions(JNIEnv *env, jobject instance, jlong context, jintArray uids_) {
    if (context == 0 || uids_ == NULL) return;

    struct context *ctx = (struct context *) context;
    if (ctx == NULL) return;

    jsize count = (*env)->GetArrayLength(env, uids_);
    if (count <= 0) return;
    jint *uids = (*env)->GetIntArrayElements(env, uids_, NULL);
    if (uids == NULL) return;

    // Like jni_clear_sessions, only record the uids: the event thread resets their TCP sessions (reset_uid_sessions).
    // A request that is still pending is merged with this one.
    if (pthread_mutex_lock(&ctx->reset_lock) == 0) {
        if (ctx->reset_uids == NULL) {
            ctx->reset_count = 0;
            ctx->reset_requested = get_ms();
        }
        // Without duplicates and bounded, in case the event thread is gone and nothing takes the request
        jint *merged = (ctx->reset_count + count <= RESET_UIDS_MAX ?
                        ng_malloc((ctx->reset_count + count) * sizeof(jint), "reset uids") : NULL);
        if (merged == NULL) {
            pthread_mutex_unlock(&ctx->reset_lock);
            log_android(ANDROID_LOG_ERROR, "Reset of %d uids dropped: %d already pending", (int) count, ctx->reset_count);
            (*env)->ReleaseIntArrayElements(env, uids_, uids, JNI_ABORT);
            return;
        }
        int merged_count = 0;
        if (ctx->reset_uids != NULL) {
            memcpy(merged, ctx->reset_uids, ctx->reset_count * sizeof(jint));
            merged_count = ctx->reset_count;
            ng_free(ctx->reset_uids, __FILE__, __LINE__);
        }
        for (jsize i = 0; i < count; i++) {
            int known = 0;
            for (int j = 0; j < merged_count && !known; j++)
                known = (merged[j] == uids[i]);
            if (!known)
                merged[merged_count++] = uids[i];
        }
        ctx->reset_uids = merged;
        ctx->reset_count = merged_count;
        pthread_mutex_unlock(&ctx->reset_lock);
        log_android(ANDROID_LOG_INFO, "Reset of the TCP sessions of %d uids requested, the event thread resets them", (int) count);
        wake_event_thread(ctx, "Reset sessions");
    } else {
        log_android(ANDROID_LOG_ERROR, "Failed to lock the reset request");
    }

    (*env)->ReleaseIntArrayElements(env, uids_, uids, JNI_ABORT);
}

JNIEXPORT void JNICALL Java_com_kin_athena_service_vpn_service_TunnelManager_jni_1reset_1sessions_1before(JNIEnv *env, jobject instance, jlong context, jlong before) {
    if (context == 0 || before <= 0) return;

    struct context *ctx = (struct context *) context;
    if (ctx == NULL) return;

    // Like jni_clear_sessions: the event thread resets the TCP sessions created before this time
    // (reset_sessions_before). Several pending requests merge into the latest time.
    long long current = __atomic_load_n(&ctx->reset_before, __ATOMIC_ACQUIRE);
    if (current == 0)
        __atomic_store_n(&ctx->reset_before_requested, get_ms(), __ATOMIC_RELEASE);
    while (before > current &&
           !__atomic_compare_exchange_n(&ctx->reset_before, &current, (long long) before, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    log_android(ANDROID_LOG_INFO, "Reset of the TCP sessions created more than %lld ms ago requested, the event thread resets them",
                get_ms() - (long long) before);
    wake_event_thread(ctx, "Reset sessions before");
}

JNIEXPORT void JNICALL Java_com_kin_athena_service_vpn_service_TunnelManager_jni_1set_1ipv6(JNIEnv *env, jobject instance, jlong context, jboolean forward) {
    if (context == 0) return;
    struct context *ctx = (struct context *) context;
    __atomic_store_n(&ctx->ipv6, forward ? 1 : 0, __ATOMIC_RELEASE);
    wake_event_thread(ctx, "IPv6");
}

// The TLS server name checks: SNI_CHECK, SNI_EARLY and SNI_QUIC bits, 0 = none. Any thread; new connections follow it.
JNIEXPORT void JNICALL Java_com_kin_athena_service_vpn_service_TunnelManager_jni_1set_1server_1names(JNIEnv *env, jobject instance, jlong context, jint mode) {
    if (context == 0) return;
    struct context *ctx = (struct context *) context;
    __atomic_store_n(&ctx->server_names, (int) mode, __ATOMIC_RELEASE);
    log_android(ANDROID_LOG_INFO, "TLS server names: check %d, before connecting %d, QUIC refused %d, addresses of blocked names %d",
                (mode & SNI_CHECK) != 0, (mode & SNI_EARLY) != 0, (mode & SNI_QUIC) != 0, (mode & SNI_ADDRESSES) != 0);
}

// A DNS query of an app that got the blocked answer (query, without the TCP length): the event thread looks its name up
// itself, so connections to its addresses are blocked too (ipblock.c). Only A and AAAA queries, only with SNI_ADDRESSES.
// Any thread; on the event thread, from the filter callbacks, too.
JNIEXPORT void JNICALL Java_com_kin_athena_service_vpn_service_TunnelManager_jni_1resolve_1blocked(JNIEnv *env, jobject instance, jlong context, jbyteArray query) {
    if (context == 0 || query == NULL) return;
    struct context *ctx = (struct context *) context;
    if (!(__atomic_load_n(&ctx->server_names, __ATOMIC_ACQUIRE) & SNI_ADDRESSES)) return;
    jsize len = (*env)->GetArrayLength(env, query);
    jbyte *bytes = (*env)->GetByteArrayElements(env, query, NULL);
    if (bytes == NULL) return;
    struct ipb_query q;
    int ok = (ipb_parse_query((const uint8_t *) bytes, (size_t) len, &q) == 0);
    (*env)->ReleaseByteArrayElements(env, query, bytes, JNI_ABORT);
    if (!ok) return;
    int queued = 0;
    if (pthread_mutex_lock(&ctx->reset_lock) == 0) {
        int known = 0;
        for (int i = 0; i < ctx->ipb_queued && !known; i++)
            known = (ctx->ipb_queue[i].qtype == q.qtype && strcmp(ctx->ipb_queue[i].name, q.name) == 0);
        if (!known && ctx->ipb_queued < IPB_QUEUE) {
            ctx->ipb_queue[ctx->ipb_queued] = q;
            __atomic_store_n(&ctx->ipb_queued, ctx->ipb_queued + 1, __ATOMIC_RELEASE);
            queued = 1;
        }
        pthread_mutex_unlock(&ctx->reset_lock);
    }
    if (queued)
        wake_event_thread(ctx, "Blocked name lookup");
}

JNIEXPORT void JNICALL Java_com_kin_athena_service_vpn_service_TunnelManager_jni_1set_1dns_1servers(JNIEnv *env, jobject instance, jlong context, jstring dnsV4) {
    if (context == 0) return;

    struct context *ctx = (struct context *) context;
    if (ctx == NULL) return;

    // Get UTF strings from Java
    const char *dns_v4_str = (*env)->GetStringUTFChars(env, dnsV4, 0);

    if (dns_v4_str != NULL) {
        strncpy(ctx->dns_server_v4, dns_v4_str, INET_ADDRSTRLEN - 1);
        ctx->dns_server_v4[INET_ADDRSTRLEN - 1] = '\0';
        log_android(ANDROID_LOG_INFO, "DNS IPv4 server set to: %s", ctx->dns_server_v4);
        (*env)->ReleaseStringUTFChars(env, dnsV4, dns_v4_str);
    }
}

static void set_network_dns6(struct context *ctx, const struct sockaddr_in6 *dns) {
    if (pthread_mutex_lock(&ctx->reset_lock)) {
        log_android(ANDROID_LOG_ERROR, "Failed to lock the IPv6 DNS server");
        return;
    }
    if (dns != NULL)
        ctx->network_dns6 = *dns;
    else
        memset(&ctx->network_dns6, 0, sizeof(ctx->network_dns6));
    pthread_mutex_unlock(&ctx->reset_lock);
}

// The underlying network's own DNS server (dns, host notation) answers the VPN's DNS address instead of dns_server_v4, on
// sockets bound to the network (net, Network.getNetworkHandle): with Automatic DNS, or while the network is a captive
// portal. clamp: a captive portal, whose answers must not outlive the sign-in (CAPTIVE_DNS_TTL). dns 0 = dns_server_v4
// again. Any thread: the event thread reads them for every forwarded query, the address first, and moves the open DNS
// flows at the top of its loop (unat_dns_reroute).
JNIEXPORT void JNICALL Java_com_kin_athena_service_vpn_service_TunnelManager_jni_1set_1network_1dns(JNIEnv *env, jobject instance, jlong context, jint dns, jlong net, jboolean clamp) {
    if (context == 0) return;
    struct context *ctx = (struct context *) context;
    set_network_dns6(ctx, NULL);
    __atomic_store_n(&ctx->network_dns_clamp, (dns != 0 && clamp) ? 1 : 0, __ATOMIC_RELEASE);
    if (dns != 0) {
        __atomic_store_n(&ctx->network_dns_net, (uint64_t) net, __ATOMIC_RELEASE);
        __atomic_store_n(&ctx->network_dns, htonl((uint32_t) dns), __ATOMIC_RELEASE);
        struct in_addr addr;
        addr.s_addr = htonl((uint32_t) dns);
        char text[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &addr, text, sizeof(text));
        log_android(ANDROID_LOG_INFO, "DNS of the network: %s on network %lld%s, instead of %s", text, (long long) net, clamp ? " (captive portal)" : "", ctx->dns_server_v4);
    } else {
        __atomic_store_n(&ctx->network_dns, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&ctx->network_dns_net, 0, __ATOMIC_RELEASE);
        log_android(ANDROID_LOG_INFO, "DNS of the fixed server: %s", ctx->dns_server_v4);
    }
    __atomic_add_fetch(&ctx->network_dns_gen, 1, __ATOMIC_ACQ_REL);
    wake_event_thread(ctx, "Network DNS");
}

// The same for a network that has only IPv6 DNS servers (dns, 16 bytes), until the next jni_set_network_dns. NULL = none
// anymore.
JNIEXPORT void JNICALL Java_com_kin_athena_service_vpn_service_TunnelManager_jni_1set_1network_1dns6(JNIEnv *env, jobject instance, jlong context, jbyteArray dns, jint scope, jlong net, jboolean clamp) {
    if (context == 0) return;
    struct context *ctx = (struct context *) context;
    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(53);
    addr.sin6_scope_id = (uint32_t) scope;
    if (dns != NULL && (*env)->GetArrayLength(env, dns) == 16) {
        jbyte *bytes = (*env)->GetByteArrayElements(env, dns, NULL);
        if (bytes == NULL) return;
        memcpy(&addr.sin6_addr, bytes, 16);
        (*env)->ReleaseByteArrayElements(env, dns, bytes, JNI_ABORT);
    }
    if (IN6_IS_ADDR_UNSPECIFIED(&addr.sin6_addr)) {
        set_network_dns6(ctx, NULL);
        __atomic_add_fetch(&ctx->network_dns_gen, 1, __ATOMIC_ACQ_REL);
        wake_event_thread(ctx, "Network DNS");
        return;
    }

    set_network_dns6(ctx, &addr);
    __atomic_store_n(&ctx->network_dns_clamp, clamp ? 1 : 0, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->network_dns_net, (uint64_t) net, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->network_dns, 0, __ATOMIC_RELEASE);
    char text[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &addr.sin6_addr, text, sizeof(text));
    log_android(ANDROID_LOG_INFO, "DNS of the network: %s%%%d on network %lld%s, instead of %s", text, scope, (long long) net, clamp ? " (captive portal)" : "", ctx->dns_server_v4);
    __atomic_add_fetch(&ctx->network_dns_gen, 1, __ATOMIC_ACQ_REL);
    wake_event_thread(ctx, "Network DNS");
}

JNIEXPORT void JNICALL Java_com_kin_athena_service_vpn_service_TunnelManager_jni_1send_1complete_1packet(JNIEnv *env, jobject instance, jlong context, jbyteArray packetData) {
    if (context == 0) return;

    struct context *ctx = (struct context *) context;
    if (ctx == NULL) return;
    int tun = __atomic_load_n(&ctx->tun, __ATOMIC_ACQUIRE);

    // Get complete packet data from Java byte array
    jbyte *packet_bytes = (*env)->GetByteArrayElements(env, packetData, NULL);
    jsize packet_length = (*env)->GetArrayLength(env, packetData);
    
    if (packet_bytes == NULL || packet_length <= 0) {
        log_android(ANDROID_LOG_ERROR, "Complete packet: Invalid packet data");
        return;
    }

    // Log the complete packet details
    log_android(ANDROID_LOG_DEBUG, "Complete packet details:");
    log_android(ANDROID_LOG_DEBUG, "  Packet size: %zd bytes", (size_t) packet_length);
    log_android(ANDROID_LOG_DEBUG, "  TUN fd: %d", tun);
    
    // Log first 64 bytes of complete packet in hex
    char hex_buffer[512];
    int hex_len = 0;
    int bytes_to_log = packet_length < 64 ? packet_length : 64;
    for (int i = 0; i < bytes_to_log; i++) {
        hex_len += snprintf(hex_buffer + hex_len, sizeof(hex_buffer) - hex_len, 
                           "%02x ", (unsigned char)packet_bytes[i]);
    }
    log_android(ANDROID_LOG_DEBUG, "  Packet data (first %d bytes): %s", bytes_to_log, hex_buffer);

    // Write complete packet directly to TUN interface
    ssize_t written = write(tun, packet_bytes, packet_length);
    
    if (written > 0) {
        log_android(ANDROID_LOG_DEBUG, "Complete packet sent successfully: %zd bytes written to TUN interface", written);
    } else {
        log_android(ANDROID_LOG_ERROR, "Failed to send complete packet: %zd (TUN fd: %d, errno: %d)", written, tun, errno);
    }

    // Release Java byte array
    (*env)->ReleaseByteArrayElements(env, packetData, packet_bytes, JNI_ABORT);
}

void ng_delete_alloc(void *ptr, const char *file, int line) {
#ifdef PROFILE_MEMORY
    if (ptr == NULL)
        return;

    if (pthread_mutex_lock(alock))
        log_android(ANDROID_LOG_ERROR, "pthread_mutex_lock failed");

    int found = 0;
    for (int c = 0; c < allocs; c++)
        if (alloc[c].ptr == ptr) {
            found = 1;
            alloc[c].tag = "[free]";
            alloc[c].ptr = NULL;
            break;
        }

    if (found == 1)
        balance--;

    log_android(found ? ANDROID_LOG_DEBUG : ANDROID_LOG_ERROR,
                "alloc/free balance %d records %d found %d", balance, allocs, found);
    if (found == 0)
        log_android(ANDROID_LOG_ERROR, "Not found at %s:%d", file, line);

    if (pthread_mutex_unlock(alock))
        log_android(ANDROID_LOG_ERROR, "pthread_mutex_unlock failed");
#endif
}

// Asks one of TunnelManager's filter callbacks. One that cannot be called or throws gives drop: without a verdict nothing
// leaves the device
static jint call_filter(const struct arguments *args, const char *method, const char *sig, const uint8_t *data, size_t length, const char *direction, jint drop) {
    if (args == NULL || args->env == NULL || args->instance == NULL || data == NULL)
        return drop;

    JNIEnv *env = args->env;
    jclass cls = (*env)->GetObjectClass(env, args->instance);
    jmethodID methodID = (cls == NULL ? NULL : (*env)->GetMethodID(env, cls, method, sig));
    jbyteArray dataArray = (methodID == NULL ? NULL : (*env)->NewByteArray(env, (jsize) length));
    jstring directionStr = (dataArray == NULL ? NULL : (*env)->NewStringUTF(env, direction));

    int failed = (directionStr == NULL);
    jint result = drop;
    if (!failed) {
        (*env)->SetByteArrayRegion(env, dataArray, 0, (jsize) length, (const jbyte *) data);
        if (sig[strlen(sig) - 1] == 'Z')
            result = (*env)->CallBooleanMethod(env, args->instance, methodID, dataArray, (jint) length, directionStr);
        else
            result = (*env)->CallIntMethod(env, args->instance, methodID, dataArray, (jint) length, directionStr);
    }
    // A pending exception leaves the result undefined and makes the next JNI calls illegal
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        failed = 1;
    }
    if (failed) {
        log_android(ANDROID_LOG_ERROR, "%s failed, dropping the packet", method);
        result = drop;
    }

    if (directionStr != NULL)
        (*env)->DeleteLocalRef(env, directionStr);
    if (dataArray != NULL)
        (*env)->DeleteLocalRef(env, dataArray);
    if (cls != NULL)
        (*env)->DeleteLocalRef(env, cls);
    return result;
}

// Returns TCP_FILTER_DROP if the packet is dropped, otherwise the uid that owns the connection (-1 if unknown)
jint filter_tcp_packet(const struct arguments *args, const uint8_t *data, size_t length, const char *direction) {
    return call_filter(args, "onTcpPacketReceived", "([BILjava/lang/String;)I", data, length, direction, TCP_FILTER_DROP);
}

jboolean filter_udp_packet(const struct arguments *args, const uint8_t *data, size_t length, const char *direction) {
    return (jboolean) call_filter(args, "onUdpPacketReceived", "([BILjava/lang/String;)Z", data, length, direction, JNI_FALSE);
}

// Asks TunnelManager.onTcpDnsQuery about a query an app sent over TCP to port 53 of a DNS server: hdr is an IPv4 or IPv6
// and TCP header of its connection, msg the query without its length. Returns DNS_TCP_FORWARD, DNS_TCP_ANSWER with the answer
// of the filter in answer (*alen bytes, at most max), or DNS_TCP_DROP. A callback that cannot be called or throws, or an
// answer longer than max, drops the query. Event thread only.
int filter_tcp_dns(const struct arguments *args, const uint8_t *hdr, size_t hlen, const uint8_t *msg, size_t mlen,
                   uint8_t *answer, size_t max, size_t *alen) {
    if (args == NULL || args->env == NULL || args->instance == NULL)
        return DNS_TCP_DROP;

    JNIEnv *env = args->env;
    jclass cls = (*env)->GetObjectClass(env, args->instance);
    jmethodID methodID = (cls == NULL ? NULL : (*env)->GetMethodID(env, cls, "onTcpDnsQuery", "([BILjava/lang/String;)[B"));
    jbyteArray dataArray = (methodID == NULL ? NULL : (*env)->NewByteArray(env, (jsize) (hlen + mlen)));
    jstring directionStr = (dataArray == NULL ? NULL : (*env)->NewStringUTF(env, "TUN_IN"));

    int verdict = DNS_TCP_DROP;
    jbyteArray result = NULL;
    if (directionStr != NULL) {
        (*env)->SetByteArrayRegion(env, dataArray, 0, (jsize) hlen, (const jbyte *) hdr);
        (*env)->SetByteArrayRegion(env, dataArray, (jsize) hlen, (jsize) mlen, (const jbyte *) msg);
        result = (jbyteArray) (*env)->CallObjectMethod(env, args->instance, methodID, dataArray, (jint) (hlen + mlen), directionStr);
    }
    // A pending exception leaves the result undefined and makes the next JNI calls illegal
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        log_android(ANDROID_LOG_ERROR, "onTcpDnsQuery failed, dropping the query");
        result = NULL;
    } else if (directionStr == NULL)
        log_android(ANDROID_LOG_ERROR, "onTcpDnsQuery failed, dropping the query");
    else if (result != NULL) {
        jsize n = (*env)->GetArrayLength(env, result);
        if (n == 0)
            verdict = DNS_TCP_FORWARD;
        else if ((size_t) n <= max) {
            (*env)->GetByteArrayRegion(env, result, 0, n, (jbyte *) answer);
            *alen = (size_t) n;
            verdict = DNS_TCP_ANSWER;
        } else
            log_android(ANDROID_LOG_ERROR, "onTcpDnsQuery answer of %d bytes, dropping the query", (int) n);
        (*env)->DeleteLocalRef(env, result);
    }

    if (directionStr != NULL)
        (*env)->DeleteLocalRef(env, directionStr);
    if (dataArray != NULL)
        (*env)->DeleteLocalRef(env, dataArray);
    if (cls != NULL)
        (*env)->DeleteLocalRef(env, cls);
    return verdict;
}

// Tells TunnelManager.onUpstreamDns that a forwarded DNS query sent at sent (get_ms) got no answer and nothing was
// answered since, or that answers come again after unanswered queries. Event thread only.
void report_upstream_dns(const struct arguments *args, jboolean answered, long long sent) {
    if (args == NULL || args->env == NULL || args->instance == NULL) {
        return;
    }

    JNIEnv *env = args->env;

    jclass cls = (*env)->GetObjectClass(env, args->instance);
    if (cls == NULL) return;

    jmethodID methodID = (*env)->GetMethodID(env, cls, "onUpstreamDns", "(ZJ)V");
    if (methodID != NULL)
        (*env)->CallVoidMethod(env, args->instance, methodID, answered, (jlong) sent);
    if ((*env)->ExceptionCheck(env))
        (*env)->ExceptionClear(env);

    (*env)->DeleteLocalRef(env, cls);
}

// Asks TunnelManager.onDnsAnswer about the names an upstream DNS answer points at (dns_check_answer): names is the
// server, the queried name and the targets, one per line. Returns the index of a blocked target, -1 = none, and -1 when
// it cannot be asked: the answer passes as without the check. Event thread only.
jint check_dns_answer(const struct arguments *args, const char *names, jint uid, jint protocol, jint sport, jint id) {
    if (args == NULL || args->env == NULL || args->instance == NULL)
        return -1;

    JNIEnv *env = args->env;
    jclass cls = (*env)->GetObjectClass(env, args->instance);
    jmethodID methodID = (cls == NULL ? NULL : (*env)->GetMethodID(env, cls, "onDnsAnswer", "(Ljava/lang/String;IIII)I"));
    jstring namesStr = (methodID == NULL ? NULL : (*env)->NewStringUTF(env, names));
    jint result = -1;
    if (namesStr != NULL)
        result = (*env)->CallIntMethod(env, args->instance, methodID, namesStr, uid, protocol, sport, id);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        result = -1;
    }

    if (namesStr != NULL)
        (*env)->DeleteLocalRef(env, namesStr);
    if (cls != NULL)
        (*env)->DeleteLocalRef(env, cls);
    return result;
}

// Tells TunnelManager.onResetBeforeDone that the RSTs for the TCP sessions created before before (get_ms) are written
// to the tun: reset sessions got one, at done (get_ms). Event thread only, outside ctx->lock.
void report_reset_before(const struct arguments *args, long long before, int reset, long long done) {
    if (args == NULL || args->env == NULL || args->instance == NULL) {
        return;
    }

    JNIEnv *env = args->env;

    jclass cls = (*env)->GetObjectClass(env, args->instance);
    if (cls == NULL) return;

    jmethodID methodID = (*env)->GetMethodID(env, cls, "onResetBeforeDone", "(JIJ)V");
    if (methodID != NULL)
        (*env)->CallVoidMethod(env, args->instance, methodID, (jlong) before, (jint) reset, (jlong) done);
    if ((*env)->ExceptionCheck(env))
        (*env)->ExceptionClear(env);

    (*env)->DeleteLocalRef(env, cls);
}

// Protects an upstream socket from the VPN through TunnelManager.protectSocket (VpnService.protect), so its traffic
// does not loop back into the tun: Athena is not excluded from its own VPN. Returns 0 when protected; the caller must
// not use a socket that is not. Event thread only.
int protect_socket(const struct arguments *args, int sock) {
    if (args == NULL || args->env == NULL || args->instance == NULL)
        return -1;

    JNIEnv *env = args->env;

    jclass cls = (*env)->GetObjectClass(env, args->instance);
    if (cls == NULL) return -1;

    jboolean ok = JNI_FALSE;
    jmethodID methodID = (*env)->GetMethodID(env, cls, "protectSocket", "(I)Z");
    if (methodID != NULL)
        ok = (*env)->CallBooleanMethod(env, args->instance, methodID, (jint) sock);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        ok = JNI_FALSE;
    }

    (*env)->DeleteLocalRef(env, cls);

    if (!ok)
        log_android(ANDROID_LOG_ERROR, "Protecting socket %d from the VPN failed, not using it", sock);
    return ok ? 0 : -1;
}

// Asks TunnelManager whether the host name in the first bytes of a connection of uid to daddr (network notation, 4 or
// 16 bytes) is blocked: onServerName for the TLS server name of a ClientHello, onHttpHost (http) for the host of a
// plain-HTTP request. Both go to the same decision, RuleHandler.isHostNameBlocked. A callback that cannot be called or
// throws lets it through: the connection was allowed already. Event thread only.
jboolean check_host_name(const struct arguments *args, int http, const char *name, jint uid, int version, const void *daddr, uint16_t dport, uint16_t sport) {
    if (args == NULL || args->env == NULL || args->instance == NULL)
        return JNI_FALSE;

    const char *method = (http ? "onHttpHost" : "onServerName");
    JNIEnv *env = args->env;
    jclass cls = (*env)->GetObjectClass(env, args->instance);
    jmethodID methodID = (cls == NULL ? NULL : (*env)->GetMethodID(env, cls, method, "(Ljava/lang/String;I[BII)Z"));
    jstring nameStr = (methodID == NULL ? NULL : (*env)->NewStringUTF(env, name));
    jsize alen = (version == 4 ? 4 : 16);
    jbyteArray addr = (nameStr == NULL ? NULL : (*env)->NewByteArray(env, alen));

    jboolean blocked = JNI_FALSE;
    if (addr != NULL) {
        (*env)->SetByteArrayRegion(env, addr, 0, alen, (const jbyte *) daddr);
        blocked = (*env)->CallBooleanMethod(env, args->instance, methodID, nameStr, uid, addr, (jint) dport, (jint) sport);
    }
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        blocked = JNI_FALSE;
        log_android(ANDROID_LOG_ERROR, "%s failed, %s let through", method, name);
    } else if (addr == NULL)
        log_android(ANDROID_LOG_ERROR, "%s could not be called, %s let through", method, name);

    if (addr != NULL)
        (*env)->DeleteLocalRef(env, addr);
    if (nameStr != NULL)
        (*env)->DeleteLocalRef(env, nameStr);
    if (cls != NULL)
        (*env)->DeleteLocalRef(env, cls);
    return blocked;
}

// Asks TunnelManager.onBlockedAddress whether a connection of uid (-1 = it finds the owner) from saddr:sport to daddr:dport
// (network notation, 4 or 16 bytes), an address of the blocked name, is blocked: the rules for the app still block the
// name, and the block is logged. A callback that cannot be called or throws lets it through. Event thread only.
jboolean check_blocked_address(const struct arguments *args, const char *name, jint uid, int protocol, int version,
                               const void *saddr, uint16_t sport, const void *daddr, uint16_t dport) {
    if (args == NULL || args->env == NULL || args->instance == NULL)
        return JNI_FALSE;

    JNIEnv *env = args->env;
    jclass cls = (*env)->GetObjectClass(env, args->instance);
    jmethodID methodID = (cls == NULL ? NULL : (*env)->GetMethodID(env, cls, "onBlockedAddress", "(Ljava/lang/String;II[BI[BI)Z"));
    jstring nameStr = (methodID == NULL ? NULL : (*env)->NewStringUTF(env, name));
    jsize alen = (version == 4 ? 4 : 16);
    jbyteArray src = (nameStr == NULL ? NULL : (*env)->NewByteArray(env, alen));
    jbyteArray dst = (src == NULL ? NULL : (*env)->NewByteArray(env, alen));

    jboolean blocked = JNI_FALSE;
    if (dst != NULL) {
        (*env)->SetByteArrayRegion(env, src, 0, alen, (const jbyte *) saddr);
        (*env)->SetByteArrayRegion(env, dst, 0, alen, (const jbyte *) daddr);
        blocked = (*env)->CallBooleanMethod(env, args->instance, methodID, nameStr, uid, (jint) protocol, src, (jint) sport, dst, (jint) dport);
    }
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        blocked = JNI_FALSE;
        log_android(ANDROID_LOG_ERROR, "onBlockedAddress failed, the address of %s let through", name);
    }

    if (dst != NULL)
        (*env)->DeleteLocalRef(env, dst);
    if (src != NULL)
        (*env)->DeleteLocalRef(env, src);
    if (nameStr != NULL)
        (*env)->DeleteLocalRef(env, nameStr);
    if (cls != NULL)
        (*env)->DeleteLocalRef(env, cls);
    return blocked;
}

jboolean filter_icmp_packet(const struct arguments *args, const uint8_t *data, size_t length, const char *direction) {
    return (jboolean) call_filter(args, "onIcmpPacketReceived", "([BILjava/lang/String;)Z", data, length, direction, JNI_FALSE);
}