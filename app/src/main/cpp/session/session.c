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

#include "../athena.h"

void clear(struct context *ctx) {
    if (ctx == NULL) {
        return;
    }

    struct ng_session *s = ctx->ng_session;
    while (s != NULL) {
        struct ng_session *next = s->next;  // Save next pointer before freeing

        if (s->socket >= 0) {
            if (close(s->socket) != 0) {
                log_android(ANDROID_LOG_WARN, "Failed to close socket %d during cleanup: %s", s->socket, strerror(errno));
            }
            s->socket = -1;
        }

        ng_free(s, __FILE__, __LINE__);
        s = next;
    }

    // Clear the session list pointer at the END to prevent handle_events race conditions
    ctx->ng_session = NULL;
}

// Event thread only, requested by jni_clear_sessions: the old network is gone or the rules changed.
void clear_sessions(const struct arguments *args, long long requested) {
    if (pthread_mutex_lock(&args->ctx->lock)) {
        log_android(ANDROID_LOG_ERROR, "Failed to lock mutex for clearing sessions");
        return;
    }

    // Tell the apps their connections are gone before freeing them (nat_reset). Without an RST an idle connection
    // (push, chat) still looks alive to the app and hangs until the app itself sends something, which for
    // Play services' push connection is its next heartbeat, often 10+ minutes after a network change.
    int icmp = 0;
    for (struct ng_session *s = args->ctx->ng_session; s != NULL; s = s->next)
        icmp++;

    clear(args->ctx);
    int nat = nat_reset(args, NULL, 0, 0, 1);
    int udp = unat_clear(args, 1);

    log_android(ANDROID_LOG_INFO, "Cleared all sessions on the event thread: reset %d kernel TCP connections, freed %d UDP flows and %d ICMP sessions, requested %lld ms ago",
                nat, udp, icmp, get_ms() - requested);

    pthread_mutex_unlock(&args->ctx->lock);
}

// Event thread only, requested by jni_reset_sessions: the uids are blocked on the new network, or their rules changed.
// Their TCP connections get an RST; the connections of all other uids keep running. Connections still being opened
// are refused too, otherwise they would connect on the new network.
void reset_uid_sessions(const struct arguments *args, const jint *uids, int count, long long requested) {
    if (pthread_mutex_lock(&args->ctx->lock)) {
        log_android(ANDROID_LOG_ERROR, "Failed to lock mutex for resetting sessions");
        return;
    }

    int nat = nat_reset(args, uids, count, 0, 0);

    log_android(ANDROID_LOG_INFO, "Reset %d kernel TCP connections of %d uids blocked on the new network or by their rules, requested %lld ms ago",
                nat, count, get_ms() - requested);

    pthread_mutex_unlock(&args->ctx->lock);
}

// Event thread only, after jni_set_ipv6 switched IPv6 off: its sessions end, IPv4 keeps running
static void reset_ipv6_sessions(const struct arguments *args) {
    if (pthread_mutex_lock(&args->ctx->lock)) {
        log_android(ANDROID_LOG_ERROR, "Failed to lock mutex for resetting sessions");
        return;
    }

    int nat = nat_reset(args, NULL, 0, 0, 6);
    int udp = unat_clear6(args);
    for (struct ng_session *s = args->ctx->ng_session; s != NULL; s = s->next)
        if (s->icmp.version == 6)
            s->icmp.stop = 1;

    log_android(ANDROID_LOG_INFO, "IPv6 switched off: reset %d kernel TCP connections, freed %d UDP flows", nat, udp);

    pthread_mutex_unlock(&args->ctx->lock);
}

// Event thread only, requested by jni_reset_sessions_before: the default network changed while the old one is still
// up. Every TCP connection opened before the change was connect()ed on the old network, which Android stops using
// (black-holed after the linger), so the apps get an RST and reconnect on the new network. Connections opened since
// are on the new network and keep running. UDP upstream sockets are not connected and follow the default network.
void reset_sessions_before(const struct arguments *args, long long before, long long requested) {
    if (pthread_mutex_lock(&args->ctx->lock)) {
        log_android(ANDROID_LOG_ERROR, "Failed to lock mutex for resetting sessions");
        return;
    }

    int reset = nat_reset(args, NULL, 0, before, 0);

    log_android(ANDROID_LOG_INFO, "Reset %d kernel TCP connections opened before the network change (%lld ms ago), requested %lld ms ago",
                reset, get_ms() - before, get_ms() - requested);

    pthread_mutex_unlock(&args->ctx->lock);

    // The RSTs are written to the tun now: ConnectionStateManager tells the VPN its new underlying network only after
    // this (an app such as GMS reconnects at once only when the VPN's capability change reaches it after the RST)
    report_reset_before(args, before, reset, get_ms());
}

void *handle_events(void *a) {
    struct arguments *args = (struct arguments *) a;

    int maxsessions = SESSION_MAX;
    struct rlimit rlim;
    if (!getrlimit(RLIMIT_NOFILE, &rlim)) {
        maxsessions = (int) (rlim.rlim_cur * SESSION_LIMIT / 100);
        if (maxsessions > SESSION_MAX)
            maxsessions = SESSION_MAX;
    }

    int epoll_fd = epoll_create(1);
    if (epoll_fd < 0) {
        args->ctx->stopping = 1;
    }

    struct epoll_event ev_pipe;
    memset(&ev_pipe, 0, sizeof(struct epoll_event));
    ev_pipe.events = EPOLLIN | EPOLLERR;
    ev_pipe.data.ptr = &ev_pipe;
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, args->ctx->pipefds[0], &ev_pipe)) {
        args->ctx->stopping = 1;
    }

    struct epoll_event ev_tun;
    memset(&ev_tun, 0, sizeof(struct epoll_event));
    ev_tun.events = EPOLLIN | EPOLLERR;
    ev_tun.data.ptr = NULL;
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, args->tun, &ev_tun)) {
        args->ctx->stopping = 1;
    }

    if (!args->ctx->stopping)
        nat_init(args, epoll_fd);
    time_t nat_tried = time(NULL);

    log_android(ANDROID_LOG_DEBUG, "Event loop started on tun %d, max sessions %d", args->tun, maxsessions);

    long long last_check = 0;
    int had6 = 0;
    while (!args->ctx->stopping) {
        int recheck = 0;
        int timeout = EPOLL_TIMEOUT;

        // The DNS server changed (another network, or its own DNS server came or went): the DNS flows move to it first, so
        // the resends of a clear below go there too
        if (args->ctx->nat != NULL && __atomic_load_n(&args->ctx->network_dns_gen, __ATOMIC_ACQUIRE) != args->ctx->nat->dns_gen) {
            if (pthread_mutex_lock(&args->ctx->lock))
                log_android(ANDROID_LOG_ERROR, "Failed to lock mutex for moving the DNS flows");
            else {
                unat_dns_reroute(args);
                pthread_mutex_unlock(&args->ctx->lock);
            }
        }

        // Clears and resets requested by other threads run here, before any session pointer is taken: none from
        // the previous epoll_wait is used anymore, so no session is freed while it is in use.
        if (__atomic_exchange_n(&args->ctx->clear_pending, 0, __ATOMIC_ACQ_REL))
            clear_sessions(args, __atomic_load_n(&args->ctx->clear_requested, __ATOMIC_ACQUIRE));

        long long reset_before = __atomic_exchange_n(&args->ctx->reset_before, 0, __ATOMIC_ACQ_REL);
        if (reset_before > 0)
            reset_sessions_before(args, reset_before, __atomic_load_n(&args->ctx->reset_before_requested, __ATOMIC_ACQUIRE));

        jint *reset_uids = NULL;
        int reset_count = 0;
        long long reset_requested = 0;
        if (pthread_mutex_lock(&args->ctx->reset_lock) == 0) {
            reset_uids = args->ctx->reset_uids;
            reset_count = args->ctx->reset_count;
            reset_requested = args->ctx->reset_requested;
            args->ctx->reset_uids = NULL;
            args->ctx->reset_count = 0;
            pthread_mutex_unlock(&args->ctx->reset_lock);
        }
        if (reset_uids != NULL) {
            reset_uid_sessions(args, reset_uids, reset_count, reset_requested);
            ng_free(reset_uids, __FILE__, __LINE__);
        }

        // Blocked names whose addresses the event thread looks up itself (ipblock.c)
        if (__atomic_load_n(&args->ctx->ipb_queued, __ATOMIC_ACQUIRE) > 0) {
            if (pthread_mutex_lock(&args->ctx->lock))
                log_android(ANDROID_LOG_ERROR, "Failed to lock mutex for looking up blocked names");
            else {
                ipb_run(args, epoll_fd);
                pthread_mutex_unlock(&args->ctx->lock);
            }
        }

        int ipv6 = __atomic_load_n(&args->ctx->ipv6, __ATOMIC_ACQUIRE);
        if (had6 && !ipv6)
            reset_ipv6_sessions(args);
        had6 = ipv6;

        int isessions = 0;
        struct ng_session *s = args->ctx->ng_session;
        while (s != NULL) {
            if (!s->icmp.stop)
                isessions++;
            s = s->next;
        }
        int sessions = isessions + nat_active(args) + unat_active(args);

        long long ms = get_ms();
        if (ms - last_check > EPOLL_MIN_CHECK) {
            last_check = ms;

            // Lock mutex before accessing/modifying session list to prevent race with clear()
            if (pthread_mutex_lock(&args->ctx->lock)) {
                log_android(ANDROID_LOG_ERROR, "Failed to lock mutex for session cleanup");
            } else {
                time_t now = time(NULL);
                struct ng_session *sl = NULL;
                s = args->ctx->ng_session;
                while (s != NULL) {
                    int del = check_icmp_session(args, s);
                    if (!s->icmp.stop && !del) {
                        int stimeout = s->icmp.time + ICMP_TIMEOUT - now + 1;
                        if (stimeout > 0 && stimeout < timeout)
                            timeout = stimeout;
                    }

                    if (del) {
                        if (sl == NULL)
                            args->ctx->ng_session = s->next;
                        else
                            sl->next = s->next;

                        struct ng_session *c = s;
                        s = s->next;
                        ng_free(c, __FILE__, __LINE__);
                    } else {
                        sl = s;
                        s = s->next;
                    }
                }

                // Without the NAT (no address of the tun yet, or no listener) IPv4 is dropped: try again, at most
                // once a second
                if (args->ctx->nat == NULL && now != nat_tried) {
                    nat_tried = now;
                    nat_init(args, epoll_fd);
                }

                int ntimeout = nat_check(args, epoll_fd);
                if (ntimeout > 0 && ntimeout < timeout)
                    timeout = ntimeout;
                ntimeout = unat_check(args, sessions, maxsessions);
                if (ntimeout > 0 && ntimeout < timeout)
                    timeout = ntimeout;

                pthread_mutex_unlock(&args->ctx->lock);
            }
        } else {
            recheck = 1;
        }

        // Forwarded DNS queries that are due to be sent again (unat_resend), in ms rather than whole seconds
        int wait_ms = (recheck ? EPOLL_MIN_CHECK : timeout * 1000);
        if (args->ctx->nat != NULL && args->ctx->nat->dns_pending > 0) {
            if (pthread_mutex_lock(&args->ctx->lock)) {
                log_android(ANDROID_LOG_ERROR, "Failed to lock mutex for sending DNS queries again");
            } else {
                int resend_ms = unat_resend(args);
                pthread_mutex_unlock(&args->ctx->lock);
                if (resend_ms >= 0 && resend_ms < wait_ms)
                    wait_ms = resend_ms;
            }
        }

        // ClientHellos that are late and early-accepted connections that waited long enough (nat_sniff_check), in ms
        if (args->ctx->nat != NULL && args->ctx->nat->sniff_due > 0) {
            if (pthread_mutex_lock(&args->ctx->lock)) {
                log_android(ANDROID_LOG_ERROR, "Failed to lock mutex for the TLS server name timers");
            } else {
                int sniff_ms = nat_sniff_check(args, epoll_fd);
                pthread_mutex_unlock(&args->ctx->lock);
                if (sniff_ms >= 0 && sniff_ms < wait_ms)
                    wait_ms = sniff_ms;
            }
        }

        struct epoll_event ev[EPOLL_EVENTS];
        int ready = epoll_wait(epoll_fd, ev, EPOLL_EVENTS, wait_ms);

        if (ready < 0) {
            if (errno == EINTR)
                continue;
            else
                break;
        }

        if (ready > 0) {
            if (pthread_mutex_lock(&args->ctx->lock))
                break;

            int error = 0;

            for (int i = 0; i < ready; i++) {
                if (ev[i].data.ptr == &ev_pipe) {
                    // Wake-up from jni_stop, jni_clear_sessions or jni_reset_sessions: the loop then checks all of them.
                    // Anything left in the pipe wakes epoll_wait again.
                    uint8_t buffer[16];
                    read(args->ctx->pipefds[0], buffer, sizeof(buffer));
                } else if (ev[i].data.ptr == NULL) {
                    int count = 0;
                    while (count < TUN_YIELD && !error && !args->ctx->stopping && is_readable(args->tun)) {
                        count++;
                        if (check_tun(args, &ev[i], epoll_fd, sessions, maxsessions) < 0)
                            error = 1;
                    }
                } else {
                    struct ng_session *session = (struct ng_session *) ev[i].data.ptr;
                    if (session->protocol == NAT_MARK)
                        nat_event(args, &ev[i], epoll_fd);
                    else if (session->protocol == UNAT_MARK)
                        unat_event(args, &ev[i]);
                    else if (session->protocol == IPB_MARK)
                        ipb_event(args, &ev[i]);
                    else if (session->protocol == IPPROTO_ICMP || session->protocol == IPPROTO_ICMPV6)
                        check_icmp_socket(args, &ev[i]);
                }

                if (error)
                    break;
            }

            if (pthread_mutex_unlock(&args->ctx->lock))
                break;

            if (error)
                break;
        }
    }

    // Not stopping means an error ended the loop, for example the tun was closed under it
    log_android(ANDROID_LOG_DEBUG, "Event loop on tun %d ended, stopping %d errno %d", args->tun, args->ctx->stopping, errno);

    if (pthread_mutex_lock(&args->ctx->lock) == 0) {
        nat_done(args, epoll_fd);
        pthread_mutex_unlock(&args->ctx->lock);
    } else
        log_android(ANDROID_LOG_ERROR, "Failed to lock mutex for closing the kernel TCP connections");

    if (epoll_fd >= 0)
        close(epoll_fd);

    ng_free(args, __FILE__, __LINE__);

    return NULL;
}