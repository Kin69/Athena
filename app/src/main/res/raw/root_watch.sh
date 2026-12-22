#!/system/bin/sh
# athena-watch 2: removes Athena's root rules, its hosts mount, its DNS filter and its files once Athena's data is gone (uninstall,
# Clear storage). Started by RootWatch while the rules may be in the kernel; RootWatch stops it before removing them.
# Args: package, app id, user, marker file (in Athena's device-protected data), Athena's root dir
PKG=$1 APPID=$2 USR=$3 MARKER=$4 DIR=$5
HOSTS=/system/etc/hosts
log() { /system/bin/log -t AthenaWatch "$*" 2>/dev/null; }

# Out of Athena's cgroup: KernelSU and APatch run su inside it, and uninstall and force stop kill the whole cgroup
echo $$ > /sys/fs/cgroup/cgroup.procs 2>/dev/null
[ -w /acct/cgroup.procs ] && echo $$ > /acct/cgroup.procs 2>/dev/null
echo $$ > "$DIR/watch.pid"

# An update keeps both the data (the marker) and the package line with the same app id
present() {
    [ -e "$MARKER" ] || return 1
    [ "$USR" != 0 ] && return 0
    # Unreadable or empty: never act on it
    [ -s /data/system/packages.list ] || return 0
    while read -r name id rest; do
        [ "$name" = "$PKG" ] && [ "$id" = "$APPID" ] && return 0
    done < /data/system/packages.list
    return 1
}

# Only Athena's chains, its jumps from OUTPUT and the NFLOG rule of older versions
clean_family() {
    t=/system/bin/$1
    save=$($t-save -t filter) || return
    chains=$(echo "$save" | sed -n 's/^:\(EasyApps[A-Za-z0-9_-]*\) .*/\1/p')
    {
        echo '*filter'
        echo "$save" | grep -E '^-A OUTPUT -j EasyApps[A-Za-z0-9_-]*$' | sed 's/^-A/-D/'
        echo "$save" | grep -xF -- '-A OUTPUT -j NFLOG --nflog-group 58' | sed 's/^-A/-D/'
        for c in $chains; do echo "-F $c"; done
        for c in $chains; do echo "-X $c"; done
        echo COMMIT
    } | $t-restore --noflush -w
}

# The DNS filter's chain in the raw table and its jumps from OUTPUT
clean_raw() {
    t=/system/bin/$1
    save=$($t-save -t raw 2>/dev/null) || return
    echo "$save" | grep -q EasyApps || return
    {
        echo '*raw'
        echo "$save" | grep -E '^-A OUTPUT -j EasyApps[A-Za-z0-9_-]*$' | sed 's/^-A/-D/'
        for c in $(echo "$save" | sed -n 's/^:\(EasyApps[A-Za-z0-9_-]*\) .*/\1/p'); do echo "-F $c"; echo "-X $c"; done
        echo COMMIT
    } | $t-restore --noflush -w
}

# The source of the top mount on the hosts file in mountinfo $1; Athena's, also once its file is deleted
top() { grep -F " $HOSTS " "$1" 2>/dev/null | tail -n 1 | cut -d' ' -f4; }
athena() { case "$1" in */athena/hosts | */athena/hosts//deleted) return 0 ;; esac; return 1; }

clean() {
    log "$PKG ($APPID, user $USR) gone, removing its rules"
    left=""
    for i in 1 2 3; do
        clean_family iptables
        clean_family ip6tables
        clean_raw iptables
        clean_raw ip6tables
        { /system/bin/iptables-save -t filter; /system/bin/ip6tables-save -t filter
          /system/bin/iptables-save -t raw; /system/bin/ip6tables-save -t raw; } 2>/dev/null | grep -q EasyApps || break
        [ $i = 3 ] && left="$left rules"
        sleep $i
    done
    # Only while the top mount on the hosts file is Athena's: first in this namespace (RootShell's, su --mount-master:
    # init's), where Athena mounted it; then in init's through nsenter. Android 7-9 have no nsenter, and Android 14's
    # ignores -t (it opens /proc/0/ns/mnt), so the namespace file is named
    for i in 1 2 3; do
        athena "$(top /proc/1/mountinfo)" || break
        if athena "$(top /proc/self/mountinfo)"; then umount $HOSTS 2>/dev/null || umount -l $HOSTS 2>/dev/null; fi
        athena "$(top /proc/1/mountinfo)" || break
        nsenter --mount=/proc/1/ns/mnt -- umount $HOSTS 2>/dev/null ||
            nsenter --mount=/proc/1/ns/mnt -- umount -l $HOSTS 2>/dev/null
    done
    for p in /proc/[0-9]*; do
        case "$(tr '\000' ' ' < $p/cmdline 2>/dev/null)" in
            */$PKG-*/libnflog.so* | */$PKG-*/libdnsfilter.so*) kill ${p#/proc/} 2>/dev/null ;;
        esac
    done
    athena "$(top /proc/1/mountinfo)" && left="$left hosts-mount"
    rm -rf "$DIR"
    if [ -z "$left" ]; then
        log "$PKG: rules, hosts mount, DNS filter and files removed"
    else
        log "$PKG: not removed:$left (gone after a reboot)"
    fi
    helpers
    exit 0
}

# inotifyd, its subshell and its event handler: this script's process group (setsid)
helpers() {
    for s in /proc/[0-9]*/stat; do
        read -r q c x y g z < $s 2>/dev/null && [ "$g" = $$ ] && [ "$q" != $$ ] &&
            case $c in '(sh)' | '(inotifyd)' | '(watch.ev)') kill $q 2>/dev/null ;; esac
    done
}

# Still the watcher Athena started: RootWatch removes the pid file when it stops it, and a new one replaces it
ours() { read -r p < "$DIR/watch.pid" 2>/dev/null && [ "$p" = $$ ]; }

# Two reads 2 s apart: a single read never decides
check() {
    present && return 0
    sleep 2
    present && return 0
    ours || exit 0
    clean
}

FIFO=$DIR/watch.fifo EV=$DIR/watch.ev

# Events from toybox inotifyd. Up to Android 14 its mask parser skips the first letter (so each letter is given twice)
# and its stdout may sit in a buffer when it is a pipe (so it runs watch.ev per event, which writes to a FIFO). Returns
# when inotifyd ends, or 1 when it can't deliver events at all
events() {
    rm -f "$FIFO" && mkfifo -m 600 "$FIFO" || return 1
    printf '#!/system/bin/sh\necho "$1 $2 $3" > %s\n' "$FIFO" > "$EV" && chmod 700 "$EV" || return 1
    exec 3<> "$FIFO" || return 1
    # "y": packages.list is replaced by a rename into /data/system; the marker's directory sees "d", or "x" when it
    # is deleted
    { inotifyd "$EV" /data/system:yy "${MARKER%/*}:ddx" 2>/dev/null; echo end >&3; } &
    # The handler runs from here too, so a failing exec shows now and not at the uninstall
    if ! "$EV" probe - - 2>/dev/null; then
        helpers
        exec 3<&-
        return 1
    fi
    while read -r event path name <&3; do
        case "$event" in
            probe) break ;;
            end) exec 3<&-; return 1 ;;
        esac
    done
    while read -r event path name <&3; do
        [ "$event" = end ] && break
        case "$path/$name" in
            /data/system/packages.list | "${MARKER%/*}"/*) check ;;
        esac
    done
    exec 3<&-
    return 0
}

# Without usable inotifyd: the marker every 3 s (one stat), packages.list only after it changed
poll() {
    log "$PKG: no inotifyd events, checking every 3 s"
    echo > "$DIR/watch.seen"
    while ours; do
        sleep 3
        [ -e "$MARKER" ] || check
        if [ /data/system/packages.list -nt "$DIR/watch.seen" ]; then
            echo > "$DIR/watch.seen"
            check
        fi
    done
}

check
fails=0
if command -v inotifyd >/dev/null; then
    while ours && [ $fails -lt 3 ]; do
        started=$(date +%s)
        # Ended at once three times in a row: no events from it on this phone
        if events && [ $(($(date +%s) - started)) -ge 10 ]; then fails=0; else fails=$((fails + 1)); fi
        # inotifyd ended (the marker's directory was deleted and made again): look, then watch again
        check
        sleep 1
    done
fi
ours && poll
