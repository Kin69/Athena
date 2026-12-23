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

clean() {
    log "$PKG ($APPID, user $USR) gone, removing its rules"
    for i in 1 2 3; do
        clean_family iptables
        clean_family ip6tables
        clean_raw iptables
        clean_raw ip6tables
        { /system/bin/iptables-save -t filter; /system/bin/ip6tables-save -t filter
          /system/bin/iptables-save -t raw; /system/bin/ip6tables-save -t raw; } 2>/dev/null | grep -q EasyApps || break
        sleep $i
    done
    # Only when the top mount on the hosts file in init's namespace is Athena's
    for i in 1 2 3; do
        case "$(grep -F " $HOSTS " /proc/1/mountinfo | tail -n 1 | cut -d' ' -f4)" in
            */athena/hosts) nsenter -t 1 -m -- umount $HOSTS 2>/dev/null || nsenter -t 1 -m -- umount -l $HOSTS ;;
            *) break ;;
        esac
    done
    for p in /proc/[0-9]*; do
        case "$(tr '\000' ' ' < $p/cmdline 2>/dev/null)" in
            */$PKG-*/libnflog.so* | */$PKG-*/libdnsfilter.so*) kill ${p#/proc/} 2>/dev/null ;;
        esac
    done
    rm -rf "$DIR"
    log "$PKG: rules, hosts mount, DNS filter and files removed"
    # inotifyd is ours too
    pkill -P $$ 2>/dev/null
    exit 0
}

# Still the watcher Athena started: RootWatch removes the pid file when it stops it, and a new one replaces it
ours() { [ "$(cat "$DIR/watch.pid" 2>/dev/null)" = "$$" ]; }

# Two reads 2 s apart: a single read never decides
check() {
    present && return 0
    sleep 2
    present && return 0
    ours || exit 0
    clean
}

check
if ! command -v inotifyd >/dev/null; then
    while sleep 60; do check; done
fi
fast=0
while ours; do
    started=$(date +%s)
    # packages.list is replaced by a rename ("m"); the marker's directory sees "d", or "x" when it is deleted
    inotifyd - /data/system:m "${MARKER%/*}:dx" 2>/dev/null | while read -r event path name; do
        case "$path/$name" in
            /data/system/packages.list | "${MARKER%/*}"/*) check ;;
        esac
    done
    # Removed in the pipe's subshell
    [ -d "$DIR" ] || exit 0
    check
    # inotifyd ended (the marker's directory was deleted and made again, or no watch could be added): watch
    # again, slower when it keeps failing at once
    if [ $(($(date +%s) - started)) -lt 5 ]; then fast=$((fast + 1)); else fast=0; fi
    if [ $fast -ge 3 ]; then sleep 60; else sleep 5; fi
done
