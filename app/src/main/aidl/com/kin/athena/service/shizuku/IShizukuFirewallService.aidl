package com.kin.athena.service.shizuku;

import android.os.Bundle;

interface IShizukuFirewallService {
    void destroy() = 16777114; // Destroy method with specific transaction code

    String executeCommand(String command) = 6;

    // In every user: denies denyAppIds and releases releaseAppIds on OEM_DENY_3, the same for the metered deny, hands
    // wifiAppIds to the network split, then turns OEM_DENY_3 on if enableChain
    Bundle sync(in int[] denyAppIds, in int[] releaseAppIds, in int[] meteredAppIds, in int[] meteredReleaseAppIds,
        in int[] wifiAppIds, boolean enableChain) = 10;

    // Reads the chain and the rule of appIds, and the metered deny of meteredAppIds, in every user, plus the network
    // split; listAll adds every uid denied on the chain
    Bundle snapshot(in int[] appIds, in int[] meteredAppIds, boolean listAll) = 11;

    // Null on success, else the error
    String setChainEnabled(boolean enabled) = 9;

    // Watches Athena's Private DNS hostname (null: stop) and is the only writer of strict mode; previousMode/Host go back
    // if packageName is uninstalled, writtenMode is the mode Athena last wrote. Returns the watchdog's status
    String watchPrivateDns(String packageName, String host, String previousMode, String previousHost, String writtenMode) = 12;
}
