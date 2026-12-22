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

    // Athena's Private DNS hostname (null: none) and the user's mode and hostname from before: put back by destroy() when
    // Shizuku removes this service because packageName was uninstalled
    void setPrivateDnsRestore(String packageName, String host, String previousMode, String previousHost) = 12;
}
