package com.kin.athena.service.shizuku;

import android.os.Bundle;

interface IShizukuFirewallService {
    void destroy() = 16777114; // Destroy method with specific transaction code

    String executeCommand(String command) = 6;

    // Denies denyAppIds and releases releaseAppIds in every user, then turns the OEM_DENY_3 chain on if enableChain
    Bundle sync(in int[] denyAppIds, in int[] releaseAppIds, boolean enableChain) = 7;

    // Reads the chain and the rule of appIds in every user; listAll adds every uid denied on the chain
    Bundle snapshot(in int[] appIds, boolean listAll) = 8;

    // Null on success, else the error
    String setChainEnabled(boolean enabled) = 9;
}
