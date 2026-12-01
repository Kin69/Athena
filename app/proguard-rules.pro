-dontwarn org.bouncycastle.jsse.**
-dontwarn org.conscrypt.**
-dontwarn org.openjsse.**
-dontwarn sun.net.spi.nameservice.**
-dontwarn org.slf4j.**
-dontwarn lombok.**
-dontwarn org.xbill.DNS.**
# The native engine (cpp/athena.c) looks these up by name and signature with GetMethodID
-keepclassmembers class com.kin.athena.service.vpn.service.TunnelManager {
    private int onTcpPacketReceived(byte[], int, java.lang.String);
    private boolean onUdpPacketReceived(byte[], int, java.lang.String);
    private boolean onIcmpPacketReceived(byte[], int, java.lang.String);
    private void onUpstreamDns(boolean, long);
    private void onResetBeforeDone(long, int, long);
    private boolean protectSocket(int);
}
 -dontwarn java.nio.**
 -dontwarn java.nio.channels.**
 -dontwarn com.kin.athena.**
-dontwarn java.nio.**

# Fix InetAddressResolverProvider service warning
-dontwarn java.net.spi.InetAddressResolverProvider
-dontwarn java.net.spi.**
-dontnote java.net.spi.**

# Suppress kotlinx-serialization R8 warnings
-dontwarn kotlinx.serialization.**

# Gson fills the license response by field name. Retrofit's own rules cover LicenseApi.
-keep class com.kin.athena.data.remote.LicenseResponse { <fields>; <init>(...); }
-keep class com.kin.athena.data.remote.LicenseData { <fields>; <init>(...); }
-keep class com.kin.athena.data.remote.ActivationData { <fields>; <init>(...); }

# SettingsRepositoryImpl stores each Settings field under the field's name, read by reflection
-keepclassmembers class com.kin.athena.domain.model.Settings {
    <fields>;
}

# Shizuku starts the user service in its own process by class name and calls its constructor by reflection
-keep class com.kin.athena.service.shizuku.ShizukuFirewallUserService { public <init>(); }

# Enhanced optimization rules for smaller APK size
-allowaccessmodification
-repackageclasses ''
-overloadaggressively

# Release builds keep only warnings and errors in logcat; this also covers libraries
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
