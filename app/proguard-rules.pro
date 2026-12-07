# Optional dependencies of dnsjava and slf4j that are not on the classpath
-dontwarn lombok.Generated
-dontwarn org.slf4j.impl.StaticLoggerBinder

# The native engine (cpp/athena.c) looks these up by name and signature with GetMethodID
-keepclassmembers class com.kin.athena.service.vpn.service.TunnelManager {
    private int onTcpPacketReceived(byte[], int, java.lang.String);
    private boolean onUdpPacketReceived(byte[], int, java.lang.String);
    private byte[] onTcpDnsQuery(byte[], int, java.lang.String);
    private boolean onIcmpPacketReceived(byte[], int, java.lang.String);
    private boolean onHttpHost(java.lang.String, int, byte[], int, int);
    private void onUpstreamDns(boolean, long);
    private int onDnsAnswer(java.lang.String, int, int, int, int);
    private void onResetBeforeDone(long, int, long);
    private boolean protectSocket(int);
    private boolean onServerName(java.lang.String, int, byte[], int, int);
    private boolean onBlockedAddress(java.lang.String, int, int, byte[], int, byte[], int);
}

# Gson fills the license response by field name. Retrofit's own rules cover LicenseApi.
-keep class com.kin.athena.data.remote.LicenseResponse { <fields>; <init>(...); }
-keep class com.kin.athena.data.remote.LicenseData { <fields>; <init>(...); }
-keep class com.kin.athena.data.remote.ActivationData { <fields>; <init>(...); }

# SettingsRepositoryImpl stores each Settings field under the field's name, read by reflection
-keepclassmembers class com.kin.athena.domain.model.Settings {
    <fields>;
}

# Shizuku starts the user service in its own process by class name and calls its constructor by reflection
-keep class com.kin.athena.service.shizuku.ShizukuFirewallUserService { public <init>(); public <init>(android.content.Context); }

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
