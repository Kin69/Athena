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

# Keep license verification classes (prevent R8 from breaking premium code verification)
-keep class com.kin.athena.data.remote.LicenseResponse { *; }
-keep class com.kin.athena.data.remote.LicenseData { *; }
-keep class com.kin.athena.data.remote.ActivationData { *; }
-keep class com.kin.athena.data.remote.LicenseApi { *; }
-keep class com.kin.athena.data.remote.LicenseRepository { *; }
-keep class com.kin.athena.data.remote.LicenseRepositoryImpl { *; }
-keep class com.kin.athena.data.remote.VerifyLicenseUseCase { *; }

# Room Database rules - prevent R8 from breaking database operations
-keep class androidx.room.** { *; }
-keep class androidx.sqlite.** { *; }
-keepclassmembers class * extends androidx.room.RoomDatabase {
    *;
}
-keepclassmembers @androidx.room.Entity class * {
    *;
}
-keepclassmembers @androidx.room.Dao class * {
    *;
}
-keep class * extends androidx.room.migration.Migration {
    *;
}
-keep class com.kin.athena.data.database.** { *; }
-keep class com.kin.athena.data.local.database.** { *; }
-keep class com.kin.athena.domain.model.** { *; }

# Shizuku rules - prevent R8 from breaking Shizuku services and AIDL interfaces
-keep class moe.shizuku.** { *; }
-keep class rikka.shizuku.** { *; }
-keep interface rikka.shizuku.** { *; }
-keepclassmembers class * implements rikka.shizuku.** {
    *;
}

# AIDL interface preservation
-keep class * extends android.os.Binder { *; }
-keep class * implements android.os.IInterface { *; }
-keep class **$Stub { *; }
-keep class **$Stub$Proxy { *; }

# Shizuku service classes
-keep class com.kin.athena.service.shizuku.** { *; }
-keep interface com.kin.athena.service.shizuku.** { *; }
-keep class com.kin.athena.di.firewall.** { *; }

# AIDL generated classes and interfaces
-keep class com.kin.athena.service.shizuku.IShizukuFirewallService { *; }
-keep class com.kin.athena.service.shizuku.IShizukuFirewallService$Stub { *; }
-keep class com.kin.athena.service.shizuku.IShizukuFirewallService$Stub$Proxy { *; }

# Preserve Shizuku UserService args and binding
-keepclassmembers class rikka.shizuku.Shizuku$UserServiceArgs {
    *;
}
-keepclassmembers class * implements android.content.ServiceConnection {
    *;
}

# Preserve reflection-based method calls used by Shizuku
-keepclassmembers class * {
    @rikka.shizuku.** *;
}

# Keep Shizuku permission and version checking methods
-keepclassmembers class rikka.shizuku.Shizuku {
    public static boolean pingBinder();
    public static int checkSelfPermission();
    public static void requestPermission(int);
    public static int getVersion();
}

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
