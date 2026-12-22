cmake_minimum_required(VERSION 3.22.1)

project("athena")

add_library(${CMAKE_PROJECT_NAME} SHARED
        athena.h
        athena.c
        session/ip.c
        session/ip6.c
        session/session.c
        protocols/icmp.c
        protocols/icmp6.c
        protocols/http_host.c
        protocols/tcp.c
        protocols/tcp_nat.c
        protocols/tcp_dns.c
        protocols/udp_nat.c
        protocols/dns.c
        protocols/sni.c
        protocols/quic.c
        protocols/ipblock.c
        utils/util.c
)

target_link_libraries(${CMAKE_PROJECT_NAME}
        android
        log)

# Add 16KB page alignment for Android 15+ compatibility
if(ANDROID_PLATFORM_LEVEL GREATER_EQUAL 35)
    target_link_options(${CMAKE_PROJECT_NAME} PRIVATE
        -Wl,-z,max-page-size=16384
    )
endif()

# Always add 16KB alignment for future compatibility
target_link_options(${CMAKE_PROJECT_NAME} PRIVATE
    -Wl,-z,max-page-size=16384
)

# Root mode's packet logger (nflog/nflog.c). An executable, named like a library so that it is
# packaged in lib/<abi>/ and extracted to nativeLibraryDir, where NflogManager runs it with su.
add_executable(nflog nflog/nflog.c)
set_target_properties(nflog PROPERTIES OUTPUT_NAME "libnflog" SUFFIX ".so")
target_link_options(nflog PRIVATE -Wl,-z,max-page-size=16384)

# Root mode's DNS filter (dnsfilter/dnsfilter.c), packaged and run with su the same way by RootDnsFilter.
add_executable(dnsfilter dnsfilter/dnsfilter.c)
set_target_properties(dnsfilter PROPERTIES OUTPUT_NAME "libdnsfilter" SUFFIX ".so")
target_link_options(dnsfilter PRIVATE -Wl,-z,max-page-size=16384)
