/*
 * Copyright (C) 2025-2026 Vexzure
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

package com.kin.athena.core.utils.constants


object AppConstants {
    object AnimationConstants {
        const val FADE_DURATION: Int = 200
        const val SCALE_DURATION: Int = 250
        const val SLIDE_DURATION: Int = 300
        const val INITIAL_SCALE: Float = 0.95f
    }

    object DatabaseConstants {
        const val DATABASE_NAME: String = "packages"
        const val DATABASE_VERSION: Int = 9
        const val SETTINGS_DATABASE_NAME: String = "settings"
        const val BLOCK_STATS_NAME: String = "block_stats"
        // Packet logs kept: the newest entries, none older than the age
        const val MAX_LOGS: Int = 20_000
        const val MAX_LOG_AGE_MS: Long = 7L * 24 * 60 * 60 * 1000
    }

    object NetworkConstants {
        const val NFLOG_GROUP_ID: Int = 58
        // Root mode's DNS filter (RootDnsFilter): the netfilter queue its program reads
        const val DNS_QUEUE_NUM: Int = 5853
    }

    object DnsBlockLists {
        // Old blocklist URLs (for migration from v1.4 and earlier)
        object Legacy {
            const val MALWARE_PROTECTION = "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt"
            const val AD_PROTECTION = "https://adaway.org/hosts.txt"
            const val PRIVACY_PROTECTION = "https://hostfiles.frogeye.fr/firstparty-trackers-hosts.txt"
            const val GAMBLING_PROTECTION = "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts"
            const val ADULT_PROTECTION = "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts"
            const val SOCIAL_PROTECTION = "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts"
        }

        // Built-in URLs replaced after 1.80. Configuration.load() moves their saved entries to the current lists.
        object Replaced {
            const val AD_PROTECTION = "https://small.oisd.nl"
            const val ADS_EXTREME = "https://blokada.org/mirror/v5/goodbyeads/standard/hosts.txt"
        }

        // HaGeZi's lists are in the Adblock format: each "||name^" blocks the name and its subdomains
        val MALWARE_PROTECTION = listOf(
            // DandelionSprout: solid anti-malware coverage
            "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt",
            // HaGeZi Threat Intelligence Feeds (mini): malware, phishing and scam names. About 5,000 of DandelionSprout's are not in it.
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt",
            // CERT Polska's Warning List: phishing and scam domains, updated hourly. Free for any use, including commercial.
            "https://hole.cert.pl/domains/v2/domains_adblock.txt",
        )
        val AD_PROTECTION = listOf(
            // HaGeZi Multi Pro: ads, trackers, metrics and telemetry, with few false positives
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
        )
        val ADS_EXTREME = listOf(
            // HaGeZi Multi Pro++: more aggressive. Loaded next to Pro, which has some names that Pro++ does not.
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt"
        )
        val PRIVACY_PROTECTION = listOf(
            "https://hostfiles.frogeye.fr/firstparty-trackers-hosts.txt",
            "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/android-tracking.txt",
            // HaGeZi Encrypted DNS Bypass: the DNS-over-HTTPS/TLS/QUIC servers apps use on their own, so they fall back
            // to the system DNS and Athena's filter. Android's own Private DNS server stays allowed, see RuleHandler.
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/doh.txt",
        )
        val GAMBLING_PROTECTION = listOf(
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts"
        )
        val ADULT_PROTECTION = listOf(
            "https://raw.githubusercontent.com/blocklistproject/Lists/master/porn.txt"
        )
        val SOCIAL_PROTECTION = listOf(
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts",
        )

        /**
         * Each switch's current lists and the URLs it had before them. A saved configuration with any of them gets each
         * current list once and none of the old ones, so a switch that was on stays on, see Configuration.migrateBuiltInLists().
         */
        val SWITCHES: List<Pair<List<String>, List<String>>> = listOf(
            MALWARE_PROTECTION to emptyList(),
            AD_PROTECTION to listOf(Replaced.AD_PROTECTION),
            ADS_EXTREME to listOf(Replaced.ADS_EXTREME),
            PRIVACY_PROTECTION to emptyList(),
            GAMBLING_PROTECTION to emptyList(),
            ADULT_PROTECTION to emptyList(),
            SOCIAL_PROTECTION to emptyList(),
        )
    }

    object Links {
        const val TRANSLATE = "https://hosted.weblate.org/projects/athena/"
    }
}