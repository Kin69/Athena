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
            val ALL = setOf(AD_PROTECTION, ADS_EXTREME)
        }

        /**
         * The built-in lists are downloaded through the Athena API: `/v1/lists/<id>` names the list's current address,
         * which can change there without an app update. The address saved here is used when the API can't be reached.
         * Never change these URLs: saved configurations and downloads are keyed by them.
         */
        private const val API_LISTS = "https://api.zailio.com/v1/lists/"

        /** Each built-in list on the Athena API and its own address, used when the API can't be reached. */
        val SOURCES: Map<String, String> = linkedMapOf(
            // DandelionSprout: solid anti-malware coverage
            API_LISTS + "dandelion-antimalware" to "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt",
            // HaGeZi Threat Intelligence Feeds (mini): malware, phishing and scam names. About 5,000 of DandelionSprout's are not in it.
            API_LISTS + "hagezi-tif-mini" to "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt",
            // CERT Polska's Warning List: phishing and scam domains, updated hourly. Free for any use, including commercial.
            API_LISTS + "certpl-warning" to "https://hole.cert.pl/domains/v2/domains_adblock.txt",
            // HaGeZi Multi Pro: ads, trackers, metrics and telemetry, with few false positives (Adblock format: each
            // "||name^" blocks the name and its subdomains)
            API_LISTS + "hagezi-pro" to "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
            // HaGeZi Multi Pro++: more aggressive. Loaded next to Pro, which has some names that Pro++ does not.
            API_LISTS + "hagezi-pro-plus" to "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt",
            API_LISTS + "frogeye-firstparty" to "https://hostfiles.frogeye.fr/firstparty-trackers-hosts.txt",
            API_LISTS + "perflyst-android-tracking" to "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/android-tracking.txt",
            // HaGeZi Encrypted DNS Bypass: the DNS-over-HTTPS/TLS/QUIC servers apps use on their own, so they fall back
            // to the system DNS and Athena's filter. Android's own Private DNS server stays allowed, see RuleHandler.
            API_LISTS + "hagezi-doh" to "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/doh.txt",
            API_LISTS + "stevenblack-gambling" to "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts",
            API_LISTS + "blocklistproject-porn" to "https://raw.githubusercontent.com/blocklistproject/Lists/master/porn.txt",
            API_LISTS + "stevenblack-social" to "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts",
        )

        private fun lists(vararg ids: String): List<String> = ids.map { (API_LISTS + it).also { url -> check(url in SOURCES) } }

        val MALWARE_PROTECTION = lists("dandelion-antimalware", "hagezi-tif-mini", "certpl-warning")
        val AD_PROTECTION = lists("hagezi-pro")
        val ADS_EXTREME = lists("hagezi-pro-plus")
        val PRIVACY_PROTECTION = lists("frogeye-firstparty", "perflyst-android-tracking", "hagezi-doh")
        val GAMBLING_PROTECTION = lists("stevenblack-gambling")
        val ADULT_PROTECTION = lists("blocklistproject-porn")
        val SOCIAL_PROTECTION = lists("stevenblack-social")

        /** The lists' own addresses, saved by versions up to 1.81, see Configuration.migrateBuiltInLists(). */
        private fun sources(lists: List<String>): List<String> = lists.map { SOURCES.getValue(it) }

        /**
         * Each switch's current lists and the URLs it had before them. A saved configuration with any of them gets each
         * current list once and none of the old ones, so a switch that was on stays on, see Configuration.migrateBuiltInLists().
         */
        val SWITCHES: List<Pair<List<String>, List<String>>> = listOf(
            MALWARE_PROTECTION to sources(MALWARE_PROTECTION),
            AD_PROTECTION to sources(AD_PROTECTION) + Replaced.AD_PROTECTION,
            ADS_EXTREME to sources(ADS_EXTREME) + Replaced.ADS_EXTREME,
            PRIVACY_PROTECTION to sources(PRIVACY_PROTECTION),
            GAMBLING_PROTECTION to sources(GAMBLING_PROTECTION),
            ADULT_PROTECTION to sources(ADULT_PROTECTION),
            SOCIAL_PROTECTION to sources(SOCIAL_PROTECTION),
        )
    }

    object Links {
        const val TRANSLATE = "https://hosted.weblate.org/projects/athena/"
    }
}