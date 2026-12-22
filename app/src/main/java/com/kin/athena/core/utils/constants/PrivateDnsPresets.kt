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

/**
 * Shizuku mode filters through Android's Private DNS, which holds one DNS-over-TLS hostname. The Filtering switches
 * pick one public filtering resolver from this table. Providers are named in text only.
 */
object PrivateDnsPresets {

    /**
     * The switches map to presets only when this is true and the preset's provider is [Provider.permitted]. Until
     * then Shizuku mode filters only with the hostname the user enters.
     */
    const val PRESETS_ENABLED = false

    /** The Filtering switches, named like their list keys in VPN mode. */
    enum class Category { MALWARE_PROTECTION, AD_PROTECTION, ADS_EXTREME, PRIVACY_PROTECTION, SOCIAL_PROTECTION, ADULT_PROTECTION, GAMBLING_PROTECTION }

    /** [permitted]: the provider agreed in writing to be offered as a preset. */
    enum class Provider(val label: String, val permitted: Boolean) {
        ADGUARD("AdGuard DNS", false),
        QUAD9("Quad9", false),
        DNS4EU("DNS4EU", false),
        CONTROL_D("Control D", false)
    }

    data class Preset(val host: String, val provider: Provider, val blocks: Set<Category>)

    // In order of preference when two presets fit the switches equally well
    val PRESETS = listOf(
        Preset("dns.adguard-dns.com", Provider.ADGUARD, setOf(Category.AD_PROTECTION, Category.PRIVACY_PROTECTION, Category.MALWARE_PROTECTION)),
        Preset("family.adguard-dns.com", Provider.ADGUARD, setOf(Category.AD_PROTECTION, Category.PRIVACY_PROTECTION, Category.MALWARE_PROTECTION, Category.ADULT_PROTECTION)),
        Preset("dns.quad9.net", Provider.QUAD9, setOf(Category.MALWARE_PROTECTION)),
        Preset("noads.joindns4.eu", Provider.DNS4EU, setOf(Category.AD_PROTECTION, Category.MALWARE_PROTECTION)),
        Preset("child-noads.joindns4.eu", Provider.DNS4EU, setOf(Category.AD_PROTECTION, Category.MALWARE_PROTECTION, Category.ADULT_PROTECTION)),
        Preset("x-hagezi-proplus.freedns.controld.com", Provider.CONTROL_D, setOf(Category.AD_PROTECTION, Category.ADS_EXTREME, Category.PRIVACY_PROTECTION))
    )

    /** Whether the switches can pick a preset at all. */
    fun available(): Boolean = PRESETS_ENABLED && PRESETS.any { it.provider.permitted }

    /**
     * The preset for the switches that are on: one that blocks exactly those, else the one that blocks the most of them,
     * from the first provider in [Provider] order, with the fewest others. Null when none is on or no preset blocks any.
     */
    fun forCategories(on: Set<Category>): Preset? {
        if (!available() || on.isEmpty()) return null
        val permitted = PRESETS.filter { it.provider.permitted }
        permitted.firstOrNull { it.blocks == on }?.let { return it }
        return permitted.filter { (it.blocks intersect on).isNotEmpty() }
            .sortedWith(
                compareByDescending<Preset> { (it.blocks intersect on).size }
                    .thenBy { it.provider.ordinal }
                    .thenBy { (it.blocks - on).size }
            )
            .firstOrNull()
    }

    fun forHost(host: String?): Preset? = PRESETS.firstOrNull { it.host == host }

    /** Settings.privateDnsCategories: comma separated [Category] names */
    fun parse(value: String): Set<Category> =
        value.split(",").mapNotNull { name -> Category.entries.firstOrNull { it.name == name.trim() } }.toSet()

    fun format(categories: Set<Category>): String = categories.map { it.name }.sorted().joinToString(",")
}
