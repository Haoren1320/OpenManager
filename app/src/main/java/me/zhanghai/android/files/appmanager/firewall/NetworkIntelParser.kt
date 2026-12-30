/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.appmanager.firewall

import org.json.JSONArray
import org.json.JSONObject

/** All that is known about an address. What nobody told is empty or null. */
data class IpIntelReport(
    val ip: String,
    val domain: String,
    /** From 0 to 100, as the service gives it. */
    val reputationScore: Int? = null,
    val ipType: String? = null,
    val isVpn: Boolean = false,
    val isProxy: Boolean = false,
    val isTor: Boolean = false,
    val isHosting: Boolean = false,
    val isBlacklisted: Boolean = false,
    val blacklistSources: List<String> = emptyList(),
    val asn: String = "",
    val isp: String = "",
    val org: String = "",
    val country: String = "",
    val city: String = "",
    val cidr: String = "",
    val rdapOwner: String = "",
    val rdapRegistrar: String = "",
    /** "registration: 1997-09-15, last changed: 2019-09-09": the words are those of RDAP. */
    val rdapDates: String = "",
    val reverseDns: String = "",
    /** The names of the lists of the phone that have it. */
    val blocklistMatches: List<String> = emptyList(),
    /** 0: it was never asked. */
    val fetchedAt: Long = 0,
    val fromCache: Boolean = false,
    /** Why there is nothing. Null: at least somebody answered. */
    val error: String? = null
) {
    /** Without [blocklistMatches], that may be others tomorrow. */
    internal fun toJson(): JSONObject = JSONObject()
        .put("ip", ip).put("domain", domain)
        .apply {
            reputationScore?.let { put("score", it) }
            ipType?.let { put("type", it) }
        }
        .put("vpn", isVpn).put("proxy", isProxy).put("tor", isTor).put("hosting", isHosting)
        .put("blacklisted", isBlacklisted).put("blacklists", JSONArray(blacklistSources))
        .put("asn", asn).put("isp", isp).put("org", org).put("country", country).put("city", city).put("cidr", cidr)
        .put("owner", rdapOwner).put("registrar", rdapRegistrar).put("dates", rdapDates).put("rdns", reverseDns)

    companion object {
        internal fun fromJson(json: JSONObject, fetchedAt: Long): IpIntelReport = IpIntelReport(
            ip = json.getString("ip"),
            domain = json.optString("domain"),
            reputationScore = if (json.has("score")) json.optInt("score") else null,
            ipType = json.optString("type").ifEmpty { null },
            isVpn = json.optBoolean("vpn"),
            isProxy = json.optBoolean("proxy"),
            isTor = json.optBoolean("tor"),
            isHosting = json.optBoolean("hosting"),
            isBlacklisted = json.optBoolean("blacklisted"),
            blacklistSources = json.optJSONArray("blacklists")
                ?.let { array -> (0 until array.length()).map { array.optString(it) } }.orEmpty(),
            asn = json.optString("asn"),
            isp = json.optString("isp"),
            org = json.optString("org"),
            country = json.optString("country"),
            city = json.optString("city"),
            cidr = json.optString("cidr"),
            rdapOwner = json.optString("owner"),
            rdapRegistrar = json.optString("registrar"),
            rdapDates = json.optString("dates"),
            reverseDns = json.optString("rdns"),
            fetchedAt = fetchedAt,
            fromCache = true
        )
    }
}

/**
 * Reads what the services answer. Each one calls the same things in its own way and changes them
 * without telling, so a field is looked for by all the names that it is known to have, at any depth.
 * No Android here.
 */
internal object NetworkIntelParser {
    /** What one service knows. Null flags are the ones that it does not tell. */
    data class Part(
        val reputationScore: Int? = null,
        val ipType: String? = null,
        val isVpn: Boolean? = null,
        val isProxy: Boolean? = null,
        val isTor: Boolean? = null,
        val isHosting: Boolean? = null,
        val isBlacklisted: Boolean? = null,
        val blacklistSources: List<String> = emptyList(),
        val asn: String = "",
        val isp: String = "",
        val org: String = "",
        val country: String = "",
        val city: String = "",
        val cidr: String = "",
        val rdapOwner: String = "",
        val rdapRegistrar: String = "",
        val rdapDates: String = "",
        val reverseDns: String = ""
    ) {
        /** Enough not to ask another service where it is. */
        val hasPlace: Boolean
            get() = country.isNotEmpty() || asn.isNotEmpty()
    }

    // region Any service

    /** The values of an object and of those inside it, the outer ones first, by their name without signs. */
    private class Fields(json: JSONObject) {
        private val all = ArrayList<Pair<String, Any>>()

        init {
            var level = listOf(json)
            repeat(MAX_DEPTH) {
                val next = ArrayList<JSONObject>()
                for (item in level) {
                    for (key in item.keys()) {
                        val value = item.opt(key)
                        if (value == null || value == JSONObject.NULL) continue
                        all += plain(key) to value
                        if (value is JSONObject) next += value
                    }
                }
                level = next
            }
        }

        /** The first [read] that gives something, with the [names] in order. */
        private fun <T : Any> first(names: Array<out String>, read: (Any) -> T?): T? =
            names.firstNotNullOfOrNull { name -> all.firstNotNullOfOrNull { (key, value) -> if (key == name) read(value) else null } }

        fun text(vararg names: String): String = first(names) { textOf(it).ifEmpty { null } }.orEmpty()

        fun flag(vararg names: String): Boolean? {
            val told = names.flatMap { name -> all.mapNotNull { (key, value) -> if (key == name) flagOf(value) else null } }
            return if (told.isEmpty()) null else told.any { it }
        }

        fun percent(vararg names: String): Int? = first(names) { value ->
            val number = (value as? Number)?.toDouble() ?: (value as? String)?.trim()?.toDoubleOrNull()
            number?.takeIf { it in 0.0..100.0 }?.toInt()
        }

        /** "AS15169", also from "AS15169 Google LLC" or the number alone. */
        fun asn(): String = first(ASN) { value ->
            val text = if (value is JSONObject) value.opt("number")?.toString().orEmpty() else textOf(value)
            ASN_NUMBER.find(text)?.let { "AS${it.groupValues[1]}" }
        }.orEmpty()
    }

    private const val MAX_DEPTH = 4
    private val ASN = arrayOf("asn", "asnumber", "autonomoussystemnumber", "as")
    private val ASN_NUMBER = Regex("^(?:AS)?\\s*(\\d{1,10})(?![\\d.])", RegexOption.IGNORE_CASE)

    private fun plain(name: String): String = name.lowercase().filter { it.isLetterOrDigit() }

    private fun textOf(value: Any): String = when (value) {
        is String -> value.trim()
        is Number -> value.toString()
        // A country as {"code": "US", "name": "United States"}, or many names of which one is enough.
        is JSONObject -> value.text("name").ifEmpty { value.text("code") }
        is JSONArray -> (value.opt(0) as? String)?.trim().orEmpty()
        else -> ""
    }

    private fun flagOf(value: Any): Boolean? = when (value) {
        is Boolean -> value
        is Number -> value.toDouble() != 0.0
        is String -> when (value.trim().lowercase()) {
            "true", "yes", "1" -> true
            "false", "no", "0" -> false
            else -> null
        }
        is JSONObject -> listOf("detected", "listed", "value", "result").firstNotNullOfOrNull { value.opt(it) as? Boolean }
        else -> null
    }

    /** Android gives "null" for a null. */
    private fun JSONObject.text(name: String): String = if (isNull(name)) "" else optString(name).trim()

    private fun JSONArray?.objects(): List<JSONObject> =
        if (this == null) emptyList() else (0 until length()).mapNotNull { optJSONObject(it) }

    /**
     * Whether [json] is about [ip]. Some services tell about who asks when they do not understand the
     * question. Null: it does not say about whom it is.
     */
    fun isAbout(json: JSONObject, ip: String): Boolean? {
        val told = Fields(json).text("ip", "ipaddress", "query", "address").ifEmpty { return null }
        val address = IpCountryLookup.parse(told) ?: return null
        return IpCountryLookup.parse(ip)?.contentEquals(address) == true
    }

    /** Where it is, whose it is and what it is for. Serves for all the services, also for the reputation. */
    fun parseIpInfo(json: JSONObject): Part {
        val fields = Fields(json)
        val type = fields.text("iptype", "usagetype", "connectiontype", "type").takeUnless { plain(it) in NOT_TYPES }.orEmpty()
        val isHosting = fields.flag("ishosting", "hosting", "isdatacenter", "datacenter")
        val host = TunPacket.hostName(fields.text("reversedns", "rdns", "ptr", "hostname", "reverse"))
        return Part(
            reputationScore = fields.percent("reputationscore", "reputation", "score", "riskscore", "fraudscore"),
            ipType = type.ifEmpty { null },
            isVpn = fields.flag("isvpn", "vpn"),
            isProxy = fields.flag("isproxy", "proxy"),
            isTor = fields.flag("istor", "tor", "istorexit", "torexit"),
            isHosting = if (plain(type) in HOSTING_TYPES) true else isHosting,
            isBlacklisted = fields.flag("isblacklisted", "blacklisted"),
            asn = fields.asn(),
            isp = fields.text("isp", "asnorganization", "asorganization", "asname", "asnname", "asnorg", "provider"),
            org = fields.text("org", "organization", "organisation", "company", "asnorg"),
            country = fields.text("countryname", "country", "countrycode"),
            city = fields.text("cityname", "city"),
            cidr = fields.text("cidr", "network", "route", "prefix").takeIf { '/' in it }.orEmpty(),
            reverseDns = host.takeIf { IpCountryLookup.parse(it) == null }.orEmpty()
        )
    }

    private val NOT_TYPES = setOf("ipv4", "ipv6", "4", "6")
    private val HOSTING_TYPES = setOf("hosting", "datacenter", "datacentre")

    // endregion

    // region Blacklists

    /** The lists that have it are objects with a name and a flag, names with a flag, or only names. */
    fun parseBlacklist(json: JSONObject): Part {
        val sources = LinkedHashSet<String>()
        var isListed: Boolean? = null
        fun told(value: Boolean) {
            isListed = value || isListed == true
        }
        fun look(item: JSONObject, isOneOfMany: Boolean, depth: Int) {
            val listed = LISTED.firstNotNullOfOrNull { item.opt(it) as? Boolean }
            if (listed != null) {
                told(listed)
                val name = NAMES.firstNotNullOfOrNull { item.text(it).ifEmpty { null } }
                if (listed && isOneOfMany && name != null) sources += name
            }
            if (depth == MAX_DEPTH) return
            for (key in item.keys()) {
                val value = item.opt(key)
                when {
                    // "zen.spamhaus.org": true
                    value is Boolean && '.' in key -> {
                        told(value)
                        if (value) sources += key
                    }
                    value is Number && plain(key) in COUNTS -> told(value.toInt() > 0)
                    value is JSONObject -> {
                        // "zen.spamhaus.org": {"listed": true}
                        if ('.' in key && NAMES.all { value.text(it).isEmpty() }) {
                            if (LISTED.any { value.opt(it) == true }) sources += key
                        }
                        look(value, '.' in key, depth + 1)
                    }
                    value is JSONArray -> for (i in 0 until value.length()) {
                        val one = value.opt(i)
                        if (one is JSONObject) look(one, true, depth + 1)
                        else if (one is String && one.isNotBlank() && plain(key) in LISTS) {
                            told(true)
                            sources += one.trim()
                        }
                    }
                }
            }
        }
        look(json, false, 0)
        return Part(isBlacklisted = isListed, blacklistSources = sources.toList())
    }

    private val LISTED = listOf("listed", "isListed", "is_listed", "blacklisted", "isBlacklisted", "is_blacklisted")
    private val NAMES = listOf("name", "blacklist", "list", "provider", "source", "zone", "dnsbl", "host")
    private val COUNTS = setOf("listedcount", "listedon", "blacklistcount", "listingscount", "totallisted")
    private val LISTS = setOf("listedon", "listedin", "listed", "listings", "blacklistedby", "blacklistedon", "blacklistsources")

    // endregion

    // region RDAP (RFC 9083)

    fun parseRdapIp(json: JSONObject): Part {
        val networks = json.optJSONArray("cidr0_cidrs").objects().mapNotNull {
            val prefix = it.text("v4prefix").ifEmpty { it.text("v6prefix") }
            val length = it.optInt("length", -1)
            if (prefix.isEmpty() || length < 0) null else "$prefix/$length"
        }
        val start = json.text("startAddress")
        val end = json.text("endAddress")
        return Part(
            cidr = networks.joinToString(", ").ifEmpty { if (start.isEmpty() || end.isEmpty()) "" else "$start - $end" },
            rdapOwner = entity(json, "registrant").ifEmpty { entity(json, "administrative") }.ifEmpty { json.text("name") },
            rdapDates = dates(json)
        )
    }

    fun parseRdapDomain(json: JSONObject): Part = Part(rdapRegistrar = entity(json, "registrar"), rdapDates = dates(json))

    /** The name of who has that [role]. */
    private fun entity(json: JSONObject, role: String): String {
        val entity = json.optJSONArray("entities").objects().firstOrNull { item ->
            val roles = item.optJSONArray("roles") ?: return@firstOrNull false
            (0 until roles.length()).any { roles.optString(it) == role }
        } ?: return ""
        // ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Google LLC"], ...]]
        val card = entity.optJSONArray("vcardArray")?.optJSONArray(1) ?: JSONArray()
        val names = (0 until card.length()).mapNotNull { card.optJSONArray(it) }.associate { it.optString(0) to it.opt(3) }
        return listOf("fn", "org").firstNotNullOfOrNull { name -> names[name]?.let { textOf(it) }?.ifEmpty { null } }
            ?: entity.text("handle")
    }

    private fun dates(json: JSONObject): String {
        val events = json.optJSONArray("events").objects().associate { it.text("eventAction") to it.text("eventDate").take(10) }
        return DATES.mapNotNull { action -> events[action]?.ifEmpty { null }?.let { "$action: $it" } }.joinToString(", ")
    }

    private val DATES = listOf("registration", "last changed", "expiration")

    // endregion

    /** The first one that tells something wins, and a flag is on if anybody says so. */
    fun merge(ip: String, domain: String, parts: List<Part>, now: Long): IpIntelReport {
        fun text(value: (Part) -> String) = parts.firstNotNullOfOrNull { value(it).ifEmpty { null } }.orEmpty()
        fun flag(value: (Part) -> Boolean?) = parts.any { value(it) == true }
        val sources = parts.flatMap { it.blacklistSources }.distinct()
        return IpIntelReport(
            ip = ip,
            domain = domain,
            reputationScore = parts.firstNotNullOfOrNull { it.reputationScore },
            ipType = parts.firstNotNullOfOrNull { it.ipType },
            isVpn = flag { it.isVpn },
            isProxy = flag { it.isProxy },
            isTor = flag { it.isTor },
            isHosting = flag { it.isHosting },
            isBlacklisted = sources.isNotEmpty() || flag { it.isBlacklisted },
            blacklistSources = sources,
            asn = text { it.asn },
            isp = text { it.isp },
            org = text { it.org },
            country = text { it.country },
            city = text { it.city },
            cidr = text { it.cidr },
            rdapOwner = text { it.rdapOwner },
            rdapRegistrar = text { it.rdapRegistrar },
            rdapDates = text { it.rdapDates },
            reverseDns = text { it.reverseDns },
            fetchedAt = now
        )
    }

    /** The part of a name that somebody registered: RDAP knows nothing of "www". */
    fun registeredDomain(host: String): String {
        val labels = host.split('.')
        val count = if (labels.size > 2 && labels.last().length == 2 && labels[labels.size - 2] in SECOND_LEVELS) 3 else 2
        return labels.takeLast(count).joinToString(".")
    }

    private val SECOND_LEVELS = setOf("ac", "co", "com", "edu", "gob", "gov", "go", "mil", "ne", "net", "nom", "or", "org")
}
