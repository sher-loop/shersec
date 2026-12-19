package com.infrascan.vuln

/**
 * Compares software versions as they appear in banners: 2.4.49, 8.9p1, 1.0.2k, 2019.78, 4.0.0-rc1.
 * Numbers compare numerically, letters alphabetically. A trailing letter or patch (1.0.2k, 8.9p1)
 * sorts after the plain release; pre-release tags (alpha, beta, rc, pre, dev) sort before it.
 */
object Version {
    private val PRE = setOf("alpha", "beta", "rc", "pre", "dev", "snapshot", "milestone")
    private val TOKEN = Regex("[0-9]+|[a-zA-Z]+")

    private fun tokens(v: String): List<Any> = TOKEN.findAll(v.trim()).map { m ->
        m.value.toLongOrNull() ?: m.value.lowercase()
    }.toList()

    fun compare(a: String, b: String): Int {
        val x = tokens(a)
        val y = tokens(b)
        for (i in 0 until maxOf(x.size, y.size)) {
            val p = x.getOrNull(i)
            val q = y.getOrNull(i)
            if (p == null) return if (q is String && q in PRE) 1 else -1
            if (q == null) return if (p is String && p in PRE) -1 else 1
            val c = when {
                p is Long && q is Long -> p.compareTo(q)
                p is String && q is String -> when {
                    p in PRE && q !in PRE -> -1
                    q in PRE && p !in PRE -> 1
                    else -> p.compareTo(q)
                }
                p is Long -> 1 // 1.0.10 > 1.0.rc
                else -> -1
            }
            if (c != 0) return c
        }
        return 0
    }

    /** Range test; null bounds are open. */
    fun inRange(
        v: String,
        geq: String? = null,
        gt: String? = null,
        leq: String? = null,
        lt: String? = null,
        eq: String? = null,
    ): Boolean {
        if (eq != null && compare(v, eq) != 0) return false
        if (geq != null && compare(v, geq) < 0) return false
        if (gt != null && compare(v, gt) <= 0) return false
        if (leq != null && compare(v, leq) > 0) return false
        if (lt != null && compare(v, lt) >= 0) return false
        return true
    }

    fun max(versions: Collection<String>): String? = versions.maxWithOrNull { a, b -> compare(a, b) }
}
