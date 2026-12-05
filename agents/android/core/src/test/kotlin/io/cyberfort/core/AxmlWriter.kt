package io.cyberfort.core

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Test-only writer for Android binary XML, following the AOSP ResourceTypes.h layout, used to
 * build manifests with exact properties (the committed real-world manifest covers aapt2 output).
 */
class AxmlWriter {
    data class A(val name: String, val resId: Int, val value: Any)
    data class E(val name: String, val attrs: List<A> = emptyList(), val children: List<E> = emptyList())

    private val strings = ArrayList<String>()
    private val resIds = ArrayList<Int>()
    private fun idx(s: String): Int { val i = strings.indexOf(s); if (i >= 0) return i; strings += s; return strings.size - 1 }

    fun write(root: E): ByteArray {
        // Attribute-name strings with resource ids must come first so the resource map lines up.
        fun collect(e: E) { e.attrs.filter { it.resId != 0 }.forEach { if (it.name !in strings) { strings += it.name; resIds += it.resId } }; e.children.forEach(::collect) }
        collect(root)
        val androidNs = idx("http://schemas.android.com/apk/res/android")
        val body = ByteArrayOutputStream()
        fun element(e: E) {
            val attrBytes = ByteBuffer.allocate(20 * e.attrs.size).order(ByteOrder.LITTLE_ENDIAN)
            for (a in e.attrs) {
                attrBytes.putInt(if (a.resId != 0) androidNs else -1)
                attrBytes.putInt(idx(a.name))
                when (val v = a.value) {
                    is String -> { val si = idx(v); attrBytes.putInt(si); attrBytes.putShort(8); attrBytes.put(0); attrBytes.put(0x03); attrBytes.putInt(si) }
                    is Boolean -> { attrBytes.putInt(-1); attrBytes.putShort(8); attrBytes.put(0); attrBytes.put(0x12); attrBytes.putInt(if (v) -1 else 0) }
                    is Int -> { attrBytes.putInt(-1); attrBytes.putShort(8); attrBytes.put(0); attrBytes.put(0x10); attrBytes.putInt(v) }
                    else -> error("unsupported")
                }
            }
            val size = 16 + 20 + attrBytes.capacity()
            val b = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN)
            b.putShort(0x0102); b.putShort(16); b.putInt(size); b.putInt(1); b.putInt(-1)
            b.putInt(-1); b.putInt(idx(e.name)); b.putShort(20); b.putShort(20); b.putShort(e.attrs.size.toShort())
            b.putShort(0); b.putShort(0); b.putShort(0)
            b.put(attrBytes.array())
            body.write(b.array())
            e.children.forEach(::element)
            val end = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
            end.putShort(0x0103); end.putShort(16); end.putInt(24); end.putInt(1); end.putInt(-1); end.putInt(-1); end.putInt(idx(e.name))
            body.write(end.array())
        }
        element(root)
        // String pool (UTF-16)
        val data = ByteArrayOutputStream()
        val offsets = ArrayList<Int>()
        for (s in strings) {
            offsets += data.size()
            val bb = ByteBuffer.allocate(2 + s.length * 2 + 2).order(ByteOrder.LITTLE_ENDIAN)
            bb.putShort(s.length.toShort()); s.forEach { bb.putChar(it) }; bb.putShort(0)
            data.write(bb.array())
        }
        while (data.size() % 4 != 0) data.write(0)
        val poolHeader = 28
        val poolSize = poolHeader + offsets.size * 4 + data.size()
        val pool = ByteBuffer.allocate(poolSize).order(ByteOrder.LITTLE_ENDIAN)
        pool.putShort(0x0001); pool.putShort(poolHeader.toShort()); pool.putInt(poolSize); pool.putInt(strings.size); pool.putInt(0)
        pool.putInt(0); pool.putInt(poolHeader + offsets.size * 4); pool.putInt(0)
        offsets.forEach { pool.putInt(it) }; pool.put(data.toByteArray())
        val map = ByteBuffer.allocate(8 + resIds.size * 4).order(ByteOrder.LITTLE_ENDIAN)
        map.putShort(0x0180); map.putShort(8); map.putInt(map.capacity()); resIds.forEach { map.putInt(it) }
        val total = 8 + pool.capacity() + map.capacity() + body.size()
        val out = ByteBuffer.allocate(total).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(0x0003); out.putShort(8); out.putInt(total)
        out.put(pool.array()); out.put(map.array()); out.put(body.toByteArray())
        return out.array()
    }

    companion object {
        const val NAME = 0x01010003
        const val PERMISSION = 0x01010006
        const val EXPORTED = 0x01010010
        const val DEBUGGABLE = 0x0101000f
        const val TARGET_SDK = 0x01010270
        const val MIN_SDK = 0x0101020c
        const val VERSION_CODE = 0x0101021b
        const val VERSION_NAME = 0x0101021c
        const val CLEARTEXT = 0x010104ec

        fun perm(p: String) = E("uses-permission", listOf(A("name", NAME, p)))
    }
}
