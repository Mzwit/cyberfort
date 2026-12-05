package io.cyberfort.core.apk

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Thrown for malformed or hostile input. Malware routinely ships deliberately broken manifests. */
class ApkFormatException(message: String) : Exception(message)

/**
 * Minimal, bounds-checked parser for Android binary XML (compiled AndroidManifest.xml).
 * It never trusts lengths or offsets from the file; every read is checked.
 */
internal object BinaryXml {
    data class Attr(val ns: String?, val name: String, val resId: Int, val stringValue: String?, val type: Int, val data: Int) {
        val asBoolean: Boolean? get() = when {
            type == TYPE_BOOLEAN -> data != 0
            stringValue != null -> stringValue.equals("true", ignoreCase = true)
            else -> null
        }
        val asInt: Int? get() = when (type) {
            TYPE_INT_DEC, TYPE_INT_HEX -> data
            else -> stringValue?.toIntOrNull()
        }
        val asString: String? get() = stringValue ?: when (type) {
            TYPE_INT_DEC -> data.toString()
            TYPE_BOOLEAN -> (data != 0).toString()
            else -> null
        }
    }

    data class Element(val name: String, val depth: Int, val attrs: List<Attr>) {
        /** Attribute lookup by framework resource id first (robust against stripped names), then by name. */
        fun attr(resId: Int, name: String): Attr? =
            attrs.firstOrNull { it.resId == resId } ?: attrs.firstOrNull { it.name == name }
    }

    private const val RES_XML_TYPE = 0x0003
    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_XML_RESOURCE_MAP_TYPE = 0x0180
    private const val RES_XML_START_ELEMENT_TYPE = 0x0102
    private const val RES_XML_END_ELEMENT_TYPE = 0x0103
    const val TYPE_STRING = 0x03
    const val TYPE_INT_DEC = 0x10
    const val TYPE_INT_HEX = 0x11
    const val TYPE_BOOLEAN = 0x12
    private const val MAX_STRINGS = 200_000
    private const val MAX_ELEMENTS = 200_000

    fun parse(bytes: ByteArray): List<Element> {
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        if (bytes.size < 8) throw ApkFormatException("manifest too small")
        if (u16(buf, 0) != RES_XML_TYPE) throw ApkFormatException("not a binary XML document")
        val headerSize = u16(buf, 2)
        val total = minOf(u32(buf, 4), bytes.size.toLong()).toInt()
        var strings: List<String> = emptyList()
        var resIds: IntArray = IntArray(0)
        val out = ArrayList<Element>()
        var depth = 0
        var off = headerSize
        while (off + 8 <= total) {
            val type = u16(buf, off)
            val chunkHeader = u16(buf, off + 2)
            val size = u32(buf, off + 4)
            if (size < 8 || off + size > total || chunkHeader > size) throw ApkFormatException("bad chunk at $off")
            when (type) {
                RES_STRING_POOL_TYPE -> strings = readStringPool(buf, off, size.toInt())
                RES_XML_RESOURCE_MAP_TYPE -> {
                    val n = ((size - chunkHeader) / 4).toInt()
                    resIds = IntArray(n) { buf.getInt(off + chunkHeader + it * 4) }
                }
                RES_XML_START_ELEMENT_TYPE -> {
                    if (out.size >= MAX_ELEMENTS) throw ApkFormatException("too many elements")
                    out += readElement(buf, off, chunkHeader, size.toInt(), strings, resIds, depth)
                    depth++
                }
                RES_XML_END_ELEMENT_TYPE -> depth = maxOf(0, depth - 1)
                else -> Unit // namespaces, CDATA and unknown chunks are skipped
            }
            off += size.toInt()
        }
        if (out.isEmpty()) throw ApkFormatException("manifest contains no elements")
        return out
    }

    private fun readElement(buf: ByteBuffer, off: Int, header: Int, size: Int, strings: List<String>, resIds: IntArray, depth: Int): Element {
        val ext = off + header
        need(ext + 20 <= off + size, "element header")
        val name = str(strings, buf.getInt(ext + 4)) ?: throw ApkFormatException("element without name")
        val attrStart = u16(buf, ext + 8)
        val attrSize = u16(buf, ext + 10)
        val attrCount = u16(buf, ext + 12)
        need(attrSize >= 20, "attribute size")
        val attrs = ArrayList<Attr>(attrCount)
        for (i in 0 until attrCount) {
            val a = ext + attrStart + i * attrSize
            need(a + 20 <= off + size, "attribute bounds")
            val nameIdx = buf.getInt(a + 4)
            val raw = buf.getInt(a + 8)
            val dataType = buf.get(a + 15).toInt() and 0xff
            val data = buf.getInt(a + 16)
            val resId = if (nameIdx in resIds.indices) resIds[nameIdx] else 0
            val value = when {
                dataType == TYPE_STRING -> str(strings, data)
                raw != -1 -> str(strings, raw)
                else -> null
            }
            attrs += Attr(str(strings, buf.getInt(a)), str(strings, nameIdx) ?: "", resId, value, dataType, data)
        }
        return Element(name, depth, attrs)
    }

    private fun readStringPool(buf: ByteBuffer, off: Int, size: Int): List<String> {
        need(size >= 28, "string pool header")
        val count = u32(buf, off + 8)
        val flags = buf.getInt(off + 16)
        val stringsStart = u32(buf, off + 20)
        val header = u16(buf, off + 2)
        if (count > MAX_STRINGS) throw ApkFormatException("string pool too large")
        val utf8 = flags and 0x100 != 0
        val end = off + size
        val result = ArrayList<String>(count.toInt())
        for (i in 0 until count.toInt()) {
            val idxPos = off + header + i * 4
            need(idxPos + 4 <= end, "string index")
            var p = (off + stringsStart + u32(buf, idxPos)).toInt()
            need(p in off until end, "string offset")
            if (utf8) {
                p += if (u8(buf, p) and 0x80 != 0) 2 else 1 // UTF-16 length, unused
                need(p < end, "string length")
                var len = u8(buf, p)
                if (len and 0x80 != 0) { need(p + 1 < end, "string length"); len = ((len and 0x7f) shl 8) or u8(buf, p + 1); p += 2 } else p += 1
                need(p.toLong() + len <= end, "utf8 string bounds")
                val bytes = ByteArray(len) { buf.get(p + it) }
                result += String(bytes, Charsets.UTF_8)
            } else {
                need(p + 2 <= end, "string length")
                var len = u16(buf, p)
                if (len and 0x8000 != 0) { need(p + 4 <= end, "string length"); len = ((len and 0x7fff) shl 16) or u16(buf, p + 2); p += 4 } else p += 2
                need(p.toLong() + len.toLong() * 2 <= end, "utf16 string bounds")
                val chars = CharArray(len) { buf.getChar(p + it * 2) }
                result += String(chars)
            }
        }
        return result
    }

    private fun str(strings: List<String>, idx: Int): String? = if (idx in strings.indices) strings[idx] else null
    private fun need(ok: Boolean, what: String) { if (!ok) throw ApkFormatException("malformed binary XML ($what)") }
    private fun u8(b: ByteBuffer, i: Int) = b.get(i).toInt() and 0xff
    private fun u16(b: ByteBuffer, i: Int): Int { need(i + 2 <= b.limit(), "read"); return b.getShort(i).toInt() and 0xffff }
    private fun u32(b: ByteBuffer, i: Int): Long { need(i + 4 <= b.limit(), "read"); return b.getInt(i).toLong() and 0xffffffffL }
}
