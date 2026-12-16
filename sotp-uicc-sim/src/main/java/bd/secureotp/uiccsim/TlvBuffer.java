package bd.secureotp.uiccsim;

import uicc.toolkit.ToolkitConstants;
import uicc.toolkit.ToolkitException;
import uicc.toolkit.ViewHandler;

/** A list of simple TLVs with the TS 102 241 ViewHandler / EditHandler semantics (the "current TLV" of findTLV). */
class TlvBuffer implements ViewHandler {
    protected final byte[] data = new byte[1024];
    protected int length;
    private int valueOffset = -1, valueLength;

    void load(byte[] src, int off, int len) {
        System.arraycopy(src, off, data, 0, len);
        length = len;
        valueOffset = -1;
    }

    byte[] bytes() {
        return java.util.Arrays.copyOf(data, length);
    }

    void reset() {
        length = 0;
        valueOffset = -1;
    }

    void append(byte[] b, int off, int len) {
        if (length + len > data.length) ToolkitException.throwIt(ToolkitException.HANDLER_OVERFLOW);
        System.arraycopy(b, off, data, length, len);
        length += len;
    }

    void appendTlv(byte tag, byte[] v, int off, int len) {
        byte[] head = len < 0x80 ? new byte[] {tag, (byte) len}
                : len < 0x100 ? new byte[] {tag, (byte) 0x81, (byte) len}
                : new byte[] {tag, (byte) 0x82, (byte) (len >> 8), (byte) len};
        append(head, 0, head.length);
        append(v, off, len);
    }

    /** Finds a TLV by tag, ignoring the comprehension-required bit, and returns {valueOffset, valueLength, tag} or null. */
    int[] find(byte tag, int occurrence) {
        int p = 0, seen = 0;
        while (p + 1 < length) {
            byte t = data[p];
            int l = data[p + 1] & 0xFF, v = p + 2;
            if (l == 0x81) { l = data[v] & 0xFF; v++; }
            else if (l == 0x82) { l = ((data[v] & 0xFF) << 8) | (data[v + 1] & 0xFF); v += 2; }
            if ((t & 0x7F) == (tag & 0x7F) && ++seen == occurrence) return new int[] {v, l, t};
            p = v + l;
        }
        return null;
    }

    private void requireCurrent() {
        if (valueOffset < 0) ToolkitException.throwIt(ToolkitException.UNAVAILABLE_ELEMENT);
    }

    private void requireInside(int off, int len) {
        if (off < 0 || len < 0 || off + len > valueLength) ToolkitException.throwIt(ToolkitException.OUT_OF_TLV_BOUNDARIES);
    }

    @Override public short getLength() {
        return (short) length;
    }

    @Override public short copy(short srcOffset, byte[] dst, short dstOffset, short dstLength) {
        if (srcOffset < 0 || srcOffset + dstLength > length) ToolkitException.throwIt(ToolkitException.OUT_OF_TLV_BOUNDARIES);
        System.arraycopy(data, srcOffset, dst, dstOffset, dstLength);
        return (short) (dstOffset + dstLength);
    }

    @Override public byte findTLV(byte tag, byte occurrence) {
        if (occurrence < 1) ToolkitException.throwIt(ToolkitException.BAD_INPUT_PARAMETER);
        int[] f = find(tag, occurrence);
        if (f == null) {
            valueOffset = -1;
            return ToolkitConstants.TLV_NOT_FOUND;
        }
        valueOffset = f[0];
        valueLength = f[1];
        return (f[2] & 0x80) != 0 ? ToolkitConstants.TLV_FOUND_CR_SET : ToolkitConstants.TLV_FOUND_CR_NOT_SET;
    }

    @Override public short getValueLength() {
        requireCurrent();
        return (short) valueLength;
    }

    @Override public byte getValueByte(short off) {
        requireCurrent();
        requireInside(off, 1);
        return data[valueOffset + off];
    }

    @Override public short getValueShort(short off) {
        requireCurrent();
        requireInside(off, 2);
        return (short) (((data[valueOffset + off] & 0xFF) << 8) | (data[valueOffset + off + 1] & 0xFF));
    }

    @Override public short copyValue(short off, byte[] dst, short dstOffset, short dstLength) {
        requireCurrent();
        requireInside(off, dstLength);
        System.arraycopy(data, valueOffset + off, dst, dstOffset, dstLength);
        return (short) (dstOffset + dstLength);
    }

    @Override public byte compareValue(short off, byte[] cmp, short cmpOffset, short cmpLength) {
        requireCurrent();
        requireInside(off, cmpLength);
        for (int i = 0; i < cmpLength; i++) {
            int a = data[valueOffset + off + i] & 0xFF, b = cmp[cmpOffset + i] & 0xFF;
            if (a != b) return (byte) (a < b ? -1 : 1);
        }
        return 0;
    }

    @Override public short findAndCopyValue(byte tag, byte[] dst, short dstOffset) {
        if (findTLV(tag, (byte) 1) == ToolkitConstants.TLV_NOT_FOUND) ToolkitException.throwIt(ToolkitException.UNAVAILABLE_ELEMENT);
        return copyValue((short) 0, dst, dstOffset, (short) valueLength);
    }
}
