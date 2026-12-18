package com.securevault.storage;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/**
 * Cabecera física de 28 bytes al principio de cada .sdv:
 *
 * <pre>
 *   0..3    "SDV1"       firma
 *   4       versión     1
 *   5..7    reservado    ceros (alineación)
 *   8..11   chunk       tamaño de bloque en claro (32768)
 *   12..27  fileId      identificador aleatorio del archivo
 * </pre>
 */
public final class FileHeader {

    public static final int LENGTH = 28;
    public static final byte[] MAGIC = { 'S', 'D', 'V', '1' };
    public static final int VERSION = 1;
    public static final int DEFAULT_CHUNK = 32 * 1024;

    private static final int VERSION_OFFSET = 4;
    private static final int CHUNK_OFFSET = 8;
    private static final int ID_OFFSET = 12;

    private final FileId fileId;

    public FileHeader(FileId fileId) {
        if (fileId == null) {
            throw new IllegalArgumentException("fileId obligatorio");
        }
        this.fileId = fileId;
    }

    public FileId fileId() {
        return fileId;
    }

    public byte[] encode() {
        ByteBuffer buffer = ByteBuffer.allocate(LENGTH).order(ByteOrder.BIG_ENDIAN);
        buffer.put(MAGIC);
        buffer.put((byte) VERSION);
        buffer.put(new byte[3]);
        buffer.putInt(DEFAULT_CHUNK);
        buffer.put(fileId.bytes());
        return buffer.array();
    }

    public static FileHeader decode(byte[] raw) throws CorruptFileException {
        if (raw == null || raw.length < LENGTH) {
            throw new CorruptFileException("Cabecera incompleta");
        }
        if (!Arrays.equals(Arrays.copyOfRange(raw, 0, MAGIC.length), MAGIC)) {
            throw new CorruptFileException("Firma SDV desconocida");
        }
        int version = raw[VERSION_OFFSET] & 0xff;
        if (version != VERSION) {
            throw new CorruptFileException("Versión de formato no soportada: " + version);
        }
        int chunk = ByteBuffer.wrap(raw, CHUNK_OFFSET, Integer.BYTES).order(ByteOrder.BIG_ENDIAN).getInt();
        if (chunk != DEFAULT_CHUNK) {
            throw new CorruptFileException("Tamaño de bloque no soportado: " + chunk);
        }
        return new FileHeader(FileId.fromBytes(Arrays.copyOfRange(raw, ID_OFFSET, ID_OFFSET + FileId.LENGTH)));
    }
}
