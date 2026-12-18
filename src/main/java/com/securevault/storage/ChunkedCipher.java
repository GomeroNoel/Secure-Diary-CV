package com.securevault.storage;

import com.securevault.crypto.AESGCMCipher;
import com.securevault.crypto.CryptoEngine;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Cifra el contenido por bloques de 32 KiB. El AAD de cada bloque incluye el
 * fileId y el índice del bloque: un atacante no puede mover un bloque de un
 * archivo a otro ni reordenarlos sin que GCM lo detecte.
 */
public final class ChunkedCipher {

    public static final int CHUNK_PLAIN = FileHeader.DEFAULT_CHUNK;
    public static final int CHUNK_OVERHEAD = AESGCMCipher.IV_LEN + AESGCMCipher.TAG_LEN;
    public static final int CHUNK_FULL = CHUNK_PLAIN + CHUNK_OVERHEAD;

    private final CryptoEngine engine;
    private final byte[] contentKey;

    public ChunkedCipher(CryptoEngine engine, byte[] contentKey) {
        if (engine == null) {
            throw new IllegalArgumentException("CryptoEngine obligatorio");
        }
        if (contentKey == null || contentKey.length != 32) {
            throw new IllegalArgumentException("Se requiere una clave de contenido de 256 bits");
        }
        this.engine = engine;
        this.contentKey = contentKey.clone();
    }

    static byte[] aad(FileId fileId, long index) {
        return ByteBuffer.allocate(FileId.LENGTH + Long.BYTES)
                .put(fileId.bytes())
                .putLong(index)
                .array();
    }

    public byte[] encryptChunk(FileId fileId, long index, byte[] plain, int offset, int length)
            throws GeneralSecurityException {
        byte[] slice = new byte[length];
        System.arraycopy(plain, offset, slice, 0, length);
        return engine.encrypt(contentKey, slice, aad(fileId, index));
    }

    public byte[] decryptChunk(FileId fileId, long index, byte[] blob) throws GeneralSecurityException {
        return engine.decrypt(contentKey, blob, aad(fileId, index));
    }

    public static int chunkCount(long plainSize) {
        if (plainSize <= 0) {
            return 0;
        }
        return (int) ((plainSize + CHUNK_PLAIN - 1) / CHUNK_PLAIN);
    }

    /** Tamaño en disco para un contenido en claro de {@code plainSize} bytes. */
    public static long physicalSize(long plainSize) {
        if (plainSize < 0) {
            throw new IllegalArgumentException("El tamaño no puede ser negativo");
        }
        return FileHeader.LENGTH + plainSize + (long) chunkCount(plainSize) * CHUNK_OVERHEAD;
    }

    /**
     * Tamaño en claro a partir del tamaño físico. Un bloque truncado por debajo
     * de su overhead se ignora, porque no es descifrable.
     */
    public static long plainSize(long physicalSize) {
        long body = physicalSize - FileHeader.LENGTH;
        if (body <= 0) {
            return 0;
        }
        long full = body / CHUNK_FULL;
        long rest = body % CHUNK_FULL;
        long plain = full * CHUNK_PLAIN;
        if (rest > CHUNK_OVERHEAD) {
            plain += rest - CHUNK_OVERHEAD;
        }
        return plain;
    }

    public static long chunkOffset(long index) {
        if (index < 0) {
            throw new IllegalArgumentException("El índice de bloque no puede ser negativo");
        }
        return FileHeader.LENGTH + index * CHUNK_FULL;
    }

    /** Borra la copia de la clave que guarda este objeto. */
    public void destroy() {
        Arrays.fill(contentKey, (byte) 0);
    }
}
