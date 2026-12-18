package com.securevault.crypto;

import java.util.Arrays;

/**
 * Clave maestra de 64 bytes: 32 para el contenido y 32 para el índice.
 * Vive solo en memoria mientras la bóveda está desbloqueada.
 */
public final class MasterKey implements AutoCloseable {

    public static final int LENGTH = 64;

    private final byte[] raw;

    public MasterKey(byte[] raw) {
        if (raw == null || raw.length != LENGTH) {
            throw new IllegalArgumentException("La MasterKey debe tener " + LENGTH + " bytes");
        }
        this.raw = raw;
    }

    public byte[] contentKey() {
        return Arrays.copyOfRange(raw, 0, 32);
    }

    public byte[] indexKey() {
        return Arrays.copyOfRange(raw, 32, 64);
    }

    byte[] raw() {
        return raw;
    }

    /** Destruye la clave en RAM al bloquear la bóveda. */
    @Override
    public void close() {
        Arrays.fill(raw, (byte) 0);
    }
}
