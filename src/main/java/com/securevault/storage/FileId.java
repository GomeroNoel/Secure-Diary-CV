package com.securevault.storage;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * Identificador aleatorio de 16 bytes que da nombre físico a cada archivo.
 * No se deriva de la ruta: renombrar es solo cambiar el índice y nunca deja
 * pistas sobre el nombre original.
 */
public final class FileId {

    public static final int LENGTH = 16;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final byte[] raw;

    private FileId(byte[] raw) {
        this.raw = raw;
    }

    public static FileId random() {
        byte[] bytes = new byte[LENGTH];
        RANDOM.nextBytes(bytes);
        return new FileId(bytes);
    }

    public static FileId fromBytes(byte[] bytes) {
        if (bytes == null || bytes.length != LENGTH) {
            throw new IllegalArgumentException("FileId debe tener " + LENGTH + " bytes");
        }
        return new FileId(bytes.clone());
    }

    public static FileId fromHex(String hex) {
        if (hex == null || hex.length() != LENGTH * 2) {
            throw new IllegalArgumentException("Hex de FileId inválido");
        }
        try {
            return new FileId(HexFormat.of().parseHex(hex));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Hex de FileId inválido: " + hex, e);
        }
    }

    public byte[] bytes() {
        return raw.clone();
    }

    public String hex() {
        return HexFormat.of().formatHex(raw);
    }

    public String fileName() {
        return hex() + ".sdv";
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof FileId id && Arrays.equals(raw, id.raw);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(raw);
    }

    @Override
    public String toString() {
        return hex();
    }
}
