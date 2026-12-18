package com.securevault.crypto;

import de.mkammerer.argon2.Argon2Advanced;
import de.mkammerer.argon2.Argon2Factory;
import de.mkammerer.argon2.Argon2Factory.Argon2Types;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

/** Derivación de la clave que envuelve la MasterKey (Argon2id). */
public final class KeyDerivation {

    /**
     * Parámetros de Argon2id. Se validan en el constructor porque acaban en
     * {@code vault.json}: unos valores absurdos hacen la bóveda inabrible para
     * siempre o la dejan sin protección.
     */
    public record Params(int iterations, int memoryKiB, int parallelism) {

        public Params {
            if (iterations < 1 || iterations > 100) {
                throw new IllegalArgumentException(
                        "Las iteraciones de Argon2 deben estar entre 1 y 100");
            }
            if (memoryKiB < 8 * 1024) {
                throw new IllegalArgumentException(
                        "Argon2 necesita al menos 8 MiB de memoria");
            }
            if (parallelism < 1 || parallelism > 64) {
                throw new IllegalArgumentException(
                        "El paralelismo de Argon2 debe estar entre 1 y 64");
            }
        }

        public static Params defaults() {
            return new Params(3, 64 * 1024, 2);
        }
    }

    public static final int KEY_LEN = 32;
    public static final int SALT_LEN = 16;

    private KeyDerivation() {
    }

    public static byte[] newSalt() {
        byte[] salt = new byte[SALT_LEN];
        new SecureRandom().nextBytes(salt);
        return salt;
    }

    public static byte[] deriveKek(char[] password, byte[] salt, Params params) {
        if (password == null) {
            throw new IllegalArgumentException("La contraseña no puede ser nula");
        }
        if (salt == null || salt.length != SALT_LEN) {
            throw new IllegalArgumentException("La sal debe tener " + SALT_LEN + " bytes");
        }
        if (params == null) {
            throw new IllegalArgumentException("Los parámetros de Argon2 son obligatorios");
        }
        Argon2Advanced argon2 = Argon2Factory.createAdvanced(Argon2Types.ARGON2id, SALT_LEN, KEY_LEN);
        ByteBuffer encoded = StandardCharsets.UTF_8.encode(CharBuffer.wrap(password));
        byte[] raw = new byte[encoded.remaining()];
        encoded.get(raw);
        try {
            return argon2.rawHash(params.iterations(), params.memoryKiB(), params.parallelism(),
                    raw, salt);
        } finally {
            Arrays.fill(raw, (byte) 0);
            if (encoded.hasArray()) {
                Arrays.fill(encoded.array(), (byte) 0);
            }
        }
    }
}
