package com.securevault.crypto;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class AESGCMCipher implements CryptoEngine {

    public static final int IV_LEN = 12;
    public static final int TAG_LEN = 16;
    private static final int TAG_BITS = TAG_LEN * 8;
    private static final String ALGO = "AES/GCM/NoPadding";

    private final SecureRandom random = new SecureRandom();

    @Override
    public byte[] encrypt(byte[] key, byte[] plaintext, byte[] aad) throws GeneralSecurityException {
        byte[] iv = new byte[IV_LEN];
        random.nextBytes(iv);
        byte[] body = encryptWithIv(key, iv, plaintext, aad);
        return ByteBuffer.allocate(IV_LEN + body.length).put(iv).put(body).array();
    }

    @Override
    public byte[] decrypt(byte[] key, byte[] blob, byte[] aad) throws GeneralSecurityException {
        if (blob == null || blob.length < IV_LEN + TAG_LEN) {
            throw new GeneralSecurityException("Bloque demasiado corto");
        }
        byte[] iv = Arrays.copyOfRange(blob, 0, IV_LEN);
        return decryptWithIv(key, iv, blob, IV_LEN, blob.length - IV_LEN, aad);
    }

    /** Igual que encrypt() pero con IV fijo. Solo para tests con vectores conocidos. */
    byte[] encryptWithIv(byte[] key, byte[] iv, byte[] plaintext, byte[] aad)
        throws GeneralSecurityException {
        requireKey(key);
        requireIv(iv);
        Cipher c = Cipher.getInstance(ALGO);
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
            new GCMParameterSpec(TAG_BITS, iv));
        if (aad != null) {
            c.updateAAD(aad);
        }
        return c.doFinal(plaintext == null ? new byte[0] : plaintext);
    }

    byte[] decryptWithIv(byte[] key, byte[] iv, byte[] src, int offset, int length, byte[] aad)
        throws GeneralSecurityException {
        requireKey(key);
        requireIv(iv);
        Cipher c = Cipher.getInstance(ALGO);
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
            new GCMParameterSpec(TAG_BITS, iv));
        if (aad != null) {
            c.updateAAD(aad);
        }
        return c.doFinal(src, offset, length);
    }

    private static void requireKey(byte[] key) {
        if (key == null || key.length != 32) {
            throw new IllegalArgumentException("Se requiere clave AES de 256 bits");
        }
    }

    private static void requireIv(byte[] iv) {
        if (iv == null || iv.length != IV_LEN) {
            throw new IllegalArgumentException("El IV debe tener 96 bits");
        }
    }
}
