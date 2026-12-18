package com.securevault.crypto;

import static org.junit.jupiter.api.Assertions.*;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;

class AESGCMCipherTest {

    private final AESGCMCipher cipher = new AESGCMCipher();
    private final byte[] key = new byte[32];

    AESGCMCipherTest() {
        new SecureRandom().nextBytes(key);
    }

    @Test
    void roundTrip() throws Exception {
        byte[] msg = "querido diario...".getBytes();
        byte[] out = cipher.decrypt(key, cipher.encrypt(key, msg, null), null);
        assertArrayEquals(msg, out);
    }

    @Test
    void ivIsUniquePerEncryption() throws Exception {
        byte[] msg = "igual".getBytes();
        assertFalse(Arrays.equals(cipher.encrypt(key, msg, null),
            cipher.encrypt(key, msg, null)));
    }

    @Test
    void tamperedCiphertextIsRejected() throws Exception {
        byte[] blob = cipher.encrypt(key, "dato".getBytes(), null);
        blob[blob.length - 1] ^= 0x01;
        assertThrows(GeneralSecurityException.class, () -> cipher.decrypt(key, blob, null));
    }

    @Test
    void wrongAadIsRejected() throws Exception {
        byte[] blob = cipher.encrypt(key, "dato".getBytes(), "A".getBytes());
        assertThrows(GeneralSecurityException.class,
            () -> cipher.decrypt(key, blob, "B".getBytes()));
    }

    @Test
    void wrongKeyIsRejected() throws Exception {
        byte[] blob = cipher.encrypt(key, "dato".getBytes(), null);
        assertThrows(GeneralSecurityException.class,
            () -> cipher.decrypt(new byte[32], blob, null));
    }

    @Test
    void knownAnswerNistAes256Gcm() throws Exception {
        // NIST GCM: K = 0^256, IV = 0^96, P vacio, A vacio -> T = 530f...
        byte[] zeroKey = new byte[32];
        byte[] zeroIv = new byte[AESGCMCipher.IV_LEN];
        byte[] out = cipher.encryptWithIv(zeroKey, zeroIv, new byte[0], null);
        assertEquals("530f8afbc74536b9a963b4f1c4cb738b",
            HexFormat.of().formatHex(out));
    }

    @Test
    void emptyPlaintextRoundTrip() throws Exception {
        byte[] blob = cipher.encrypt(key, new byte[0], null);
        assertEquals(AESGCMCipher.IV_LEN + AESGCMCipher.TAG_LEN, blob.length);
        assertArrayEquals(new byte[0], cipher.decrypt(key, blob, null));
    }

    @Test
    void rejectsWrongKeyLength() {
        assertThrows(IllegalArgumentException.class,
            () -> cipher.encrypt(new byte[16], new byte[0], null));
    }

    @Test
    void rejectsTooShortBlob() {
        assertThrows(GeneralSecurityException.class,
            () -> cipher.decrypt(key, new byte[20], null));
    }
}
