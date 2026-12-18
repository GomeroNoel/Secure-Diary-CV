package com.securevault.storage;

import static org.junit.jupiter.api.Assertions.*;

import com.securevault.crypto.AESGCMCipher;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class ChunkedCipherTest {

    private final ChunkedCipher cipher = new ChunkedCipher(new AESGCMCipher(), randomKey());
    private final FileId id = FileId.random();

    private static byte[] randomKey() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return key;
    }

    @Test
    void tamanoFisicoYEnClaroCuadran() {
        for (long plain : new long[] { 0, 1, 100, 32 * 1024L, 32 * 1024L + 1, 100_000 }) {
            long physical = ChunkedCipher.physicalSize(plain);
            assertEquals(plain, ChunkedCipher.plainSize(physical), "tamaño " + plain);
        }
    }

    @Test
    void unBloqueLlenoAnadeSoloElOverhead() {
        long plain = ChunkedCipher.CHUNK_PLAIN;
        assertEquals(FileHeader.LENGTH + plain + ChunkedCipher.CHUNK_OVERHEAD,
                ChunkedCipher.physicalSize(plain));
        assertEquals(2, ChunkedCipher.chunkCount(plain + 1));
        assertEquals(0, ChunkedCipher.chunkCount(0));
    }

    @Test
    void cifraYDescifraUnBloque() throws Exception {
        byte[] plain = "contenido secreto".getBytes();
        byte[] blob = cipher.encryptChunk(id, 0, plain, 0, plain.length);
        assertArrayEquals(plain, cipher.decryptChunk(id, 0, blob));
        assertFalse(Arrays.equals(plain, blob));
    }

    @Test
    void noSePuedeMoverUnBloqueAOtroArchivo() throws Exception {
        byte[] plain = "dato".getBytes();
        byte[] blob = cipher.encryptChunk(id, 0, plain, 0, plain.length);
        assertThrows(GeneralSecurityException.class,
                () -> cipher.decryptChunk(FileId.random(), 0, blob));
    }

    @Test
    void noSePuedeReordenarBloques() throws Exception {
        byte[] plain = "dato".getBytes();
        byte[] blob = cipher.encryptChunk(id, 0, plain, 0, plain.length);
        assertThrows(GeneralSecurityException.class,
                () -> cipher.decryptChunk(id, 1, blob));
    }

    @Test
    void rechazaClavesDeTamanoIncorrecto() {
        assertThrows(IllegalArgumentException.class,
                () -> new ChunkedCipher(new AESGCMCipher(), new byte[16]));
        assertThrows(IllegalArgumentException.class, () -> ChunkedCipher.physicalSize(-1));
    }
}
