package com.securevault.crypto;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class KeyStoreManagerTest {

    private final KeyStoreManager ksm = new KeyStoreManager(new AESGCMCipher());
    private final KeyDerivation.Params fast = new KeyDerivation.Params(1, 8 * 1024, 1);

    @Test
    void unlockWithCorrectPassword(@TempDir Path dir) throws Exception {
        ksm.create(dir, "secreta".toCharArray(), fast);
        try (MasterKey mk = ksm.unlock(dir, "secreta".toCharArray())) {
            assertEquals(32, mk.contentKey().length);
            assertEquals(32, mk.indexKey().length);
        }
    }

    @Test
    void wrongPasswordFails(@TempDir Path dir) throws Exception {
        ksm.create(dir, "secreta".toCharArray(), fast);
        assertThrows(GeneralSecurityException.class,
                () -> ksm.unlock(dir, "otra".toCharArray()));
    }

    @Test
    void noSobrescribeUnaBovedaExistente(@TempDir Path dir) throws Exception {
        ksm.create(dir, "secreta".toCharArray(), fast);
        assertThrows(FileAlreadyExistsException.class,
                () -> ksm.create(dir, "secreta".toCharArray(), fast));
    }

    @Test
    void changePasswordReenvuelveLaMismaClave(@TempDir Path dir) throws Exception {
        ksm.create(dir, "secreta".toCharArray(), fast);
        byte[] antes = ksm.unlock(dir, "secreta".toCharArray()).raw().clone();

        ksm.changePassword(dir, "secreta".toCharArray(), "nueva-clave".toCharArray());

        assertThrows(GeneralSecurityException.class,
                () -> ksm.unlock(dir, "secreta".toCharArray()));
        try (MasterKey despues = ksm.unlock(dir, "nueva-clave".toCharArray())) {
            assertArrayEquals(antes, despues.raw());
        }
    }

    @Test
    void changePasswordConActualIncorrectaFalla(@TempDir Path dir) throws Exception {
        ksm.create(dir, "secreta".toCharArray(), fast);
        assertThrows(GeneralSecurityException.class,
                () -> ksm.changePassword(dir, "incorrecta".toCharArray(), "nueva".toCharArray()));
        ksm.unlock(dir, "secreta".toCharArray()).close();
    }
}
