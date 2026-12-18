package com.securevault.crypto;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;

class KeyDerivationTest {
    private final KeyDerivation.Params fast = new KeyDerivation.Params(1, 8 * 1024, 1);

    @Test
    void sameInputsSameKey() {
        byte[] salt = KeyDerivation.newSalt();
        assertArrayEquals(
                KeyDerivation.deriveKek("clave".toCharArray(), salt, fast),
                KeyDerivation.deriveKek("clave".toCharArray(), salt, fast));
    }

    @Test
    void differentSaltDifferentKey() {
        assertFalse(java.util.Arrays.equals(
                KeyDerivation.deriveKek("clave".toCharArray(), KeyDerivation.newSalt(), fast),
                KeyDerivation.deriveKek("clave".toCharArray(), KeyDerivation.newSalt(), fast)));
    }

    @Test
    void keyIs256Bits() {
        assertEquals(32, KeyDerivation.deriveKek("x".toCharArray(),
                KeyDerivation.newSalt(), fast).length);
    }

    @Test
    void validaLosParametrosDeArgon2() {
        assertThrows(IllegalArgumentException.class, () -> new KeyDerivation.Params(0, 8 * 1024, 1));
        assertThrows(IllegalArgumentException.class, () -> new KeyDerivation.Params(1, 1024, 1));
        assertThrows(IllegalArgumentException.class, () -> new KeyDerivation.Params(1, 8 * 1024, 0));
        assertEquals(3, KeyDerivation.Params.defaults().iterations());
    }

    @Test
    void validaLaSalYLaContrasena() {
        assertThrows(IllegalArgumentException.class,
                () -> KeyDerivation.deriveKek(null, KeyDerivation.newSalt(), fast));
        assertThrows(IllegalArgumentException.class,
                () -> KeyDerivation.deriveKek("x".toCharArray(), new byte[4], fast));
    }
}
