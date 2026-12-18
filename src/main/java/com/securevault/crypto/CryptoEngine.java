package com.securevault.crypto;

import java.security.GeneralSecurityException;

public interface CryptoEngine {

    byte[] encrypt(byte[] key, byte[] plaintext, byte[] aad) throws GeneralSecurityException;

    byte[] decrypt(byte[] key, byte[] blob, byte[] aad) throws GeneralSecurityException;
}
