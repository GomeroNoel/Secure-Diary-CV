package com.securevault.crypto;

public record VaultConfig(
        int version,
        String kdf,
        int iterations,
        int memoryKiB,
        int parallelism,
        byte[] salt,
        byte[] wrappedMasterKey) {

    public KeyDerivation.Params params() {
        return new KeyDerivation.Params(iterations, memoryKiB, parallelism);
    }
}
