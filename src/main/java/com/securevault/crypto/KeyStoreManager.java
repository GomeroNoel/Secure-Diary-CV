package com.securevault.crypto;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Guarda y recupera la MasterKey envuelta con la clave derivada de la
 * contraseña (KEK). El archivo {@code vault.json} solo contiene parámetros
 * públicos, sal y la clave maestra cifrada.
 */
public final class KeyStoreManager {

    public static final String CONFIG_NAME = "vault.json";

    private static final byte[] AAD = "securevault:masterkey:v1".getBytes(StandardCharsets.UTF_8);
    private static final int CONFIG_VERSION = 1;
    private static final String KDF = "argon2id";
    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private final CryptoEngine engine;

    public KeyStoreManager(CryptoEngine engine) {
        if (engine == null) {
            throw new IllegalArgumentException("CryptoEngine obligatorio");
        }
        this.engine = engine;
    }

    /** Crea {@code vault.json} con una MasterKey nueva. Nunca sobrescribe. */
    public void create(Path vaultDir, char[] password, KeyDerivation.Params params)
            throws IOException, GeneralSecurityException {
        try (MasterKey ignored = createWithMasterKey(vaultDir, password, params)) {
            // El llamador solo necesita la configuración persistida.
        }
    }

    /** Devuelve la clave nueva para inicializar el almacenamiento. El llamador debe cerrarla. */
    public MasterKey createWithMasterKey(Path vaultDir, char[] password, KeyDerivation.Params params)
            throws IOException, GeneralSecurityException {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("La contraseña no puede estar vacía");
        }
        if (params == null) {
            throw new IllegalArgumentException("Los parámetros de Argon2 son obligatorios");
        }
        Files.createDirectories(vaultDir);
        Path config = vaultDir.resolve(CONFIG_NAME);
        if (Files.exists(config)) {
            throw new FileAlreadyExistsException(config.toString(), null,
                    "Ya existe una bóveda en " + vaultDir);
        }

        byte[] master = new byte[MasterKey.LENGTH];
        byte[] salt = KeyDerivation.newSalt();
        byte[] kek = null;
        try {
            new SecureRandom().nextBytes(master);
            kek = KeyDerivation.deriveKek(password, salt, params);
            byte[] wrapped = engine.encrypt(kek, master, AAD);
            VaultConfig cfg = new VaultConfig(CONFIG_VERSION, KDF, params.iterations(),
                    params.memoryKiB(), params.parallelism(), salt, wrapped);
            writeAtomically(vaultDir, cfg);
            return new MasterKey(master.clone());
        } finally {
            wipe(kek);
            Arrays.fill(master, (byte) 0);
        }
    }

    public MasterKey unlock(Path vaultDir, char[] password)
            throws IOException, GeneralSecurityException {
        VaultConfig cfg = readConfig(vaultDir);
        byte[] kek = KeyDerivation.deriveKek(password, cfg.salt(), cfg.params());
        try {
            return new MasterKey(engine.decrypt(kek, cfg.wrappedMasterKey(), AAD));
        } finally {
            Arrays.fill(kek, (byte) 0);
        }
    }

    /**
     * Verifica la contraseña actual y vuelve a envolver la misma MasterKey con
     * una KEK nueva. Los datos no se tocan: cambiar la contraseña no recifra
     * el contenido.
     */
    public void changePassword(Path vaultDir, char[] current, char[] next)
            throws IOException, GeneralSecurityException {
        if (next == null || next.length == 0) {
            throw new IllegalArgumentException("La contraseña nueva no puede estar vacía");
        }
        VaultConfig old = readConfig(vaultDir);
        byte[] oldKek = KeyDerivation.deriveKek(current, old.salt(), old.params());
        byte[] master = null;
        byte[] newKek = null;
        try {
            try {
                master = engine.decrypt(oldKek, old.wrappedMasterKey(), AAD);
            } catch (GeneralSecurityException e) {
                throw new GeneralSecurityException("La contraseña actual es incorrecta", e);
            }
            byte[] salt = KeyDerivation.newSalt();
            newKek = KeyDerivation.deriveKek(next, salt, old.params());
            byte[] wrapped = engine.encrypt(newKek, master, AAD);
            VaultConfig cfg = new VaultConfig(CONFIG_VERSION, KDF, old.iterations(),
                    old.memoryKiB(), old.parallelism(), salt, wrapped);
            writeAtomically(vaultDir, cfg);
        } finally {
            Arrays.fill(oldKek, (byte) 0);
            wipe(newKek);
            if (master != null) {
                Arrays.fill(master, (byte) 0);
            }
        }
    }

    public VaultConfig readConfig(Path vaultDir) throws IOException {
        Path config = vaultDir.resolve(CONFIG_NAME);
        if (!Files.exists(config)) {
            throw new java.nio.file.NoSuchFileException(config.toString(), null,
                    "No parece una bóveda Secure Diary: falta " + CONFIG_NAME);
        }
        VaultConfig cfg;
        try {
            cfg = JSON.readValue(config.toFile(), VaultConfig.class);
        } catch (JsonProcessingException e) {
            throw new IOException(CONFIG_NAME + " está dañado. Restaura el archivo de una copia de esta bóveda.", e);
        }
        if (cfg == null) {
            throw new IOException(CONFIG_NAME + " está vacío o contiene una configuración inválida.");
        }
        if (cfg.version() != CONFIG_VERSION) {
            throw new IOException("Versión de bóveda no soportada: " + cfg.version());
        }
        if (!KDF.equals(cfg.kdf())) {
            throw new IOException("KDF no soportado: " + cfg.kdf());
        }
        if (cfg.salt() == null || cfg.salt().length != KeyDerivation.SALT_LEN) {
            throw new IOException("Sal inválida en " + CONFIG_NAME);
        }
        if (cfg.wrappedMasterKey() == null
                || cfg.wrappedMasterKey().length != MasterKey.LENGTH + AESGCMCipher.IV_LEN + AESGCMCipher.TAG_LEN) {
            throw new IOException("Clave maestra envuelta inválida en " + CONFIG_NAME);
        }
        // Valida los parámetros (lanza IllegalArgumentException si son absurdos).
        try {
            cfg.params();
        } catch (IllegalArgumentException e) {
            throw new IOException("Parámetros de Argon2 inválidos en " + CONFIG_NAME, e);
        }
        return cfg;
    }

    private static void writeAtomically(Path vaultDir, VaultConfig cfg) throws IOException {
        Path target = vaultDir.resolve(CONFIG_NAME);
        Path tmp = vaultDir.resolve(CONFIG_NAME + ".tmp");
        try {
            JSON.writerWithDefaultPrettyPrinter().writeValue(tmp.toFile(), cfg);
            try {
                Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private static void wipe(byte[] data) {
        if (data != null) {
            Arrays.fill(data, (byte) 0);
        }
    }
}
