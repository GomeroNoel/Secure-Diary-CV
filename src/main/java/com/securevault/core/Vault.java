package com.securevault.core;

import com.securevault.crypto.CryptoEngine;
import com.securevault.crypto.KeyDerivation;
import com.securevault.crypto.KeyStoreManager;
import com.securevault.crypto.MasterKey;
import com.securevault.storage.VaultFS;
import com.securevault.storage.VirtualFS;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Una bóveda: carpeta raíz con {@code vault.json}, la carpeta {@code d/} y el
 * estado en memoria (LOCKED/UNLOCKED). Mientras está bloqueada no existe
 * ninguna clave en RAM; al bloquear se cierra el sistema de archivos y se
 * destruyen la MasterKey y sus copias.
 */
public final class Vault implements AutoCloseable {

    public static final String CONFIG_NAME = KeyStoreManager.CONFIG_NAME;
    public static final String DATA_DIR = VaultFS.DATA_DIR;
    private static final Set<Path> ACTIVE_SESSIONS = ConcurrentHashMap.newKeySet();

    private final Path root;
    private final CryptoEngine engine;
    private final KeyStoreManager keys;

    private volatile VaultState state = VaultState.LOCKED;
    private MasterKey masterKey;
    private VaultFS fs;
    private Session session;

    private Vault(Path root, CryptoEngine engine) {
        this.root = root.toAbsolutePath().normalize();
        this.engine = engine;
        this.keys = new KeyStoreManager(engine);
    }

    /** Crea una bóveda nueva. Queda LOCKED: hay que llamar a {@link #unlock}. */
    public static Vault create(Path root, char[] password, KeyDerivation.Params params,
            CryptoEngine engine) throws IOException, GeneralSecurityException {
        if (engine == null) {
            throw new IllegalArgumentException("CryptoEngine obligatorio");
        }
        Vault vault = new Vault(root, engine);
        Files.createDirectories(vault.root);
        try (Session ignored = vault.acquireSession()) {
            if (Files.exists(vault.configFile())) {
                throw new IOException("Ya existe una bóveda en " + vault.root);
            }
            Files.createDirectories(vault.dataDir());
            try (var data = Files.list(vault.dataDir())) {
                if (data.findAny().isPresent()) {
                    throw new IOException("La carpeta de datos ya contiene archivos: " + vault.dataDir());
                }
            }
            try (MasterKey key = vault.keys.createWithMasterKey(vault.root, password, params)) {
                byte[] indexKey = key.indexKey();
                try {
                    VaultFS.initialize(vault.dataDir(), engine, indexKey);
                } finally {
                    Arrays.fill(indexKey, (byte) 0);
                }
            }
        }
        return vault;
    }

    /** Abre una bóveda existente sin desbloquearla. */
    public static Vault open(Path root, CryptoEngine engine) throws IOException {
        if (engine == null) {
            throw new IllegalArgumentException("CryptoEngine obligatorio");
        }
        Vault vault = new Vault(root, engine);
        if (!Files.isDirectory(vault.root)) {
            throw new NoSuchFileException(vault.root.toString(), null,
                    "La carpeta de la bóveda no existe");
        }
        if (!Files.isRegularFile(vault.configFile(), LinkOption.NOFOLLOW_LINKS)) {
            throw new NoSuchFileException(vault.configFile().toString(), null,
                    "No parece una bóveda Secure Diary: falta " + CONFIG_NAME);
        }
        return vault;
    }

    public synchronized void unlock(char[] password) throws IOException, GeneralSecurityException {
        if (state == VaultState.UNLOCKED) {
            return;
        }
        Session opened = acquireSession();
        try {
            openStorage(password);
            session = opened;
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            try {
                opened.close();
            } catch (IOException closeError) {
                e.addSuppressed(closeError);
            }
            throw e;
        }
    }

    private void openStorage(char[] password) throws IOException, GeneralSecurityException {
        MasterKey key = keys.unlock(root, password);
        byte[] contentKey = key.contentKey();
        byte[] indexKey = key.indexKey();
        VaultFS opened = null;
        try {
            opened = new VaultFS(dataDir(), engine, contentKey, indexKey);
        } catch (IOException | RuntimeException e) {
            key.close();
            throw e;
        } finally {
            Arrays.fill(contentKey, (byte) 0);
            Arrays.fill(indexKey, (byte) 0);
        }
        masterKey = key;
        fs = opened;
        state = VaultState.UNLOCKED;
    }

    /**
     * Cambia la contraseña sin recifrar el contenido: solo se vuelve a envolver
     * la misma MasterKey. Requiere la bóveda desbloqueada.
     */
    public synchronized void changePassword(char[] current, char[] next)
            throws IOException, GeneralSecurityException {
        requireUnlocked();
        keys.changePassword(root, current, next);
    }

    /** Cierra el sistema de archivos y destruye todas las claves en RAM. */
    public synchronized void lock() {
        if (fs != null) {
            fs.close();
            fs = null;
        }
        if (masterKey != null) {
            masterKey.close();
            masterKey = null;
        }
        state = VaultState.LOCKED;
        if (session != null) {
            try {
                session.close();
            } catch (IOException e) {
                throw new java.io.UncheckedIOException("No se pudo cerrar la sesión de la bóveda", e);
            } finally {
                session = null;
            }
        }
    }

    private Session acquireSession() throws IOException {
        // El archivo permanece para que todos los procesos bloqueen el mismo archivo.
        Path marker = root.toRealPath().resolve(".secure-diary.lock");
        if (!ACTIVE_SESSIONS.add(marker)) {
            throw sessionInUse();
        }
        FileChannel channel = null;
        try {
            channel = FileChannel.open(marker, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
            if (channel.tryLock() != null) {
                return new Session(marker, channel);
            }
            throw sessionInUse();
        } catch (OverlappingFileLockException e) {
            var conflict = sessionInUse();
            releaseFailedSession(marker, channel, conflict);
            throw conflict;
        } catch (IOException | RuntimeException e) {
            releaseFailedSession(marker, channel, e);
            throw e;
        }
    }

    private IOException sessionInUse() {
        return new IOException("La bóveda ya está abierta en otra sesión: " + root);
    }

    private static void releaseFailedSession(Path marker, FileChannel channel, Exception error) {
        try {
            if (channel != null) {
                channel.close();
            }
        } catch (IOException closeError) {
            error.addSuppressed(closeError);
        } finally {
            ACTIVE_SESSIONS.remove(marker);
        }
    }

    private record Session(Path marker, FileChannel channel) implements AutoCloseable {
        @Override
        public void close() throws IOException {
            try {
                channel.close();
            } finally {
                ACTIVE_SESSIONS.remove(marker);
            }
        }
    }

    public synchronized VirtualFS fs() {
        requireUnlocked();
        return fs;
    }

    synchronized java.util.List<Path> backupFiles() {
        requireUnlocked();
        return fs.backupFiles();
    }

    public Path root() {
        return root;
    }

    public Path dataDir() {
        return root.resolve(DATA_DIR);
    }

    public Path configFile() {
        return root.resolve(CONFIG_NAME);
    }

    public VaultState state() {
        return state;
    }

    public synchronized MasterKey masterKey() {
        requireUnlocked();
        return masterKey;
    }

    private void requireUnlocked() {
        if (state != VaultState.UNLOCKED || fs == null) {
            throw new IllegalStateException("La bóveda está bloqueada");
        }
    }

    @Override
    public void close() {
        lock();
    }
}
