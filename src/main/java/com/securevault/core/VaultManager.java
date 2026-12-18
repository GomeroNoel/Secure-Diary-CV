package com.securevault.core;

import com.securevault.crypto.AESGCMCipher;
import com.securevault.crypto.CryptoEngine;
import com.securevault.crypto.KeyDerivation;
import com.securevault.mount.FuseFSBridge;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Una sola bóveda activa por proceso, con montaje opcional como unidad.
 * La interfaz y la CLI pasan siempre por aquí para no duplicar el ciclo de
 * vida (desbloquear, montar, bloquear, shutdown).
 */
public final class VaultManager implements AutoCloseable {

    private final CryptoEngine engine;
    private Vault current;
    private FuseFSBridge mountBridge;
    private Path mountPoint;

    public VaultManager() {
        this(new AESGCMCipher());
    }

    public VaultManager(CryptoEngine engine) {
        if (engine == null) {
            throw new IllegalArgumentException("CryptoEngine obligatorio");
        }
        this.engine = engine;
    }

    public synchronized Vault create(Path root, char[] password, KeyDerivation.Params params)
            throws IOException, GeneralSecurityException {
        lock();
        current = Vault.create(root, password, params, engine);
        return current;
    }

    public synchronized Vault unlock(Path root, char[] password)
            throws IOException, GeneralSecurityException {
        lock();
        Vault vault = Vault.open(root, engine);
        try {
            vault.unlock(password);
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            vault.close();
            throw e;
        }
        current = vault;
        return vault;
    }

    /**
     * Monta la bóveda desbloqueada en una unidad (por defecto, la primera libre
     * entre D: y Z:). Debe llamarse desde un hilo que pueda esperar unos
     * segundos mientras Windows registra el volumen.
     */
    public synchronized Path mount(Path requested) throws IOException {
        if (!isUnlocked()) {
            throw new IllegalStateException("Desbloquea la bóveda antes de montar");
        }
        if (mountBridge != null) {
            throw new IllegalStateException("Ya hay una unidad montada en " + mountPoint);
        }
        if (!isWindows()) {
            throw new IOException("El montaje solo está soportado en Windows en esta versión");
        }
        Path point = requested != null ? toDriveRoot(requested) : availableDrives().stream()
                .findFirst().orElse(null);
        if (point == null) {
            throw new IOException("No hay ninguna letra de unidad libre entre D: y Z:");
        }
        if (isDriveVisible(point)) {
            throw new IOException("El punto de montaje ya existe: " + point);
        }

        try {
            FuseFSBridge bridge = new FuseFSBridge(current.fs(), current.dataDir());
            // WinFsp traduce los modos POSIX a permisos de Windows con este propietario.
            bridge.mount(point, false, false, new String[]{"-ouid=-1,gid=11,volname=SecureDiary"});
            mountBridge = bridge;
            mountPoint = point;
        } catch (LinkageError e) {
            throw new IOException("WinFsp no está disponible. Comprueba que esté instalado.", e);
        } catch (RuntimeException e) {
            throw new IOException("No se pudo montar en " + point + ": " + e.getMessage(), e);
        }
        awaitDrive(true);
        return point;
    }

    public synchronized void unmount() throws IOException {
        if (mountBridge == null) {
            return;
        }
        try {
            mountBridge.umount();
        } catch (RuntimeException | LinkageError e) {
            throw new IOException("No se pudo desmontar " + mountPoint, e);
        }
        awaitDrive(false);
        mountBridge = null;
        mountPoint = null;
    }

    private void awaitDrive(boolean visible) throws IOException {
        long deadline = System.nanoTime() + 3_000_000_000L;
        while (isDriveVisible(mountPoint) != visible) {
            if (System.nanoTime() >= deadline) {
                throw new IOException(visible ? "La unidad no apareció: " + mountPoint
                        : "La unidad sigue disponible. Cierra los archivos abiertos y reintenta: " + mountPoint);
            }
            try {
                Thread.sleep(50);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("Se interrumpió la comprobación de " + mountPoint, e);
            }
        }
    }

    public synchronized Path mountPoint() {
        return mountPoint;
    }

    public synchronized boolean isMounted() {
        return mountBridge != null;
    }

    public synchronized long mountActivityNanos() {
        return mountBridge == null ? 0L : mountBridge.lastActivityNanos();
    }

    public static void checkMountSupport() throws IOException {
        if (!isWindows()) {
            throw new IOException("El montaje como unidad está disponible en Windows.");
        }
        try {
            FuseFSBridge.checkNativeLibrary();
        } catch (RuntimeException | LinkageError e) {
            throw new IOException("WinFsp no está disponible. Instálalo o verifica su instalación.", e);
        }
    }

    /** Desmonta, cierra el VaultFS y destruye las claves en RAM. */
    public synchronized void lock() throws IOException {
        unmount();
        if (current != null) {
            current.lock();
            current = null;
        }
    }

    public synchronized Vault current() {
        return current;
    }

    public synchronized boolean isUnlocked() {
        return current != null && current.state() == VaultState.UNLOCKED;
    }

    public void installShutdownHook() {
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                lock();
            } catch (IOException e) {
                System.err.println(e.getMessage());
            }
        }, "vault-shutdown"));
    }

    @Override
    public void close() throws IOException {
        lock();
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");
    }

    /** Acepta "Z:", "Z:\" o "Z:\sub" y devuelve "Z:\". */
    private static Path toDriveRoot(Path requested) throws IOException {
        String raw = requested.toString().replace('/', '\\');
        if (raw.length() < 2 || raw.charAt(1) != ':') {
            throw new IOException("El punto de montaje debe ser una letra de unidad: " + requested);
        }
        char letter = Character.toUpperCase(raw.charAt(0));
        if (letter < 'D' || letter > 'Z') {
            throw new IOException("Elige una letra libre entre D: y Z:");
        }
        return Path.of(letter + ":\\");
    }

    public static List<Path> availableDrives() {
        if (!isWindows()) {
            return List.of();
        }
        List<Path> available = new ArrayList<>();
        for (char letter = 'Z'; letter >= 'D'; letter--) {
            Path candidate = Path.of(letter + ":\\");
            if (!isDriveVisible(candidate)) {
                available.add(candidate);
            }
        }
        return List.copyOf(available);
    }

    private static boolean isDriveVisible(Path drive) {
        for (Path root : drive.getFileSystem().getRootDirectories()) {
            if (root.equals(drive)) {
                return true;
            }
        }
        return Files.exists(drive);
    }
}
