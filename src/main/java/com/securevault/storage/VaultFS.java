package com.securevault.storage;

import com.securevault.crypto.CryptoEngine;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Implementación de {@link VirtualFS}: los nombres que ve el usuario viven en
 * un índice cifrado y el contenido en archivos {@code <fileId>.sdv}.
 *
 * <p>El disco de la bóveda solo contiene:
 * <ul>
 *   <li>{@code d/<32 hex>.sdv}: un archivo por entrada, con nombre aleatorio.</li>
 *   <li>{@code d/.index.sdv}: el índice cifrado.</li>
 * </ul>
 */
public final class VaultFS implements VirtualFS, AutoCloseable {

    public static final String DATA_DIR = "d";

    private final Path dataDir;
    private final Path indexFile;
    private final CryptoEngine engine;
    private final VaultIndex index;
    private final ChunkedCipher cipher;
    private final byte[] indexKey;
    private final ReentrantLock lock = new ReentrantLock();

    /** Inicializa el índice autenticado de un directorio de datos recién creado. */
    public static void initialize(Path dataDir, CryptoEngine engine, byte[] indexKey) throws IOException {
        try (var entries = Files.list(dataDir)) {
            if (entries.findAny().isPresent()) {
                throw new IOException("La carpeta de datos ya contiene archivos: " + dataDir);
            }
        }
        VaultIndex.initialize(dataDir.resolve(VaultIndex.FILE_NAME), engine, indexKey);
    }

    /** Devuelve el índice y los archivos activos de una sesión de respaldo exclusiva. */
    public List<Path> backupFiles() {
        lock.lock();
        try {
            var files = new java.util.ArrayList<Path>();
            files.add(indexFile);
            index.contentIds().stream().map(this::physical).forEach(files::add);
            return List.copyOf(files);
        } finally {
            lock.unlock();
        }
    }

    /** Autentica el contenido referenciado sin exportarlo al disco. */
    public void verifyContent() throws IOException {
        lock.lock();
        try {
            for (FileId id : index.contentIds()) {
                new EncryptedFile(physical(id), id, cipher).verify();
            }
        } finally {
            lock.unlock();
        }
    }

    public VaultFS(Path dataDir, CryptoEngine engine, byte[] contentKey, byte[] indexKey)
            throws IOException {
        if (dataDir == null || engine == null) {
            throw new IllegalArgumentException("dataDir y engine son obligatorios");
        }
        if (contentKey == null || contentKey.length != 32 || indexKey == null || indexKey.length != 32) {
            throw new IllegalArgumentException("Se requieren dos claves de 256 bits");
        }
        this.dataDir = dataDir;
        this.engine = engine;
        if (!Files.isDirectory(dataDir, LinkOption.NOFOLLOW_LINKS)) {
            throw new CorruptFileException("Falta la carpeta de datos " + dataDir + ". Restaura una copia de la bóveda.");
        }
        this.indexFile = dataDir.resolve(VaultIndex.FILE_NAME);
        this.index = VaultIndex.load(indexFile, engine, indexKey);
        this.index.requireContentFiles(dataDir);
        this.cipher = new ChunkedCipher(engine, contentKey);
        this.indexKey = indexKey.clone();
    }

    // ------------------------------------------------------------------ lectura

    @Override
    public List<String> list(String directory) throws VaultFsException {
        String dir = path(directory);
        lock.lock();
        try {
            requireDirectory(dir);
            return index.children(dir);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public FileInfo stat(String path) throws VaultFsException {
        String target = path(path);
        lock.lock();
        try {
            if (VaultPath.isRoot(target)) {
                return new FileInfo(target, true, 0, lastModified(indexFile, System.currentTimeMillis()), 1);
            }
            Entry entry = entry(target);
            if (entry.directory) {
                long inode = java.util.UUID.nameUUIDFromBytes(
                        target.getBytes(java.nio.charset.StandardCharsets.UTF_8)).getLeastSignificantBits();
                return new FileInfo(target, true, 0, index.mtime(target), inode);
            }
            Path physical = physical(entry.id);
            try {
                long size = new EncryptedFile(physical, entry.id, cipher).plainSize();
                long inode = ByteBuffer.wrap(entry.id.bytes()).getLong() & Long.MAX_VALUE;
                return new FileInfo(target, false, size, lastModified(physical, index.mtime(target)),
                        Math.max(inode, 2));
            } catch (CorruptFileException e) {
                throw new VaultFsException(VaultFsException.Errno.EIO, "Archivo dañado: " + target, e);
            } catch (IOException e) {
                throw new VaultFsException(VaultFsException.Errno.EIO,
                        "No se pudo leer " + target, e);
            }
        } finally {
            lock.unlock();
        }
    }

    @Override
    public boolean exists(String path) {
        String target;
        try {
            target = path(path);
        } catch (VaultFsException e) {
            return false;
        }
        lock.lock();
        try {
            return VaultPath.isRoot(target) || index.contains(target);
        } finally {
            lock.unlock();
        }
    }

    // ---------------------------------------------------------------- contenido

    @Override
    public int read(String path, ByteBuffer destination, long position) throws VaultFsException {
        String target = path(path);
        lock.lock();
        try {
            Entry entry = requireFile(target);
            try {
                return new EncryptedFile(physical(entry.id), entry.id, cipher)
                        .read(destination, position);
            } catch (CorruptFileException e) {
                throw new VaultFsException(VaultFsException.Errno.EIO,
                        "Archivo dañado: " + target, e);
            } catch (IOException e) {
                throw new VaultFsException(VaultFsException.Errno.EIO,
                        "No se pudo leer " + target, e);
            }
        } finally {
            lock.unlock();
        }
    }

    @Override
    public int write(String path, ByteBuffer source, long position) throws VaultFsException {
        String target = path(path);
        lock.lock();
        try {
            Entry entry = requireFile(target);
            try {
                return new EncryptedFile(physical(entry.id), entry.id, cipher)
                        .write(source, position);
            } catch (CorruptFileException e) {
                throw new VaultFsException(VaultFsException.Errno.EIO,
                        "Archivo dañado: " + target, e);
            } catch (IOException e) {
                throw new VaultFsException(VaultFsException.Errno.EIO,
                        "No se pudo escribir " + target, e);
            }
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void truncate(String path, long size) throws VaultFsException {
        String target = path(path);
        lock.lock();
        try {
            Entry entry = requireFile(target);
            try {
                new EncryptedFile(physical(entry.id), entry.id, cipher).truncate(size);
            } catch (CorruptFileException e) {
                throw new VaultFsException(VaultFsException.Errno.EIO,
                        "Archivo dañado: " + target, e);
            } catch (IOException e) {
                throw new VaultFsException(VaultFsException.Errno.EIO,
                        "No se pudo truncar " + target, e);
            }
        } finally {
            lock.unlock();
        }
    }

    // --------------------------------------------------------------- estructura

    @Override
    public void create(String path) throws VaultFsException {
        String target = path(path);
        lock.lock();
        try {
            String parent = VaultPath.parent(target);
            if (parent == null) {
                throw new VaultFsException(VaultFsException.Errno.EISDIR, "La raíz ya existe");
            }
            requireDirectory(parent);
            if (index.contains(target)) {
                throw new VaultFsException(VaultFsException.Errno.EEXIST, "Ya existe: " + target);
            }
            FileId id = FileId.random();
            Path physical = physical(id);
            try {
                EncryptedFile.create(physical, id);
            } catch (IOException e) {
                throw new VaultFsException(VaultFsException.Errno.EIO,
                        "No se pudo crear " + target, e);
            }
            index.putFile(target, id);
            try {
                saveIndex();
            } catch (IOException e) {
                deleteQuietly(physical);
                index.removeTree(target);
                throw new VaultFsException(VaultFsException.Errno.EIO,
                        "No se pudo guardar el índice", e);
            }
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void mkdir(String path) throws VaultFsException {
        String target = path(path);
        lock.lock();
        try {
            String parent = VaultPath.parent(target);
            if (parent == null) {
                throw new VaultFsException(VaultFsException.Errno.EEXIST, "La raíz ya existe");
            }
            requireDirectory(parent);
            if (index.contains(target)) {
                throw new VaultFsException(VaultFsException.Errno.EEXIST, "Ya existe: " + target);
            }
            index.putDirectory(target);
            try {
                saveIndex();
            } catch (IOException e) {
                index.removeTree(target);
                throw new VaultFsException(VaultFsException.Errno.EIO,
                        "No se pudo guardar el índice", e);
            }
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void delete(String path) throws VaultFsException {
        String target = path(path);
        lock.lock();
        try {
            if (VaultPath.isRoot(target)) {
                throw new VaultFsException(VaultFsException.Errno.EINVAL,
                        "No se puede borrar la raíz");
            }
            Entry entry = entry(target);
            if (entry.directory && !index.children(target).isEmpty()) {
                throw new VaultFsException(VaultFsException.Errno.ENOTEMPTY,
                        "La carpeta no está vacía: " + target);
            }
            index.removeTree(target);
            try {
                saveIndex();
            } catch (IOException e) {
                throw new VaultFsException(VaultFsException.Errno.EIO,
                        "No se pudo guardar el índice", e);
            }
            if (!entry.directory) {
                deleteQuietly(physical(entry.id));
            }
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void rename(String from, String to) throws VaultFsException {
        rename(from, to, false);
    }

    @Override
    public void renameReplacingFile(String from, String to) throws VaultFsException {
        rename(from, to, true);
    }

    private void rename(String from, String to, boolean replaceFile) throws VaultFsException {
        String source = path(from);
        String target = path(to);
        lock.lock();
        try {
            if (VaultPath.isRoot(source)) {
                throw new VaultFsException(VaultFsException.Errno.EINVAL,
                        "No se puede renombrar la raíz");
            }
            Entry original = entry(source);
            if (source.equals(target)) {
                return;
            }
            Entry destination = index.contains(target) ? entry(target) : null;
            if (destination != null && (!replaceFile || destination.directory || original.directory)) {
                throw new VaultFsException(VaultFsException.Errno.EEXIST, "Ya existe: " + target);
            }
            requireDirectory(VaultPath.parent(target));
            if (VaultPath.isInside(source, target)) {
                throw new VaultFsException(VaultFsException.Errno.EINVAL,
                        "No se puede mover una carpeta dentro de sí misma");
            }
            VaultIndex.Entry replaced = destination == null ? null : index.remove(target);
            index.renameTree(source, target);
            try {
                saveIndex();
            } catch (IOException e) {
                index.renameTree(target, source);
                if (replaced != null) {
                    index.restore(target, replaced);
                }
                throw new VaultFsException(VaultFsException.Errno.EIO,
                        "No se pudo guardar el índice", e);
            }
            if (destination != null) {
                deleteQuietly(physical(destination.id));
            }
        } finally {
            lock.unlock();
        }
    }

    // -------------------------------------------------------------------- apoyo

    private record Entry(FileId id, boolean directory) {
    }

    private Entry entry(String path) throws VaultFsException {
        if (!index.contains(path)) {
            throw new VaultFsException(VaultFsException.Errno.ENOENT, "No existe: " + path);
        }
        return new Entry(index.isDirectory(path) ? null : index.id(path), index.isDirectory(path));
    }

    private Entry requireFile(String path) throws VaultFsException {
        if (VaultPath.isRoot(path)) {
            throw new VaultFsException(VaultFsException.Errno.EISDIR, "Es una carpeta: " + path);
        }
        Entry entry = entry(path);
        if (entry.directory) {
            throw new VaultFsException(VaultFsException.Errno.EISDIR, "Es una carpeta: " + path);
        }
        return entry;
    }

    private void requireDirectory(String path) throws VaultFsException {
        if (VaultPath.isRoot(path)) {
            return;
        }
        Entry entry = entry(path);
        if (!entry.directory) {
            throw new VaultFsException(VaultFsException.Errno.ENOTDIR,
                    "No es una carpeta: " + path);
        }
    }

    private Path physical(FileId id) {
        return dataDir.resolve(id.fileName());
    }

    private void saveIndex() throws IOException {
        index.save(indexFile, engine, indexKey);
    }

    private static String path(String raw) throws VaultFsException {
        try {
            return VaultPath.normalize(raw);
        } catch (IllegalArgumentException e) {
            throw new VaultFsException(VaultFsException.Errno.EINVAL, e.getMessage(), e);
        }
    }

    private static long lastModified(Path file, long fallback) {
        try {
            return Files.exists(file) ? Files.getLastModifiedTime(file).toMillis() : fallback;
        } catch (IOException e) {
            return fallback;
        }
    }

    private static void deleteQuietly(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException ignored) {
            // un .sdv huérfano no rompe la bóveda; se puede limpiar después
        }
    }

    /** Borra las claves y deja de aceptar operaciones (lo llama {@code Vault.lock()}). */
    @Override
    public void close() {
        lock.lock();
        try {
            cipher.destroy();
            Arrays.fill(indexKey, (byte) 0);
        } finally {
            lock.unlock();
        }
    }
}
