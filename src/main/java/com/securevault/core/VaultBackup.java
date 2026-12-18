package com.securevault.core;

import com.securevault.crypto.AESGCMCipher;
import com.securevault.crypto.CryptoEngine;
import com.securevault.crypto.KeyStoreManager;
import com.securevault.crypto.MasterKey;
import com.securevault.storage.VaultFS;
import com.securevault.storage.VaultIndex;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.DigestOutputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Copias cifradas de una bóveda sin exportar texto en claro. */
public final class VaultBackup {
    private static final String MANIFEST = "manifest.sdb";
    private static final byte[] MANIFEST_AAD = "securevault:backup:v1".getBytes(StandardCharsets.UTF_8);
    private static final Set<String> ROOT_ENTRIES = Set.of(Vault.CONFIG_NAME, Vault.DATA_DIR, MANIFEST);
    private static final int DIGEST_BYTES = 32;
    private static final int MANIFEST_BYTES = DIGEST_BYTES + AESGCMCipher.IV_LEN + AESGCMCipher.TAG_LEN;

    private final CryptoEngine engine = new AESGCMCipher();

    public void create(Path source, Path destination, char[] password) throws IOException, GeneralSecurityException {
        Path root = source.toRealPath();
        Path target = newDestination(destination);
        requireSeparate(root, target);
        try (Vault vault = Vault.open(root, engine)) {
            vault.unlock(password);
            try (Staging staging = new Staging(target)) {
                copyFiles(root, staging.path, vault.backupFiles());
                byte[] indexKey = vault.masterKey().indexKey();
                try {
                    List<Path> files = storageFiles(staging.path);
                    Files.write(staging.path.resolve(MANIFEST),
                            engine.encrypt(indexKey, digest(staging.path, files), MANIFEST_AAD));
                } finally {
                    Arrays.fill(indexKey, (byte) 0);
                }
                verify(staging.path, password);
                staging.publish(target);
            }
        }
    }

    public void verify(Path backup, char[] password) throws IOException, GeneralSecurityException {
        Path root = backup.toRealPath();
        requireBackupLayout(root);
        try (MasterKey key = new KeyStoreManager(engine).unlock(root, password)) {
            verify(root, key);
        }
    }

    public void restore(Path backup, Path destination, char[] password) throws IOException, GeneralSecurityException {
        Path root = backup.toRealPath();
        Path target = newDestination(destination);
        requireSeparate(root, target);
        requireBackupLayout(root);
        try (Staging staging = new Staging(target)) {
            copyFiles(root, staging.path, storageFiles(root));
            Files.write(staging.path.resolve(MANIFEST), readManifest(root));
            verify(staging.path, password);
            Files.delete(staging.path.resolve(MANIFEST));
            staging.publish(target);
        }
    }

    private void verify(Path root, MasterKey key) throws IOException, GeneralSecurityException {
        requireBackupLayout(root);
        byte[] indexKey = key.indexKey();
        byte[] contentKey = key.contentKey();
        try {
            byte[] expected;
            try {
                expected = engine.decrypt(indexKey, readManifest(root), MANIFEST_AAD);
            } catch (GeneralSecurityException e) {
                throw new IOException("El manifiesto del respaldo no se pudo autenticar.", e);
            }
            List<Path> files = storageFiles(root);
            if (!MessageDigest.isEqual(expected, digest(root, files))) {
                throw new IOException("Los archivos del respaldo no coinciden con el manifiesto autenticado.");
            }
            try (VaultFS fs = new VaultFS(root.resolve(Vault.DATA_DIR), engine, contentKey, indexKey)) {
                if (!new HashSet<>(files).equals(new HashSet<>(fs.backupFiles()))) {
                    throw new IOException("El contenido del respaldo no coincide con su índice cifrado.");
                }
                fs.verifyContent();
            }
        } finally {
            Arrays.fill(indexKey, (byte) 0);
            Arrays.fill(contentKey, (byte) 0);
        }
    }

    private static byte[] readManifest(Path root) throws IOException {
        try (var manifest = Files.newInputStream(root.resolve(MANIFEST), LinkOption.NOFOLLOW_LINKS)) {
            byte[] blob = manifest.readNBytes(MANIFEST_BYTES + 1);
            if (blob.length != MANIFEST_BYTES) {
                throw new IOException("El manifiesto del respaldo tiene un tamaño inválido.");
            }
            return blob;
        }
    }

    private static void requireBackupLayout(Path root) throws IOException {
        try (var paths = Files.list(root)) {
            Set<String> entries = new HashSet<>();
            paths.forEach(path -> entries.add(path.getFileName().toString()));
            if (!entries.equals(ROOT_ENTRIES)) {
                throw new IOException("El respaldo está incompleto o contiene elementos inesperados: " + root);
            }
        }
        requireRegular(root.resolve(MANIFEST));
        requireRegular(root.resolve(Vault.CONFIG_NAME));
        if (!Files.isDirectory(root.resolve(Vault.DATA_DIR), LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("El respaldo no contiene una carpeta de datos válida.");
        }
    }

    private static List<Path> storageFiles(Path root) throws IOException {
        Path directory = root.resolve(Vault.DATA_DIR);
        try (var paths = Files.list(directory)) {
            List<Path> files = paths.sorted().toList();
            for (Path path : files) {
                String name = path.getFileName().toString();
                if (!name.equals(VaultIndex.FILE_NAME) && !name.matches("[0-9a-f]{32}\\.sdv")) {
                    throw new IOException("Elemento inesperado en el respaldo: " + path);
                }
                requireRegular(path);
            }
            return files;
        }
    }

    private static byte[] digest(Path root, List<Path> files) throws IOException {
        MessageDigest combined = sha256();
        List<Path> all = new ArrayList<>();
        all.add(root.resolve(Vault.CONFIG_NAME));
        all.addAll(files);
        try (var out = new DataOutputStream(new DigestOutputStream(OutputStream.nullOutputStream(), combined))) {
            out.writeInt(all.size());
            for (Path path : all) {
                MessageDigest file = sha256();
                long size;
                try (var input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS);
                        var sink = new DigestOutputStream(OutputStream.nullOutputStream(), file)) {
                    size = input.transferTo(sink);
                }
                out.writeUTF(root.relativize(path).toString().replace('\\', '/'));
                out.writeLong(size);
                out.write(file.digest());
            }
        }
        return combined.digest();
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 no está disponible.", e);
        }
    }

    private static void copyFiles(Path source, Path staging, List<Path> data) throws IOException {
        Path directory = Files.createDirectory(staging.resolve(Vault.DATA_DIR));
        copyRegular(source.resolve(Vault.CONFIG_NAME), staging.resolve(Vault.CONFIG_NAME));
        for (Path file : data) {
            copyRegular(file, directory.resolve(file.getFileName()));
        }
    }

    private static void copyRegular(Path source, Path destination) throws IOException {
        requireRegular(source);
        try (var input = Files.newInputStream(source, LinkOption.NOFOLLOW_LINKS)) {
            Files.copy(input, destination);
        }
    }

    private static void requireRegular(Path file) throws IOException {
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Falta un archivo válido del respaldo: " + file);
        }
    }

    private static Path newDestination(Path path) throws IOException {
        Path absolute = path.toAbsolutePath().normalize();
        if (absolute.getParent() == null) {
            throw new IOException("Selecciona una carpeta de destino nueva.");
        }
        Path target = absolute.getParent().toRealPath().resolve(absolute.getFileName());
        if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
            throw new FileAlreadyExistsException(target.toString());
        }
        return target;
    }

    private static void requireSeparate(Path root, Path target) throws IOException {
        if (target.startsWith(root)) {
            throw new IOException("El destino debe estar fuera de la carpeta de origen.");
        }
    }

    private static final class Staging implements AutoCloseable {
        private final Path path;

        Staging(Path target) throws IOException {
            path = Files.createTempDirectory(target.getParent(), ".secure-diary-incompleto-");
        }

        void publish(Path target) throws IOException {
            Files.move(path, target);
        }

        @Override
        public void close() throws IOException {
            if (Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
                try (var entries = Files.walk(path)) {
                    for (Path entry : entries.sorted(Comparator.reverseOrder()).toList()) {
                        Files.deleteIfExists(entry);
                    }
                }
            }
        }
    }
}
