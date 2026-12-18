package com.securevault.core;

import static org.junit.jupiter.api.Assertions.*;

import com.securevault.crypto.AESGCMCipher;
import com.securevault.crypto.KeyDerivation;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class VaultBackupTest {
    private static final char[] PASSWORD = "contraseña para la prueba".toCharArray();
    private final AESGCMCipher engine = new AESGCMCipher();
    private final VaultBackup backup = new VaultBackup();

    private byte[] createVault(Path source) throws Exception {
        byte[] data = new byte[70_000];
        new Random(42).nextBytes(data);
        try (Vault vault = Vault.create(source, PASSWORD, new KeyDerivation.Params(1, 8192, 1), engine)) {
            vault.unlock(PASSWORD);
            vault.fs().mkdir("/notas");
            vault.fs().create("/notas/diario.txt");
            vault.fs().write("/notas/diario.txt", ByteBuffer.wrap(data), 0);
        }
        return data;
    }

    @Test
    void restauraLosDatosCuandoLaBovedaOriginalYaNoEsta(@TempDir Path root) throws Exception {
        Path source = root.resolve("original");
        byte[] data = createVault(source);
        Path snapshot = root.resolve("copia");
        backup.create(source, snapshot, PASSWORD);
        assertFalse(Files.exists(snapshot.resolve(".secure-diary.lock")));
        Files.move(source, root.resolve("fuera-de-servicio"));
        backup.verify(snapshot, PASSWORD);
        Path restored = root.resolve("restaurada");
        backup.restore(snapshot, restored, PASSWORD);
        assertFalse(Files.exists(restored.resolve("manifest.sdb")));
        try (Vault vault = Vault.open(restored, engine)) {
            vault.unlock(PASSWORD);
            ByteBuffer reader = ByteBuffer.allocate(data.length);
            assertEquals(data.length, vault.fs().read("/notas/diario.txt", reader, 0));
            assertArrayEquals(data, reader.array());
        }
    }

    @Test
    void rechazaCopiasAlteradasYNoPublicaUnDestinoParcial(@TempDir Path root) throws Exception {
        Path source = root.resolve("original");
        createVault(source);
        Path snapshot = root.resolve("copia");
        backup.create(source, snapshot, PASSWORD);
        Path file;
        try (var files = Files.list(snapshot.resolve("d"))) {
            file = files.filter(path -> !path.getFileName().toString().startsWith(".")).findFirst().orElseThrow();
        }
        byte[] ciphertext = Files.readAllBytes(file);
        Files.write(file, java.util.Arrays.copyOf(ciphertext, ciphertext.length - 32_796));
        assertThrows(IOException.class, () -> backup.verify(snapshot, PASSWORD));
        Path restored = root.resolve("restaurada");
        assertThrows(IOException.class, () -> backup.restore(snapshot, restored, PASSWORD));
        assertFalse(Files.exists(restored));
        try (var entries = Files.list(root)) {
            assertFalse(entries.anyMatch(path -> path.getFileName().toString().startsWith(".secure-diary-incompleto-")));
        }
    }

    @Test
    void exigeUnaBovedaCerradaDestinoNuevoYLaContrasenaCorrecta(@TempDir Path root) throws Exception {
        Path source = root.resolve("original");
        createVault(source);
        Path snapshot = root.resolve("copia");
        try (Vault active = Vault.open(source, engine)) {
            active.unlock(PASSWORD);
            assertThrows(IOException.class, () -> backup.create(source, snapshot, PASSWORD));
        }
        assertFalse(Files.exists(snapshot));
        assertThrows(IOException.class, () -> backup.create(source, source.resolve("anidada"), PASSWORD));
        backup.create(source, snapshot, PASSWORD);
        assertThrows(FileAlreadyExistsException.class, () -> backup.restore(snapshot, source, PASSWORD));
        assertThrows(GeneralSecurityException.class, () -> backup.verify(snapshot, "incorrecta".toCharArray()));
        Files.delete(snapshot.resolve("manifest.sdb"));
        assertThrows(IOException.class, () -> backup.verify(snapshot, PASSWORD));
    }
}
