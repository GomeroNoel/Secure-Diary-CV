package com.securevault.storage;

import static org.junit.jupiter.api.Assertions.*;

import com.securevault.crypto.AESGCMCipher;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class VaultFSTest {

    private static byte[] key() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return key;
    }

    private static VaultFS abrir(Path root, byte[] contentKey, byte[] indexKey) throws Exception {
        Path data = root.resolve("d");
        AESGCMCipher cipher = new AESGCMCipher();
        if (Files.notExists(data)) {
            Files.createDirectory(data);
            VaultFS.initialize(data, cipher, indexKey);
        }
        return new VaultFS(data, cipher, contentKey, indexKey);
    }

    private static byte[] leer(VirtualFS fs, String path, int size) throws Exception {
        ByteBuffer buffer = ByteBuffer.allocate(size);
        int count = fs.read(path, buffer, 0);
        return java.util.Arrays.copyOf(buffer.array(), Math.max(count, 0));
    }

    @Test
    void crearEscribirYLeer(@TempDir Path root) throws Exception {
        byte[] ck = key();
        byte[] ik = key();
        try (VaultFS fs = abrir(root, ck, ik)) {
            fs.create("/nota.txt");
            String texto = "Querido diario: hoy cifré todo.";
            byte[] bytes = texto.getBytes(StandardCharsets.UTF_8);
            assertEquals(bytes.length,
                    fs.write("/nota.txt", ByteBuffer.wrap(bytes), 0));
            assertEquals(bytes.length, fs.stat("/nota.txt").size());
            assertArrayEquals(bytes, leer(fs, "/nota.txt", 200));
            assertEquals(List.of("nota.txt"), fs.list("/"));
        }
    }

    @Test
    void persisteTrasReabrir(@TempDir Path root) throws Exception {
        byte[] ck = key();
        byte[] ik = key();
        byte[] secret = "contenido persistente".getBytes(StandardCharsets.UTF_8);
        try (VaultFS fs = abrir(root, ck, ik)) {
            fs.mkdir("/diario");
            fs.create("/diario/uno.txt");
            fs.write("/diario/uno.txt", ByteBuffer.wrap(secret), 0);
        }
        try (VaultFS fs = abrir(root, ck, ik)) {
            assertEquals(List.of("diario"), fs.list("/"));
            assertEquals(List.of("uno.txt"), fs.list("/diario"));
            assertArrayEquals(secret, leer(fs, "/diario/uno.txt", secret.length));
        }
    }

    @Test
    void informaErrorDeLecturaCuandoElArchivoSeCorrompe(@TempDir Path root) throws Exception {
        try (VaultFS fs = abrir(root, key(), key())) {
            fs.create("/nota.txt");
            fs.write("/nota.txt", ByteBuffer.wrap(new byte[]{1, 2, 3}), 0);
            try (Stream<Path> archivos = Files.list(root.resolve(VaultFS.DATA_DIR))) {
                Path archivo = archivos.filter(path -> !path.getFileName().toString().startsWith("."))
                        .findFirst().orElseThrow();
                byte[] cifrado = Files.readAllBytes(archivo);
                cifrado[cifrado.length - 1] ^= 1;
                Files.write(archivo, cifrado);
            }
            var error = assertThrows(VaultFsException.class,
                    () -> fs.read("/nota.txt", ByteBuffer.allocate(3), 0));
            assertEquals(VaultFsException.Errno.EIO, error.errno());
        }
    }

    @Test
    void renombrarCarpetaMueveElSubarbol(@TempDir Path root) throws Exception {
        byte[] ck = key();
        byte[] ik = key();
        try (VaultFS fs = abrir(root, ck, ik)) {
            fs.mkdir("/a");
            fs.mkdir("/a/b");
            fs.create("/a/b/nota.txt");
            fs.write("/a/b/nota.txt", ByteBuffer.wrap("hola".getBytes()), 0);

            fs.rename("/a", "/z");
            assertFalse(fs.exists("/a"));
            assertTrue(fs.exists("/z/b/nota.txt"));
            assertArrayEquals("hola".getBytes(), leer(fs, "/z/b/nota.txt", 4));
            assertEquals(List.of("z"), fs.list("/"));
        }
    }

    @Test
    void borrarCarpetaNoVaciaFalla(@TempDir Path root) throws Exception {
        try (VaultFS fs = abrir(root, key(), key())) {
            fs.mkdir("/a");
            fs.create("/a/nota.txt");
            VaultFsException error = assertThrows(VaultFsException.class, () -> fs.delete("/a"));
            assertEquals(VaultFsException.Errno.ENOTEMPTY, error.errno());

            fs.delete("/a/nota.txt");
            fs.delete("/a");
            assertFalse(fs.exists("/a"));
            assertEquals(List.of(), fs.list("/"));
        }
    }

    @Test
    void erroresTipados(@TempDir Path root) throws Exception {
        try (VaultFS fs = abrir(root, key(), key())) {
            assertEquals(VaultFsException.Errno.ENOENT,
                    assertThrows(VaultFsException.class, () -> fs.stat("/no-existe")).errno());
            assertEquals(VaultFsException.Errno.EINVAL,
                    assertThrows(VaultFsException.class, () -> fs.delete("/")).errno());

            fs.create("/nota.txt");
            assertEquals(VaultFsException.Errno.EEXIST,
                    assertThrows(VaultFsException.class, () -> fs.create("/nota.txt")).errno());
            assertEquals(VaultFsException.Errno.EISDIR,
                    assertThrows(VaultFsException.class, () -> fs.read("/", ByteBuffer.allocate(1), 0)).errno());
            assertEquals(VaultFsException.Errno.ENOTDIR,
                    assertThrows(VaultFsException.class, () -> fs.list("/nota.txt")).errno());
        }
    }

    @Test
    void elDiscoSoloTieneSdvOpacos(@TempDir Path root) throws Exception {
        try (VaultFS fs = abrir(root, key(), key())) {
            fs.mkdir("/Diario personal");
            fs.create("/Diario personal/2026-11-21.txt");
            fs.write("/Diario personal/2026-11-21.txt",
                    ByteBuffer.wrap("mi secreto inconfesable".getBytes(StandardCharsets.UTF_8)), 0);
        }
        Path data = root.resolve("d");
        try (Stream<Path> files = Files.list(data)) {
            List<String> names = files.map(p -> p.getFileName().toString()).sorted().toList();
            assertTrue(names.stream().allMatch(n -> n.equals(VaultIndex.FILE_NAME) || n.endsWith(".sdv")));
            assertEquals(2, names.size());
            for (String name : names) {
                if (name.endsWith(".sdv") && !name.equals(VaultIndex.FILE_NAME)) {
                    assertEquals(36, name.length()); // 32 hex + ".sdv"
                }
            }
        }
        for (Path file : Files.list(data).toList()) {
            byte[] raw = Files.readAllBytes(file);
            String asText = new String(raw, StandardCharsets.ISO_8859_1);
            assertFalse(asText.contains("secreto"));
            assertFalse(asText.contains("Diario"));
        }
    }

    @Test
    void truncarYExtender(@TempDir Path root) throws Exception {
        try (VaultFS fs = abrir(root, key(), key())) {
            fs.create("/n.txt");
            fs.write("/n.txt", ByteBuffer.wrap(new byte[40_000]), 0);
            fs.truncate("/n.txt", 10);
            assertEquals(10, fs.stat("/n.txt").size());
            fs.truncate("/n.txt", 35_000);
            assertEquals(35_000, fs.stat("/n.txt").size());
            assertEquals(35_000, leer(fs, "/n.txt", 35_000).length);
        }
    }

    @Test
    void noAceptaRutasQueSalenDeLaRaiz(@TempDir Path root) throws Exception {
        try (VaultFS fs = abrir(root, key(), key())) {
            assertEquals(VaultFsException.Errno.EINVAL,
                    assertThrows(VaultFsException.class, () -> fs.stat("/../fuera")).errno());
        }
    }
}
