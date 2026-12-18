package com.securevault.core;

import static org.junit.jupiter.api.Assertions.*;

import com.securevault.crypto.AESGCMCipher;
import com.securevault.crypto.CryptoEngine;
import com.securevault.crypto.KeyDerivation;
import com.securevault.storage.FileInfo;
import com.securevault.storage.VirtualFS;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class VaultTest {

    private static final char[] PASSWORD = "contrasena-de-prueba".toCharArray();

    private final CryptoEngine engine = new AESGCMCipher();
    private final KeyDerivation.Params fast = new KeyDerivation.Params(1, 8 * 1024, 1);

    @Test
    void unaBovedaNuevaTieneUnIndiceAutenticadoAntesDeSuPrimerUso(@TempDir Path root) throws Exception {
        try (Vault vault = Vault.create(root, PASSWORD, fast, engine)) {
            assertTrue(Files.size(root.resolve("d/.index.sdv")) > 0);
            vault.unlock(PASSWORD);
            assertTrue(vault.fs().list("/").isEmpty());
        }
    }

    @Test
    void noRecreaLaCarpetaDeDatosQueFalta(@TempDir Path root) throws Exception {
        try (Vault vault = Vault.create(root, PASSWORD, fast, engine)) {
            Files.move(vault.dataDir(), root.resolve("d-copia"));
            IOException error = assertThrows(IOException.class, () -> vault.unlock(PASSWORD));
            assertTrue(error.getMessage().contains("carpeta de datos"));
            assertFalse(Files.exists(vault.dataDir()));
            assertEquals(VaultState.LOCKED, vault.state());
        }
    }

    @Test
    void unIndiceAusenteOVacioNoSeAbreComoUnaBovedaVacia(@TempDir Path root) throws Exception {
        try (Vault vault = crear(root)) {
            vault.fs().create("/nota.txt");
            vault.lock();
            Path index = vault.dataDir().resolve(".index.sdv");
            Path copy = Files.move(index, root.resolve("indice-copia"));
            assertThrows(IOException.class, () -> vault.unlock(PASSWORD));
            assertFalse(Files.exists(index));
            Files.createFile(index);
            assertThrows(IOException.class, () -> vault.unlock(PASSWORD));
            assertEquals(0, Files.size(index));
            Files.copy(copy, index, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            vault.unlock(PASSWORD);
            assertTrue(vault.fs().exists("/nota.txt"));
        }
    }

    @Test
    void rechazaUnaConfiguracionDanadaYRecreaSoloElMarcadorDeSesion(@TempDir Path root) throws Exception {
        try (Vault vault = Vault.create(root, PASSWORD, fast, engine)) {
            byte[] original = Files.readAllBytes(vault.configFile());
            Files.writeString(vault.configFile(), "{");
            IOException error = assertThrows(IOException.class, () -> vault.unlock(PASSWORD));
            assertTrue(error.getMessage().contains("vault.json"));
            assertEquals("{", Files.readString(vault.configFile()));
            Files.write(vault.configFile(), original);
            Path marker = root.resolve(".secure-diary.lock");
            Files.delete(marker);
            vault.unlock(PASSWORD);
            assertTrue(Files.isRegularFile(marker));
        }
    }

    @Test
    void rechazaUnArchivoCifradoAusenteDelDisco(@TempDir Path root) throws Exception {
        try (Vault vault = crear(root)) {
            vault.fs().create("/nota.txt");
            vault.lock();
            Path physical;
            try (var files = Files.list(vault.dataDir())) {
                physical = files.filter(file -> !file.getFileName().toString().startsWith("."))
                        .findFirst().orElseThrow();
            }
            Files.move(physical, root.resolve("archivo-copia"));
            assertThrows(IOException.class, () -> vault.unlock(PASSWORD));
            assertEquals(VaultState.LOCKED, vault.state());
            assertFalse(Files.exists(physical));
        }
    }

    private Vault crear(Path root) throws Exception {
        Vault vault = Vault.create(root, PASSWORD, fast, engine);
        vault.unlock(PASSWORD);
        return vault;
    }

    @Test
    void crearDejaLaBovedaBloqueada(@TempDir Path root) throws Exception {
        Vault vault = Vault.create(root, PASSWORD, fast, engine);
        assertEquals(VaultState.LOCKED, vault.state());
        assertThrows(IllegalStateException.class, vault::fs);

        assertTrue(Files.exists(root.resolve("vault.json")));
        assertTrue(Files.isDirectory(root.resolve("d")));

        vault.unlock(PASSWORD);
        assertEquals(VaultState.UNLOCKED, vault.state());
        vault.lock();
        assertEquals(VaultState.LOCKED, vault.state());
        assertThrows(IllegalStateException.class, vault::fs);
    }

    @Test
    void elContenidoSobreviveAlBloqueo(@TempDir Path root) throws Exception {
        byte[] dato = "nota secreta".getBytes(StandardCharsets.UTF_8);
        Vault vault = crear(root);
        VirtualFS fs = vault.fs();
        fs.create("/nota.txt");
        fs.write("/nota.txt", ByteBuffer.wrap(dato), 0);
        vault.lock();

        try (Vault reabierta = Vault.open(root, engine)) {
            reabierta.unlock(PASSWORD);
            assertEquals(dato.length, reabierta.fs().stat("/nota.txt").size());
            ByteBuffer buffer = ByteBuffer.allocate(dato.length);
            reabierta.fs().read("/nota.txt", buffer, 0);
            assertArrayEquals(dato, buffer.array());
        }
    }

    @Test
    void contrasenaIncorrectaNoDesbloquea(@TempDir Path root) throws Exception {
        Vault vault = Vault.create(root, PASSWORD, fast, engine);
        assertThrows(GeneralSecurityException.class,
                () -> vault.unlock("otra-contrasena".toCharArray()));
        assertEquals(VaultState.LOCKED, vault.state());
        try (Vault otraInstancia = Vault.open(root, engine)) {
            otraInstancia.unlock(PASSWORD);
            assertEquals(VaultState.UNLOCKED, otraInstancia.state());
        }
    }

    @Test
    void unaSegundaInstanciaEsperaHastaQueSeBloqueeLaBoveda(@TempDir Path root) throws Exception {
        try (Vault primera = crear(root); Vault segunda = Vault.open(root, engine)) {
            IOException error = assertThrows(IOException.class, () -> segunda.unlock(PASSWORD));
            assertTrue(error.getMessage().contains("otra sesión"));
            assertEquals(VaultState.LOCKED, segunda.state());
            primera.lock();
            segunda.unlock(PASSWORD);
            assertEquals(VaultState.UNLOCKED, segunda.state());
        }
    }

    @Test
    void noSePuedeCrearDosVeces(@TempDir Path root) throws Exception {
        crear(root);
        assertThrows(Exception.class,
                () -> Vault.create(root, PASSWORD, fast, engine));
    }

    @Test
    void abrirSinConfigFalla(@TempDir Path root) {
        assertThrows(java.io.IOException.class, () -> Vault.open(root, engine));
    }

    @Test
    void conservaLosDatosSiLaConfiguracionNoEstaDisponible(@TempDir Path root) throws Exception {
        byte[] contenido = "nota persistente".getBytes(StandardCharsets.UTF_8);
        try (Vault vault = crear(root)) {
            vault.fs().create("/nota.txt");
            vault.fs().write("/nota.txt", ByteBuffer.wrap(contenido), 0);
        }
        Path config = root.resolve(Vault.CONFIG_NAME);
        Path copia = Files.move(config, root.resolve("config-copia"));
        var error = assertThrows(NoSuchFileException.class, () -> Vault.open(root, engine));
        assertTrue(error.getReason().contains(Vault.CONFIG_NAME));
        Files.move(copia, config);

        try (Vault vault = Vault.open(root, engine)) {
            vault.unlock(PASSWORD);
            ByteBuffer buffer = ByteBuffer.allocate(contenido.length);
            assertEquals(contenido.length, vault.fs().read("/nota.txt", buffer, 0));
            assertArrayEquals(contenido, buffer.array());
        }
    }

    @Test
    void cambiarContrasenaConservaElContenido(@TempDir Path root) throws Exception {
        char[] nueva = "contrasena-nueva-larga".toCharArray();
        Vault vault = crear(root);
        vault.fs().create("/nota.txt");
        vault.fs().write("/nota.txt", ByteBuffer.wrap("hola".getBytes()), 0);

        vault.changePassword(PASSWORD, nueva);
        vault.lock();

        assertThrows(GeneralSecurityException.class,
                () -> Vault.open(root, engine).unlock(PASSWORD));

        try (Vault reabierta = Vault.open(root, engine)) {
            reabierta.unlock(nueva);
            FileInfo info = reabierta.fs().stat("/nota.txt");
            assertEquals(4, info.size());
        }
    }

    @Test
    void laMasterKeySoloEstaDisponibleDesbloqueada(@TempDir Path root) throws Exception {
        Vault vault = crear(root);
        byte[] content = vault.masterKey().contentKey();
        byte[] index = vault.masterKey().indexKey();
        assertEquals(32, content.length);
        assertEquals(32, index.length);
        vault.lock();
        assertThrows(IllegalStateException.class, vault::masterKey);
    }
}
