package com.securevault.storage;

import static org.junit.jupiter.api.Assertions.*;

import com.securevault.crypto.AESGCMCipher;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EncryptedFileTest {

    private final ChunkedCipher cipher = new ChunkedCipher(new AESGCMCipher(), key());

    private static byte[] key() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return key;
    }

    private EncryptedFile nuevo(Path dir) throws IOException {
        FileId id = FileId.random();
        Path file = dir.resolve(id.fileName());
        EncryptedFile.create(file, id);
        return new EncryptedFile(file, id, cipher);
    }

    private static byte[] read(EncryptedFile file, int size) throws IOException {
        ByteBuffer buffer = ByteBuffer.allocate(size);
        int count = file.read(buffer, 0);
        return Arrays.copyOf(buffer.array(), Math.max(count, 0));
    }

    @Test
    void archivoNuevoVacioConCabecera(@TempDir Path dir) throws Exception {
        EncryptedFile file = nuevo(dir);
        assertEquals(0, file.plainSize());
        assertArrayEquals(new byte[0], read(file, 16));
    }

    @Test
    void escribeYLeeEnVariasPosiciones(@TempDir Path dir) throws Exception {
        EncryptedFile file = nuevo(dir);
        file.write(ByteBuffer.wrap("hola".getBytes()), 0);
        file.write(ByteBuffer.wrap(" mundo".getBytes()), 4);
        assertEquals(10, file.plainSize());
        assertArrayEquals("hola mundo".getBytes(), read(file, 32));
    }

    @Test
    void cruzaVariosBloques(@TempDir Path dir) throws Exception {
        EncryptedFile file = nuevo(dir);
        byte[] data = new byte[100_000];
        new SecureRandom().nextBytes(data);
        file.write(ByteBuffer.wrap(data), 0);
        assertEquals(data.length, file.plainSize());
        assertEquals(4, ChunkedCipher.chunkCount(data.length));
        assertArrayEquals(data, read(file, data.length));

        ByteBuffer part = ByteBuffer.allocate(1000);
        assertEquals(1000, file.read(part, 70_000));
        assertArrayEquals(Arrays.copyOfRange(data, 70_000, 71_000), part.array());
    }

    @Test
    void reescribeUnBloqueIntermedioSinTocarElResto(@TempDir Path dir) throws Exception {
        EncryptedFile file = nuevo(dir);
        byte[] data = new byte[50_000];
        Arrays.fill(data, (byte) 'a');
        file.write(ByteBuffer.wrap(data), 0);
        byte[] cambio = "ZZZ".getBytes();
        file.write(ByteBuffer.wrap(cambio), 40_000);
        byte[] out = read(file, data.length);
        assertArrayEquals(cambio, Arrays.copyOfRange(out, 40_000, 40_003));
        assertEquals('a', out[39_999]);
        assertEquals('a', out[40_003]);
    }

    @Test
    void escribeConHuecoRellenoDeCeros(@TempDir Path dir) throws Exception {
        EncryptedFile file = nuevo(dir);
        file.write(ByteBuffer.wrap("final".getBytes()), 5000);
        assertEquals(5005, file.plainSize());
        byte[] out = read(file, 5005);
        for (int i = 0; i < 5000; i++) {
            assertEquals(0, out[i]);
        }
        assertArrayEquals("final".getBytes(), Arrays.copyOfRange(out, 5000, 5005));
    }

    @Test
    void truncaYVuelveACrecer(@TempDir Path dir) throws Exception {
        EncryptedFile file = nuevo(dir);
        byte[] data = new byte[40_000];
        Arrays.fill(data, (byte) 'x');
        file.write(ByteBuffer.wrap(data), 0);

        file.truncate(100);
        assertEquals(100, file.plainSize());
        assertArrayEquals(Arrays.copyOf(data, 100), read(file, 100));

        file.truncate(33_000);
        assertEquals(33_000, file.plainSize());
        byte[] out = read(file, 33_000);
        assertArrayEquals(Arrays.copyOf(data, 100), Arrays.copyOf(out, 100));
        for (int i = 100; i < out.length; i++) {
            assertEquals(0, out[i]);
        }

        file.truncate(0);
        assertEquals(0, file.plainSize());
    }

    @Test
    void detectaIdQueNoCoincide(@TempDir Path dir) throws Exception {
        FileId id = FileId.random();
        Path file = dir.resolve(id.fileName());
        EncryptedFile.create(file, id);
        new EncryptedFile(file, id, cipher).write(ByteBuffer.wrap("dato".getBytes()), 0);
        EncryptedFile impostor = new EncryptedFile(file, FileId.random(), cipher);
        assertThrows(CorruptFileException.class, impostor::plainSize);
    }

    @Test
    void detectaArchivoSinCabecera(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("roto.sdv");
        Files.write(file, "no soy un sdv".getBytes(StandardCharsets.UTF_8));
        EncryptedFile roto = new EncryptedFile(file, FileId.random(), cipher);
        assertThrows(CorruptFileException.class, roto::plainSize);
    }
}
