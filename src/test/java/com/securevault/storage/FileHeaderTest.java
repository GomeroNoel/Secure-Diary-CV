package com.securevault.storage;

import static org.junit.jupiter.api.Assertions.*;

import java.util.Arrays;
import org.junit.jupiter.api.Test;

class FileHeaderTest {

    private final FileId id = FileId.random();

    @Test
    void codificaVeintiochoBytesConFirma() throws Exception {
        byte[] raw = new FileHeader(id).encode();
        assertEquals(FileHeader.LENGTH, raw.length);
        assertArrayEquals(FileHeader.MAGIC, Arrays.copyOfRange(raw, 0, 4));
        assertEquals(FileHeader.VERSION, raw[4] & 0xff);
        assertEquals(FileHeader.DEFAULT_CHUNK,
                java.nio.ByteBuffer.wrap(raw, 8, 4).getInt());
    }

    @Test
    void idaYVueltaConservaElId() throws Exception {
        FileHeader header = FileHeader.decode(new FileHeader(id).encode());
        assertEquals(id, header.fileId());
    }

    @Test
    void rechazaFirmaDesconocida() {
        byte[] raw = new FileHeader(id).encode();
        raw[0] = 'X';
        assertThrows(CorruptFileException.class, () -> FileHeader.decode(raw));
    }

    @Test
    void rechazaVersionYBloqueNoSoportados() {
        byte[] raw = new FileHeader(id).encode();
        raw[4] = 9;
        assertThrows(CorruptFileException.class, () -> FileHeader.decode(raw));

        byte[] otro = new FileHeader(id).encode();
        java.nio.ByteBuffer.wrap(otro, 8, 4).putInt(1024);
        assertThrows(CorruptFileException.class, () -> FileHeader.decode(otro));
    }

    @Test
    void rechazaCabeceraIncompleta() {
        assertThrows(CorruptFileException.class, () -> FileHeader.decode(new byte[10]));
    }

    @Test
    void fileIdSeSerializaEnHex() {
        FileId copy = FileId.fromHex(id.hex());
        assertEquals(id, copy);
        assertEquals(id.hex() + ".sdv", id.fileName());
    }
}
