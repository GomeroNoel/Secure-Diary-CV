package com.securevault.storage;

import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Acceso al contenido cifrado de un .sdv. Cada operación abre y cierra su
 * propio FileChannel: no hay handles cacheados, así que Windows nunca se queda
 * con un archivo bloqueado entre operaciones.
 */
public final class EncryptedFile {

    private final Path file;
    private final FileId id;
    private final ChunkedCipher cipher;

    public EncryptedFile(Path file, FileId id, ChunkedCipher cipher) {
        if (file == null || id == null || cipher == null) {
            throw new IllegalArgumentException("file, id y cipher son obligatorios");
        }
        this.file = file;
        this.id = id;
        this.cipher = cipher;
    }

    /** Crea el archivo físico con su cabecera y sin contenido. */
    public static void create(Path file, FileId id) throws IOException {
        byte[] header = new FileHeader(id).encode();
        try (FileChannel channel = FileChannel.open(file,
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            writeFully(channel, ByteBuffer.wrap(header), 0);
        }
    }

    public long plainSize() throws IOException {
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.READ)) {
            return ChunkedCipher.plainSize(validatedSize(channel));
        }
    }

    /**
     * Lee hasta {@code destination.remaining()} bytes desde {@code position}.
     * Devuelve 0 al llegar al final.
     */
    public int read(ByteBuffer destination, long position) throws IOException {
        if (position < 0) {
            throw new IllegalArgumentException("La posición no puede ser negativa");
        }
        if (!destination.hasRemaining()) {
            return 0;
        }
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.READ)) {
            long physical = validatedSize(channel);
            long plain = ChunkedCipher.plainSize(physical);
            if (position >= plain) {
                return 0;
            }
            long cursor = position;
            int total = 0;
            while (destination.hasRemaining() && cursor < plain) {
                long index = cursor / ChunkedCipher.CHUNK_PLAIN;
                int inside = (int) (cursor - index * ChunkedCipher.CHUNK_PLAIN);
                int chunkPlain = (int) Math.min(ChunkedCipher.CHUNK_PLAIN,
                        plain - index * ChunkedCipher.CHUNK_PLAIN);
                byte[] data = decrypt(index, readChunk(channel, physical, index, chunkPlain));
                int count = Math.min(data.length - inside, destination.remaining());
                if (count <= 0) {
                    break;
                }
                destination.put(data, inside, count);
                cursor += count;
                total += count;
            }
            return total;
        }
    }

    /** Verifica la cabecera y autentica cada bloque en una sola lectura del archivo. */
    void verify() throws IOException {
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.READ)) {
            long physical = validatedSize(channel);
            long remaining = ChunkedCipher.plainSize(physical);
            for (long index = 0; remaining > 0; index++) {
                int length = (int) Math.min(remaining, ChunkedCipher.CHUNK_PLAIN);
                byte[] data = decrypt(index, readChunk(channel, physical, index, length));
                java.util.Arrays.fill(data, (byte) 0);
                remaining -= length;
            }
        }
    }

    /** Escribe desde {@code position}; si hace falta, rellena el hueco con ceros. */
    public int write(ByteBuffer source, long position) throws IOException {
        if (position < 0) {
            throw new IllegalArgumentException("La posición no puede ser negativa");
        }
        int length = source.remaining();
        if (length == 0) {
            return 0;
        }
        try (FileChannel channel = FileChannel.open(file,
                StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            long physical = validatedSize(channel);
            long oldPlain = ChunkedCipher.plainSize(physical);
            long newPlain = Math.max(oldPlain, position + length);

            long firstChunk = position / ChunkedCipher.CHUNK_PLAIN;
            long startChunk = Math.min(firstChunk, oldPlain / ChunkedCipher.CHUNK_PLAIN);
            long lastChunk = (newPlain - 1) / ChunkedCipher.CHUNK_PLAIN;
            long cursor = position;

            for (long index = startChunk; index <= lastChunk; index++) {
                long chunkStart = index * ChunkedCipher.CHUNK_PLAIN;
                int chunkPlain = (int) Math.min(ChunkedCipher.CHUNK_PLAIN, newPlain - chunkStart);
                byte[] plain = new byte[chunkPlain];
                if (chunkStart < oldPlain) {
                    int existing = (int) Math.min(ChunkedCipher.CHUNK_PLAIN, oldPlain - chunkStart);
                    byte[] data = decrypt(index, readChunk(channel, physical, index, existing));
                    System.arraycopy(data, 0, plain, 0, Math.min(data.length, chunkPlain));
                }
                int inside = (int) Math.max(0, cursor - chunkStart);
                int count = Math.min(source.remaining(), chunkPlain - inside);
                if (count > 0) {
                    source.get(plain, inside, count);
                    cursor += count;
                }
                byte[] blob = encrypt(index, plain, 0, plain.length);
                writeFully(channel, ByteBuffer.wrap(blob), ChunkedCipher.chunkOffset(index));
            }

            long newPhysical = ChunkedCipher.physicalSize(newPlain);
            if (channel.size() != newPhysical) {
                channel.truncate(newPhysical);
            }
            channel.force(false);
            return length;
        }
    }

    /** Cambia el tamaño del contenido: recorta o rellena con ceros. */
    public void truncate(long newSize) throws IOException {
        if (newSize < 0) {
            throw new IllegalArgumentException("El tamaño no puede ser negativo");
        }
        try (FileChannel channel = FileChannel.open(file,
                StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            long physical = validatedSize(channel);
            long oldPlain = ChunkedCipher.plainSize(physical);
            if (newSize == oldPlain) {
                return;
            }
            if (newSize < oldPlain) {
                shrink(channel, physical, oldPlain, newSize);
            } else {
                extend(channel, physical, oldPlain, newSize);
            }
            channel.force(false);
        }
    }

    private void shrink(FileChannel channel, long physical, long oldPlain, long newSize)
            throws IOException {
        if (newSize == 0) {
            channel.truncate(FileHeader.LENGTH);
            return;
        }
        long index = (newSize - 1) / ChunkedCipher.CHUNK_PLAIN;
        int chunkPlain = (int) (newSize - index * ChunkedCipher.CHUNK_PLAIN);
        int existing = (int) Math.min(ChunkedCipher.CHUNK_PLAIN,
                oldPlain - index * ChunkedCipher.CHUNK_PLAIN);
        byte[] data = decrypt(index, readChunk(channel, physical, index, existing));
        byte[] cut = Arrays.copyOf(data, Math.min(chunkPlain, data.length));
        byte[] blob = encrypt(index, cut, 0, cut.length);
        writeFully(channel, ByteBuffer.wrap(blob), ChunkedCipher.chunkOffset(index));
        channel.truncate(ChunkedCipher.physicalSize(newSize));
    }

    private void extend(FileChannel channel, long physical, long oldPlain, long newSize)
            throws IOException {
        long index = oldPlain / ChunkedCipher.CHUNK_PLAIN;
        long cursor = oldPlain;
        while (cursor < newSize) {
            long chunkStart = index * ChunkedCipher.CHUNK_PLAIN;
            int chunkPlain = (int) Math.min(ChunkedCipher.CHUNK_PLAIN, newSize - chunkStart);
            byte[] plain = new byte[chunkPlain];
            if (chunkStart < oldPlain) {
                int existing = (int) Math.min(ChunkedCipher.CHUNK_PLAIN, oldPlain - chunkStart);
                byte[] data = decrypt(index, readChunk(channel, physical, index, existing));
                System.arraycopy(data, 0, plain, 0, Math.min(data.length, chunkPlain));
            }
            byte[] blob = encrypt(index, plain, 0, plain.length);
            writeFully(channel, ByteBuffer.wrap(blob), ChunkedCipher.chunkOffset(index));
            cursor = chunkStart + chunkPlain;
            index++;
        }
        long newPhysical = ChunkedCipher.physicalSize(newSize);
        if (channel.size() != newPhysical) {
            channel.truncate(newPhysical);
        }
    }

    private long validatedSize(FileChannel channel) throws IOException {
        long physical = channel.size();
        if (physical < FileHeader.LENGTH) {
            throw new CorruptFileException("Archivo sin cabecera: " + file.getFileName());
        }
        byte[] raw = new byte[FileHeader.LENGTH];
        readFully(channel, ByteBuffer.wrap(raw), 0);
        FileHeader header = FileHeader.decode(raw);
        if (!header.fileId().equals(id)) {
            throw new CorruptFileException(
                    "El identificador de " + file.getFileName() + " no coincide con el índice");
        }
        return physical;
    }

    private byte[] readChunk(FileChannel channel, long physical, long index, int chunkPlain)
            throws IOException {
        int blobLength = chunkPlain + ChunkedCipher.CHUNK_OVERHEAD;
        long offset = ChunkedCipher.chunkOffset(index);
        if (offset + blobLength > physical) {
            throw new CorruptFileException("Bloque truncado en " + file.getFileName()
                    + " (índice " + index + ")");
        }
        byte[] blob = new byte[blobLength];
        readFully(channel, ByteBuffer.wrap(blob), offset);
        return blob;
    }

    private byte[] encrypt(long index, byte[] data, int offset, int length)
            throws CorruptFileException {
        try {
            return cipher.encryptChunk(id, index, data, offset, length);
        } catch (GeneralSecurityException e) {
            throw new CorruptFileException("No se pudo cifrar el bloque " + index, e);
        }
    }

    private byte[] decrypt(long index, byte[] blob) throws CorruptFileException {
        try {
            return cipher.decryptChunk(id, index, blob);
        } catch (GeneralSecurityException e) {
            throw new CorruptFileException(
                    "No se pudo descifrar el bloque " + index + " de " + file.getFileName(), e);
        }
    }

    private static void readFully(FileChannel channel, ByteBuffer buffer, long position)
            throws IOException {
        long cursor = position;
        while (buffer.hasRemaining()) {
            int read = channel.read(buffer, cursor);
            if (read < 0) {
                throw new EOFException("Fin de archivo inesperado");
            }
            cursor += read;
        }
    }

    private static void writeFully(FileChannel channel, ByteBuffer buffer, long position)
            throws IOException {
        long cursor = position;
        while (buffer.hasRemaining()) {
            cursor += channel.write(buffer, cursor);
        }
    }
}
