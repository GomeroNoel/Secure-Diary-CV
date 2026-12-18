package com.securevault.storage;

import com.securevault.crypto.CryptoEngine;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Índice cifrado de la bóveda: relaciona cada ruta virtual con el FileId de su
 * archivo físico. Se guarda completo en {@code .index.sdv}, cifrado con la
 * clave de índice (AES-256-GCM) y con reemplazo atómico mediante un .tmp.
 *
 * <p>Formato en claro antes de cifrar (separado por tabuladores):
 *
 * <pre>
 *   SDIDX1
 *   D  /carpeta             &lt;mtime&gt;
 *   F  /carpeta/nota.txt    &lt;hex&gt;   &lt;mtime&gt;
 * </pre>
 */
public final class VaultIndex {

    public static final String FILE_NAME = ".index.sdv";

    private static final String HEADER = "SDIDX1";
    private static final byte[] AAD = "securevault:index:v1".getBytes(StandardCharsets.UTF_8);

    static final class Entry {
        private final FileId id;
        private final boolean directory;
        private long mtimeMillis;

        private Entry(FileId id, boolean directory, long mtimeMillis) {
            this.id = id;
            this.directory = directory;
            this.mtimeMillis = mtimeMillis;
        }
    }

    private final Map<String, Entry> entries = new TreeMap<>();

    private VaultIndex() {
    }

    public static VaultIndex load(Path file, CryptoEngine engine, byte[] indexKey) throws IOException {
        VaultIndex index = new VaultIndex();
        if (!Files.isRegularFile(file, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            throw new CorruptFileException("Falta el índice válido " + file + ". Restaura una copia de la bóveda.");
        }
        byte[] raw = Files.readAllBytes(file);
        if (raw.length == 0) {
            throw new CorruptFileException("El índice " + file + " está vacío. Restaura una copia de la bóveda.");
        }
        byte[] plain;
        try {
            plain = engine.decrypt(indexKey, raw, AAD);
        } catch (GeneralSecurityException e) {
            throw new CorruptFileException("No se pudo descifrar el índice de la bóveda", e);
        }
        index.parse(new String(plain, StandardCharsets.UTF_8));
        return index;
    }

    static void initialize(Path file, CryptoEngine engine, byte[] indexKey) throws IOException {
        new VaultIndex().save(file, engine, indexKey);
    }

    void requireContentFiles(Path directory) throws IOException {
        for (Entry entry : entries.values()) {
            if (!entry.directory && !Files.isRegularFile(directory.resolve(entry.id.fileName()),
                    java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                throw new CorruptFileException("Falta un archivo cifrado del índice: "
                        + entry.id.fileName() + ". Restaura una copia de la bóveda.");
            }
        }
    }

    List<FileId> contentIds() {
        return entries.values().stream().filter(entry -> !entry.directory)
                .map(entry -> entry.id).distinct().toList();
    }

    public void save(Path file, CryptoEngine engine, byte[] indexKey) throws IOException {
        byte[] blob;
        try {
            blob = engine.encrypt(indexKey, serialize().getBytes(StandardCharsets.UTF_8), AAD);
        } catch (GeneralSecurityException e) {
            throw new IOException("No se pudo cifrar el índice", e);
        }
        Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
        Files.write(tmp, blob, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING,
                StandardOpenOption.WRITE);
        try {
            Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private String serialize() {
        StringBuilder out = new StringBuilder(HEADER).append('\n');
        for (Map.Entry<String, Entry> item : entries.entrySet()) {
            Entry entry = item.getValue();
            if (entry.directory) {
                out.append('D').append('\t').append(item.getKey()).append('\t')
                        .append(entry.mtimeMillis).append('\n');
            } else {
                out.append('F').append('\t').append(item.getKey()).append('\t')
                        .append(entry.id.hex()).append('\t').append(entry.mtimeMillis).append('\n');
            }
        }
        return out.toString();
    }

    private void parse(String text) throws CorruptFileException {
        String[] lines = text.split("\n");
        if (lines.length == 0 || !HEADER.equals(lines[0].trim())) {
            throw new CorruptFileException("Cabecera del índice inválida");
        }
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            if (line.isBlank()) {
                continue;
            }
            String[] parts = line.split("\t", -1);
            try {
                if (parts.length == 3 && parts[0].equals("D")) {
                    String path = requirePath(parts[1]);
                    entries.put(path, new Entry(null, true, Long.parseLong(parts[2])));
                } else if (parts.length == 4 && parts[0].equals("F")) {
                    String path = requirePath(parts[1]);
                    entries.put(path, new Entry(FileId.fromHex(parts[2]), false, Long.parseLong(parts[3])));
                } else {
                    throw new CorruptFileException("Línea de índice inválida: " + line);
                }
            } catch (IllegalArgumentException e) {
                throw new CorruptFileException("Entrada de índice inválida: " + line, e);
            }
        }
    }

    private static String requirePath(String raw) {
        String path = VaultPath.normalize(raw);
        if (VaultPath.isRoot(path) || !path.equals(raw)) {
            throw new IllegalArgumentException("Ruta de índice no canónica: " + raw);
        }
        return path;
    }

    public boolean contains(String path) {
        return entries.containsKey(VaultPath.normalize(path));
    }

    public boolean isDirectory(String path) {
        Entry entry = entries.get(VaultPath.normalize(path));
        return entry != null && entry.directory;
    }

    public FileId id(String path) {
        Entry entry = entries.get(VaultPath.normalize(path));
        if (entry == null || entry.directory) {
            throw new IllegalArgumentException("No es un archivo del índice: " + path);
        }
        return entry.id;
    }

    public long mtime(String path) {
        Entry entry = entries.get(VaultPath.normalize(path));
        return entry == null ? 0L : entry.mtimeMillis;
    }

    public void putFile(String path, FileId id) {
        String key = VaultPath.normalize(path);
        entries.put(key, new Entry(id, false, System.currentTimeMillis()));
    }

    public void putDirectory(String path) {
        String key = VaultPath.normalize(path);
        entries.put(key, new Entry(null, true, System.currentTimeMillis()));
    }

    public void touch(String path) {
        String key = VaultPath.normalize(path);
        Entry entry = entries.get(key);
        if (entry != null) {
            entry.mtimeMillis = System.currentTimeMillis();
        }
    }

    public List<String> children(String directory) {
        String dir = VaultPath.normalize(directory);
        List<String> names = new ArrayList<>();
        for (String path : entries.keySet()) {
            if (dir.equals(VaultPath.parent(path))) {
                names.add(VaultPath.name(path));
            }
        }
        Collections.sort(names);
        return names;
    }

    public List<String> removeTree(String path) {
        String root = VaultPath.normalize(path);
        List<String> removed = new ArrayList<>();
        for (Iterator<Map.Entry<String, Entry>> it = entries.entrySet().iterator(); it.hasNext();) {
            Map.Entry<String, Entry> item = it.next();
            if (VaultPath.isInside(root, item.getKey())) {
                removed.add(item.getKey());
                it.remove();
            }
        }
        return removed;
    }

    Entry remove(String path) {
        return entries.remove(path);
    }

    void restore(String path, Entry entry) {
        entries.put(path, entry);
    }

    public void renameTree(String from, String to) {
        String source = VaultPath.normalize(from);
        String target = VaultPath.normalize(to);
        Map<String, Entry> moved = new TreeMap<>();
        for (Iterator<Map.Entry<String, Entry>> it = entries.entrySet().iterator(); it.hasNext();) {
            Map.Entry<String, Entry> item = it.next();
            if (VaultPath.isInside(source, item.getKey())) {
                moved.put(target + item.getKey().substring(source.length()), item.getValue());
                it.remove();
            }
        }
        entries.putAll(moved);
    }

    public int size() {
        return entries.size();
    }
}
