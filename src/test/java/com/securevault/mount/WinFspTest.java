package com.securevault.mount;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securevault.core.VaultManager;
import com.securevault.crypto.KeyDerivation;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@Tag("fuse")
@EnabledOnOs(OS.WINDOWS)
class WinFspTest {
    @Test
    void operaSobreUnaUnidadYLaDesmonta(@TempDir Path root, @TempDir Path outside) throws Exception {
        char[] password = "clave de demostracion".toCharArray();
        try (VaultManager manager = new VaultManager()) {
            VaultManager.checkMountSupport();
            manager.create(root, password, new KeyDerivation.Params(1, 8192, 1)).unlock(password);
            Path drive = manager.mount(null);
            Path folder = Files.createDirectory(drive.resolve("demo"));
            Path original = folder.resolve("descarga.bin.part");
            byte[] data = new byte[65545];
            new java.util.Random(42).nextBytes(data);
            Path source = Files.write(outside.resolve("entrada.bin"), data);
            Files.copy(source, original, StandardCopyOption.COPY_ATTRIBUTES);
            assertArrayEquals(data, Files.readAllBytes(original));

            Path destination = Files.writeString(folder.resolve("descarga.bin"), "contenido anterior");
            assertFalse(Files.isSameFile(original, destination));
            Path renamed = Files.move(original, destination, StandardCopyOption.REPLACE_EXISTING);
            assertEquals(data.length, manager.current().fs().stat("/demo/descarga.bin").size(),
                    "tamaño de la entrada cifrada después de reemplazar");
            assertEquals(data.length, Files.size(renamed), "tamaño que Windows ve después de reemplazar");
            Path exported = Files.copy(renamed, outside.resolve("salida.bin"), StandardCopyOption.COPY_ATTRIBUTES);
            assertArrayEquals(data, Files.readAllBytes(exported));
            Files.copy(source, original);
            Files.move(original, destination, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            assertArrayEquals(data, Files.readAllBytes(destination));
            try (var entries = Files.list(folder)) {
                assertEquals(List.of(renamed), entries.toList());
            }
            manager.lock();
            assertFalse(Files.exists(drive));
            assertFalse(manager.isMounted());
            assertFalse(manager.isUnlocked());
            manager.unlock(root, password);
            assertTrue(manager.isUnlocked());
            var content = java.nio.ByteBuffer.allocate(data.length);
            assertEquals(data.length, manager.current().fs().read("/demo/descarga.bin", content, 0));
            assertArrayEquals(data, content.array());
            try (var files = Files.list(root.resolve("d"))) {
                Path encrypted = files.filter(path -> !path.getFileName().toString().startsWith("."))
                        .findFirst().orElseThrow();
                assertFalse(Arrays.equals(data, Files.readAllBytes(encrypted)));
                assertFalse(encrypted.getFileName().toString().contains("descarga"));
            }
        }
    }
}
