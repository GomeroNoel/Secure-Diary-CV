package com.securevault.cli;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import com.securevault.core.VaultManager;
import com.securevault.crypto.KeyDerivation;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CliTest {
    @Test
    void conservaLosBytesAlImportarYExportarPorConsola(@TempDir Path root) throws Exception {
        String password = "Frase de prueba";
        try (VaultManager manager = new VaultManager()) {
            manager.create(root, password.toCharArray(), new KeyDerivation.Params(1, 8192, 1));
        }
        byte[] payload = {0, 13, 10, (byte) 0xff, 20};
        byte[] passwordLine = (password + "\r\n").getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream input = new ByteArrayOutputStream();
        input.write(passwordLine);
        input.write(payload);

        var originalIn = System.in;
        var originalOut = System.out;
        var originalErr = System.err;
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (PrintStream capture = new PrintStream(output);
                PrintStream prompts = new PrintStream(new ByteArrayOutputStream())) {
            System.setOut(capture);
            System.setErr(prompts);
            System.setIn(new ByteArrayInputStream(input.toByteArray()));
            assertEquals(0, Cli.run(new String[]{"put", root.toString(), "/binario", "-"}));
            output.reset();
            System.setIn(new ByteArrayInputStream(passwordLine));
            assertEquals(0, Cli.run(new String[]{"get", root.toString(), "/binario", "-"}));
            assertArrayEquals(payload, output.toByteArray());
        } finally {
            System.setIn(originalIn);
            System.setOut(originalOut);
            System.setErr(originalErr);
        }
    }
}
