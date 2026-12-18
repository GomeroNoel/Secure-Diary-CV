package com.securevault.cli;

import com.securevault.core.VaultBackup;
import com.securevault.core.VaultManager;
import com.securevault.crypto.KeyDerivation;
import com.securevault.storage.FileInfo;
import com.securevault.storage.VaultPath;
import com.securevault.storage.VirtualFS;
import java.io.ByteArrayOutputStream;
import java.io.Console;
import java.io.IOException;
import java.io.PrintStream;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.List;

/**
 * Interfaz de linea de comandos. Se usa sin JavaFX: {@code Main} la elige
 * cuando hay argumentos.
 *
 * <p>Los mensajes evitan tildes a proposito: la consola de Windows suele usar
 * una pagina de codigo que no es UTF-8 y los acentos se ven como simbolos
 * rotos. Las tildes viven en los comentarios y en la documentacion.
 */
public final class Cli {

    private static final int MIN_PASSWORD = 12;
    private static final DateTimeFormatter DATE =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault());

    private Cli() {
    }

    public static int run(String[] args) {
        try {
            return dispatch(args);
        } catch (Exception e) {
            System.err.println("error: " + message(e));
            return 1;
        }
    }

    private static int dispatch(String[] args) throws Exception {
        if (args.length == 0 || isHelp(args[0])) {
            usage(System.out);
            return 0;
        }
        String command = args[0];
        switch (command) {
            case "create" -> create(args);
            case "list" -> list(args);
            case "info" -> info(args);
            case "mkdir" -> mkdir(args);
            case "put" -> put(args);
            case "get" -> get(args);
            case "rm" -> rm(args);
            case "mv" -> mv(args);
            case "passwd" -> passwd(args);
            case "mount" -> mount(args);
            case "backup", "verify-backup", "restore-backup" -> backup(command, args);
            default -> {
                System.err.println("Comando desconocido: " + command);
                usage(System.err);
                return 2;
            }
        }
        return 0;
    }

    private static void backup(String command, String[] args) throws Exception {
        require(args, command.equals("verify-backup") ? 2 : 3, switch (command) {
            case "backup" -> "backup <boveda> <respaldo-nuevo>";
            case "verify-backup" -> "verify-backup <respaldo>";
            default -> "restore-backup <respaldo> <boveda-nueva>";
        });
        Path source = Path.of(args[1]);
        char[] password = readPassword("Contrasena de la boveda: ");
        try {
            VaultBackup backup = new VaultBackup();
            switch (command) {
                case "backup" -> {
                    backup.create(source, Path.of(args[2]), password);
                    System.out.println("Respaldo creado y verificado: " + args[2]);
                }
                case "verify-backup" -> {
                    backup.verify(source, password);
                    System.out.println("Respaldo verificado: " + source);
                }
                case "restore-backup" -> {
                    backup.restore(source, Path.of(args[2]), password);
                    System.out.println("Boveda restaurada y verificada: " + args[2]);
                }
            }
        } finally {
            wipe(password);
        }
    }

    private static boolean isHelp(String arg) {
        return arg.equals("help") || arg.equals("--help") || arg.equals("-h");
    }

    // ------------------------------------------------------------------ comandos

    private static void create(String[] args) throws Exception {
        require(args, 2, "create <boveda>");
        Path root = Path.of(args[1]);
        char[] first = readPassword("Contrasena nueva: ");
        char[] second = readPassword("Repite la contrasena: ");
        try {
            if (first.length < MIN_PASSWORD) {
                throw new IllegalArgumentException(
                        "La contrasena debe tener al menos " + MIN_PASSWORD + " caracteres");
            }
            if (!Arrays.equals(first, second)) {
                throw new IllegalArgumentException("Las contrasenas no coinciden");
            }
            try (VaultManager manager = new VaultManager()) {
                manager.create(root, first, KeyDerivation.Params.defaults());
            }
            System.out.println("Boveda creada en " + root.toAbsolutePath().normalize());
        } finally {
            wipe(first);
            wipe(second);
        }
    }

    private static void list(String[] args) throws Exception {
        require(args, 2, "list <boveda> [ruta]");
        String dir = vaultPath(args.length >= 3 ? args[2] : "/");
        try (VaultManager manager = openVault(args[1])) {
            VirtualFS fs = manager.current().fs();
            System.out.println("Contenido de " + dir);
            for (String name : fs.list(dir)) {
                FileInfo info = fs.stat(VaultPath.child(dir, name));
                String kind = info.directory() ? "d" : "-";
                System.out.printf("%s %10d  %s  %s%n", kind, info.size(),
                        DATE.format(Instant.ofEpochMilli(info.mtimeMillis())), name);
            }
        }
    }

    private static void info(String[] args) throws Exception {
        require(args, 3, "info <boveda> <ruta>");
        try (VaultManager manager = openVault(args[1])) {
            FileInfo info = manager.current().fs().stat(vaultPath(args[2]));
            System.out.println("Ruta:    " + info.path());
            System.out.println("Tipo:    " + (info.directory() ? "carpeta" : "archivo"));
            System.out.println("Tamano:  " + info.size() + " bytes");
            System.out.println("Modif.:  " + DATE.format(Instant.ofEpochMilli(info.mtimeMillis())));
        }
    }

    private static void mkdir(String[] args) throws Exception {
        require(args, 3, "mkdir <boveda> <ruta>");
        try (VaultManager manager = openVault(args[1])) {
            manager.current().fs().mkdir(vaultPath(args[2]));
            System.out.println("Carpeta creada: " + vaultPath(args[2]));
        }
    }

    private static void put(String[] args) throws Exception {
        require(args, 4, "put <boveda> <ruta> <archivo|->");
        String target = vaultPath(args[2]);
        try (VaultManager manager = openVault(args[1])) {
            byte[] data = "-".equals(args[3]) ? System.in.readAllBytes() : Files.readAllBytes(Path.of(args[3]));
            VirtualFS fs = manager.current().fs();
            if (fs.exists(target)) {
                if (fs.stat(target).directory()) {
                    throw new IOException("El destino es una carpeta: " + target);
                }
                fs.truncate(target, 0);
            } else {
                fs.create(target);
            }
            fs.write(target, ByteBuffer.wrap(data), 0);
            System.out.println("Importados " + data.length + " bytes en " + target);
        }
    }

    private static void get(String[] args) throws Exception {
        require(args, 3, "get <boveda> <ruta> [archivo|-]");
        String source = vaultPath(args[2]);
        String destination = args.length >= 4 ? args[3] : "-";
        try (VaultManager manager = openVault(args[1])) {
            VirtualFS fs = manager.current().fs();
            FileInfo info = fs.stat(source);
            if (info.directory()) {
                throw new IOException("La ruta es una carpeta: " + source);
            }
            if (info.size() > Integer.MAX_VALUE) {
                throw new IOException("El archivo es demasiado grande para esta version de la CLI");
            }
            ByteBuffer buffer = ByteBuffer.allocate((int) info.size());
            int count = fs.read(source, buffer, 0);
            byte[] data = Arrays.copyOf(buffer.array(), Math.max(count, 0));
            if ("-".equals(destination)) {
                System.out.write(data);
                System.out.flush();
            } else {
                Files.write(Path.of(destination), data);
                System.out.println("Extraidos " + data.length + " bytes en " + destination);
            }
        }
    }

    private static void rm(String[] args) throws Exception {
        require(args, 3, "rm <boveda> <ruta>");
        try (VaultManager manager = openVault(args[1])) {
            manager.current().fs().delete(vaultPath(args[2]));
            System.out.println("Borrado: " + vaultPath(args[2]));
        }
    }

    private static void mv(String[] args) throws Exception {
        require(args, 4, "mv <boveda> <origen> <destino>");
        try (VaultManager manager = openVault(args[1])) {
            manager.current().fs().rename(vaultPath(args[2]), vaultPath(args[3]));
            System.out.println("Movido a " + vaultPath(args[3]));
        }
    }

    private static void passwd(String[] args) throws Exception {
        require(args, 2, "passwd <boveda>");
        try (VaultManager manager = openVault(args[1])) {
            char[] current = readPassword("Contrasena actual: ");
            char[] next = readPassword("Contrasena nueva: ");
            char[] again = readPassword("Repite la contrasena nueva: ");
            try {
                if (!Arrays.equals(next, again)) {
                    throw new IllegalArgumentException("Las contrasenas nuevas no coinciden");
                }
                if (next.length < MIN_PASSWORD) {
                    throw new IllegalArgumentException(
                            "La contrasena debe tener al menos " + MIN_PASSWORD + " caracteres");
                }
                manager.current().changePassword(current, next);
                System.out.println("Contrasena cambiada.");
            } finally {
                wipe(current);
                wipe(next);
                wipe(again);
            }
        }
    }

    // -------------------------------------------------------------------- apoyo

    private static void mount(String[] args) throws Exception {
        require(args, 2, "mount <boveda> [letra]");
        Path root = Path.of(args[1]);
        Path requested = args.length >= 3 ? Path.of(args[2]) : null;

        try (VaultManager manager = openVault(root.toString())) {
            manager.installShutdownHook();
            Path mounted = manager.mount(requested);
            System.out.println("Montado en " + mounted);
            System.out.println("La unidad desaparece al pulsar Ctrl+C o cerrar esta ventana.");
            new java.util.concurrent.CountDownLatch(1).await();
        }
    }

    private static VaultManager openVault(String directory) throws Exception {
        VaultManager manager = new VaultManager();
        char[] password = readPassword("Contrasena: ");
        try {
            manager.unlock(Path.of(directory), password);
        } catch (Exception e) {
            manager.close();
            throw e;
        } finally {
            wipe(password);
        }
        return manager;
    }

    private static String vaultPath(String raw) {
        try {
            return VaultPath.normalize(raw);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Ruta invalida: " + raw);
        }
    }

    private static void require(String[] args, int count, String usage) {
        if (args.length < count) {
            throw new IllegalArgumentException("Uso: secure-diary " + usage);
        }
    }

    private static char[] readPassword(String prompt) {
        Console console = System.console();
        if (console != null) {
            char[] value = console.readPassword("%s", prompt);
            return value == null ? new char[0] : value;
        }
        System.err.print(prompt);
        System.err.flush();
        try {
            // Lee solo la línea de contraseña para dejar intacta la carga binaria de put.
            ByteArrayOutputStream line = new ByteArrayOutputStream();
            int next;
            while ((next = System.in.read()) != -1 && next != '\n') {
                line.write(next);
            }
            byte[] bytes = line.toByteArray();
            int length = bytes.length;
            if (length > 0 && bytes[length - 1] == '\r') {
                length--;
            }
            var decoded = StandardCharsets.UTF_8.decode(ByteBuffer.wrap(bytes, 0, length));
            char[] password = new char[decoded.remaining()];
            decoded.get(password);
            Arrays.fill(bytes, (byte) 0);
            Arrays.fill(decoded.array(), '\0');
            return password;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static void wipe(char[] data) {
        if (data != null) {
            Arrays.fill(data, '\0');
        }
    }

    private static String message(Throwable error) {
        Throwable current = error;
        while (current.getCause() != null && current.getMessage() == null) {
            current = current.getCause();
        }
        String text = current.getMessage();
        return text == null || text.isBlank() ? current.getClass().getSimpleName() : text;
    }

    private static void usage(PrintStream out) {
        out.println("""
                Secure Diary - boveda de archivos cifrada

                Uso:
                  secure-diary <comando> [argumentos]

                Comandos:
                  create <boveda>                     crea una boveda nueva
                  list   <boveda> [ruta]              lista el contenido
                  info   <boveda> <ruta>              tamano y fecha de una entrada
                  mkdir  <boveda> <ruta>              crea una carpeta
                  put    <boveda> <ruta> <archivo|->  importa un archivo (- = stdin)
                  get    <boveda> <ruta> [archivo|-]  extrae un archivo (- = stdout)
                  rm     <boveda> <ruta>              borra un archivo o carpeta vacia
                  mv     <boveda> <origen> <destino>  renombra o mueve
                  passwd <boveda>                     cambia la contrasena
                  mount  <boveda> [letra]             monta como unidad hasta Ctrl+C
                  backup <boveda> <respaldo-nuevo>     crea y verifica un respaldo cifrado
                  verify-backup <respaldo>            verifica el respaldo y su contenido
                  restore-backup <respaldo> <boveda-nueva> restaura en una carpeta nueva
                  help                                muestra esta ayuda

                Sin argumentos se abre la interfaz grafica.
                Las rutas internas se escriben como /carpeta/nota.txt.
                """);
    }

    /** Expuesto para pruebas y para el menú de la interfaz. */
    public static List<String> commands() {
        return List.of("create", "list", "info", "mkdir", "put", "get", "rm", "mv", "passwd", "mount",
                "backup", "verify-backup", "restore-backup");
    }
}
