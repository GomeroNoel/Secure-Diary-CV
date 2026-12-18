package com.securevault.ui;

import com.securevault.core.Vault;
import com.securevault.core.VaultBackup;
import com.securevault.core.VaultManager;
import com.securevault.core.VaultState;
import com.securevault.crypto.KeyDerivation;
import com.securevault.storage.FileInfo;
import com.securevault.storage.VaultPath;
import com.securevault.storage.VirtualFS;
import java.awt.Desktop;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.prefs.Preferences;
import javafx.animation.PauseTransition;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.concurrent.Task;
import javafx.event.ActionEvent;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.Hyperlink;
import javafx.scene.control.ListView;
import javafx.scene.control.PasswordField;
import javafx.scene.control.Separator;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.TextInputDialog;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyCodeCombination;
import javafx.scene.input.KeyCombination;
import javafx.scene.input.KeyEvent;
import javafx.scene.input.MouseEvent;
import javafx.scene.input.ScrollEvent;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.stage.DirectoryChooser;
import javafx.stage.Screen;
import javafx.stage.Stage;
import javafx.util.Duration;

/**
 * UI de escritorio. Todo el trabajo criptografico pesado (Argon2) corre en
 * hilos aparte; el hilo de JavaFX solo pinta.
 */
public final class SecureDiaryApp extends Application {

    private static final Duration AUTO_LOCK_DELAY = Duration.minutes(10);
    private static final String LAST_VAULT = "lastVault";
    private static final String LAST_DRIVE = "lastDrive";
    private static final String MOUNT_ENABLED = "mountEnabled";
    private static final int MIN_PASSWORD = 12;
    private static final long MAX_EDITOR_BYTES = 1024 * 1024;

    private final VaultManager manager = new VaultManager();

    private Stage stage;
    private PauseTransition autoLock;
    private VaultBrowser browser;
    private boolean busy;
    private boolean systemLockPending;
    private WindowsLockEvents windowsEvents;

    @Override
    public void start(Stage stage) {
        this.stage = stage;
        this.autoLock = new PauseTransition(AUTO_LOCK_DELAY);
        this.autoLock.setOnFinished(e -> {
            long activity = manager.mountActivityNanos();
            double remaining = activity == 0 ? 0
                    : AUTO_LOCK_DELAY.toMillis() - (System.nanoTime() - activity) / 1_000_000.0;
            if (remaining > 0) {
                autoLock.setDuration(Duration.millis(remaining));
                autoLock.playFromStart();
            } else {
                Platform.runLater(() -> lockVault(false));
            }
        });

        manager.installShutdownHook();
        windowsEvents = new WindowsLockEvents(() -> Platform.runLater(this::onSystemLock),
                error -> System.getLogger(getClass().getName()).log(System.Logger.Level.WARNING,
                        "No se pudo activar el bloqueo por eventos de Windows", error));
        windowsEvents.start();
        stage.setOnCloseRequest(e -> {
            if (busy || browser != null) {
                e.consume();
                if (!busy) {
                    lockVault(true);
                }
            }
        });
        stage.setMinWidth(560);
        stage.setMinHeight(420);

        showWelcome();
        stage.show();
    }

    @Override
    public void stop() throws IOException {
        windowsEvents.close();
        manager.lock();
    }

    private void onSystemLock() {
        if (busy) {
            systemLockPending = true;
        } else if (browser != null) {
            lockVault(false);
        }
    }

    // ---------------------------------------------------------------- bienvenida

    private void showWelcome() {
        autoLock.stop();
        stage.setTitle("Secure Diary");

        Label title = new Label("Secure Diary");
        title.setStyle("-fx-font-size: 26px; -fx-font-weight: bold;");
        boolean firstRun = lastVault().isBlank();
        Label subtitle = new Label(firstRun ? "Crea una bóveda para proteger tus archivos."
                : "Desbloquea tu bóveda para volver a trabajar.");
        subtitle.setStyle("-fx-text-fill: #555;");

        TextField vaultPath = new TextField(lastVault());
        vaultPath.setPromptText("C:\\Vaults\\diario");
        HBox.setHgrow(vaultPath, Priority.ALWAYS);
        Button browse = new Button("...");
        browse.setOnAction(e -> chooseDirectory(vaultPath));
        HBox pathRow = new HBox(8, new Label("Bóveda"), vaultPath, browse);
        pathRow.setAlignment(Pos.CENTER_LEFT);

        PasswordField password = new PasswordField();
        password.setPromptText("Contraseña");
        password.setMaxWidth(Double.MAX_VALUE);

        Label status = new Label();
        status.setStyle("-fx-text-fill: #b00020;");
        status.setWrapText(true);

        Button unlock = new Button("Desbloquear");
        unlock.setDefaultButton(!firstRun);
        Button create = new Button("Crear bóveda…");
        create.setDefaultButton(firstRun);
        DriveOptions driveOptions = new DriveOptions();
        PauseTransition retryDelay = new PauseTransition();
        int[] failedAttempts = {0};
        retryDelay.setOnFinished(e -> {
            unlock.setDisable(false);
            create.setDisable(false);
        });

        Runnable doUnlock = () -> {
            if (unlock.isDisabled()) {
                return;
            }
            String dir = vaultPath.getText().trim();
            if (dir.isEmpty()) {
                status.setText("Indica la carpeta de la boveda");
                return;
            }
            Path root;
            Path drive;
            try {
                root = localVaultPath(dir);
                drive = driveOptions.selection();
            } catch (IOException | IllegalArgumentException e) {
                status.setText(friendly(e));
                return;
            }
            // PasswordField solo expone String: es una limitacion de JavaFX.
            // Se limpia el campo de inmediato y el char[] se borra al terminar.
            char[] secret = password.getText().toCharArray();
            password.clear();
            status.setText("Desbloqueando bóveda…");
            unlock.setDisable(true);
            create.setDisable(true);
            busy = true;
            Task<Void> task = openVaultTask(root, secret, drive, false);
            task.setOnSucceeded(e -> {
                busy = false;
                showVault(root, drive);
            });
            task.setOnFailed(e -> {
                busy = false;
                if (showPendingMount()) {
                    return;
                }
                systemLockPending = false;
                int seconds = task.getException() instanceof GeneralSecurityException
                        ? Math.min(10, Math.max(0, ++failedAttempts[0] - 2)) : 0;
                String error = friendly(task.getException());
                status.setText(seconds == 0 ? error : error + " Reintenta en " + seconds + " s.");
                retryDelay.setDuration(Duration.seconds(seconds));
                retryDelay.playFromStart();
            });
            startDaemon(task, "unlock");
        };

        unlock.setOnAction(e -> doUnlock.run());
        password.setOnAction(e -> doUnlock.run());
        create.setOnAction(e -> showCreateDialog(vaultPath, create, unlock, status));

        VBox card = new VBox(10, title, subtitle);
        if (firstRun) {
            card.getChildren().addAll(create, new Separator(), new Label("Abrir una bóveda existente"));
        }
        card.getChildren().addAll(pathRow, password, driveOptions, unlock, status);
        if (!firstRun) {
            card.getChildren().add(create);
        }
        Button backups = new Button("Respaldos…");
        backups.disableProperty().bind(unlock.disabledProperty());
        backups.setOnAction(e -> showBackupDialog(vaultPath.getText()));
        card.getChildren().add(backups);
        card.setPadding(new Insets(28));
        card.setMaxWidth(470);
        card.setAlignment(Pos.CENTER_LEFT);

        StackPane root = new StackPane(card);
        root.setPadding(new Insets(20));
        stage.setScene(new Scene(root, 640, 550));
    }

    private void showBackupDialog(String currentPath) {
        Dialog<ButtonType> dialog = new Dialog<>();
        dialog.initOwner(stage);
        dialog.setTitle("Respaldos de la bóveda");
        ButtonType runType = new ButtonType("Ejecutar", ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().getButtonTypes().addAll(runType, ButtonType.CLOSE);
        dialog.getDialogPane().setPrefWidth(540);
        String create = "Crear respaldo";
        String verify = "Verificar respaldo";
        ComboBox<String> mode = new ComboBox<>();
        mode.getItems().addAll(create, verify, "Restaurar respaldo");
        mode.setValue(create);

        TextField source = new TextField(currentPath);
        source.setPromptText("Carpeta de la bóveda o del respaldo");
        Button browse = new Button("Elegir carpeta");
        browse.setOnAction(e -> chooseDirectory(source, dialog.getDialogPane().getScene().getWindow()));
        TextField destination = new TextField();
        destination.setPromptText("Ruta de una carpeta nueva");
        PasswordField password = new PasswordField();
        password.setPromptText("Contraseña de la bóveda o del respaldo");
        Label status = new Label();
        status.setWrapText(true);
        HBox.setHgrow(source, Priority.ALWAYS);
        VBox fields = new VBox(8, mode, new HBox(6, source, browse), destination, password);
        VBox content = new VBox(10, fields, status);
        content.setPadding(new Insets(12));
        dialog.getDialogPane().setContent(content);
        mode.valueProperty().addListener((obs, old, selected) -> {
            destination.setDisable(verify.equals(selected));
            source.setText(create.equals(selected) ? currentPath : "");
            status.setText("");
        });

        Button run = (Button) dialog.getDialogPane().lookupButton(runType);
        var close = dialog.getDialogPane().lookupButton(ButtonType.CLOSE);
        dialog.setOnCloseRequest(e -> {
            if (run.isDisabled()) {
                e.consume();
            }
        });
        run.addEventFilter(ActionEvent.ACTION, e -> {
            e.consume();
            String operation = mode.getValue();
            boolean needsDestination = !verify.equals(operation);
            if (source.getText().isBlank() || password.getText().isEmpty()
                    || (needsDestination && destination.getText().isBlank())) {
                status.setText("Completa la carpeta de origen, la contraseña y el destino cuando corresponda.");
                return;
            }
            Path from;
            Path to;
            try {
                from = Path.of(source.getText().trim());
                to = needsDestination ? Path.of(destination.getText().trim()) : null;
            } catch (IllegalArgumentException error) {
                status.setText(friendly(error));
                return;
            }
            char[] secret = password.getText().toCharArray();
            password.clear();
            run.setDisable(true);
            close.setDisable(true);
            fields.setDisable(true);
            status.setText(operation + "…");
            Task<String> task = new Task<>() {
                @Override
                protected String call() throws Exception {
                    VaultBackup backup = new VaultBackup();
                    try {
                        if (create.equals(operation)) {
                            backup.create(from, to, secret);
                            return "Respaldo creado y verificado.";
                        }
                        if (verify.equals(operation)) {
                            backup.verify(from, secret);
                            return "Respaldo y contenido verificados.";
                        }
                        backup.restore(from, to, secret);
                        return "Bóveda restaurada y verificada. Ábrela desde la carpeta de destino.";
                    } finally {
                        Arrays.fill(secret, '\0');
                    }
                }
            };
            Runnable reset = () -> {
                run.setDisable(false);
                close.setDisable(false);
                fields.setDisable(false);
            };
            task.setOnSucceeded(event -> {
                reset.run();
                status.setText(task.getValue());
            });
            task.setOnFailed(event -> {
                reset.run();
                status.setText(friendly(task.getException()));
            });
            startDaemon(task, "vault-backup");
        });
        dialog.showAndWait();
        password.clear();
    }

    private void showCreateDialog(TextField existingPath, Button create, Button unlock, Label status) {
        Dialog<ButtonType> dialog = new Dialog<>();
        dialog.initOwner(stage);
        dialog.setTitle("Nueva bóveda");
        ButtonType createType = new ButtonType("Crear", ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().getButtonTypes().addAll(createType, ButtonType.CANCEL);
        dialog.getDialogPane().setPrefWidth(540);

        TextField path = new TextField();
        path.setPromptText("C:\\Vaults\\diario");
        GridPane.setHgrow(path, Priority.ALWAYS);
        Button browse = new Button("...");
        browse.setOnAction(e -> chooseDirectory(path));
        DriveOptions driveOptions = new DriveOptions();
        Label explanation = new Label("La carpeta guarda los datos cifrados. La unidad permite abrirlos en el Explorador.");
        explanation.setWrapText(true);

        PasswordField first = new PasswordField();
        first.setPromptText("Mínimo " + MIN_PASSWORD + " caracteres");
        PasswordField second = new PasswordField();
        second.setPromptText("Repite la contraseña");
        GridPane.setHgrow(first, Priority.ALWAYS);
        GridPane.setHgrow(second, Priority.ALWAYS);

        Label error = new Label();
        error.setStyle("-fx-text-fill: #b00020;");
        error.setWrapText(true);

        GridPane grid = new GridPane();
        grid.setHgap(8);
        grid.setVgap(8);
        grid.setPadding(new Insets(12));
        grid.addRow(0, new Label("Carpeta"), path, browse);
        grid.addRow(1, new Label("Contraseña"), first);
        grid.addRow(2, new Label("Confirmar contraseña"), second);
        grid.add(explanation, 1, 3, 2, 1);
        grid.add(driveOptions, 1, 4, 2, 1);
        grid.add(error, 1, 5, 2, 1);
        dialog.getDialogPane().setContent(grid);

        Button createButton = (Button) dialog.getDialogPane().lookupButton(createType);
        createButton.addEventFilter(ActionEvent.ACTION, event -> {
            if (path.getText().isBlank()) {
                error.setText("Indica una carpeta");
                event.consume();
            } else if (first.getText().length() < MIN_PASSWORD) {
                error.setText("La contrasena debe tener al menos " + MIN_PASSWORD + " caracteres");
                event.consume();
            } else if (!first.getText().equals(second.getText())) {
                error.setText("Las contrasenas no coinciden");
                event.consume();
            } else {
                try {
                    localVaultPath(path.getText());
                    driveOptions.selection();
                } catch (IOException | IllegalArgumentException e) {
                    error.setText(friendly(e));
                    event.consume();
                }
            }
        });

        Platform.runLater(first::requestFocus);
        if (dialog.showAndWait().orElse(ButtonType.CANCEL) != createType) {
            return;
        }

        char[] secret = first.getText().toCharArray();
        first.clear();
        second.clear();
        Path root = localVaultPath(path.getText());
        Path drive = driveOptions.requestedDrive();
        status.setText("Creando bóveda…");
        create.setDisable(true);
        unlock.setDisable(true);
        busy = true;
        Task<Void> task = openVaultTask(root, secret, drive, true);
        task.setOnSucceeded(e -> {
            busy = false;
            showVault(root, drive);
        });
        task.setOnFailed(e -> {
            busy = false;
            if (showPendingMount()) {
                return;
            }
            systemLockPending = false;
            create.setDisable(false);
            unlock.setDisable(false);
            if (Files.isRegularFile(root.resolve(Vault.CONFIG_NAME))) {
                existingPath.setText(root.toString());
            }
            status.setText(friendly(task.getException()));
        });
        startDaemon(task, "create");
    }

    private Task<Void> openVaultTask(Path root, char[] secret, Path drive, boolean create) {
        return new Task<>() {
            @Override
            protected Void call() throws Exception {
                try {
                    if (create) {
                        manager.create(root, secret, KeyDerivation.Params.defaults());
                    }
                    manager.unlock(root, secret);
                    if (drive != null) {
                        manager.mount(drive);
                    }
                } catch (Exception e) {
                    try {
                        manager.lock();
                    } catch (IOException cleanup) {
                        e.addSuppressed(cleanup);
                    }
                    throw e;
                } finally {
                    Arrays.fill(secret, '\0');
                }
                return null;
            }
        };
    }

    // -------------------------------------------------------------------- boveda

    private void showVault(Path root, Path drive) {
        var preferences = Preferences.userNodeForPackage(SecureDiaryApp.class);
        preferences.put(LAST_VAULT, root.toString());
        preferences.putBoolean(MOUNT_ENABLED, drive != null);
        if (drive != null) {
            preferences.put(LAST_DRIVE, drive.toString());
        }
        showVault();
    }

    private boolean showPendingMount() {
        if (!manager.isMounted()) {
            return false;
        }
        showVault();
        showError("El estado de la unidad requiere atención",
                new IOException("Cierra los archivos de la unidad y pulsa Bloquear para volver a intentar el desmontaje."));
        return true;
    }

    private void showVault() {
        Vault vault = manager.current();
        if (vault == null || vault.state() != VaultState.UNLOCKED) {
            showWelcome();
            return;
        }
        browser = new VaultBrowser(vault);
        stage.setTitle("Secure Diary - " + vault.root());

        Scene scene = new Scene(browser);
        scene.addEventFilter(KeyEvent.KEY_PRESSED, e -> restartAutoLock());
        scene.addEventFilter(MouseEvent.MOUSE_PRESSED, e -> restartAutoLock());
        scene.addEventFilter(MouseEvent.MOUSE_MOVED, e -> restartAutoLock());
        scene.addEventFilter(ScrollEvent.SCROLL, e -> restartAutoLock());
        scene.getAccelerators().put(
                new KeyCodeCombination(KeyCode.S, KeyCombination.SHORTCUT_DOWN),
                () -> browser.saveQuietly());

        var screen = Screen.getScreensForRectangle(stage.getX(), stage.getY(), 1, 1).stream()
                .findFirst().orElse(Screen.getPrimary()).getVisualBounds();
        stage.setMaximized(false);
        stage.setWidth(1024);
        stage.setHeight(600);
        stage.setX(screen.getMinX() + (screen.getWidth() - stage.getWidth()) / 2);
        stage.setY(screen.getMinY() + (screen.getHeight() - stage.getHeight()) / 2);
        stage.setScene(scene);
        if (systemLockPending) {
            systemLockPending = false;
            lockVault(false);
        } else {
            restartAutoLock();
        }
    }

    private void restartAutoLock() {
        if (!busy) {
            autoLock.setDuration(AUTO_LOCK_DELAY);
            autoLock.playFromStart();
        }
    }

    private void lockVault(boolean closeWindow) {
        if (busy || browser == null) {
            return;
        }
        autoLock.stop();
        if (!browser.saveQuietly()) {
            restartAutoLock();
            return;
        }
        busy = true;
        browser.setDisable(true);
        Task<Void> task = new Task<>() {
            @Override
            protected Void call() throws Exception {
                manager.lock();
                return null;
            }
        };
        task.setOnSucceeded(e -> {
            busy = false;
            systemLockPending = false;
            browser = null;
            if (closeWindow) {
                stage.close();
            } else {
                showWelcome();
            }
        });
        task.setOnFailed(e -> {
            busy = false;
            systemLockPending = false;
            browser.setDisable(false);
            showError("No se pudo bloquear la bóveda", task.getException());
            restartAutoLock();
        });
        startDaemon(task, "lock");
    }

    // -------------------------------------------------------------------- ayudas

    private void chooseDirectory(TextField target) {
        chooseDirectory(target, stage);
    }

    private void chooseDirectory(TextField target, javafx.stage.Window owner) {
        DirectoryChooser chooser = new DirectoryChooser();
        chooser.setTitle("Selecciona una carpeta");
        File chosen = chooser.showDialog(owner);
        if (chosen != null) {
            target.setText(chosen.getAbsolutePath());
        }
    }

    private static Path localVaultPath(String location) {
        Path path = Path.of(location.trim()).toAbsolutePath().normalize();
        if (path.toString().startsWith("\\\\")) {
            throw new IllegalArgumentException("Selecciona una carpeta local del equipo.");
        }
        return path;
    }

    private void showError(String header, Throwable error) {
        String message = error == null || error.getMessage() == null
                ? String.valueOf(error)
                : error.getMessage();
        Alert alert = new Alert(Alert.AlertType.ERROR);
        alert.initOwner(stage);
        alert.setHeaderText(header);
        alert.setContentText(message);
        alert.showAndWait();
    }

    private static String friendly(Throwable error) {
        if (error == null) {
            return "Error desconocido";
        }
        if (error instanceof GeneralSecurityException) {
            return "Contrasena incorrecta o boveda danada";
        }
        if (error instanceof java.nio.file.NoSuchFileException) {
            return error.getMessage();
        }
        String message = error.getMessage();
        return message == null || message.isBlank() ? error.getClass().getSimpleName() : message;
    }

    private static void startDaemon(Task<?> task, String name) {
        Thread thread = new Thread(task, name);
        thread.setDaemon(true);
        thread.start();
    }

    private static String lastVault() {
        return Preferences.userNodeForPackage(SecureDiaryApp.class).get(LAST_VAULT, "");
    }

    private final class DriveOptions extends VBox {
        private final CheckBox mount = new CheckBox("Montar como unidad en el Explorador");
        private final ComboBox<Path> letters = new ComboBox<>();
        private final Label availability = new Label();
        private boolean available;

        DriveOptions() {
            super(6);
            var preferences = Preferences.userNodeForPackage(SecureDiaryApp.class);
            mount.setSelected(preferences.getBoolean(MOUNT_ENABLED, true));
            letters.disableProperty().bind(mount.selectedProperty().not());
            Button retry = new Button("Comprobar WinFsp");
            retry.setOnAction(e -> check(retry));
            Hyperlink installer = new Hyperlink("Instalador oficial de WinFsp");
            installer.setOnAction(e -> getHostServices().showDocument("https://winfsp.dev/rel/"));
            Hyperlink attribution = new Hyperlink("WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos");
            attribution.setWrapText(true);
            attribution.setOnAction(e -> getHostServices().showDocument("https://github.com/winfsp/winfsp"));
            availability.setWrapText(true);
            getChildren().addAll(mount, new HBox(8, letters, retry), availability, installer, attribution);
            check(retry);
        }

        private void check(Button retry) {
            String preferred = letters.getValue() == null
                    ? Preferences.userNodeForPackage(SecureDiaryApp.class).get(LAST_DRIVE, "")
                    : letters.getValue().toString();
            retry.setDisable(true);
            available = false;
            availability.setText("Comprobando WinFsp…");
            Task<List<Path>> task = new Task<>() {
                @Override
                protected List<Path> call() throws IOException {
                    VaultManager.checkMountSupport();
                    return VaultManager.availableDrives();
                }
            };
            task.setOnSucceeded(e -> {
                List<Path> drives = task.getValue();
                letters.getItems().setAll(drives);
                var choice = drives.stream().filter(letter -> letter.toString().equals(preferred))
                        .findFirst().orElse(drives.isEmpty() ? null : drives.getFirst());
                letters.setValue(choice);
                available = true;
                availability.setText(drives.isEmpty() ? "No hay letras de unidad libres."
                        : "WinFsp disponible.");
                retry.setDisable(false);
            });
            task.setOnFailed(e -> {
                availability.setText(friendly(task.getException())
                        + " Puedes continuar con el editor desactivando el montaje.");
                retry.setDisable(false);
            });
            startDaemon(task, "winfsp-check");
        }

        Path selection() throws IOException {
            if (mount.isSelected() && (!available || letters.getValue() == null)) {
                throw new IOException("Para montar la bóveda, comprueba WinFsp y selecciona una letra libre.");
            }
            return requestedDrive();
        }

        Path requestedDrive() {
            return mount.isSelected() ? letters.getValue() : null;
        }
    }

    // ------------------------------------------------------------------ navegador

    private final class VaultBrowser extends BorderPane {

        private final Vault vault;
        private final ListView<String> entries = new ListView<>();
        private final TextArea editor = new TextArea();
        private final Label location = new Label(VaultPath.ROOT);
        private final Label status = new Label();
        private final Button up = new Button("Carpeta anterior");

        private String currentPath = VaultPath.ROOT;
        private String openFile;
        private boolean dirty;

        VaultBrowser(Vault vault) {
            this.vault = vault;
            setPadding(new Insets(8));

            up.setOnAction(e -> goUp());
            Button openEntry = new Button("Abrir");
            openEntry.setDisable(true);
            entries.getSelectionModel().selectedItemProperty().addListener((obs, previous, selected) ->
                    openEntry.setDisable(!canOpenNote(selected)));
            openEntry.setOnAction(e -> openSelected());
            Button newFolder = new Button("Nueva carpeta");
            newFolder.setOnAction(e -> createFolder());
            Button newNote = new Button("Nueva nota");
            newNote.setOnAction(e -> createNote());
            Button delete = new Button("Borrar");
            delete.setOnAction(e -> deleteSelected());
            Button save = new Button("Guardar");
            save.setOnAction(e -> saveQuietly());
            Button lock = new Button("Bloquear");
            lock.setOnAction(e -> lockVault(false));
            Path drive = manager.mountPoint();
            Button explorer = new Button(drive == null ? "Abrir unidad" : "Abrir unidad " + drive);
            explorer.setVisible(drive != null);
            explorer.setManaged(drive != null);
            explorer.setOnAction(e -> {
                try {
                    Desktop.getDesktop().open(drive.toFile());
                } catch (IOException | UnsupportedOperationException error) {
                    showError("No se pudo abrir la unidad", error);
                }
            });

            Region spacer = new Region();
            HBox.setHgrow(spacer, Priority.ALWAYS);
            HBox toolbar = new HBox(6, up, newFolder, newNote, delete, explorer, spacer, save, lock);
            toolbar.setAlignment(Pos.CENTER_LEFT);
            toolbar.setPadding(new Insets(0, 0, 8, 0));

            location.setStyle("-fx-font-weight: bold;");
            entries.setOnMouseClicked(this::onEntryClick);
            entries.setOnKeyPressed(event -> {
                if (event.getCode() == KeyCode.ENTER) {
                    openSelected();
                    event.consume();
                }
            });
            entries.setPrefWidth(270);

            editor.setEditable(false);
            editor.setPromptText("Selecciona un archivo .txt y pulsa Abrir");
            editor.setWrapText(true);
            editor.setStyle("-fx-font-family: Consolas; -fx-font-size: 14px;");
            editor.textProperty().addListener((obs, oldText, newText) -> {
                dirty = true;
                status.setText("Sin guardar");
            });

            VBox left = new VBox(6, location, entries, openEntry);
            VBox.setVgrow(entries, Priority.ALWAYS);
            SplitPane split = new SplitPane(left, editor);
            split.setDividerPositions(0.27);

            setTop(toolbar);
            setCenter(split);
            setBottom(status);
            refresh();
        }

        private void onEntryClick(MouseEvent event) {
            if (event.getClickCount() == 2) {
                openSelected();
            }
        }

        private boolean canOpenNote(String name) {
            if (name == null || !isTextNote(name)) {
                return false;
            }
            try {
                return !vault.fs().stat(VaultPath.child(currentPath, name)).directory();
            } catch (IOException e) {
                return false;
            }
        }

        private void openSelected() {
            String selected = entries.getSelectionModel().getSelectedItem();
            if (selected == null) {
                return;
            }
            if (selected.equals("..")) {
                goUp();
                return;
            }
            String path = VaultPath.child(currentPath, selected);
            try {
                if (vault.fs().stat(path).directory()) {
                    enter(path);
                } else if (isTextNote(selected)) {
                    open(path);
                }
            } catch (Exception e) {
                showError("No se pudo abrir " + path, e);
            }
        }

        private void refresh() {
            try {
                List<String> names = vault.fs().list(currentPath);
                entries.getItems().clear();
                if (!VaultPath.isRoot(currentPath)) {
                    entries.getItems().add("..");
                }
                entries.getItems().addAll(names);
                location.setText(currentPath);
                up.setDisable(VaultPath.isRoot(currentPath));
            } catch (Exception e) {
                showError("No se pudo leer " + currentPath, e);
            }
        }

        private void enter(String path) {
            if (!saveQuietly()) {
                return;
            }
            currentPath = path;
            openFile = null;
            editor.clear();
            editor.setEditable(false);
            dirty = false;
            status.setText("");
            refresh();
        }

        private void goUp() {
            String parent = VaultPath.parent(currentPath);
            if (parent != null) {
                enter(parent);
            }
        }

        private void open(String path) {
            try {
                if (!isTextNote(path)) {
                    return;
                }
                if (!saveQuietly()) {
                    return;
                }
                long size = vault.fs().stat(path).size();
                if (size > MAX_EDITOR_BYTES) {
                    throw new IOException(
                            "El archivo supera 1 MB: usa la CLI para importar/exportar");
                }
                ByteBuffer buffer = ByteBuffer.allocate((int) size);
                int read = vault.fs().read(path, buffer, 0);
                editor.setText(new String(buffer.array(), 0, Math.max(read, 0),
                        StandardCharsets.UTF_8));
                openFile = path;
                dirty = false;
                status.setText(path + " (" + size + " bytes)");
                editor.setEditable(true);
                editor.requestFocus();
            } catch (Exception e) {
                showError("No se pudo abrir " + path, e);
            }
        }

        private boolean saveQuietly() {
            if (!dirty || openFile == null) {
                return true;
            }
            try {
                byte[] data = editor.getText().getBytes(StandardCharsets.UTF_8);
                if (data.length > MAX_EDITOR_BYTES) {
                    throw new IOException("La nota supera el límite de 1 MB.");
                }
                VirtualFS fs = vault.fs();
                fs.write(openFile, ByteBuffer.wrap(data), 0);
                fs.truncate(openFile, data.length);
                dirty = false;
                status.setText("Guardado " + data.length + " bytes en " + openFile);
                return true;
            } catch (Exception e) {
                showError("No se pudo guardar " + openFile, e);
                return false;
            }
        }

        private void createNote() {
            TextInputDialog dialog = new TextInputDialog("nota.txt");
            dialog.initOwner(stage);
            dialog.setTitle("Nueva nota");
            dialog.setHeaderText("Nombre de la nota. Se añade .txt si el nombre no termina en esa extensión.");
            String name = dialog.showAndWait().orElse(null);
            if (name == null || name.isBlank()) {
                return;
            }
            if (!saveQuietly()) {
                return;
            }
            String clean = name.trim();
            if (!isTextNote(clean)) {
                clean = clean + ".txt";
            }
            String path = VaultPath.child(currentPath, clean);
            try {
                vault.fs().create(path);
                refresh();
                entries.getSelectionModel().select(clean);
                open(path);
            } catch (Exception e) {
                showError("No se pudo crear " + path, e);
            }
        }

        private void createFolder() {
            TextInputDialog dialog = new TextInputDialog("carpeta");
            dialog.initOwner(stage);
            dialog.setTitle("Nueva carpeta");
            dialog.setHeaderText("Nombre de la carpeta");
            String name = dialog.showAndWait().orElse(null);
            if (name == null || name.isBlank()) {
                return;
            }
            String path = VaultPath.child(currentPath, name.trim());
            try {
                vault.fs().mkdir(path);
                refresh();
            } catch (Exception e) {
                showError("No se pudo crear " + path, e);
            }
        }

        private void deleteSelected() {
            String selected = entries.getSelectionModel().getSelectedItem();
            if (selected == null || selected.equals("..")) {
                return;
            }
            String path = VaultPath.child(currentPath, selected);
            Alert confirm = new Alert(Alert.AlertType.CONFIRMATION,
                    "Borrar " + selected + "?", ButtonType.CANCEL, ButtonType.OK);
            confirm.initOwner(stage);
            if (confirm.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) {
                return;
            }
            try {
                FileInfo info = vault.fs().stat(path);
                if (info.directory() && !vault.fs().list(path).isEmpty()) {
                    throw new IOException("La carpeta no esta vacia");
                }
                if (path.equals(openFile)) {
                    editor.clear();
                    editor.setEditable(false);
                    openFile = null;
                    dirty = false;
                }
                vault.fs().delete(path);
                refresh();
                status.setText("Borrado " + path);
            } catch (Exception e) {
                showError("No se pudo borrar " + path, e);
            }
        }
    }

    private static boolean isTextNote(String name) {
        return name.toLowerCase(Locale.ROOT).endsWith(".txt");
    }
}
