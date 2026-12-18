package com.securevault;

import com.securevault.cli.Cli;
import com.securevault.ui.SecureDiaryApp;
import javafx.application.Application;

/**
 * Punto de entrada único.
 * Con argumentos: CLI. Sin argumentos: interfaz JavaFX.
 * La clase que lanza JavaFX no extiende Application a propósito, para que
 * funcione también desde un JAR sombreado (requisito de jpackage).
 */
public final class Main {

    private Main() {
    }

    public static void main(String[] args) {
        if (args.length > 0) {
            System.exit(Cli.run(args));
        }
        Application.launch(SecureDiaryApp.class);
    }
}
