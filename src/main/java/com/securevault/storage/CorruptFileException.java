package com.securevault.storage;

import java.io.IOException;

/** El archivo físico no tiene la estructura esperada o no se puede descifrar. */
public class CorruptFileException extends IOException {

    private static final long serialVersionUID = 1L;

    public CorruptFileException(String message) {
        super(message);
    }

    public CorruptFileException(String message, Throwable cause) {
        super(message, cause);
    }
}
