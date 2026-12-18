package com.securevault.storage;

import java.io.IOException;

/**
 * Error del sistema de archivos virtual con un errno POSIX asociado, para que
 * el puente FUSE devuelva el código exacto que espera el kernel.
 */
public class VaultFsException extends IOException {

    private static final long serialVersionUID = 1L;

    public enum Errno {
        ENOENT(2),
        EIO(5),
        EACCES(13),
        EEXIST(17),
        ENOTDIR(20),
        EISDIR(21),
        EINVAL(22),
        ENOSPC(28),
        ENOTEMPTY(39),
        ENOTSUP(95);

        private final int code;

        Errno(int code) {
            this.code = code;
        }

        public int code() {
            return code;
        }
    }

    private final Errno errno;

    public VaultFsException(Errno errno, String message) {
        super(message);
        this.errno = errno;
    }

    public VaultFsException(Errno errno, String message, Throwable cause) {
        super(message, cause);
        this.errno = errno;
    }

    public Errno errno() {
        return errno;
    }
}
