package com.securevault.mount;

import com.securevault.storage.VaultFsException;
import ru.serce.jnrfuse.ErrorCodes;

/** Traduce excepciones de Java a los negativos de errno que espera FUSE. */
final class Errors {

    private Errors() {
    }

    static int toErrno(Throwable error) {
        if (error instanceof VaultFsException fs) {
            return -switch (fs.errno()) {
                case ENOENT -> ErrorCodes.ENOENT();
                case EIO -> ErrorCodes.EIO();
                case EACCES -> ErrorCodes.EACCES();
                case EEXIST -> ErrorCodes.EEXIST();
                case ENOTDIR -> ErrorCodes.ENOTDIR();
                case EISDIR -> ErrorCodes.EISDIR();
                case EINVAL -> ErrorCodes.EINVAL();
                case ENOSPC -> ErrorCodes.ENOSPC();
                case ENOTEMPTY -> ErrorCodes.ENOTEMPTY();
                case ENOTSUP -> ErrorCodes.ENOTSUP();
            };
        }
        if (error instanceof IllegalArgumentException) {
            return -ErrorCodes.EINVAL();
        }
        return -ErrorCodes.EIO();
    }
}
