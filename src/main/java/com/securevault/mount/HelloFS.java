package com.securevault.mount;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import jnr.ffi.Pointer;
import ru.serce.jnrfuse.ErrorCodes;
import ru.serce.jnrfuse.FuseFillDir;
import ru.serce.jnrfuse.FuseStubFS;
import ru.serce.jnrfuse.struct.FileStat;
import ru.serce.jnrfuse.struct.FuseFileInfo;

/**
 * Sistema de archivos de juguete para validar WinFsp + jnr-fuse antes de
 * conectar la bóveda real. Una unidad con un único archivo de texto.
 *
 * <p>Se puede ejecutar con {@code -Dsecurevault.fuse.debug=true} para ver las
 * operaciones que llegan desde el kernel.
 */
public final class HelloFS extends FuseStubFS {

    private static final byte[] CONTENT =
            "hola desde Secure Diary\n".getBytes(StandardCharsets.UTF_8);

    @Override
    public int getattr(String path, FileStat stat) {
        if ("/".equals(path)) {
            stat.st_mode.set(FileStat.S_IFDIR | 0755);
            stat.st_nlink.set(2);
            return 0;
        }
        if ("/hola.txt".equals(path)) {
            stat.st_mode.set(FileStat.S_IFREG | 0444);
            stat.st_nlink.set(1);
            stat.st_size.set(CONTENT.length);
            return 0;
        }
        return -ErrorCodes.ENOENT();
    }

    @Override
    public int readdir(String path, Pointer buf, FuseFillDir filter, long offset,
            FuseFileInfo fi) {
        if (!"/".equals(path)) {
            return -ErrorCodes.ENOENT();
        }
        filter.apply(buf, ".", null, 0);
        filter.apply(buf, "..", null, 0);
        filter.apply(buf, "hola.txt", null, 0);
        return 0;
    }

    @Override
    public int read(String path, Pointer buf, long size, long offset, FuseFileInfo fi) {
        if (!"/hola.txt".equals(path)) {
            return -ErrorCodes.ENOENT();
        }
        if (offset >= CONTENT.length) {
            return 0;
        }
        int count = (int) Math.min(size, CONTENT.length - offset);
        buf.put(0, CONTENT, (int) offset, count);
        return count;
    }

    public static void main(String[] args) {
        if (args.length != 1) {
            System.err.println("Uso: HelloFS <letra libre, por ejemplo Z:\\>");
            return;
        }
        boolean debug = Boolean.getBoolean("securevault.fuse.debug");
        HelloFS fs = new HelloFS();
        try {
            fs.mount(Path.of(args[0]), true, debug, new String[0]);
        } finally {
            fs.umount();
        }
    }
}
