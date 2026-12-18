package com.securevault.mount;

import com.securevault.storage.FileInfo;
import com.securevault.storage.VirtualFS;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import jnr.ffi.Pointer;
import ru.serce.jnrfuse.ErrorCodes;
import ru.serce.jnrfuse.FuseFillDir;
import ru.serce.jnrfuse.FuseStubFS;
import ru.serce.jnrfuse.struct.FileStat;
import ru.serce.jnrfuse.struct.FuseFileInfo;
import ru.serce.jnrfuse.struct.Statvfs;

/**
 * Adaptador fino entre FUSE y {@link VirtualFS}.
 *
 * <p>No hay handles ni caché: cada callback abre, opera y cierra su archivo.
 * En Windows eso evita el clásico "no se puede borrar: el archivo está en uso".
 */
public final class FuseFSBridge extends FuseStubFS {

    public static void checkNativeLibrary() {
        new FuseStubFS() {};
    }

    private final VirtualFS fs;
    private final Path backingDirectory;
    private volatile long lastActivityNanos = System.nanoTime();

    public long lastActivityNanos() {
        return lastActivityNanos;
    }

    public FuseFSBridge(VirtualFS fs, Path backingDirectory) {
        if (fs == null) {
            throw new IllegalArgumentException("VirtualFS obligatorio");
        }
        this.fs = fs;
        this.backingDirectory = backingDirectory;
    }

    @Override
    public int statfs(String path, Statvfs stat) {
        try {
            var store = Files.getFileStore(backingDirectory);
            int blockSize = 4096;
            stat.f_bsize.set(blockSize);
            stat.f_frsize.set(blockSize);
            stat.f_blocks.set(store.getTotalSpace() / blockSize);
            stat.f_bfree.set(store.getUnallocatedSpace() / blockSize);
            stat.f_bavail.set(store.getUsableSpace() / blockSize);
            stat.f_namemax.set(255);
            return 0;
        } catch (Exception e) {
            return Errors.toErrno(e);
        }
    }

    @Override
    public int getattr(String path, FileStat stat) {
        try {
            FileInfo info = fs.stat(path);
            stat.st_ino.set(info.inode());
            if (info.directory()) {
                stat.st_mode.set(FileStat.S_IFDIR | 0700);
                stat.st_nlink.set(2);
            } else {
                stat.st_mode.set(FileStat.S_IFREG | 0600);
                stat.st_nlink.set(1);
            }
            stat.st_size.set(info.size());
            long seconds = info.mtimeMillis() / 1000L;
            stat.st_atim.tv_sec.set(seconds);
            stat.st_mtim.tv_sec.set(seconds);
            stat.st_ctim.tv_sec.set(seconds);
            return 0;
        } catch (Exception e) {
            return Errors.toErrno(e);
        }
    }

    @Override
    public int readdir(String path, Pointer buf, FuseFillDir filter, long offset,
            FuseFileInfo fi) {
        try {
            if (!fs.stat(path).directory()) {
                return -ErrorCodes.ENOTDIR();
            }
            filter.apply(buf, ".", null, 0);
            filter.apply(buf, "..", null, 0);
            List<String> names = fs.list(path);
            for (String name : names) {
                filter.apply(buf, name, null, 0);
            }
            return 0;
        } catch (Exception e) {
            return Errors.toErrno(e);
        }
    }

    @Override
    public int open(String path, FuseFileInfo fi) {
        try {
            // O_TRUNC lo materializa el kernel con un truncate() posterior.
            return fs.stat(path).directory() ? -ErrorCodes.EISDIR() : 0;
        } catch (Exception e) {
            return Errors.toErrno(e);
        }
    }

    @Override
    public int flush(String path, FuseFileInfo fi) {
        return 0;
    }

    @Override
    public int release(String path, FuseFileInfo fi) {
        return 0;
    }

    @Override
    public int read(String path, Pointer buf, long size, long offset, FuseFileInfo fi) {
        if (size < 0 || size > Integer.MAX_VALUE || offset < 0) {
            return -ErrorCodes.EINVAL();
        }
        if (size == 0) {
            return 0;
        }
        try {
            ByteBuffer buffer = ByteBuffer.allocate((int) size);
            int count = fs.read(path, buffer, offset);
            lastActivityNanos = System.nanoTime();
            if (count > 0) {
                buf.put(0, buffer.array(), 0, count);
            }
            return Math.max(count, 0);
        } catch (Exception e) {
            return Errors.toErrno(e);
        }
    }

    @Override
    public int write(String path, Pointer buf, long size, long offset, FuseFileInfo fi) {
        if (size < 0 || size > Integer.MAX_VALUE || offset < 0) {
            return -ErrorCodes.EINVAL();
        }
        if (size == 0) {
            return 0;
        }
        try {
            byte[] data = new byte[(int) size];
            buf.get(0, data, 0, data.length);
            int written = fs.write(path, ByteBuffer.wrap(data), offset);
            lastActivityNanos = System.nanoTime();
            return written;
        } catch (Exception e) {
            return Errors.toErrno(e);
        }
    }

    @Override
    public int create(String path, long mode, FuseFileInfo fi) {
        try {
            fs.create(path);
            lastActivityNanos = System.nanoTime();
            return 0;
        } catch (Exception e) {
            return Errors.toErrno(e);
        }
    }

    @Override
    public int mkdir(String path, long mode) {
        try {
            fs.mkdir(path);
            lastActivityNanos = System.nanoTime();
            return 0;
        } catch (Exception e) {
            return Errors.toErrno(e);
        }
    }

    @Override
    public int unlink(String path) {
        try {
            if (fs.stat(path).directory()) {
                return -ErrorCodes.EISDIR();
            }
            fs.delete(path);
            lastActivityNanos = System.nanoTime();
            return 0;
        } catch (Exception e) {
            return Errors.toErrno(e);
        }
    }

    @Override
    public int rmdir(String path) {
        try {
            if (!fs.stat(path).directory()) {
                return -ErrorCodes.ENOTDIR();
            }
            fs.delete(path);
            lastActivityNanos = System.nanoTime();
            return 0;
        } catch (Exception e) {
            return Errors.toErrno(e);
        }
    }

    @Override
    public int rename(String oldPath, String newPath) {
        try {
            fs.renameReplacingFile(oldPath, newPath);
            lastActivityNanos = System.nanoTime();
            return 0;
        } catch (Exception e) {
            return Errors.toErrno(e);
        }
    }

    @Override
    public int truncate(String path, long size) {
        try {
            fs.truncate(path, size);
            lastActivityNanos = System.nanoTime();
            return 0;
        } catch (Exception e) {
            return Errors.toErrno(e);
        }
    }

    @Override
    public int ftruncate(String path, long size, FuseFileInfo fi) {
        return truncate(path, size);
    }
}
