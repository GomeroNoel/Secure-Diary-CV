package com.securevault.storage;

import java.nio.ByteBuffer;
import java.util.List;

/**
 * Sistema de archivos virtual que ve el usuario. Lo implementa {@link VaultFS}
 * sobre archivos cifrados y lo consume tanto la interfaz como el montaje FUSE.
 */
public interface VirtualFS {

    List<String> list(String directory) throws VaultFsException;

    FileInfo stat(String path) throws VaultFsException;

    boolean exists(String path);

    void mkdir(String path) throws VaultFsException;

    void create(String path) throws VaultFsException;

    int read(String path, ByteBuffer destination, long position) throws VaultFsException;

    int write(String path, ByteBuffer source, long position) throws VaultFsException;

    void truncate(String path, long size) throws VaultFsException;

    void delete(String path) throws VaultFsException;

    void rename(String from, String to) throws VaultFsException;

    void renameReplacingFile(String from, String to) throws VaultFsException;
}
