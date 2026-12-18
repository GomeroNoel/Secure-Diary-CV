package com.securevault.storage;

/** Metadatos de una entrada de la bóveda. */
public record FileInfo(String path, boolean directory, long size, long mtimeMillis, long inode) {
}
