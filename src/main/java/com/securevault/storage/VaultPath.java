package com.securevault.storage;

import java.util.ArrayList;
import java.util.List;

/**
 * Rutas internas de la bóveda: siempre absolutas, con "/" como separador y sin
 * "." ni "..". Son rutas virtuales, no rutas del disco.
 */
public final class VaultPath {

    public static final String ROOT = "/";
    public static final int MAX_NAME = 255;
    public static final int MAX_LENGTH = 4096;

    private VaultPath() {
    }

    /** Normaliza y valida una ruta. Lanza IllegalArgumentException si sale de la raíz. */
    public static String normalize(String path) {
        if (path == null || path.isBlank()) {
            return ROOT;
        }
        StringBuilder out = new StringBuilder();
        for (String part : path.replace('\\', '/').split("/")) {
            if (part.isEmpty() || part.equals(".")) {
                continue;
            }
            if (part.indexOf('\0') >= 0) {
                throw new IllegalArgumentException("La ruta contiene un caracter nulo");
            }
            if (part.equals("..")) {
                if (out.length() == 0) {
                    throw new IllegalArgumentException("La ruta sale de la bóveda: " + path);
                }
                int cut = out.lastIndexOf("/");
                out.setLength(Math.max(cut, 0));
                continue;
            }
            out.append('/').append(part);
        }
        String normalized = out.length() == 0 ? ROOT : out.toString();
        if (normalized.length() > MAX_LENGTH) {
            throw new IllegalArgumentException("La ruta es demasiado larga");
        }
        return normalized;
    }

    public static String child(String parent, String name) {
        String base = normalize(parent);
        validateName(name);
        String result = ROOT.equals(base) ? ROOT + name : base + "/" + name;
        if (result.length() > MAX_LENGTH) {
            throw new IllegalArgumentException("La ruta es demasiado larga");
        }
        return result;
    }

    public static String parent(String path) {
        String normalized = normalize(path);
        if (ROOT.equals(normalized)) {
            return null;
        }
        int cut = normalized.lastIndexOf('/');
        return cut <= 0 ? ROOT : normalized.substring(0, cut);
    }

    public static String name(String path) {
        String normalized = normalize(path);
        if (ROOT.equals(normalized)) {
            return "";
        }
        return normalized.substring(normalized.lastIndexOf('/') + 1);
    }

    public static boolean isRoot(String path) {
        return ROOT.equals(normalize(path));
    }

    /** Devuelve true si {@code path} es {@code ancestor} o está dentro de él. */
    public static boolean isInside(String ancestor, String path) {
        String parent = normalize(ancestor);
        String candidate = normalize(path);
        if (parent.equals(candidate)) {
            return true;
        }
        return ROOT.equals(parent) || candidate.startsWith(parent + "/");
    }

    public static List<String> split(String path) {
        String normalized = normalize(path);
        List<String> parts = new ArrayList<>();
        if (ROOT.equals(normalized)) {
            return parts;
        }
        for (String part : normalized.substring(1).split("/")) {
            parts.add(part);
        }
        return parts;
    }

    /** Un nombre de entrada no puede contener separadores ni caracteres de control. */
    public static String validateName(String name) {
        if (name == null) {
            throw new IllegalArgumentException("El nombre no puede ser nulo");
        }
        if (name.isBlank()) {
            throw new IllegalArgumentException("El nombre no puede estar vacío");
        }
        if (name.equals(".") || name.equals("..")) {
            throw new IllegalArgumentException("Nombre reservado: " + name);
        }
        if (name.length() > MAX_NAME) {
            throw new IllegalArgumentException("El nombre supera " + MAX_NAME + " caracteres");
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c == '/' || c == '\\' || c == '\0' || c < 0x20) {
                throw new IllegalArgumentException("Caracter no permitido en el nombre: " + name);
            }
        }
        return name;
    }
}
