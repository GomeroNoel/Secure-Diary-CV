package com.securevault.storage;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class VaultPathTest {

    @Test
    void normalizaSeparadoresYRepeticiones() {
        assertEquals("/a/b", VaultPath.normalize("a/b"));
        assertEquals("/a/b", VaultPath.normalize("/a//b/"));
        assertEquals("/a/b", VaultPath.normalize("\\a\\b"));
        assertEquals("/a", VaultPath.normalize("/a/b/.."));
        assertEquals("/", VaultPath.normalize("."));
        assertEquals("/", VaultPath.normalize(""));
    }

    @Test
    void noPermiteSalirDeLaRaiz() {
        assertThrows(IllegalArgumentException.class, () -> VaultPath.normalize("../fuera"));
        assertThrows(IllegalArgumentException.class, () -> VaultPath.normalize("/a/../../fuera"));
    }

    @Test
    void construyeHijosYPadres() {
        assertEquals("/notas", VaultPath.child("/", "notas"));
        assertEquals("/notas/a.txt", VaultPath.child("/notas", "a.txt"));
        assertEquals("/", VaultPath.parent("/notas"));
        assertEquals("/notas", VaultPath.parent("/notas/a.txt"));
        assertNull(VaultPath.parent("/"));
        assertEquals("a.txt", VaultPath.name("/notas/a.txt"));
        assertTrue(VaultPath.isRoot("/"));
    }

    @Test
    void isInsideDetectaDescendientes() {
        assertTrue(VaultPath.isInside("/a", "/a"));
        assertTrue(VaultPath.isInside("/a", "/a/b/c"));
        assertFalse(VaultPath.isInside("/a", "/ab"));
        assertTrue(VaultPath.isInside("/", "/cualquiera"));
    }

    @Test
    void validaNombres() {
        assertEquals("nota.txt", VaultPath.validateName("nota.txt"));
        assertThrows(IllegalArgumentException.class, () -> VaultPath.validateName("a/b"));
        assertThrows(IllegalArgumentException.class, () -> VaultPath.validateName("a\\b"));
        assertThrows(IllegalArgumentException.class, () -> VaultPath.validateName(".."));
        assertThrows(IllegalArgumentException.class, () -> VaultPath.validateName(" "));
        assertThrows(IllegalArgumentException.class, () -> VaultPath.validateName("a\tb"));
        assertThrows(IllegalArgumentException.class, () -> VaultPath.validateName("x".repeat(256)));
    }
}
