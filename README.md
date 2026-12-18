# Secure Diary

Bóveda local para Windows desarrollada en Java 21. Cifra los nombres y el contenido de los archivos, permite editar notas con JavaFX y puede montar una bóveda desbloqueada como unidad en el Explorador mediante WinFsp.

## Funciones

- Cifrado autenticado por bloques con AES-256-GCM y derivación de claves con Argon2id.
- Interfaz de escritorio y línea de comandos para gestionar bóvedas.
- Montaje en Windows y bloqueo manual o por inactividad.
- Creación y verificación de respaldos cifrados y restauración en una carpeta nueva.

## Ejecutar desde el código

En Windows con JDK 21 en el PATH, ejecuta:

```powershell
.\mvnw.cmd -B verify
java -jar target/secure-diary.jar
```

Para montar una unidad, instala WinFsp. También puedes desactivar el montaje en la pantalla inicial y usar el editor de notas. Ejecuta `java -jar target/secure-diary.jar help` para ver los comandos disponibles.

En la pantalla principal, **Respaldos…** permite crear, verificar y restaurar copias. Cada copia requiere la contraseña vigente al momento de crearla.

## Diseño

- [Arquitectura y pruebas](doc/arquitectura.md)
- [Formato de la bóveda y los respaldos](doc/formato.md)
- [Modelo de amenazas](doc/amenazas.md)
- [Cómo reportar una vulnerabilidad](SECURITY.md)

Beta de portafolio. Usa datos de ensayo para evaluar el proyecto.

[WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos](https://github.com/winfsp/winfsp).
