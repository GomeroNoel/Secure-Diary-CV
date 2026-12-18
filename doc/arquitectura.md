# Arquitectura

`Main` abre JavaFX cuando se ejecuta sin argumentos y deriva a `Cli` cuando recibe un comando. Ambos usan `VaultManager` para gestionar la bóveda activa.

| Paquete | Responsabilidad |
| --- | --- |
| `crypto` | Deriva una clave con Argon2id, protege la clave maestra y cifra con AES-256-GCM. |
| `storage` | Mantiene el índice de rutas y permite leer y escribir rangos de archivos cifrados. |
| `core` | Crea, desbloquea y bloquea la bóveda. Gestiona el ciclo de vida del montaje. |
| `mount` | Traduce operaciones de FUSE a `VirtualFS` y errores a códigos errno. |
| `ui` y `cli` | Ofrecen acceso al mismo almacenamiento desde JavaFX y la línea de comandos. |

Al desbloquear, `Vault` deriva la clave de envoltura, recupera la clave maestra y abre el índice. Los nombres lógicos se resuelven mediante el índice y los archivos físicos se identifican con valores aleatorios. El almacenamiento cifra y autentica bloques de 32 KiB, por lo que una lectura parcial solo necesita los bloques que intersectan el rango. Cambiar la contraseña vuelve a envolver la clave maestra con una sal nueva.

Cada sesión desbloqueada conserva un bloqueo exclusivo del sistema operativo sobre el archivo de sesión de la bóveda. Al bloquear una unidad desde la interfaz, `VaultManager` solicita el desmontaje, comprueba que desapareció la letra y después cierra el almacenamiento y libera la sesión. La interfaz conserva el estado activo si falla la comprobación y permite reintentar.

La suite Maven cubre criptografía, persistencia, escritura por rangos y ciclo de vida. El montaje real depende del controlador WinFsp y se valida en una sesión de Windows con el controlador instalado.

```powershell
.\mvnw.cmd '-DexcludedGroups=' '-Dtest=WinFspTest' test
```
