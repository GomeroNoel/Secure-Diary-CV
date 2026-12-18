# Formato de bóveda v1

| Ruta | Contenido |
| --- | --- |
| `vault.json` | Versión, KDF, parámetros de Argon2id, sal y clave maestra envuelta. |
| `.secure-diary.lock` | Archivo vacío sobre el que se obtiene el bloqueo del sistema operativo. Su presencia en disco no indica una bóveda abierta. |
| `d/.index.sdv` | Índice autenticado de rutas, tipos, identificadores y fechas. |
| `d/<id>.sdv` | Archivo cifrado identificado por 16 bytes aleatorios codificados en hexadecimal. |

## Configuración y claves

`vault.json` tiene los campos `version` (1), `kdf` (`argon2id`), `iterations`, `memoryKiB`, `parallelism`, `salt` y `wrappedMasterKey`. Los últimos dos son Base64. La clave de envoltura se deriva de la contraseña y la sal. AES-256-GCM protege los 64 bytes de la clave maestra con AAD UTF-8 `securevault:masterkey:v1`. Los primeros 32 bytes cifran el contenido y los siguientes 32 cifran el índice.

## Archivo SDV1

| Offset | Tamaño | Campo |
| --- | --- | --- |
| 0 | 4 bytes | Firma ASCII `SDV1` |
| 4 | 1 byte | Versión 1 |
| 5 | 3 bytes | Reservados |
| 8 | 4 bytes | Tamaño de bloque en claro, 32768 en big-endian |
| 12 | 16 bytes | Identificador del archivo |

Tras la cabecera se concatenan los bloques. Cada uno contiene un nonce de 12 bytes, el texto cifrado y una etiqueta GCM de 16 bytes. Cada bloque usa como AAD el identificador seguido por el índice de bloque de 64 bits en big-endian, iniciando en cero. El último bloque puede ser parcial y un archivo vacío solo contiene la cabecera.

## Índice

Las bóvedas nuevas escriben un índice autenticado desde su creación, incluso cuando están vacías. Para desbloquear una bóveda existente deben estar presentes la carpeta de datos, su índice y los archivos referenciados. Si una bóveda vacía de una versión anterior nunca llegó a guardar su índice, consérvala y crea una bóveda nueva en otra carpeta si tienes certeza de que nunca contenía datos.

El índice usa AES-256-GCM con AAD UTF-8 `securevault:index:v1`. El texto UTF-8 empieza con `SDIDX1`. Cada línea siguiente tiene campos delimitados por tabulador. Las carpetas usan `D, ruta, fecha` y los archivos `F, ruta, identificador, fecha`. La fecha se expresa en milisegundos desde la época Unix.

## Respaldo v1

Una copia contiene `vault.json`, el directorio `d` con su índice y los archivos activos, y `manifest.sdb`. El manifiesto cifra y autentica un resumen SHA-256 con la clave del índice y el AAD UTF-8 `securevault:backup:v1`. El resumen está ligado a la configuración de la bóveda y a cada ruta física, longitud y hash, con la configuración primero y las entradas de datos en orden por nombre. Al restaurar se comprueba la copia de trabajo y se publica en un destino nuevo. El archivo de bloqueo se crea al abrir la bóveda restaurada.
