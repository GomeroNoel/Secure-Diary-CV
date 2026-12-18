# Modelo de amenazas

La bóveda protege el contenido y los nombres de archivos ante lectura del directorio cifrado en un disco robado o un proveedor de almacenamiento. Argon2id incrementa el coste de adivinar contraseñas fuera de línea. AES-GCM verifica la autenticidad de los bloques que se leen y del índice cuando se abre.

La estructura exterior revela el número de archivos físicos, sus tamaños y fechas de modificación. Una copia anterior válida puede reemplazar a una versión actual. El formato también permite que la eliminación de bloques finales completos parezca un archivo más corto. La disponibilidad depende de conservar una copia íntegra del directorio de la bóveda.

La bóveda desbloqueada expone texto en claro a la aplicación y, cuando se monta, a los procesos con acceso a la unidad. Malware, capturas de memoria y registradores de teclas quedan fuera del modelo. El borrado de claves aborda las matrices controladas por la aplicación. Java, el sistema operativo o las aplicaciones que acceden a la unidad pueden conservar otras copias.

Trabaja con una sola instancia por directorio. Para hacer una copia consistente, bloquea la bóveda antes de copiarla completa. Los archivos exportados por la CLI quedan en claro en el destino.
