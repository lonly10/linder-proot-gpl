# proot de Linder (Ubuntu dentro de la app)

Linder ejecuta Ubuntu sin root con **proot** (https://github.com/termux/proot, licencia **GPL-2.0**).
Esta carpeta contiene el código fuente exacto del proot que se empaqueta en
`app/src/main/jniLibs/arm64-v8a/` (`libproot.so`, `libproot-loader.so`, `libproot-loader32.so`).

> **Licencia:** proot es GPL-2. Si se distribuye la app con este proot, hay que ofrecer el código fuente de proot
> con estas modificaciones (esta carpeta: `proot/`, más `build_proot.py`). No afecta al código del resto de la app.

## Versión

- Base: termux/proot `master` (commit `c0b2d09`, 2026-11), 188 cambios por delante del que traía Linder
  (`4dba3afb`), con mejoras de velocidad de la comunidad.
- Respaldo de los binarios anteriores: `respaldo-proot-original-4dba3afb/`.

## Cambios de Linder (2026-11-30)

Medido en el teléfono: cada vez que proot detiene un programa (ptrace) cuesta ~0,1–0,2 ms, y con el root falso (`-0`)
cada `stat` hacía **dos** detenciones solo para mostrar los archivos como de root.

1. **`syscall/fast_stat.c` (nuevo):** `newfstatat`/`fstatat64`, `fstat` y `statx` se responden en la primera
   pasada: proot hace el `stat` real sobre la ruta ya traducida, deja que las extensiones ajusten el resultado igual
   que antes (evento `STATX_SYSCALL`: dueño root de `fake_id0`, cantidad de enlaces de `link2symlink`), lo escribe
   en la memoria del programa y anula la llamada. Los casos delicados siguen el camino original con segunda pasada:
   enlaces simbólicos, archivos de `link2symlink`, `/proc`, descriptores que no son archivos ni carpetas, programas de
   32 bits y procesos depurados (ptrace).
2. **`getdents64`:** la segunda pasada solo existe para ocultar los archivos `.l2s.*` de `link2symlink` y corregir
   el tipo de los enlaces duros falsos. Ahora proot revisa cada carpeta una vez (caché por dispositivo + inodo +
   fecha de modificación) y se la salta en las carpetas que no tienen ninguno.
3. Enganches: `tracee/event.c` (el filtro ya no fuerza la segunda pasada en esas llamadas), `syscall/syscall.c`
   (intento en la primera pasada; si no se puede, se pide la segunda), `extension/fake_id0`, `link2symlink` y
   `hidden_files` (activan/desactivan la optimización).
4. `PROOT_NO_FAST_STAT=1` desactiva todo lo anterior (vuelve al comportamiento de upstream).

Resultados en Ubuntu dentro de la app (mismo teléfono): `find /usr` 6,6 s → 2,4 s; Node.js arranca 463 → 143 ms;
Python 242 → 135 ms; importar módulos 761 → 468 ms; 20 programas seguidos 245 → 105 ms. Salida idéntica byte a byte
frente al proot anterior en `ls -lnR`/`stat`, y 30 pruebas funcionales (apt, dpkg, pip, git, tar con enlaces duros,
`cp -a`, permisos, `/proc`, `/dev`) correctas.

## Compilar

Requisitos: Android NDK 27 (`%LOCALAPPDATA%\Android\Sdk\ndk\27.2.12479018`) y Python.

```
python build_proot.py
```

Deja los binarios en `out/arm64/`; copiarlos a `app/src/main/jniLibs/arm64-v8a/`.
Con `PROOT_EXTRA_CFLAGS=-DFAST_STAT_DEBUG` se compila con contadores de diagnóstico (salen por stderr al terminar).
`talloc-2.4.2/` solo aporta la cabecera `talloc.h`; la librería es la `libtalloc.so` que ya trae la app.
