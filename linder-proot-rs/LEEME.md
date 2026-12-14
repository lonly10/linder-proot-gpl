# linder-proot (Rust)

Motor de Ubuntu sin root para Linder, reescrito en Rust (2026-12-05). Reemplazo del proot en C
(`third_party/proot-src`), con la misma línea de comandos y el mismo cargador (`libproot-loader.so`).

**Estado:** motor PREDETERMINADO de la app desde 2026-12-05 (`libproot-rs.so`). Vuelta atrás sin reinstalar: crear
`/etc/linder-proot-c` dentro del Ubuntu hace que la app use el proot en C (`libproot.so`, sigue empaquetado). Ver
`ProotExecutor.enginePath()`.

## Cómo funciona

- Un filtro seccomp detiene solo las llamadas con rutas o identidades; el resto corre sin intervención del motor.
- Cada llamada detenida se resuelve en **una** parada: se reescribe la ruta y se deja seguir, o el motor responde
  directamente (`stat`/`fstat`/`statx` con dueño root, `getcwd`, `readlink`, `getuid`…) anulando la llamada (en arm64
  el kernel conserva el x0 que pone el trazador si el número de llamada es -1). Solo `execve` usa una segunda parada.
- Rutas: se canonicalizan dentro de la raíz invitada (los enlaces absolutos apuntan al Ubuntu), `/proc/self` apunta
  al proceso trazado, `/proc/<pid>/exe` muestra el programa y no el cargador.
- Root falso (`-0`): identidad por proceso (apt baja a `_apt` y lo comprueba), `chown` simulado, auditoría "no
  disponible" (como proot, para `su`/PAM).
- Filtro seccomp de Android para apps: gana sobre el nuestro y cancela con SIGSYS llamadas que glibc hace siempre
  (`set_robust_list`, `setresuid`…). El motor atrapa ese SIGSYS, responde la llamada (misma lógica, o `-ENOSYS`) y
  se traga la señal, como proot. Sin esto, nada arranca dentro de la app (por adb no se nota: la consola no tiene ese
  filtro). Diagnóstico: `LINDER_PROOT_VERBOSE=1` también escribe en logcat (etiqueta `linder-proot`).
- `--link2symlink`: si Android no deja crear un enlace duro, se copia el archivo.

Archivos: `src/main.rs` (bucle y llamadas), `src/paths.rs` (traducción), `src/exec.rs` (ELF, `#!`, guion del
cargador), `src/sys.rs` (ptrace y memoria).

## Falta respecto al proot en C

Programas ARM de 32 bits, `--sysvipc`, ptrace dentro de Ubuntu (`strace`, `gdb`), `SO_PEERCRED`, `execveat`,
sockets Unix con rutas de más de 107 bytes.

## Compilar (desde WSL Ubuntu, con rustup y el target `aarch64-linux-android`)

```
wsl -d Ubuntu --exec bash third_party/linder-proot-rs/build.sh
```

Deja `out/libproot-rs.so`; copiarlo a `app/src/main/jniLibs/arm64-v8a/`. El enlazador es `ndk-cc.sh` (clang de WSL +
sysroot del NDK 27 + `ld.lld` de Rust). `LINDER_PROOT_VERBOSE=1` muestra cada llamada interceptada.

## Pruebas (2026-12-05, teléfono d850f2050502, Ubuntu base 24.04.4 en /data/local/tmp/ub)

- 2 baterías funcionales (id, pwd, stat, readlink, guiones `#!`, enlaces duros y simbólicos, chown, bash, tar con
  enlaces duros, find, dpkg, perl, Python con 16 hilos, git, cp -a, /proc, /dev, su, curl HTTPS): salida idéntica
  byte a byte al proot en C, 3 veces seguidas.
- `apt-get update` + instalar python3, git, curl, ca-certificates, nodejs y python3-pip solo con este motor: bien.
- Velocidad (mejor de 3, ms, C → Rust): find /usr 1081 → 495; 20 programas 152 → 119; python3 -c pass 155 → 119;
  importar módulos 716 → 638; node -e 0 524 → 494; git status 108 → 92; tar czf 218 → 182; dpkg -l 105 → 85;
  ls -lR 529 → 443; pip --version 2183 → 2012; apt-cache search 3121 → 3083.

Licencia: GPL-2.0-or-later (usa el formato del cargador de proot y lo distribuye junto a él).
