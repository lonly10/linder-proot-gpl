# Código fuente GPL de Linder Agent (proot)

Este repositorio contiene el código fuente correspondiente de los componentes con licencia GPL que se distribuyen
dentro de la app **Linder Agent** (Google Play, paquete `com.linderapp.linderagent`). Se publica para cumplir con la
GNU General Public License, versión 2.

El resto de la app Linder Agent no es software libre y no forma parte de este repositorio.

## Contenido

| Carpeta / archivo | Qué es | Licencia |
|---|---|---|
| `proot/` | proot de [termux/proot](https://github.com/termux/proot), commit `c0b2d09`, con los cambios de Linder | GPL-2.0 |
| `linder-cambios.patch` | Diferencia exacta entre el proot original (`c0b2d09`) y la versión de Linder | GPL-2.0 |
| `talloc-2.4.2/` | Biblioteca talloc usada para compilar proot, sin cambios | LGPL-3.0 (ver sus archivos) |
| `build_proot.py` | Script con el que se compila el proot de la app (NDK 27) | GPL-2.0 |
| `LEEME-LINDER.md` | Qué cambió Linder en proot, por qué y cómo se probó | — |
| `linder-proot-rs/` | Motor de Ubuntu reescrito en Rust que usa el cargador de proot | GPL-2.0-or-later |
| `COPYING` | Texto completo de la licencia GPL-2.0 | — |

## Binarios que corresponden a este código

En la app se incluyen como `libproot.so`, `libproot-loader.so`, `libproot-loader32.so` (desde `proot/` y
`talloc-2.4.2/`) y `libproot-rs.so` (desde `linder-proot-rs/`), para `arm64-v8a`.

## Compilar

- **proot (C):** `python build_proot.py` con el Android NDK 27. El script explica las rutas que necesita.
- **Motor en Rust:** en Linux o WSL con `rustup`, define `ANDROID_NDK_TOOLCHAIN` con la ruta
  `toolchains/llvm/prebuilt/<host>` de tu NDK 27 y ejecuta `linder-proot-rs/build.sh`.

## Contacto

Para pedir el código de una versión concreta de la app, abre un issue en este repositorio.
