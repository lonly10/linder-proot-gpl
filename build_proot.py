"""Compila proot (termux/proot) para Android arm64 con el NDK de Windows, sin make.

Genera:  out/arm64/libproot.so  (proot)
         out/arm64/libproot-loader.so    (loader 64 bits, sin libc)
         out/arm64/libproot-loader32.so  (loader para binarios ARM de 32 bits)
Uso:  python build_proot.py
"""
import os, re, subprocess, sys, glob, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, 'proot', 'src')
OUT = os.path.join(HERE, 'out', 'arm64')
OBJ = os.path.join(HERE, 'out', 'obj')
TALLOC_INC = os.path.join(HERE, 'talloc-2.4.2')
JNI = os.path.join(HERE, '..', '..', 'app', 'src', 'main', 'jniLibs', 'arm64-v8a')
NDK = os.path.join(os.environ['LOCALAPPDATA'], 'Android', 'Sdk', 'ndk', '27.2.12479018', 'toolchains', 'llvm', 'prebuilt', 'windows-x86_64', 'bin')
API = 24
CC = os.path.join(NDK, 'clang.exe')
TARGET = f'--target=aarch64-linux-android{API}'
TARGET32 = f'--target=armv7a-linux-androideabi{API}'
STRIP = os.path.join(NDK, 'llvm-strip.exe')
READELF = os.path.join(NDK, 'llvm-readelf.exe')
EXTRA_CFLAGS = os.environ.get('PROOT_EXTRA_CFLAGS', '').split()


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(' '.join(cmd)); print(r.stdout); print(r.stderr); sys.exit(1)
    return r.stdout


def objects():
    mk = open(os.path.join(SRC, 'GNUmakefile'), encoding='utf-8').read()
    block = mk[mk.index('OBJECTS +='):mk.index('define define_from_arch.h')]
    return [o for o in re.findall(r'([\w/\-]+\.o)', block)]


def main():
    os.makedirs(OUT, exist_ok=True); os.makedirs(OBJ, exist_ok=True)
    version = subprocess.run(['git', '-C', os.path.join(HERE, 'proot'), 'describe', '--tags', '--always', '--dirty', '--abbrev=8'], capture_output=True, text=True).stdout.strip() or 'linder'
    with open(os.path.join(OBJ, 'build.h'), 'w') as f:
        f.write('#ifndef BUILD_H\n#define BUILD_H\n#undef VERSION\n#define VERSION "%s-linder"\n#define HAVE_PROCESS_VM\n#define HAVE_SECCOMP_FILTER\n#endif\n' % version)
    cppflags = ['-D_FILE_OFFSET_BITS=64', '-D_GNU_SOURCE', '-I' + OBJ, '-I' + SRC, '-I' + TALLOC_INC,
                '-DPROOT_UNBUNDLE_LOADER="/linder/unused"']
    cflags = ['-Wall', '-O2', '-fPIE', '-Wno-unused-parameter', '-Wno-gnu-variable-sized-type-not-at-end', '-Wno-error=implicit-function-declaration', '-Wno-error=int-conversion', '-Wno-error=incompatible-pointer-types'] + EXTRA_CFLAGS

    # ---- loaders ----
    loaders = {}
    for name, target, extra in (('loader', TARGET, []), ('loader-m32', TARGET32, ['-mthumb'] if False else [])):
        lcflags = ['-fPIC', '-ffreestanding', '-O2'] + extra
        addr_src = '#include "arch.h"\nLOADER_ADDRESS\n'
        tmp = os.path.join(OBJ, f'addr{name}.c'); open(tmp, 'w').write(addr_src)
        out = run([CC, target, '-E', '-P', '-DNO_LIBC_HEADER', '-I' + SRC, tmp])
        addr = out.strip().splitlines()[-1].strip()
        o1 = os.path.join(OBJ, f'{name}.o'); o2 = os.path.join(OBJ, f'{name}-asm.o')
        run([CC, target] + cppflags + lcflags + ['-c', os.path.join(SRC, 'loader', 'loader.c'), '-o', o1])
        run([CC, target] + cppflags + lcflags + ['-c', os.path.join(SRC, 'loader', 'assembly.S'), '-o', o2])
        exe = os.path.join(OBJ, name)
        run([CC, target, '-o', exe, o1, o2, '-static', '-nostdlib', f'-Wl,--build-id=none,-Ttext={addr},--rosegment,-z,noexecstack'] + (['-Wl,-z,max-page-size=16384'] if name == 'loader' else []))  # 16 KB: requisito de Google Play (2026-12-13)
        loaders[name] = exe
        print('loader', name, 'at', addr)

    # loader-info.c (offset de pokedata_workaround dentro del loader de 64 bits)
    syms = run([READELF, '-s', '-W', loaders['loader']])
    vals = {}
    for line in syms.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[-1] in ('pokedata_workaround', '_start'):
            vals[parts[-1]] = int(parts[1], 16)
    info_c = os.path.join(OBJ, 'loader-info.c')
    open(info_c, 'w').write('#include <unistd.h>\nconst ssize_t offset_to_pokedata_workaround=%d;\n' % (vals['pokedata_workaround'] - vals['_start']))

    # ---- proot ----
    objs = []
    for o in objects():
        c = os.path.join(SRC, o[:-2] + '.c')
        dst = os.path.join(OBJ, o.replace('/', '_'))
        run([CC, TARGET] + cppflags + cflags + ['-c', c, '-o', dst])
        objs.append(dst)
    info_o = os.path.join(OBJ, 'loader-info.o')
    run([CC, TARGET] + cppflags + cflags + ['-c', info_c, '-o', info_o]); objs.append(info_o)
    talloc_dir = os.path.join(OBJ, 'tallocdir'); os.makedirs(talloc_dir, exist_ok=True)
    shutil.copy(os.path.join(JNI, 'libtalloc.so'), os.path.join(talloc_dir, 'libtalloc.so'))
    proot = os.path.join(OUT, 'libproot.so')
    run([CC, TARGET, '-pie', '-o', proot] + objs + ['-L' + talloc_dir, '-ltalloc', '-Wl,-z,noexecstack', '-Wl,-z,max-page-size=16384'])  # 16 KB: requisito de Google Play
    shutil.copy(loaders['loader'], os.path.join(OUT, 'libproot-loader.so'))
    shutil.copy(loaders['loader-m32'], os.path.join(OUT, 'libproot-loader32.so'))
    for f in ('libproot.so', 'libproot-loader.so', 'libproot-loader32.so'):
        run([STRIP, os.path.join(OUT, f)])
    print('OK', version, [ (f, os.path.getsize(os.path.join(OUT, f))) for f in os.listdir(OUT)])


if __name__ == '__main__':
    main()
