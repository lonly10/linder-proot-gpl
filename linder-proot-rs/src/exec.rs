//! `execve`: Android no deja ejecutar archivos de los datos de la app (W^X), así que, igual que proot, se ejecuta
//! el cargador (`libproot-loader.so`, que sí está en la carpeta de librerías nativas) y se le pasa un "guion" con los
//! `mmap` que debe hacer para cargar el programa ELF del Ubuntu y su intérprete (`ld-linux`).
//!
//! El formato del guion es el de `loader/script.h` de proot (palabras de 64 bits, sin relleno), para reutilizar el
//! mismo cargador.

use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::Path;

pub const EXEC_PIC_ADDRESS: u64 = 0x55_0000_0000;
pub const INTERP_PIC_ADDRESS: u64 = 0x59_0000_0000;

const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_AARCH64: u16 = 183;

const LOAD_ACTION_OPEN_NEXT: u64 = 0;
const LOAD_ACTION_OPEN: u64 = 1;
const LOAD_ACTION_MMAP_FILE: u64 = 2;
const LOAD_ACTION_MMAP_ANON: u64 = 3;
const LOAD_ACTION_MAKE_STACK_EXEC: u64 = 4;
const LOAD_ACTION_START: u64 = 6;

pub const ENOEXEC: i64 = 8;
pub const EACCES: i64 = 13;
pub const ENOENT: i64 = 2;
pub const EISDIR: i64 = 21;

#[derive(Clone, Debug)]
pub struct Mapping {
    pub addr: u64,
    pub length: u64,
    pub prot: u64,
    pub offset: u64,
    pub clear_length: u64,
    pub anonymous: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Elf {
    pub entry: u64,
    pub phoff: u64,
    pub phentsize: u64,
    pub phnum: u64,
    pub is_dyn: bool,
    pub mappings: Vec<Mapping>,
    pub interp: Option<Vec<u8>>,
    pub exec_stack: bool,
}

fn u16_at(b: &[u8], o: usize) -> u16 { u16::from_le_bytes([b[o], b[o + 1]]) }
fn u32_at(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn u64_at(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }

/// Lee la cabecera y los segmentos de un ELF de 64 bits para arm64.
pub fn read_elf(host_path: &[u8], page: u64) -> Result<Elf, i64> {
    let file = File::open(Path::new(std::ffi::OsStr::from_bytes(host_path))).map_err(|e| e.raw_os_error().unwrap_or(2) as i64)?;
    let mut header = [0u8; 64];
    let n = file.read_at(&mut header, 0).map_err(|_| EACCES)?;
    if n < 64 || &header[0..4] != b"\x7fELF" { return Err(ENOEXEC); }
    if header[4] != 2 || header[5] != 1 { return Err(ENOEXEC); } // 64 bits, little endian
    let e_type = u16_at(&header, 16);
    if e_type != ET_EXEC && e_type != ET_DYN { return Err(ENOEXEC); }
    if u16_at(&header, 18) != EM_AARCH64 { return Err(ENOEXEC); }
    let mut elf = Elf {
        entry: u64_at(&header, 24),
        phoff: u64_at(&header, 32),
        phentsize: u16_at(&header, 54) as u64,
        phnum: u16_at(&header, 56) as u64,
        is_dyn: e_type == ET_DYN,
        ..Default::default()
    };
    if elf.phentsize < 56 || elf.phnum == 0 || elf.phnum > 128 { return Err(ENOEXEC); }
    let mut phdrs = vec![0u8; (elf.phentsize * elf.phnum) as usize];
    if file.read_at(&mut phdrs, elf.phoff).map_err(|_| EACCES)? != phdrs.len() { return Err(ENOEXEC); }
    let mask = !(page - 1);
    for i in 0..elf.phnum as usize {
        let p = &phdrs[i * elf.phentsize as usize..];
        let p_type = u32_at(p, 0);
        let flags = u32_at(p, 4);
        let offset = u64_at(p, 8);
        let vaddr = u64_at(p, 16);
        let filesz = u64_at(p, 32);
        let memsz = u64_at(p, 40);
        match p_type {
            PT_LOAD => {
                let start = vaddr & mask;
                let end = (vaddr + filesz + page) & mask;
                let prot = (if flags & PF_R != 0 { PROT_READ } else { 0 })
                    | (if flags & PF_W != 0 { PROT_WRITE } else { 0 })
                    | (if flags & PF_X != 0 { PROT_EXEC } else { 0 });
                let mut m = Mapping { addr: start, length: end - start, prot, offset: offset & mask, clear_length: 0, anonymous: false };
                let mut extra = None;
                if memsz > filesz {
                    m.clear_length = end - vaddr - filesz;
                    let bss_start = end;
                    let bss_end = (vaddr + memsz + page) & mask;
                    if bss_end > bss_start {
                        extra = Some(Mapping { addr: bss_start, length: bss_end - bss_start, prot, offset: 0, clear_length: 0, anonymous: true });
                    }
                }
                elf.mappings.push(m);
                if let Some(e) = extra { elf.mappings.push(e); }
            }
            PT_INTERP => {
                let mut buf = vec![0u8; filesz as usize];
                if file.read_at(&mut buf, offset).map_err(|_| EACCES)? != buf.len() { return Err(EACCES); }
                while buf.last() == Some(&0) { buf.pop(); }
                elf.interp = Some(buf);
            }
            PT_GNU_STACK => elf.exec_stack |= flags & PF_X != 0,
            _ => {}
        }
    }
    if elf.mappings.is_empty() { return Err(ENOEXEC); }
    Ok(elf)
}

pub fn add_base(elf: &mut Elf, base: u64) {
    if !elf.is_dyn || elf.mappings[0].addr != 0 { return; }
    for m in &mut elf.mappings { m.addr += base; }
    elf.entry += base;
}

/// Primera línea `#!intérprete [argumento]` de un guion, si la tiene.
pub fn read_shebang(host_path: &[u8]) -> Result<Option<(Vec<u8>, Option<Vec<u8>>)>, i64> {
    let meta = std::fs::metadata(Path::new(std::ffi::OsStr::from_bytes(host_path))).map_err(|e| e.raw_os_error().unwrap_or(2) as i64)?;
    if meta.is_dir() { return Err(EACCES); }
    let mut file = File::open(Path::new(std::ffi::OsStr::from_bytes(host_path))).map_err(|e| e.raw_os_error().unwrap_or(2) as i64)?;
    let mut buf = [0u8; 256];
    let n = file.read(&mut buf).map_err(|_| EACCES)?;
    if n < 2 || &buf[0..2] != b"#!" { return Ok(None); }
    let line_end = buf[..n].iter().position(|&b| b == b'\n').unwrap_or(n);
    let line = &buf[2..line_end];
    let trimmed: Vec<u8> = line.iter().copied().skip_while(|b| *b == b' ' || *b == b'\t').collect();
    let interp_end = trimmed.iter().position(|&b| b == b' ' || b == b'\t').unwrap_or(trimmed.len());
    let interp = trimmed[..interp_end].to_vec();
    if interp.is_empty() { return Err(ENOEXEC); }
    let rest: Vec<u8> = trimmed[interp_end..].iter().copied().skip_while(|b| *b == b' ' || *b == b'\t').collect();
    let mut arg = rest;
    while matches!(arg.last(), Some(b' ') | Some(b'\t') | Some(b'\r')) { arg.pop(); }
    Ok(Some((interp, if arg.is_empty() { None } else { Some(arg) })))
}

/// Lo que se calculó al entrar al `execve` y se usa al salir.
#[derive(Clone, Debug)]
pub struct LoadInfo {
    /// Ruta invitada del ELF que abre el cargador.
    pub user_path: Vec<u8>,
    pub elf: Elf,
    /// Ruta invitada del intérprete ELF (`ld-linux-aarch64.so.1`).
    pub interp_path: Option<Vec<u8>>,
    pub interp: Option<Elf>,
    /// Ruta original pedida (para `AT_EXECFN`), si difiere de [user_path] (guiones `#!`).
    pub raw_path: Vec<u8>,
}

/// Arma el guion del cargador y lo ubica justo debajo de [sp]. Devuelve (dirección del guion, bytes).
pub fn build_script(info: &LoadInfo, sp: u64, page: u64) -> (u64, Vec<u8>) {
    let s1 = nul(&info.user_path);
    let s2 = info.interp_path.as_ref().map(|p| nul(p)).unwrap_or_default();
    let s3 = if info.raw_path != info.user_path { nul(&info.raw_path) } else { Vec::new() };
    let exec_stack = info.elf.exec_stack || info.interp.as_ref().map(|e| e.exec_stack).unwrap_or(false);
    let padding = ((sp - (s1.len() + s2.len() + s3.len()) as u64) % 16) as usize;
    let strings_size = s1.len() + s2.len() + s3.len() + padding;
    let s1_addr = sp - strings_size as u64;
    let s2_addr = s1_addr + s1.len() as u64;
    let s3_addr = if s3.is_empty() { s1_addr } else { s2_addr + s2.len() as u64 };

    let mut words: Vec<u64> = Vec::new();
    words.extend([LOAD_ACTION_OPEN, s1_addr]);
    push_mappings(&mut words, &info.elf.mappings);
    let entry = if let (Some(interp), Some(_)) = (&info.interp, &info.interp_path) {
        words.extend([LOAD_ACTION_OPEN_NEXT, s2_addr]);
        push_mappings(&mut words, &interp.mappings);
        interp.entry
    } else {
        info.elf.entry
    };
    if exec_stack { words.extend([LOAD_ACTION_MAKE_STACK_EXEC, sp & !(page - 1)]); }
    let phdr = info.elf.phoff + info.elf.mappings[0].addr - info.elf.mappings[0].offset;
    words.extend([LOAD_ACTION_START, sp, entry, phdr, info.elf.phentsize, info.elf.phnum, info.elf.entry, s3_addr]);

    let mut buffer: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    buffer.extend_from_slice(&s1);
    buffer.extend_from_slice(&s2);
    buffer.extend_from_slice(&s3);
    buffer.extend(std::iter::repeat(0u8).take(padding));
    let addr = sp - buffer.len() as u64;
    (addr, buffer)
}

fn push_mappings(words: &mut Vec<u64>, mappings: &[Mapping]) {
    for m in mappings {
        words.extend([
            if m.anonymous { LOAD_ACTION_MMAP_ANON } else { LOAD_ACTION_MMAP_FILE },
            m.addr, m.length, m.prot, m.offset, m.clear_length,
        ]);
    }
}

fn nul(b: &[u8]) -> Vec<u8> {
    let mut v = b.to_vec();
    v.push(0);
    v
}
