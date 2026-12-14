//! linder-proot: motor de Ubuntu sin root para Linder, escrito en Rust (2026-12-05).
//!
//! Compatible con la línea de comandos que usa `ProotExecutor` (`--rootfs`, `--bind`, `-0`, `--link2symlink`,
//! `--kill-on-exit`, `--kernel-release`, `-w`) y con el cargador `libproot-loader.so` de proot.
//!
//! Diseño: un filtro seccomp detiene SOLO las llamadas que llevan rutas o identidades; el resto corre sin que el
//! motor intervenga. Cada llamada detenida se resuelve en UNA sola parada: se reescribe la ruta y se deja seguir, o
//! se responde directamente (stat, getcwd, readlink, getuid…) anulando la llamada (arm64 conserva el x0 que pone el
//! trazador cuando el número de llamada es -1). Solo `execve` necesita una segunda parada, al salir.

mod exec;
mod paths;
mod sys;

use std::collections::{HashMap, HashSet};
use std::ffi::{c_char, c_int, c_void, CString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use exec::LoadInfo;
use paths::{ProcView, Translator};
use sys::*;

// Números de llamada de arm64.
const NR_SETXATTR: u64 = 5;
const NR_LSETXATTR: u64 = 6;
const NR_GETXATTR: u64 = 8;
const NR_LGETXATTR: u64 = 9;
const NR_LISTXATTR: u64 = 11;
const NR_LLISTXATTR: u64 = 12;
const NR_REMOVEXATTR: u64 = 14;
const NR_LREMOVEXATTR: u64 = 15;
const NR_GETCWD: u64 = 17;
const NR_INOTIFY_ADD_WATCH: u64 = 27;
const NR_MKNODAT: u64 = 33;
const NR_MKDIRAT: u64 = 34;
const NR_UNLINKAT: u64 = 35;
const NR_SYMLINKAT: u64 = 36;
const NR_LINKAT: u64 = 37;
const NR_RENAMEAT: u64 = 38;
const NR_STATFS: u64 = 43;
const NR_TRUNCATE: u64 = 45;
const NR_FACCESSAT: u64 = 48;
const NR_CHDIR: u64 = 49;
const NR_CHROOT: u64 = 51;
const NR_FCHMODAT: u64 = 53;
const NR_FCHOWNAT: u64 = 54;
const NR_FCHOWN: u64 = 55;
const NR_OPENAT: u64 = 56;
const NR_READLINKAT: u64 = 78;
const NR_NEWFSTATAT: u64 = 79;
const NR_FSTAT: u64 = 80;
const NR_UTIMENSAT: u64 = 88;
const NR_SETREGID: u64 = 143;
const NR_SETGID: u64 = 144;
const NR_SETREUID: u64 = 145;
const NR_SETUID: u64 = 146;
const NR_SETRESUID: u64 = 147;
const NR_GETRESUID: u64 = 148;
const NR_SETRESGID: u64 = 149;
const NR_GETRESGID: u64 = 150;
const NR_SETFSUID: u64 = 151;
const NR_SETFSGID: u64 = 152;
const NR_SETGROUPS: u64 = 159;
const NR_UNAME: u64 = 160;
const NR_GETUID: u64 = 174;
const NR_GETEUID: u64 = 175;
const NR_GETGID: u64 = 176;
const NR_GETEGID: u64 = 177;
const NR_CAPSET: u64 = 91;
const NR_SOCKET: u64 = 198;
const NR_BIND: u64 = 200;
const NR_CONNECT: u64 = 203;
const NR_EXECVE: u64 = 221;
const NR_NAME_TO_HANDLE_AT: u64 = 264;
const NR_RENAMEAT2: u64 = 276;
const NR_EXECVEAT: u64 = 281;
const NR_STATX: u64 = 291;
const NR_OPENAT2: u64 = 437;
const NR_FACCESSAT2: u64 = 439;
const NR_FCHMODAT2: u64 = 452;

const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const O_NOFOLLOW: u64 = 0o100000;
const AT_SYMLINK_FOLLOW: u64 = 0x400;
const AT_REMOVEDIR: u64 = 0x200;

const EPERM: i64 = 1;
const EACCES: i64 = 13;
const EEXIST: i64 = 17;
const EXDEV: i64 = 18;
const ERANGE: i64 = 34;
const ENOSYS: i64 = 38;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;

struct Options {
    rootfs: Vec<u8>,
    binds: Vec<(Vec<u8>, Vec<u8>)>,
    fake_root: bool,
    link2symlink: bool,
    kill_on_exit: bool,
    kernel_release: Option<Vec<u8>>,
    cwd: Vec<u8>,
    command: Vec<Vec<u8>>,
    loader: Vec<u8>,
    verbose: bool,
}

/// Identidad que cree tener cada proceso con el root falso (arranca como root). Hace falta recordarla: apt baja
/// privilegios a `_apt` y luego comprueba con getgid/getuid que el cambio se hizo.
#[derive(Clone, Copy)]
struct Creds { r_uid: u32, e_uid: u32, s_uid: u32, fs_uid: u32, r_gid: u32, e_gid: u32, s_gid: u32, fs_gid: u32 }

impl Creds {
    const ROOT: Creds = Creds { r_uid: 0, e_uid: 0, s_uid: 0, fs_uid: 0, r_gid: 0, e_gid: 0, s_gid: 0, fs_gid: 0 };
}

struct Task {
    tgid: i32,
    /// `execve` en curso: se completa en la parada de salida.
    pending_exec: Option<(LoadInfo, Vec<u8>)>,
}

struct Tracer {
    opts: Options,
    tr: Translator,
    tasks: HashMap<i32, Task>,
    /// Tareas recién creadas cuyo SIGSTOP inicial hay que tragar.
    fresh: HashSet<i32>,
    exes: HashMap<i32, Vec<u8>>,
    creds: HashMap<i32, Creds>,
    uid: u32,
    gid: u32,
    page: u64,
    main_pid: i32,
    main_status: Option<i32>,
}

enum Outcome {
    /// Dejar que la llamada siga (con los registros quizá modificados).
    Continue,
    /// Igual, pero detenerse también a la salida (solo execve).
    TraceExit,
    /// No ejecutar la llamada y devolver este valor.
    Emulate(i64),
}

/// Área de trabajo debajo de la pila del proceso para dejar rutas traducidas.
struct Call {
    pid: i32,
    regs: Regs,
    scratch: u64,
    modified: bool,
}

impl Call {
    fn push(&mut self, data: &[u8]) -> Result<u64, i64> {
        let addr = (self.scratch - data.len() as u64) & !15;
        if !write_mem(self.pid, addr, data) { return Err(EFAULT); }
        self.scratch = addr;
        Ok(addr)
    }
    fn push_cstr(&mut self, s: &[u8]) -> Result<u64, i64> {
        let mut v = s.to_vec();
        v.push(0);
        self.push(&v)
    }
    fn arg(&self, i: usize) -> u64 { self.regs.x[i] }
    fn set_arg(&mut self, i: usize, v: u64) {
        self.regs.x[i] = v;
        self.modified = true;
    }
}

fn read_tgid(pid: i32) -> i32 {
    std::fs::read_to_string(format!("/proc/{pid}/status")).ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("Tgid:")).and_then(|l| l[5..].trim().parse().ok()))
        .unwrap_or(pid)
}

fn os(b: &[u8]) -> &Path { Path::new(std::ffi::OsStr::from_bytes(b)) }

fn io_errno(e: &std::io::Error) -> i64 { e.raw_os_error().unwrap_or(EACCES as i32) as i64 }

impl Tracer {
    fn guest_cwd(&self, tid: i32) -> Vec<u8> {
        std::fs::read_link(format!("/proc/{tid}/cwd")).map(|p| self.tr.to_guest(p.as_os_str().as_bytes())).unwrap_or_else(|_| b"/".to_vec())
    }

    fn guest_base(&self, tid: i32, dirfd: i64) -> Result<Vec<u8>, i64> {
        if dirfd as i32 as i64 == AT_FDCWD || dirfd == AT_FDCWD { return Ok(self.guest_cwd(tid)); }
        let link = std::fs::read_link(format!("/proc/{tid}/fd/{}", dirfd as i32)).map_err(|_| 9 /* EBADF */)?;
        Ok(self.tr.to_guest(link.as_os_str().as_bytes()))
    }

    fn translate(&self, tid: i32, dirfd: i64, path: &[u8], follow: bool) -> Result<Vec<u8>, i64> {
        let tgid = self.tasks.get(&tid).map(|t| t.tgid).unwrap_or(tid);
        let view = ProcView { tid, tgid, exes: &self.exes };
        let base = if path.starts_with(b"/") { b"/".to_vec() } else { self.guest_base(tid, dirfd)? };
        self.tr.translate(&base, path, follow, &view)
    }

    /// Traduce el argumento de ruta [path_reg] (relativo a [dirfd_reg] si hay) y lo reescribe en el proceso.
    /// Devuelve la ruta anfitriona, o None si la ruta está vacía (operación sobre el descriptor).
    fn rewrite_path(&self, c: &mut Call, dirfd_reg: Option<usize>, path_reg: usize, follow: bool) -> Result<Option<Vec<u8>>, i64> {
        let addr = c.arg(path_reg);
        if addr == 0 { return Ok(None); }
        let path = read_string(c.pid, addr, 4096).ok_or(EFAULT)?;
        if path.is_empty() { return Ok(None); }
        let dirfd = dirfd_reg.map(|r| c.arg(r) as i64).unwrap_or(AT_FDCWD);
        let host = self.translate(c.pid, dirfd, &path, follow)?;
        if host != path {
            let new_addr = c.push_cstr(&host)?;
            c.set_arg(path_reg, new_addr);
        }
        Ok(Some(host))
    }

    fn handle_enter(&mut self, pid: i32) {
        let Some(regs) = get_regs(pid) else { resume(pid, PTRACE_CONT, 0); return };
        let mut c = Call { pid, regs, scratch: (regs.sp - 256) & !15, modified: false };
        let nr = regs.x[8];
        if self.opts.verbose {
            let path = read_string(pid, regs.x[1], 256).map(|p| String::from_utf8_lossy(&p).into_owned()).unwrap_or_default();
            eprintln!("[linder-proot] {pid}: enter nr {nr} x0={:#x} x1~{path:?}", regs.x[0]);
        }
        let outcome = match self.syscall_enter(&mut c, nr) {
            Ok(o) => o,
            Err(e) => Outcome::Emulate(-e),
        };
        match outcome {
            Outcome::Continue => {
                if c.modified { set_regs(pid, &c.regs); }
                resume(pid, PTRACE_CONT, 0);
            }
            Outcome::TraceExit => {
                if c.modified { set_regs(pid, &c.regs); }
                resume(pid, PTRACE_SYSCALL, 0);
            }
            Outcome::Emulate(value) => {
                if self.opts.verbose { eprintln!("[linder-proot] {pid}: nr {nr} -> {value}"); }
                set_syscall_nr(pid, -1);
                c.regs.x[0] = value as u64;
                set_regs(pid, &c.regs);
                resume(pid, PTRACE_CONT, 0);
            }
        }
    }

    fn syscall_enter(&mut self, c: &mut Call, nr: u64) -> Result<Outcome, i64> {
        let fake = self.opts.fake_root;
        match nr {
            NR_OPENAT => {
                let flags = c.arg(2);
                let follow = flags & O_NOFOLLOW == 0 && !(flags & O_CREAT != 0 && flags & O_EXCL != 0);
                self.rewrite_path(c, Some(0), 1, follow)?;
                Ok(Outcome::Continue)
            }
            NR_OPENAT2 => {
                // `struct open_how` empieza con flags (u64).
                let mut how = [0u8; 8];
                let flags = if read_mem(c.pid, c.arg(2), &mut how) { u64::from_le_bytes(how) } else { 0 };
                let follow = flags & O_NOFOLLOW == 0 && !(flags & O_CREAT != 0 && flags & O_EXCL != 0);
                self.rewrite_path(c, Some(0), 1, follow)?;
                Ok(Outcome::Continue)
            }
            NR_MKDIRAT | NR_MKNODAT => { self.rewrite_path(c, Some(0), 1, false)?; Ok(Outcome::Continue) }
            NR_UNLINKAT => { self.rewrite_path(c, Some(0), 1, false)?; Ok(Outcome::Continue) }
            NR_SYMLINKAT => { self.rewrite_path(c, Some(1), 2, false)?; Ok(Outcome::Continue) }
            NR_RENAMEAT | NR_RENAMEAT2 => {
                self.rewrite_path(c, Some(0), 1, false)?;
                self.rewrite_path(c, Some(2), 3, false)?;
                Ok(Outcome::Continue)
            }
            NR_LINKAT => self.linkat(c),
            NR_READLINKAT => self.readlinkat(c),
            NR_NEWFSTATAT => {
                let flags = c.arg(3);
                let follow = flags & AT_SYMLINK_NOFOLLOW as u64 == 0;
                if !fake { self.rewrite_path(c, Some(0), 1, follow)?; return Ok(Outcome::Continue); }
                let target = match self.rewrite_path(c, Some(0), 1, follow)? {
                    Some(host) => host,
                    None => self.fd_path(c.pid, c.arg(0) as i64),
                };
                self.emulate_stat(c.pid, &target, follow, c.arg(2))
            }
            NR_FSTAT => {
                if !fake { return Ok(Outcome::Continue); }
                let target = self.fd_path(c.pid, c.arg(0) as i64);
                self.emulate_stat(c.pid, &target, true, c.arg(1))
            }
            NR_STATX => {
                let flags = c.arg(2);
                let follow = flags & AT_SYMLINK_NOFOLLOW as u64 == 0;
                let host = self.rewrite_path(c, Some(0), 1, follow)?;
                if !fake { return Ok(Outcome::Continue); }
                let target = host.unwrap_or_else(|| self.fd_path(c.pid, c.arg(0) as i64));
                self.emulate_statx(c.pid, &target, flags, c.arg(3), c.arg(4))
            }
            NR_FACCESSAT => { self.rewrite_path(c, Some(0), 1, true)?; Ok(Outcome::Continue) }
            NR_FACCESSAT2 | NR_FCHMODAT2 => {
                let follow = c.arg(3) & AT_SYMLINK_NOFOLLOW as u64 == 0;
                self.rewrite_path(c, Some(0), 1, follow)?;
                Ok(Outcome::Continue)
            }
            NR_FCHMODAT => { self.rewrite_path(c, Some(0), 1, true)?; Ok(Outcome::Continue) }
            NR_FCHOWNAT => {
                let follow = c.arg(4) & AT_SYMLINK_NOFOLLOW as u64 == 0;
                let host = self.rewrite_path(c, Some(0), 1, follow)?;
                if !fake { return Ok(Outcome::Continue); }
                // Root falso: cambiar de dueño "funciona" siempre que el archivo exista.
                if let Some(h) = host {
                    let exists = if follow { std::fs::metadata(os(&h)).is_ok() } else { std::fs::symlink_metadata(os(&h)).is_ok() };
                    if !exists { return Ok(Outcome::Emulate(-paths::ENOENT)); }
                }
                Ok(Outcome::Emulate(0))
            }
            NR_FCHOWN => Ok(if fake { Outcome::Emulate(0) } else { Outcome::Continue }),
            NR_UTIMENSAT => {
                let follow = c.arg(3) & AT_SYMLINK_NOFOLLOW as u64 == 0;
                self.rewrite_path(c, Some(0), 1, follow)?;
                Ok(Outcome::Continue)
            }
            NR_TRUNCATE | NR_STATFS | NR_CHDIR | NR_CHROOT => {
                if nr == NR_CHROOT {
                    // chroot dentro del Ubuntu: solo se admite "/" (lo que hacen algunos instaladores).
                    let host = self.rewrite_path(c, None, 0, true)?;
                    return Ok(Outcome::Emulate(if host.as_deref().map(|h| self.tr.to_guest(h) == b"/").unwrap_or(false) { 0 } else { -EPERM }));
                }
                self.rewrite_path(c, None, 0, true)?;
                Ok(Outcome::Continue)
            }
            NR_SETXATTR | NR_GETXATTR | NR_LISTXATTR | NR_REMOVEXATTR => { self.rewrite_path(c, None, 0, true)?; Ok(Outcome::Continue) }
            NR_LSETXATTR | NR_LGETXATTR | NR_LLISTXATTR | NR_LREMOVEXATTR => { self.rewrite_path(c, None, 0, false)?; Ok(Outcome::Continue) }
            NR_INOTIFY_ADD_WATCH => { self.rewrite_path(c, None, 1, true)?; Ok(Outcome::Continue) }
            NR_NAME_TO_HANDLE_AT => {
                let follow = c.arg(4) & AT_SYMLINK_FOLLOW != 0;
                self.rewrite_path(c, Some(0), 1, follow)?;
                Ok(Outcome::Continue)
            }
            NR_GETCWD => {
                let mut cwd = self.guest_cwd(c.pid);
                cwd.push(0);
                if cwd.len() as u64 > c.arg(1) { return Ok(Outcome::Emulate(-ERANGE)); }
                if !write_mem(c.pid, c.arg(0), &cwd) { return Ok(Outcome::Emulate(-EFAULT)); }
                Ok(Outcome::Emulate(cwd.len() as i64))
            }
            NR_UNAME => self.uname(c),
            NR_BIND | NR_CONNECT => self.unix_socket(c, nr == NR_CONNECT),
            // Root falso y auditoría (su, login, PAM): como proot, "este kernel no tiene auditoría".
            NR_SOCKET if fake && c.arg(0) == 16 /* AF_NETLINK */ && c.arg(2) == 9 /* NETLINK_AUDIT */ => {
                let tgid = self.tasks.get(&c.pid).map(|t| t.tgid).unwrap_or(c.pid);
                Ok(if self.creds.get(&tgid).map(|k| k.e_uid).unwrap_or(0) == 0 { Outcome::Emulate(-93) } else { Outcome::Continue })
            }
            NR_CAPSET if fake => Ok(Outcome::Emulate(0)),
            NR_EXECVE => self.execve_enter(c),
            NR_EXECVEAT => Ok(Outcome::Emulate(-ENOSYS)),
            NR_GETUID | NR_GETEUID | NR_GETGID | NR_GETEGID | NR_GETRESUID | NR_GETRESGID | NR_SETUID | NR_SETGID
            | NR_SETREUID | NR_SETREGID | NR_SETRESUID | NR_SETRESGID | NR_SETGROUPS | NR_SETFSUID | NR_SETFSGID
                if fake => Ok(Outcome::Emulate(self.creds_call(c, nr))),
            _ => Ok(Outcome::Continue),
        }
    }

    /// getuid/setuid y compañía con el root falso: se responden con la identidad recordada de cada proceso.
    fn creds_call(&mut self, c: &Call, nr: u64) -> i64 {
        let tgid = self.tasks.get(&c.pid).map(|t| t.tgid).unwrap_or(c.pid);
        let mut k = self.creds.get(&tgid).copied().unwrap_or(Creds::ROOT);
        let arg = |i: usize| c.arg(i) as u32;
        let keep = |v: u32| v == u32::MAX; // -1 = no cambiar
        let root = k.e_uid == 0;
        let result: i64 = match nr {
            NR_GETUID => k.r_uid as i64,
            NR_GETEUID => k.e_uid as i64,
            NR_GETGID => k.r_gid as i64,
            NR_GETEGID => k.e_gid as i64,
            NR_GETRESUID | NR_GETRESGID => {
                let v = if nr == NR_GETRESUID { [k.r_uid, k.e_uid, k.s_uid] } else { [k.r_gid, k.e_gid, k.s_gid] };
                for i in 0..3 {
                    if c.arg(i) != 0 && !write_mem(c.pid, c.arg(i), &v[i].to_le_bytes()) { return -EFAULT; }
                }
                0
            }
            NR_SETUID => {
                let u = arg(0);
                if root { k.r_uid = u; k.e_uid = u; k.s_uid = u; k.fs_uid = u; 0 }
                else if u == k.r_uid || u == k.s_uid { k.e_uid = u; k.fs_uid = u; 0 } else { -EPERM }
            }
            NR_SETGID => {
                let g = arg(0);
                if root { k.r_gid = g; k.e_gid = g; k.s_gid = g; k.fs_gid = g; 0 }
                else if g == k.r_gid || g == k.s_gid { k.e_gid = g; k.fs_gid = g; 0 } else { -EPERM }
            }
            NR_SETREUID | NR_SETRESUID => {
                let (r, e, s) = (arg(0), arg(1), if nr == NR_SETRESUID { arg(2) } else { u32::MAX });
                let ok = |v: u32| keep(v) || root || v == k.r_uid || v == k.e_uid || v == k.s_uid;
                if !(ok(r) && ok(e) && ok(s)) { -EPERM } else {
                    if !keep(r) { k.r_uid = r; }
                    if !keep(e) { k.e_uid = e; k.fs_uid = e; }
                    if !keep(s) { k.s_uid = s; } else if nr == NR_SETREUID && (!keep(r) || !keep(e)) { k.s_uid = k.e_uid; }
                    0
                }
            }
            NR_SETREGID | NR_SETRESGID => {
                let (r, e, s) = (arg(0), arg(1), if nr == NR_SETRESGID { arg(2) } else { u32::MAX });
                let ok = |v: u32| keep(v) || root || v == k.r_gid || v == k.e_gid || v == k.s_gid;
                if !(ok(r) && ok(e) && ok(s)) { -EPERM } else {
                    if !keep(r) { k.r_gid = r; }
                    if !keep(e) { k.e_gid = e; k.fs_gid = e; }
                    if !keep(s) { k.s_gid = s; } else if nr == NR_SETREGID && (!keep(r) || !keep(e)) { k.s_gid = k.e_gid; }
                    0
                }
            }
            NR_SETFSUID => { let old = k.fs_uid; if root || [k.r_uid, k.e_uid, k.s_uid].contains(&arg(0)) { k.fs_uid = arg(0); } old as i64 }
            NR_SETFSGID => { let old = k.fs_gid; if root || [k.r_gid, k.e_gid, k.s_gid].contains(&arg(0)) { k.fs_gid = arg(0); } old as i64 }
            NR_SETGROUPS => if root { 0 } else { -EPERM },
            _ => 0,
        };
        self.creds.insert(tgid, k);
        result
    }

    /// Ruta "mágica" de un descriptor del proceso (para fstat y AT_EMPTY_PATH).
    fn fd_path(&self, pid: i32, fd: i64) -> Vec<u8> {
        if fd == AT_FDCWD || fd as i32 as i64 == AT_FDCWD { format!("/proc/{pid}/cwd").into_bytes() } else { format!("/proc/{pid}/fd/{}", fd as i32).into_bytes() }
    }

    fn fix_ids(&self, uid: &mut u32, gid: &mut u32) {
        if *uid == self.uid { *uid = 0; }
        if *gid == self.gid { *gid = 0; }
    }

    /// stat hecho por el motor y escrito directamente en el proceso: una sola parada y con dueño root.
    fn emulate_stat(&self, pid: i32, host: &[u8], follow: bool, buf: u64) -> Result<Outcome, i64> {
        let path = cstring(host);
        let mut st = [0u8; 128];
        let flags = if follow { 0 } else { AT_SYMLINK_NOFOLLOW };
        let r = unsafe { syscall(NR_NEWFSTATAT as i64, AT_FDCWD, path.as_ptr(), st.as_mut_ptr(), flags) };
        if r < 0 { return Ok(Outcome::Emulate(-errno())); }
        let mut uid = u32::from_le_bytes(st[24..28].try_into().unwrap());
        let mut gid = u32::from_le_bytes(st[28..32].try_into().unwrap());
        self.fix_ids(&mut uid, &mut gid);
        st[24..28].copy_from_slice(&uid.to_le_bytes());
        st[28..32].copy_from_slice(&gid.to_le_bytes());
        if !write_mem(pid, buf, &st) { return Ok(Outcome::Emulate(-EFAULT)); }
        Ok(Outcome::Emulate(0))
    }

    fn emulate_statx(&self, pid: i32, host: &[u8], flags: u64, mask: u64, buf: u64) -> Result<Outcome, i64> {
        let path = cstring(host);
        let mut stx = [0u8; 256];
        let flags = flags & !(AT_EMPTY_PATH as u64);
        let r = unsafe { syscall(NR_STATX as i64, AT_FDCWD, path.as_ptr(), flags as i64, mask as i64, stx.as_mut_ptr()) };
        if r < 0 { return Ok(Outcome::Emulate(-errno())); }
        let mut uid = u32::from_le_bytes(stx[20..24].try_into().unwrap());
        let mut gid = u32::from_le_bytes(stx[24..28].try_into().unwrap());
        self.fix_ids(&mut uid, &mut gid);
        stx[20..24].copy_from_slice(&uid.to_le_bytes());
        stx[24..28].copy_from_slice(&gid.to_le_bytes());
        if !write_mem(pid, buf, &stx) { return Ok(Outcome::Emulate(-EFAULT)); }
        Ok(Outcome::Emulate(0))
    }

    fn readlinkat(&self, c: &mut Call) -> Result<Outcome, i64> {
        let path = read_string(c.pid, c.arg(1), 4096).ok_or(EFAULT)?;
        if path.is_empty() { return Ok(Outcome::Emulate(-paths::ENOENT)); }
        let host = self.translate(c.pid, c.arg(0) as i64, &path, false)?;
        let content: Vec<u8> = if let Some(exe) = proc_pid(&host, b"/exe").and_then(|p| self.exes.get(&read_tgid(p))) {
            exe.clone()
        } else {
            let target = std::fs::read_link(os(&host)).map_err(|e| io_errno(&e))?;
            let t = target.as_os_str().as_bytes();
            if host.starts_with(b"/proc/") && t.starts_with(b"/") { self.tr.to_guest(t) } else { t.to_vec() }
        };
        let size = c.arg(3) as usize;
        if size == 0 || (size as i64) < 0 { return Ok(Outcome::Emulate(-EINVAL)); }
        let n = content.len().min(size);
        if !write_mem(c.pid, c.arg(2), &content[..n]) { return Ok(Outcome::Emulate(-EFAULT)); }
        Ok(Outcome::Emulate(n as i64))
    }

    fn linkat(&self, c: &mut Call) -> Result<Outcome, i64> {
        let follow = c.arg(4) & AT_SYMLINK_FOLLOW != 0;
        let old = self.rewrite_path(c, Some(0), 1, follow)?;
        let new = self.rewrite_path(c, Some(2), 3, false)?;
        if !self.opts.link2symlink { return Ok(Outcome::Continue); }
        let (Some(old), Some(new)) = (old, new) else { return Ok(Outcome::Continue) };
        // Android no deja crear enlaces duros a las apps: se intenta y, si no se puede, se copia el archivo
        // (dpkg los usa para respaldos; una copia conserva el contenido igual que el enlace).
        match std::fs::hard_link(os(&old), os(&new)) {
            Ok(()) => return Ok(Outcome::Emulate(0)),
            Err(e) if ![EPERM, EACCES, EXDEV].contains(&io_errno(&e)) => return Ok(Outcome::Emulate(-io_errno(&e))),
            Err(_) => {}
        }
        if std::fs::symlink_metadata(os(&new)).is_ok() { return Ok(Outcome::Emulate(-EEXIST)); }
        let meta = std::fs::symlink_metadata(os(&old)).map_err(|e| io_errno(&e))?;
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(os(&old)).map_err(|e| io_errno(&e))?;
            std::os::unix::fs::symlink(&target, os(&new)).map_err(|e| io_errno(&e))?;
        } else if meta.is_dir() {
            return Ok(Outcome::Emulate(-EPERM));
        } else {
            std::fs::copy(os(&old), os(&new)).map_err(|e| io_errno(&e))?;
            let _ = std::fs::set_permissions(os(&new), meta.permissions());
        }
        Ok(Outcome::Emulate(0))
    }

    fn uname(&self, c: &mut Call) -> Result<Outcome, i64> {
        let Some(release) = &self.opts.kernel_release else { return Ok(Outcome::Continue) };
        let mut buf = [0u8; 390];
        if unsafe { syscall(NR_UNAME as i64, buf.as_mut_ptr()) } < 0 { return Ok(Outcome::Continue); }
        let field = &mut buf[130..195];
        field.fill(0);
        let n = release.len().min(64);
        field[..n].copy_from_slice(&release[..n]);
        if !write_mem(c.pid, c.arg(0), &buf) { return Ok(Outcome::Emulate(-EFAULT)); }
        Ok(Outcome::Emulate(0))
    }

    /// Sockets de dominio Unix con ruta (`sockaddr_un`): la ruta también es del Ubuntu.
    fn unix_socket(&self, c: &mut Call, follow: bool) -> Result<Outcome, i64> {
        let len = c.arg(2) as usize;
        if len <= 3 || len > 110 { return Ok(Outcome::Continue); }
        let mut addr = vec![0u8; len];
        if !read_mem(c.pid, c.arg(1), &mut addr) { return Ok(Outcome::Continue); }
        if u16::from_le_bytes([addr[0], addr[1]]) != 1 || addr[2] != b'/' { return Ok(Outcome::Continue); }
        let path: Vec<u8> = addr[2..].iter().copied().take_while(|&b| b != 0).collect();
        let host = self.translate(c.pid, AT_FDCWD, &path, follow)?;
        if host == path { return Ok(Outcome::Continue); }
        if host.len() > 107 { return Ok(Outcome::Emulate(-paths::ENAMETOOLONG)); }
        let mut new_addr = vec![0u8; 2 + host.len() + 1];
        new_addr[0] = 1;
        new_addr[2..2 + host.len()].copy_from_slice(&host);
        let p = c.push(&new_addr)?;
        c.set_arg(1, p);
        c.set_arg(2, new_addr.len() as u64);
        Ok(Outcome::Continue)
    }

    fn execve_enter(&mut self, c: &mut Call) -> Result<Outcome, i64> {
        let raw_path = read_string(c.pid, c.arg(0), 4096).ok_or(EFAULT)?;
        if raw_path.is_empty() { return Err(paths::ENOENT); }
        let mut user_path = raw_path.clone();
        let mut host = self.translate(c.pid, AT_FDCWD, &user_path, true)?;
        // Guiones `#!`: el intérprete pasa a ser el programa y el guion, su argumento.
        let mut prefix_args: Vec<Vec<u8>> = Vec::new();
        for _ in 0..4 {
            match exec::read_shebang(&host)? {
                None => break,
                Some((interp, arg)) => {
                    let mut new_prefix = vec![interp.clone()];
                    if let Some(a) = arg { new_prefix.push(a); }
                    new_prefix.push(user_path.clone());
                    // Los argumentos previos del guion anterior siguen después.
                    if !prefix_args.is_empty() { prefix_args.remove(0); }
                    new_prefix.extend(prefix_args);
                    prefix_args = new_prefix;
                    user_path = interp;
                    host = self.translate(c.pid, AT_FDCWD, &user_path, true)?;
                }
            }
        }
        let meta = std::fs::metadata(os(&host)).map_err(|e| io_errno(&e))?;
        if meta.is_dir() { return Err(EACCES); }
        let mut elf = exec::read_elf(&host, self.page)?;
        let mut interp_elf = None;
        let mut interp_path = None;
        if let Some(ip) = elf.interp.clone() {
            let ihost = self.translate(c.pid, AT_FDCWD, &ip, true)?;
            let mut ie = exec::read_elf(&ihost, self.page)?;
            exec::add_base(&mut ie, exec::INTERP_PIC_ADDRESS);
            interp_elf = Some(ie);
            interp_path = Some(ip);
        }
        exec::add_base(&mut elf, exec::EXEC_PIC_ADDRESS);
        let exe_guest = self.tr.to_guest(&host);
        let info = LoadInfo { user_path: user_path.clone(), elf, interp_path, interp: interp_elf, raw_path: raw_path.clone() };

        // Nuevo argv si hubo `#!`: [intérprete, arg?, guion, argv[1..]].
        if !prefix_args.is_empty() {
            let mut old_argv: Vec<u64> = Vec::new();
            let mut p = c.arg(1);
            if p != 0 {
                loop {
                    let mut w = [0u8; 8];
                    if !read_mem(c.pid, p, &mut w) { return Err(EFAULT); }
                    let v = u64::from_le_bytes(w);
                    if v == 0 || old_argv.len() > 100_000 { break; }
                    old_argv.push(v);
                    p += 8;
                }
            }
            let mut ptrs: Vec<u64> = Vec::new();
            for a in &prefix_args { ptrs.push(c.push_cstr(a)?); }
            ptrs.extend(old_argv.iter().skip(1));
            ptrs.push(0);
            let bytes: Vec<u8> = ptrs.iter().flat_map(|v| v.to_le_bytes()).collect();
            let argv_addr = c.push(&bytes)?;
            c.set_arg(1, argv_addr);
        }
        let loader = self.opts.loader.clone();
        let la = c.push_cstr(&loader)?;
        c.set_arg(0, la);
        if let Some(t) = self.tasks.get_mut(&c.pid) { t.pending_exec = Some((info, exe_guest)); }
        Ok(Outcome::TraceExit)
    }

    /// El filtro seccomp que Android pone a las apps cancela algunas llamadas que glibc hace siempre
    /// (`set_robust_list`, `setresuid`…) con SIGSYS, y gana sobre el nuestro. Como proot: se responde la llamada aquí
    /// (con la misma lógica que si nos hubiera llegado a nosotros, o "no disponible") y se traga la señal.
    fn handle_sigsys(&mut self, pid: i32) -> bool {
        let mut info = [0u8; 128];
        if unsafe { ptrace(0x4202 /* PTRACE_GETSIGINFO */, pid, std::ptr::null_mut(), info.as_mut_ptr() as *mut c_void) } < 0 { return false; }
        if i32::from_le_bytes(info[8..12].try_into().unwrap()) != 1 /* SYS_SECCOMP */ { return false; }
        let nr = i32::from_le_bytes(info[24..28].try_into().unwrap()) as u64;
        let Some(regs) = get_regs(pid) else { return false };
        let mut c = Call { pid, regs, scratch: (regs.sp - 256) & !15, modified: false };
        let value = match self.syscall_enter(&mut c, nr) {
            Ok(Outcome::Emulate(v)) => v,
            Err(e) => -e,
            // La llamada no se puede reintentar (el filtro la volvería a cancelar): "no disponible".
            Ok(_) => -ENOSYS,
        };
        if let Some(t) = self.tasks.get_mut(&pid) { t.pending_exec = None; }
        let mut regs = regs;
        regs.x[0] = value as u64;
        set_regs(pid, &regs);
        if self.opts.verbose { alog(&format!("SIGSYS {pid}: llamada {nr} -> {value}")); }
        resume(pid, PTRACE_CONT, 0);
        true
    }

    fn handle_exit(&mut self, pid: i32) {
        let pending = self.tasks.get_mut(&pid).and_then(|t| t.pending_exec.take());
        if let Some((info, exe_guest)) = pending {
            if let Some(mut regs) = get_regs(pid) {
                if regs.x[0] == 0 {
                    let (addr, script) = exec::build_script(&info, regs.sp, self.page);
                    if write_mem(pid, addr, &script) {
                        regs.sp = addr;
                        regs.x[0] = addr;
                        set_regs(pid, &regs);
                        let tgid = read_tgid(pid);
                        if let Some(t) = self.tasks.get_mut(&pid) { t.tgid = tgid; }
                        self.exes.insert(tgid, exe_guest);
                    } else {
                        eprintln!("linder-proot: no se pudo preparar el programa (pid {pid})");
                        unsafe { kill(pid, SIGKILL) };
                    }
                }
            }
        }
        resume(pid, PTRACE_CONT, 0);
    }

    fn register(&mut self, pid: i32, parent: Option<i32>) {
        if self.tasks.contains_key(&pid) { return; }
        let tgid = read_tgid(pid);
        self.tasks.insert(pid, Task { tgid, pending_exec: None });
        self.inherit(pid, parent);
    }

    /// Un proceso nuevo hereda el programa y la identidad de su padre (puede llegar antes su SIGSTOP que el aviso
    /// del fork, por eso se repite cuando llega el aviso).
    fn inherit(&mut self, pid: i32, parent: Option<i32>) {
        let tgid = self.tasks.get(&pid).map(|t| t.tgid).unwrap_or(pid);
        let parent = parent.or_else(|| {
            std::fs::read_to_string(format!("/proc/{pid}/status")).ok()
                .and_then(|s| s.lines().find(|l| l.starts_with("PPid:")).and_then(|l| l[5..].trim().parse().ok()))
        });
        if let Some(parent) = parent {
            let ptgid = self.tasks.get(&parent).map(|t| t.tgid).unwrap_or(parent);
            if tgid != ptgid {
                // Solo si falta: el hijo pudo hacer execve/setuid antes de que se procesara el aviso del fork.
                if let Some(exe) = self.exes.get(&ptgid).cloned() { self.exes.entry(tgid).or_insert(exe); }
                if let Some(k) = self.creds.get(&ptgid).copied() { self.creds.entry(tgid).or_insert(k); }
            }
        }
    }

    fn run(&mut self) -> i32 {
        loop {
            let mut status: c_int = 0;
            let pid = unsafe { waitpid(-1, &mut status, WALL) };
            if pid < 0 { break; }
            let exited = status & 0x7f == 0;
            let signaled = ((status & 0x7f) + 1) as i8 >> 1 > 0;
            if signaled && self.opts.verbose {
                alog(&format!("proceso {pid} terminado por la señal {}", status & 0x7f));
            }
            if exited || signaled {
                if let Some(t) = self.tasks.remove(&pid) {
                    if !self.tasks.values().any(|o| o.tgid == t.tgid) { self.exes.remove(&t.tgid); self.creds.remove(&t.tgid); }
                }
                self.fresh.remove(&pid);
                if pid == self.main_pid {
                    self.main_status = Some(if exited { (status >> 8) & 0xff } else { 128 + (status & 0x7f) });
                    if self.opts.kill_on_exit {
                        for &p in self.tasks.keys() { unsafe { kill(p, SIGKILL) }; }
                    }
                }
                if self.tasks.is_empty() { break; }
                continue;
            }
            if status & 0xff != 0x7f { continue; }
            let sig = (status >> 8) & 0xff;
            let event = (status >> 16) & 0xff;
            if !self.tasks.contains_key(&pid) {
                self.register(pid, None);
                if sig == SIGSTOP { resume(pid, PTRACE_CONT, 0); continue; }
            }
            match event {
                PTRACE_EVENT_SECCOMP => self.handle_enter(pid),
                PTRACE_EVENT_FORK | PTRACE_EVENT_VFORK | PTRACE_EVENT_CLONE => {
                    let child = event_msg(pid) as i32;
                    if !self.tasks.contains_key(&child) {
                        self.register(child, Some(pid));
                        self.fresh.insert(child);
                    } else {
                        self.inherit(child, Some(pid));
                    }
                    resume(pid, PTRACE_CONT, 0);
                }
                PTRACE_EVENT_EXEC => {
                    // Si un hilo secundario hizo execve, el kernel le da el tid del líder: mover su estado.
                    let former = event_msg(pid) as i32;
                    if former != pid {
                        if let Some(t) = self.tasks.remove(&former) {
                            let pending = t.pending_exec;
                            self.register(pid, None);
                            if let Some(me) = self.tasks.get_mut(&pid) { me.pending_exec = pending; }
                        }
                    }
                    let waiting = self.tasks.get(&pid).map(|t| t.pending_exec.is_some()).unwrap_or(false);
                    resume(pid, if waiting { PTRACE_SYSCALL } else { PTRACE_CONT }, 0);
                }
                0 if sig == (SIGTRAP | 0x80) => self.handle_exit(pid),
                0 => {
                    if sig == SIGSTOP && self.fresh.remove(&pid) { resume(pid, PTRACE_CONT, 0); continue; }
                    if sig == 31 /* SIGSYS */ && self.handle_sigsys(pid) { continue; }
                    let inject = if sig == SIGTRAP { 0 } else { sig };
                    resume(pid, PTRACE_CONT, inject);
                }
                _ => resume(pid, PTRACE_CONT, 0),
            }
        }
        self.main_status.unwrap_or(1)
    }
}

fn proc_pid(host: &[u8], suffix: &[u8]) -> Option<i32> {
    let inner = host.strip_prefix(b"/proc/")?.strip_suffix(suffix)?;
    std::str::from_utf8(inner).ok()?.parse().ok()
}

/// Filtro seccomp: detiene solo las llamadas que el motor necesita ver.
fn seccomp_filter(opts: &Options) -> Vec<[u8; 8]> {
    let mut nrs: Vec<u64> = vec![
        NR_SETXATTR, NR_LSETXATTR, NR_GETXATTR, NR_LGETXATTR, NR_LISTXATTR, NR_LLISTXATTR, NR_REMOVEXATTR,
        NR_LREMOVEXATTR, NR_GETCWD, NR_INOTIFY_ADD_WATCH, NR_MKNODAT, NR_MKDIRAT, NR_UNLINKAT, NR_SYMLINKAT, NR_LINKAT,
        NR_RENAMEAT, NR_STATFS, NR_TRUNCATE, NR_FACCESSAT, NR_CHDIR, NR_CHROOT, NR_FCHMODAT, NR_FCHOWNAT, NR_OPENAT,
        NR_READLINKAT, NR_NEWFSTATAT, NR_UTIMENSAT, NR_BIND, NR_CONNECT, NR_EXECVE, NR_NAME_TO_HANDLE_AT,
        NR_RENAMEAT2, NR_EXECVEAT, NR_STATX, NR_OPENAT2, NR_FACCESSAT2, NR_FCHMODAT2,
    ];
    if opts.fake_root {
        nrs.extend([NR_SOCKET, NR_CAPSET, NR_FSTAT, NR_FCHOWN, NR_SETREGID, NR_SETGID, NR_SETREUID, NR_SETUID, NR_SETRESUID, NR_GETRESUID,
            NR_SETRESGID, NR_GETRESGID, NR_SETFSUID, NR_SETFSGID, NR_SETGROUPS, NR_GETUID, NR_GETEUID, NR_GETGID, NR_GETEGID]);
    }
    if opts.kernel_release.is_some() { nrs.push(NR_UNAME); }
    fn ins(code: u16, jt: u8, jf: u8, k: u32) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0..2].copy_from_slice(&code.to_le_bytes());
        b[2] = jt;
        b[3] = jf;
        b[4..8].copy_from_slice(&k.to_le_bytes());
        b
    }
    const LD_W_ABS: u16 = 0x20;
    const JEQ_K: u16 = 0x15;
    const RET_K: u16 = 0x06;
    const ALLOW: u32 = 0x7fff_0000;
    const TRACE: u32 = 0x7ff0_0000;
    let n = nrs.len();
    let mut prog = vec![
        ins(LD_W_ABS, 0, 0, 4),                        // arch
        ins(JEQ_K, 1, 0, 0xC000_00B7),                 // AUDIT_ARCH_AARCH64
        ins(RET_K, 0, 0, ALLOW),                       // 32 bits u otra arquitectura: sin tocar
        ins(LD_W_ABS, 0, 0, 0),                        // número de llamada
    ];
    for (i, nr) in nrs.iter().enumerate() {
        // Si coincide, saltar al "TRACE" final.
        prog.push(ins(JEQ_K, (n - i) as u8, 0, *nr as u32));
    }
    prog.push(ins(RET_K, 0, 0, ALLOW));
    prog.push(ins(RET_K, 0, 0, TRACE));
    prog
}

fn parse_args() -> Options {
    let args: Vec<Vec<u8>> = std::env::args_os().skip(1).map(|a| a.as_bytes().to_vec()).collect();
    let mut o = Options {
        rootfs: b"/".to_vec(), binds: Vec::new(), fake_root: false, link2symlink: false, kill_on_exit: false,
        kernel_release: None, cwd: b"/".to_vec(), command: Vec::new(),
        loader: std::env::var_os("PROOT_LOADER").map(|v| v.as_bytes().to_vec()).unwrap_or_default(),
        verbose: std::env::var_os("LINDER_PROOT_VERBOSE").is_some(),
    };
    let mut i = 0;
    let value = |a: &[u8], i: &mut usize, prefix: &[u8]| -> Vec<u8> {
        if a.len() > prefix.len() && a[prefix.len()] == b'=' { a[prefix.len() + 1..].to_vec() } else { *i += 1; args.get(*i).cloned().unwrap_or_default() }
    };
    while i < args.len() {
        let a = args[i].clone();
        if !a.starts_with(b"-") { break; }
        if a.starts_with(b"--rootfs") { o.rootfs = value(&a, &mut i, b"--rootfs"); }
        else if a == b"-r" { o.rootfs = value(&a, &mut i, b"-r"); }
        else if a.starts_with(b"--bind") || a == b"-b" || a.starts_with(b"--mount") || a == b"-m" {
            let prefix: &[u8] = if a.starts_with(b"--bind") { b"--bind" } else if a.starts_with(b"--mount") { b"--mount" } else { &a[..2] };
            let v = value(&a, &mut i, prefix);
            let (host, guest) = match v.iter().position(|&b| b == b':') {
                Some(p) => (v[..p].to_vec(), v[p + 1..].to_vec()),
                None => (v.clone(), v.clone()),
            };
            if Path::new(std::ffi::OsStr::from_bytes(&host)).exists() { o.binds.push((host, guest)); }
        }
        else if a == b"-0" || a == b"--root-id" { o.fake_root = true; }
        else if a == b"--link2symlink" || a == b"-l" { o.link2symlink = true; }
        else if a == b"--kill-on-exit" { o.kill_on_exit = true; }
        else if a.starts_with(b"--kernel-release") { o.kernel_release = Some(value(&a, &mut i, b"--kernel-release")); }
        else if a == b"-w" { o.cwd = value(&a, &mut i, b"-w"); }
        else if a.starts_with(b"--cwd") { o.cwd = value(&a, &mut i, b"--cwd"); }
        else if a == b"--" { i += 1; break; }
        // --sysvipc, -L y otras opciones de proot sin efecto en este motor: se aceptan y se ignoran.
        i += 1;
    }
    o.command = args[i..].to_vec();
    if o.command.is_empty() { o.command = vec![b"/bin/sh".to_vec()]; }
    o
}

fn main() {
    let opts = parse_args();
    if opts.verbose { alog(&format!("inicio: {:?}", opts.command.iter().map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>())); }
    if opts.loader.is_empty() {
        eprintln!("linder-proot: falta PROOT_LOADER (ruta de libproot-loader.so)");
        std::process::exit(1);
    }
    let tr = Translator::new(&opts.rootfs, &opts.binds);
    let filter = seccomp_filter(&opts);
    let empty = HashMap::new();
    let self_view = ProcView { tid: 0, tgid: 0, exes: &empty };
    let host_cwd = tr.translate(b"/", &opts.cwd, true, &self_view).unwrap_or_else(|_| opts.rootfs.clone());
    let argv_c: Vec<CString> = opts.command.iter().map(|a| cstring(a)).collect();
    let mut argv_p: Vec<*const c_char> = argv_c.iter().map(|a| a.as_ptr()).collect();
    argv_p.push(std::ptr::null());
    let cwd_c = cstring(&host_cwd);
    // Igual que proot: PWD apunta a la carpeta invitada inicial (si no, `pwd` de dash muestra la de Android).
    let mut env_c: Vec<CString> = std::env::vars_os()
        .filter(|(k, _)| k.as_bytes() != b"PWD")
        .map(|(k, v)| { let mut e = k.as_bytes().to_vec(); e.push(b'='); e.extend_from_slice(v.as_bytes()); cstring(&e) })
        .collect();
    let mut pwd = b"PWD=".to_vec();
    pwd.extend_from_slice(&opts.cwd);
    env_c.push(cstring(&pwd));
    let mut env_p: Vec<*const c_char> = env_c.iter().map(|e| e.as_ptr()).collect();
    env_p.push(std::ptr::null());

    let pid = unsafe { fork() };
    if pid < 0 {
        eprintln!("linder-proot: fork falló");
        std::process::exit(1);
    }
    if pid == 0 {
        unsafe {
            ptrace(PTRACE_TRACEME, 0, std::ptr::null_mut(), std::ptr::null_mut());
            raise(SIGSTOP);
            // Antes del filtro: después, chdir pasaría por la traducción (y esta ruta ya es de Android).
            chdir(cwd_c.as_ptr());
            prctl(38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0);
            #[repr(C)]
            struct SockFprog { len: u16, filter: *const u8 }
            let flat: Vec<u8> = filter.iter().flatten().copied().collect();
            let prog = SockFprog { len: filter.len() as u16, filter: flat.as_ptr() };
            if prctl(22 /* PR_SET_SECCOMP */, 2 /* SECCOMP_MODE_FILTER */, &prog as *const SockFprog as usize, 0, 0) != 0 {
                let _ = std::io::Write::write_all(&mut std::io::stderr(), b"linder-proot: no se pudo instalar seccomp\n");
                _exit(1);
            }
            execve(argv_c[0].as_ptr(), argv_p.as_ptr(), env_p.as_ptr());
            _exit(127);
        }
    }
    let mut status: c_int = 0;
    unsafe { waitpid(pid, &mut status, WALL) };
    let options = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE
        | PTRACE_O_TRACEEXEC | PTRACE_O_TRACESECCOMP | PTRACE_O_EXITKILL;
    unsafe { ptrace(PTRACE_SETOPTIONS, pid, std::ptr::null_mut(), options as *mut c_void) };
    let mut tracer = Tracer {
        uid: unsafe { getuid() }, gid: unsafe { getgid() }, page: page_size(),
        opts, tr, tasks: HashMap::new(), fresh: HashSet::new(), exes: HashMap::new(), creds: HashMap::new(), main_pid: pid, main_status: None,
    };
    tracer.tasks.insert(pid, Task { tgid: pid, pending_exec: None });
    resume(pid, PTRACE_CONT, 0);
    let code = tracer.run();
    std::process::exit(code);
}
