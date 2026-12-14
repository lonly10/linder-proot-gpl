//! Traducción de rutas entre el Ubuntu "invitado" y el Android "anfitrión".
//!
//! Una ruta invitada se canonicaliza componente a componente resolviendo los enlaces simbólicos DENTRO de la raíz
//! invitada (un enlace absoluto `/etc/alternatives/x` apunta al Ubuntu, no al Android), y luego se traduce con la
//! vinculación (`--bind`) de prefijo más largo.

use std::collections::HashMap;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct Binding {
    /// Ruta en Android (sin barra final, salvo "/").
    pub host: Vec<u8>,
    /// Ruta en el Ubuntu (sin barra final, salvo "/").
    pub guest: Vec<u8>,
}

pub struct Translator {
    /// Ordenadas de la ruta invitada más larga a la más corta.
    by_guest: Vec<Binding>,
    /// Ordenadas de la ruta anfitriona más larga a la más corta.
    by_host: Vec<Binding>,
}

pub const ENOENT: i64 = 2;
pub const ELOOP: i64 = 40;
pub const ENAMETOOLONG: i64 = 36;
pub const ENOTDIR: i64 = 20;

fn trim(mut p: Vec<u8>) -> Vec<u8> {
    while p.len() > 1 && p.ends_with(b"/") { p.pop(); }
    if p.is_empty() { p.push(b'/'); }
    p
}

/// `prefix` es prefijo de `path` en límite de componente.
fn has_prefix(path: &[u8], prefix: &[u8]) -> bool {
    if prefix == b"/" { return path.starts_with(b"/"); }
    path.starts_with(prefix) && (path.len() == prefix.len() || path[prefix.len()] == b'/')
}

fn join(base: &[u8], rest: &[u8]) -> Vec<u8> {
    if rest.is_empty() { return base.to_vec(); }
    let mut out = base.to_vec();
    if !out.ends_with(b"/") { out.push(b'/'); }
    out.extend_from_slice(rest.strip_prefix(b"/").unwrap_or(rest));
    out
}

/// Información del proceso que hace la llamada, para resolver `/proc/self` y `/proc/<pid>/exe`.
pub struct ProcView<'a> {
    pub tid: i32,
    pub tgid: i32,
    /// Ruta invitada del programa de cada proceso trazado (lo que debe ver `/proc/<pid>/exe`).
    pub exes: &'a HashMap<i32, Vec<u8>>,
}

impl Translator {
    pub fn new(rootfs: &[u8], binds: &[(Vec<u8>, Vec<u8>)]) -> Translator {
        let mut all = vec![Binding { host: trim(rootfs.to_vec()), guest: b"/".to_vec() }];
        for (host, guest) in binds {
            let host = trim(host.clone());
            let guest = trim(guest.clone());
            // La última vinculación a la misma ruta invitada gana (como proot).
            all.retain(|b| b.guest != guest);
            all.push(Binding { host, guest });
        }
        let mut by_guest = all.clone();
        by_guest.sort_by(|a, b| b.guest.len().cmp(&a.guest.len()));
        // /proc/<pid>/cwd y /proc/<pid>/fd dan la ruta REAL (p. ej. /data/data/<app>/...), mientras que las
        // vinculaciones llegan como las da Android (/data/user/0/<app>/...). Sin este alias, getcwd devolvía la ruta
        // anfitriona y toda ruta relativa tras un `cd` fallaba (git clone, mkdir -p).
        let mut by_host = all.clone();
        for b in &all {
            if let Ok(real) = std::fs::canonicalize(std::path::Path::new(std::ffi::OsStr::from_bytes(&b.host))) {
                let real = trim(real.as_os_str().as_bytes().to_vec());
                if real != b.host && !by_host.iter().any(|x| x.host == real) {
                    by_host.push(Binding { host: real, guest: b.guest.clone() });
                }
            }
        }
        by_host.sort_by(|a, b| b.host.len().cmp(&a.host.len()));
        Translator { by_guest, by_host }
    }

    /// Ruta invitada ya canónica → ruta anfitriona.
    pub fn to_host(&self, guest: &[u8]) -> Vec<u8> {
        for b in &self.by_guest {
            if has_prefix(guest, &b.guest) {
                let rest = if b.guest == b"/" { guest } else { &guest[b.guest.len()..] };
                return join(&b.host, rest);
            }
        }
        guest.to_vec()
    }

    /// Ruta anfitriona → ruta invitada (si no cae en ninguna vinculación, se devuelve tal cual).
    pub fn to_guest(&self, host: &[u8]) -> Vec<u8> {
        for b in &self.by_host {
            if has_prefix(host, &b.host) {
                let rest = if b.host == b"/" { host } else { &host[b.host.len()..] };
                return join(&b.guest, rest);
            }
        }
        host.to_vec()
    }

    /// Canonicaliza [path] (relativa a [base], ruta invitada absoluta) y la traduce a la ruta anfitriona.
    /// [follow_last]: si el último componente es un enlace simbólico, se sigue.
    pub fn translate(&self, base: &[u8], path: &[u8], follow_last: bool, proc_view: &ProcView) -> Result<Vec<u8>, i64> {
        if path.is_empty() { return Err(ENOENT); }
        if path.len() >= 4096 { return Err(ENAMETOOLONG); }
        let mut pending: Vec<Vec<u8>> = Vec::new();
        let start: &[u8] = if path.starts_with(b"/") { b"/" } else { base };
        push_components(&mut pending, path);
        let trailing_slash = path.ends_with(b"/");
        let mut cur: Vec<u8> = start.to_vec();
        let mut links = 0;
        // `pending` se consume del final (pila invertida).
        pending.reverse();
        while let Some(comp) = pending.pop() {
            if comp == b"." { continue; }
            if comp == b".." {
                if let Some(pos) = cur.iter().rposition(|&c| c == b'/') {
                    cur.truncate(if pos == 0 { 1 } else { pos });
                }
                continue;
            }
            let is_last = pending.is_empty();
            let mut comp = comp;
            // /proc/self y /proc/thread-self deben apuntar al proceso trazado, no a este programa.
            if cur == b"/proc" {
                if comp == b"self" {
                    comp = proc_view.tgid.to_string().into_bytes();
                } else if comp == b"thread-self" {
                    comp = format!("{}/task/{}", proc_view.tgid, proc_view.tid).into_bytes();
                    let mut parts: Vec<Vec<u8>> = Vec::new();
                    push_components(&mut parts, &comp);
                    parts.reverse();
                    for p in parts { pending.push(p); }
                    continue;
                }
            }
            let candidate = join(&cur, &comp);
            // /proc/<pid>/exe de un proceso trazado: el programa invitado, no el cargador.
            if (!is_last || follow_last) && is_proc_exe(&candidate) {
                if let Some(exe) = proc_exe_pid(&candidate).and_then(|pid| proc_view.exes.get(&pid)) {
                    links += 1;
                    if links > 40 { return Err(ELOOP); }
                    cur = b"/".to_vec();
                    let mut parts: Vec<Vec<u8>> = Vec::new();
                    push_components(&mut parts, exe);
                    parts.reverse();
                    for p in parts { pending.push(p); }
                    continue;
                }
            }
            if is_last && !follow_last {
                cur = candidate;
                break;
            }
            let host = self.to_host(&candidate);
            match std::fs::symlink_metadata(Path::new(std::ffi::OsStr::from_bytes(&host))) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    // Enlaces "mágicos" de /proc (fd, cwd, root…): devuelven rutas de Android o cosas como
                    // `pipe:[123]`. Se le deja el resto al kernel para que los siga él.
                    if has_prefix(&candidate, b"/proc") {
                        let target = std::fs::read_link(Path::new(std::ffi::OsStr::from_bytes(&host)))
                            .map(|t| t.as_os_str().as_bytes().to_vec()).unwrap_or_default();
                        if !target.starts_with(b"/") || !Path::new(std::ffi::OsStr::from_bytes(&target)).exists() {
                            let mut rest = host;
                            for p in pending.iter().rev() { rest = join(&rest, p); }
                            if trailing_slash { rest.push(b'/'); }
                            return Ok(rest);
                        }
                        links += 1;
                        if links > 40 { return Err(ELOOP); }
                        let guest_target = self.to_guest(&target);
                        cur = b"/".to_vec();
                        let mut parts: Vec<Vec<u8>> = Vec::new();
                        push_components(&mut parts, &guest_target);
                        parts.reverse();
                        for p in parts { pending.push(p); }
                        continue;
                    }
                    links += 1;
                    if links > 40 { return Err(ELOOP); }
                    let target = std::fs::read_link(Path::new(std::ffi::OsStr::from_bytes(&host)))
                        .map(|t| t.as_os_str().as_bytes().to_vec()).map_err(|_| ENOENT)?;
                    if target.starts_with(b"/") { cur = b"/".to_vec(); }
                    let mut parts: Vec<Vec<u8>> = Vec::new();
                    push_components(&mut parts, &target);
                    parts.reverse();
                    for p in parts { pending.push(p); }
                }
                Ok(meta) => {
                    if !is_last && !meta.file_type().is_dir() && !meta.file_type().is_char_device() {
                        // `archivo/otra-cosa`: que el kernel devuelva el error correcto.
                        cur = candidate;
                        for p in pending.iter().rev() { cur = join(&cur, p); }
                        let mut host = self.to_host(&cur);
                        if trailing_slash { host.push(b'/'); }
                        return Ok(host);
                    }
                    cur = candidate;
                }
                Err(_) => {
                    // No existe: el resto se agrega tal cual (el kernel devolverá ENOENT o lo creará).
                    cur = candidate;
                    for p in pending.iter().rev() { cur = join(&cur, p); }
                    pending.clear();
                    break;
                }
            }
        }
        let mut host = self.to_host(&cur);
        if trailing_slash && !host.ends_with(b"/") { host.push(b'/'); }
        Ok(host)
    }
}

fn push_components(out: &mut Vec<Vec<u8>>, path: &[u8]) {
    for c in path.split(|&b| b == b'/') {
        if !c.is_empty() { out.push(c.to_vec()); }
    }
}

fn is_proc_exe(p: &[u8]) -> bool {
    p.starts_with(b"/proc/") && p.ends_with(b"/exe") && proc_exe_pid(p).is_some()
}

fn proc_exe_pid(p: &[u8]) -> Option<i32> {
    let inner = p.strip_prefix(b"/proc/")?.strip_suffix(b"/exe")?;
    std::str::from_utf8(inner).ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bindings_pick_longest_prefix() {
        let t = Translator::new(b"/data/rootfs", &[(b"/data/home".to_vec(), b"/root".to_vec()), (b"/proc".to_vec(), b"/proc".to_vec())]);
        assert_eq!(t.to_host(b"/usr/bin"), b"/data/rootfs/usr/bin");
        assert_eq!(t.to_host(b"/root/x"), b"/data/home/x");
        assert_eq!(t.to_host(b"/rootx"), b"/data/rootfs/rootx");
        assert_eq!(t.to_guest(b"/data/home/x"), b"/root/x");
        assert_eq!(t.to_guest(b"/data/rootfs"), b"/");
        assert_eq!(t.to_guest(b"/proc/1"), b"/proc/1");
    }
}
