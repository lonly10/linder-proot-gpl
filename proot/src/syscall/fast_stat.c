/* -*- c-set-style: "K&R"; c-basic-offset: 8 -*-
 *
 * Linder: answer stat-family syscalls at the enter stage.
 *
 * With fake_id0 (-0), every stat(2)-like syscall used to cost two
 * ptrace stops: one at the enter stage to translate its path, then one
 * at the exit stage only to report the files owned by the host user as
 * owned by the faked root.  On Android a ptrace stop is expensive (a
 * few hundred microseconds), and Ubuntu programs -- ls, python, apt,
 * pip, node -- issue such syscalls by the thousand.
 *
 * Here PRoot performs the stat itself right after the translation, in
 * the tracer, on the very host path the kernel would have looked at,
 * lets the extensions adjust the result exactly as they do at the exit
 * stage (STATX_SYSCALL event: owner for fake_id0, link count for
 * link2symlink), writes it in the tracee's memory and voids the
 * syscall: the exit stop is spared.
 *
 * Anything unusual keeps the original path, which still asks for the
 * exit stage: symbolic links and faked hard links (link2symlink), /proc
 * (emulated by PRoot), descriptors that aren't plain files or
 * directories, 32-bit tracees, tracees being ptraced and errors on
 * descriptors.  PROOT_NO_FAST_STAT=1 disables this altogether.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation; either version 2 of the
 * License, or (at your option) any later version.
 */

#include <errno.h>        /* E*, */
#include <fcntl.h>        /* AT_*, */
#include <stdio.h>        /* snprintf(3), */
#include <stdlib.h>       /* getenv(3), */
#include <string.h>       /* str*(3), memset(3), */
#include <sys/stat.h>     /* struct stat, fstatat(2), */
#include <sys/syscall.h>  /* SYS_statx, */
#include <unistd.h>       /* syscall(2), readlink(2), */
#include <linux/stat.h>   /* struct statx, STATX_*, */
#include <dirent.h>       /* opendir(3), readdir(3), */

#include "syscall/fast_stat.h"
#include "syscall/sysnum.h"
#include "syscall/syscall.h"
#include "tracee/tracee.h"
#include "tracee/reg.h"
#include "tracee/mem.h"
#include "tracee/abi.h"
#include "tracee/statx.h"
#include "extension/extension.h"

bool fast_stat_enabled = false;

#ifdef FAST_STAT_DEBUG
static unsigned long fs_hit, fs_err, fs_bail_changed, fs_bail_fd, fs_bail_path, fs_bail_flags, fs_calls;
static void fs_report(void) { fprintf(stderr, "FASTSTAT calls=%lu hit=%lu err=%lu changed=%lu fd=%lu path=%lu flags=%lu\n", fs_calls, fs_hit, fs_err, fs_bail_changed, fs_bail_fd, fs_bail_path, fs_bail_flags); }
#define CNT(x) (x++)
#else
#define CNT(x) ((void)0)
#endif

void enable_fast_stat(void)
{
	const char *opt_out = getenv("PROOT_NO_FAST_STAT");
	fast_stat_enabled = (opt_out == NULL || strcmp(opt_out, "1") != 0);
#ifdef FAST_STAT_DEBUG
	atexit(fs_report);
#endif
}

/* Linder: getdents64(2) needs its exit stage only for link2symlink,
 * and only in directories that hold files of its chains or symbolic
 * links to them, see fast_getdents_at_enter().  */
bool fast_getdents_enabled = false;
static bool fast_getdents_forbidden = false;

void enable_fast_getdents(void)
{
	const char *opt_out = getenv("PROOT_NO_FAST_STAT");
	fast_getdents_enabled = (opt_out == NULL || strcmp(opt_out, "1") != 0);
}

void forbid_fast_getdents(void)
{
	fast_getdents_forbidden = true;
}

bool is_fast_stat_candidate(const Tracee *tracee, word_t sysnum)
{
	if (sysnum == PR_getdents64)
		return fast_getdents_enabled && !fast_getdents_forbidden
			&& !is_32on64_mode(tracee) && tracee->as_ptracee.ptracer == NULL;

	if (!fast_stat_enabled)
		return false;

	/* PR_fstatat64 is what PRoot names newfstatat(2) on arm64.  */
	if (sysnum != PR_newfstatat && sysnum != PR_fstatat64 && sysnum != PR_fstat && sysnum != PR_statx)
		return false;

	if (is_32on64_mode(tracee) || tracee->as_ptracee.ptracer != NULL)
		return false;

	return true;
}

/* Whether the final component of @path is a file of link2symlink.  */
static bool is_l2s_name(const char *path)
{
	const char *name = strrchr(path, '/');
	name = (name == NULL) ? path : name + 1;
	return strncmp(name, ".l2s.", 5) == 0;
}

/* Whether @host_path can be stat'ed here: absolute, outside /proc, and
 * neither a symlink nor a file of link2symlink.  */
static bool is_plain_host_path(const char *host_path)
{
	struct stat link;

	if (host_path[0] != '/')
		return false;

	if (strncmp(host_path, "/proc", 5) == 0 && (host_path[5] == '/' || host_path[5] == '\0'))
		return false;

	if (is_l2s_name(host_path))
		return false;

	/* A missing file is fine: the stat below reports the error.  */
	if (lstat(host_path, &link) == 0 && S_ISLNK(link.st_mode))
		return false;

	return true;
}

/* Whether descriptor @fd of @tracee is a plain file or directory that
 * isn't one of link2symlink; its "/proc/PID/fd/FD" link is put in @link.  */
static bool is_plain_fd(const Tracee *tracee, int fd, char link[64])
{
	char target[PATH_MAX];
	ssize_t size;

	if (fd < 0)
		return false;

	snprintf(link, 64, "/proc/%d/fd/%d", tracee->pid, fd);
	size = readlink(link, target, sizeof(target) - 1);
	if (size <= 0)
		return false;
	target[size] = '\0';

	if (target[0] != '/' || is_l2s_name(target))
		return false;

	return true;
}

/* Let the extensions adjust the owner of @st as they do at the exit
 * stage, through the STATX_SYSCALL event.  */
static int adjust_owner(Tracee *tracee, const char *host_path, uint32_t *uid, uint32_t *gid)
{
	struct statx_syscall_state state;
	int status;

	memset(&state, 0, sizeof(state));
	strncpy(state.host_path, host_path, PATH_MAX - 1);
	state.statx_buf.stx_mask = STATX_UID | STATX_GID;
	state.statx_buf.stx_uid = *uid;
	state.statx_buf.stx_gid = *gid;

	status = notify_extensions(tracee, STATX_SYSCALL, (intptr_t) &state, 0);
	if (status < 0)
		return status;

	*uid = state.statx_buf.stx_uid;
	*gid = state.statx_buf.stx_gid;
	return 0;
}

static bool answer(Tracee *tracee, word_t result)
{
	if ((long) result == 0) CNT(fs_hit); else CNT(fs_err);
	set_sysnum(tracee, PR_void);
	poke_reg(tracee, SYSARG_RESULT, result);
	return true;
}

static bool fast_newfstatat(Tracee *tracee, bool is_fstat)
{
	char host_path[PATH_MAX];
	char fd_link[64];
	const char *target;
	struct stat st;
	word_t buffer;
	int flags = 0;
	int status;
	bool via_fd = false;

	if (is_fstat) {
		if (!is_plain_fd(tracee, (int) peek_reg(tracee, MODIFIED, SYSARG_1), fd_link)) {
			CNT(fs_bail_fd);
			return false;
		}
		target = fd_link;
		via_fd = true;
		buffer = peek_reg(tracee, ORIGINAL, SYSARG_2);
	}
	else {
		flags = (int) peek_reg(tracee, MODIFIED, SYSARG_4);
		if ((flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | AT_NO_AUTOMOUNT)) != 0) {
#ifdef FAST_STAT_DEBUG
			if (fs_bail_flags < 3) fprintf(stderr, "FLAGS %#x\n", flags);
#endif
			CNT(fs_bail_flags);
			return false;
		}

		status = read_path(tracee, host_path, peek_reg(tracee, MODIFIED, SYSARG_2));
		if (status < 0)
			return false;

		if (host_path[0] == '\0') {
			/* fstatat(fd, "", buf, AT_EMPTY_PATH): glibc's fstat(3).  */
			int dirfd = (int) peek_reg(tracee, MODIFIED, SYSARG_1);
			if ((flags & AT_EMPTY_PATH) == 0 || dirfd == AT_FDCWD)
				return false;
			if (!is_plain_fd(tracee, dirfd, fd_link))
				return false;
			target = fd_link;
			via_fd = true;
		}
		else {
			if (!is_plain_host_path(host_path)) {
#ifdef FAST_STAT_DEBUG
				if (fs_bail_path < 6) fprintf(stderr, "PATH [%s] dirfd=%d\n", host_path, (int) peek_reg(tracee, MODIFIED, SYSARG_1));
#endif
				CNT(fs_bail_path);
				return false;
			}
			target = host_path;
		}
		buffer = peek_reg(tracee, ORIGINAL, SYSARG_3);
	}

	if (via_fd)
		status = stat(target, &st);
	else
		status = fstatat(AT_FDCWD, target, &st, flags & (AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT));

	if (status < 0) {
		/* Errors on descriptors are left to the kernel (EBADF...).  */
		if (via_fd)
			return false;
		return answer(tracee, (word_t) -errno);
	}

	if (via_fd && !S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode))
		return false;

	{
		uint32_t uid = st.st_uid, gid = st.st_gid;
		if (adjust_owner(tracee, via_fd ? fd_link : host_path, &uid, &gid) < 0)
			return false;
		st.st_uid = uid;
		st.st_gid = gid;
	}

	if (write_data(tracee, buffer, &st, sizeof(st)) < 0)
		return answer(tracee, (word_t) -EFAULT);

	return answer(tracee, 0);
}

static bool fast_statx(Tracee *tracee)
{
	char host_path[PATH_MAX];
	char fd_link[64];
	const char *target;
	struct statx_syscall_state state;
	int dirfd, flags, status;
	unsigned int mask;
	bool via_fd = false;

	dirfd = (int) peek_reg(tracee, MODIFIED, SYSARG_1);
	flags = (int) peek_reg(tracee, MODIFIED, SYSARG_3);
	mask  = (unsigned int) peek_reg(tracee, MODIFIED, SYSARG_4);

	if ((flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | AT_NO_AUTOMOUNT | AT_STATX_SYNC_TYPE)) != 0)
		return false;

	status = read_path(tracee, host_path, peek_reg(tracee, MODIFIED, SYSARG_2));
	if (status < 0)
		return false;

	if (host_path[0] == '\0') {
		if ((flags & AT_EMPTY_PATH) == 0 || dirfd == AT_FDCWD)
			return false;
		if (!is_plain_fd(tracee, dirfd, fd_link))
			return false;
		target = fd_link;
		via_fd = true;
		flags &= ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW);
	}
	else {
		if (!is_plain_host_path(host_path))
			return false;
		target = host_path;
	}

	memset(&state, 0, sizeof(state));
	strncpy(state.host_path, via_fd ? fd_link : host_path, PATH_MAX - 1);

	status = syscall(SYS_statx, AT_FDCWD, target, flags, mask, &state.statx_buf);
	if (status < 0) {
		if (via_fd || errno == ENOSYS || errno == EPERM)
			return false;
		return answer(tracee, (word_t) -errno);
	}

	if (via_fd && !S_ISREG(state.statx_buf.stx_mode) && !S_ISDIR(state.statx_buf.stx_mode))
		return false;

	status = notify_extensions(tracee, STATX_SYSCALL, (intptr_t) &state, 0);
	if (status < 0)
		return false;

	if (write_data(tracee, peek_reg(tracee, ORIGINAL, SYSARG_5), &state.statx_buf, sizeof(state.statx_buf)) < 0)
		return answer(tracee, (word_t) -EFAULT);

	return answer(tracee, 0);
}

/* Directories already checked, by device & inode, valid while their
 * modification time stays the same: any entry added, removed or
 * renamed changes it.  */
#define DIRCACHE_SIZE 2048
static struct {
	dev_t dev;
	ino_t ino;
	struct timespec mtim;
	bool clean;
	bool used;
} dircache[DIRCACHE_SIZE];

/* Whether the directory open at @dir_link holds no file of a chain of
 * link2symlink nor any symbolic link to one.  */
static bool scan_directory_is_clean(const char *dir_link)
{
	char target[PATH_MAX];
	struct dirent *entry;
	bool clean = true;
	DIR *dir;

	dir = opendir(dir_link);
	if (dir == NULL)
		return false;

	while (clean && (entry = readdir(dir)) != NULL) {
		unsigned char type = entry->d_type;

		if (strncmp(entry->d_name, ".l2s.", 5) == 0) {
			clean = false;
			break;
		}

		if (type == DT_UNKNOWN) {
			struct stat st;
			if (fstatat(dirfd(dir), entry->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
				clean = false;
				break;
			}
			type = S_ISLNK(st.st_mode) ? DT_LNK : DT_REG;
		}

		if (type == DT_LNK) {
			ssize_t size = readlinkat(dirfd(dir), entry->d_name, target, sizeof(target) - 1);
			if (size < 0) {
				clean = false;
				break;
			}
			target[size] = '\0';
			if (strstr(target, ".l2s.") != NULL)
				clean = false;
		}
	}

	closedir(dir);
	return clean;
}

/* Returns true when the getdents64(2) of @tracee can skip its exit stage.  */
static bool fast_getdents_at_enter(Tracee *tracee)
{
	char dir_link[64];
	struct stat st;
	size_t slot;
	int fd;

	fd = (int) peek_reg(tracee, MODIFIED, SYSARG_1);
	if (fd < 0)
		return false;

	snprintf(dir_link, sizeof(dir_link), "/proc/%d/fd/%d", tracee->pid, fd);
	if (stat(dir_link, &st) < 0 || !S_ISDIR(st.st_mode))
		return false;

	slot = (size_t) ((st.st_ino * 2654435761u) ^ st.st_dev) % DIRCACHE_SIZE;
	if (dircache[slot].used
	    && dircache[slot].dev == st.st_dev
	    && dircache[slot].ino == st.st_ino
	    && dircache[slot].mtim.tv_sec == st.st_mtim.tv_sec
	    && dircache[slot].mtim.tv_nsec == st.st_mtim.tv_nsec)
		return dircache[slot].clean;

	dircache[slot].used = true;
	dircache[slot].dev = st.st_dev;
	dircache[slot].ino = st.st_ino;
	dircache[slot].mtim = st.st_mtim;
	dircache[slot].clean = scan_directory_is_clean(dir_link);
	return dircache[slot].clean;
}

bool fast_stat_at_enter(Tracee *tracee)
{
	word_t sysnum = get_sysnum(tracee, ORIGINAL);
	CNT(fs_calls);

	/* The translation or an extension already changed the syscall
	 * (an error, a chained syscall...): leave it as is.  */
	if (get_sysnum(tracee, CURRENT) != sysnum) {
		CNT(fs_bail_changed);
		return false;
	}

	switch (sysnum) {
	case PR_getdents64:
		/* Not answered here: the kernel lists the directory, only
		 * the exit stage of link2symlink may be spared.  */
		return fast_getdents_at_enter(tracee);
	case PR_newfstatat:
	case PR_fstatat64:
		/* The 64-bit 'struct stat' only: 32-bit tracees are excluded above.  */
		return fast_newfstatat(tracee, false);
	case PR_fstat:
		return fast_newfstatat(tracee, true);
	case PR_statx:
		return fast_statx(tracee);
	default:
		return false;
	}
}
