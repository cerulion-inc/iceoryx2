// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// See the NOTICE file(s) distributed with this work for additional
// information regarding copyright ownership.
//
// This program and the accompanying materials are made available under the
// terms of the Apache Software License 2.0 which is available at
// https://www.apache.org/licenses/LICENSE-2.0, or the MIT license
// which is available at https://opensource.org/licenses/MIT.
//
// SPDX-License-Identifier: Apache-2.0 OR MIT

#![cfg(target_os = "linux")]

use iceoryx2_bb_concurrency::atomic::AtomicUsize;
use iceoryx2_bb_concurrency::atomic::Ordering;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use iceoryx2::config::Config;
use iceoryx2::node::{NodeState, NodeView};
use iceoryx2::prelude::*;
use iceoryx2_bb_system_types::file_name::FileName;
use iceoryx2_bb_system_types::path::Path as IoxPath;

const PAYLOAD_MAGIC: u64 = 0x5A5A_1234_5678_C0DE;

const SHIM_C_SOURCE: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static atomic_int g_fired = 0;
static atomic_int g_saw_service = 0;

static int ends_with(const char *s, const char *suf) {
    size_t ls = strlen(s), lsu = strlen(suf);
    return ls >= lsu && strcmp(s + ls - lsu, suf) == 0;
}

static int fd_path(int fd, char *buf, size_t bufsz) {
    char linkp[64];
    snprintf(linkp, sizeof(linkp), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(linkp, buf, bufsz - 1);
    if (n <= 0) return 0;
    buf[n] = '\0';
    return 1;
}

static int match_prefix(const char *path) {
    const char *pfx = getenv("IOX2_SHIM_PREFIX");
    if (!pfx || !*pfx) return 1;
    return strstr(path, pfx) != NULL;
}

static void fire_once(const char *step, const char *path) {
    const char *action = getenv("IOX2_SHIM_ACTION");
    if (!action) return;
    if (atomic_exchange(&g_fired, 1) != 0) return;
    fprintf(stderr, "SHIM_FIRED step=%s action=%s pid=%d path=%s\n",
            step, action, (int)getpid(), path);
    fflush(stderr);
    if (strcmp(action, "kill") == 0) {
        kill(getpid(), SIGKILL);
    } else if (strcmp(action, "stop") == 0) {
        raise(SIGSTOP);
    }
}

static void check_open_create(const char *pathname, int flags) {
    if (!pathname) return;
    const char *step = getenv("IOX2_SHIM_STEP");
    if (!step) return;
    if (!(flags & O_CREAT)) {
        if (strcmp(step, "opener_pre_dynamic_open") == 0 &&
            ends_with(pathname, ".dynamic") &&
            match_prefix(pathname)) {
            fire_once("opener_pre_dynamic_open", pathname);
        } else if (strcmp(step, "closer_pre_lock") == 0 &&
                   atomic_load(&g_saw_service) != 0 &&
                   ends_with(pathname, ".service_lock") &&
                   strstr(pathname, "/.service_locks/") != NULL) {
            fire_once("closer_pre_lock", pathname);
        }
        return;
    }
    if (strcmp(step, "fork_on_tag") == 0 &&
        ends_with(pathname, ".service_tag") &&
        match_prefix(pathname)) {
        if (atomic_exchange(&g_fired, 1) == 0) {
            pid_t cpid = fork();
            if (cpid == 0) {
                sleep(6);
                _exit(0);
            } else if (cpid > 0) {
                const char *pidfile = getenv("IOX2_SHIM_CHILD_PIDFILE");
                if (pidfile) {
                    FILE *f = fopen(pidfile, "w");
                    if (f) {
                        fprintf(f, "%d\n", (int)cpid);
                        fclose(f);
                    }
                }
            }
        }
        return;
    }
    if (strcmp(step, "tag_only") == 0 &&
        ends_with(pathname, ".service") &&
        match_prefix(pathname)) {
        fire_once("tag_only", pathname);
    } else if (strcmp(step, "service_0400_no_dyn") == 0 &&
               atomic_load(&g_saw_service) != 0 &&
               ends_with(pathname, ".dynamic") &&
               match_prefix(pathname)) {
        fire_once("service_0400_no_dyn", pathname);
    }
}

int open(const char *pathname, int flags, ...) {
    static int (*real_fn)(const char *, int, ...) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "open");
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    check_open_create(pathname, flags);
    if (flags & (O_CREAT | O_TMPFILE)) return real_fn(pathname, flags, mode);
    return real_fn(pathname, flags);
}

int open64(const char *pathname, int flags, ...) {
    static int (*real_fn)(const char *, int, ...) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "open64");
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    check_open_create(pathname, flags);
    if (flags & (O_CREAT | O_TMPFILE)) return real_fn(pathname, flags, mode);
    return real_fn(pathname, flags);
}

int openat(int dirfd, const char *pathname, int flags, ...) {
    static int (*real_fn)(int, const char *, int, ...) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "openat");
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    check_open_create(pathname, flags);
    if (flags & (O_CREAT | O_TMPFILE)) return real_fn(dirfd, pathname, flags, mode);
    return real_fn(dirfd, pathname, flags);
}

int flock(int fd, int operation) {
    static int (*real_fn)(int, int) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "flock");
    const char *bypass = getenv("IOX2_SHIM_BYPASS_FLOCK");
    if (bypass && strcmp(bypass, "1") == 0) {
        return 0;
    }
    return real_fn(fd, operation);
}

int shm_open(const char *name, int oflag, mode_t mode) {
    static int (*real_fn)(const char *, int, mode_t) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "shm_open");
    if ((oflag & O_CREAT) && name) {
        const char *step = getenv("IOX2_SHIM_STEP");
        if (step && strcmp(step, "service_0400_no_dyn") == 0 &&
            atomic_load(&g_saw_service) != 0 &&
            ends_with(name, ".dynamic") &&
            match_prefix(name)) {
            fire_once("service_0400_no_dyn", name);
        }
    } else if (!(oflag & O_CREAT) && name) {
        const char *step = getenv("IOX2_SHIM_STEP");
        if (step && strcmp(step, "opener_pre_dynamic_open") == 0 &&
            ends_with(name, ".dynamic") &&
            match_prefix(name)) {
            fire_once("opener_pre_dynamic_open", name);
        }
    }
    return real_fn(name, oflag, mode);
}

int ftruncate(int fd, off_t length) {
    static int (*real_fn)(int, off_t) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "ftruncate");
    const char *step = getenv("IOX2_SHIM_STEP");
    if (step && strcmp(step, "dyn_0200_0b") == 0 && atomic_load(&g_saw_service) != 0) {
        char path[512];
        if (fd_path(fd, path, sizeof(path)) &&
            ends_with(path, ".dynamic") &&
            match_prefix(path)) {
            fire_once("dyn_0200_0b", path);
        }
    }
    return real_fn(fd, length);
}

int ftruncate64(int fd, off64_t length) {
    static int (*real_fn)(int, off64_t) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "ftruncate64");
    const char *step = getenv("IOX2_SHIM_STEP");
    if (step && strcmp(step, "dyn_0200_0b") == 0 && atomic_load(&g_saw_service) != 0) {
        char path[512];
        if (fd_path(fd, path, sizeof(path)) &&
            ends_with(path, ".dynamic") &&
            match_prefix(path)) {
            fire_once("dyn_0200_0b", path);
        }
    }
    return real_fn(fd, length);
}

int fchmod(int fd, mode_t m) {
    static int (*real_fn)(int, mode_t) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "fchmod");
    const char *step = getenv("IOX2_SHIM_STEP");
    char path[512];
    if (fd_path(fd, path, sizeof(path)) && match_prefix(path)) {
        if (((m & 0777) == 0400 || (m & 0777) == 0444) && ends_with(path, ".service")) {
            if (step && strcmp(step, "service_0600") == 0) {
                fire_once("service_0600", path);
            }
            int rc = real_fn(fd, m);
            atomic_store(&g_saw_service, 1);
            return rc;
        }
        if (((m & 0777) == 0600 || (m & 0777) == 0666) &&
            atomic_load(&g_saw_service) != 0 &&
            ends_with(path, ".dynamic")) {
            if (step && strcmp(step, "dyn_0200_sized") == 0) {
                fire_once("dyn_0200_sized", path);
            }
        }
    }
    return real_fn(fd, m);
}

int chmod(const char *pathname, mode_t m) {
    static int (*real_fn)(const char *, mode_t) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "chmod");
    const char *step = getenv("IOX2_SHIM_STEP");
    if (pathname && match_prefix(pathname)) {
        if (((m & 0777) == 0400 || (m & 0777) == 0444) && ends_with(pathname, ".service")) {
            if (step && strcmp(step, "service_0600") == 0) {
                fire_once("service_0600", pathname);
            }
            int rc = real_fn(pathname, m);
            atomic_store(&g_saw_service, 1);
            return rc;
        }
        if (((m & 0777) == 0600 || (m & 0777) == 0666) &&
            atomic_load(&g_saw_service) != 0 &&
            ends_with(pathname, ".dynamic")) {
            if (step && strcmp(step, "dyn_0200_sized") == 0) {
                fire_once("dyn_0200_sized", pathname);
            }
        }
    }
    return real_fn(pathname, m);
}

int unlink(const char *pathname) {
    static int (*real_fn)(const char *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "unlink");
    const char *step = getenv("IOX2_SHIM_STEP");
    if (step && pathname &&
        strcmp(step, "cleaner_pre_unlink_service") == 0 &&
        ends_with(pathname, ".service") &&
        match_prefix(pathname)) {
        fire_once("cleaner_pre_unlink_service", pathname);
    } else if (step && pathname &&
        strcmp(step, "closer_pre_unlink_tag") == 0 &&
        ends_with(pathname, ".service_tag") &&
        match_prefix(pathname)) {
        fire_once("closer_pre_unlink_tag", pathname);
    }
    return real_fn(pathname);
}

int remove(const char *pathname) {
    static int (*real_fn)(const char *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "remove");
    const char *step = getenv("IOX2_SHIM_STEP");
    if (step && pathname &&
        strcmp(step, "cleaner_pre_unlink_service") == 0 &&
        ends_with(pathname, ".service") &&
        match_prefix(pathname)) {
        fire_once("cleaner_pre_unlink_service", pathname);
    } else if (step && pathname &&
        strcmp(step, "closer_pre_unlink_tag") == 0 &&
        ends_with(pathname, ".service_tag") &&
        match_prefix(pathname)) {
        fire_once("closer_pre_unlink_tag", pathname);
    }
    return real_fn(pathname);
}
"#;

static SHIM_SO_PATH: OnceLock<PathBuf> = OnceLock::new();
static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

fn shim_so() -> &'static Path {
    SHIM_SO_PATH.get_or_init(|| {
        use std::os::unix::fs::DirBuilderExt;

        let pid = std::process::id();
        let mut dir = None;
        for attempt in 0u64..1024 {
            let candidate =
                std::env::temp_dir().join(format!("iox2_cleanup_race_shim_{pid}_{attempt}"));
            match fs::DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => {
                    dir = Some(candidate);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create shim temp dir {}: {e}", candidate.display()),
            }
        }
        let dir = dir.expect("allocate exclusive shim temp dir");
        let c_path = dir.join("shim.c");
        let so_path = dir.join("libshim.so");
        fs::write(&c_path, SHIM_C_SOURCE).expect("write shim source");
        let status = Command::new("cc")
            .args(["-shared", "-fPIC", "-O2"])
            .arg(&c_path)
            .arg("-o")
            .arg(&so_path)
            .arg("-ldl")
            .status()
            .expect("compile LD_PRELOAD shim with cc");
        assert!(status.success(), "cc failed to compile shim");
        so_path
    })
}

struct TestEnv {
    root: PathBuf,
    prefix: String,
    service_name: String,
}

impl TestEnv {
    fn new(tag: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let prefix = format!("t_{pid}_{id}_");
        let root = std::env::temp_dir().join(format!("iox2_cr_{tag}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create isolated root_path");
        Self {
            root,
            prefix,
            service_name: format!("cleanup_race_{tag}_{id}"),
        }
    }

    fn build_config(root: &str, prefix: &str, cleanup_on_creation: bool) -> Config {
        let mut cfg = Config::default();
        cfg.global
            .set_root_path(&IoxPath::new(root.as_bytes()).expect("valid root path"));
        cfg.global.prefix = FileName::new(prefix.as_bytes()).expect("valid prefix");
        cfg.global.node.cleanup_dead_nodes_on_creation = cleanup_on_creation;
        cfg.global.node.cleanup_dead_nodes_on_destruction = false;
        cfg.global.service.cleanup_dead_nodes_on_open = false;
        if let Ok(ms_str) = std::env::var("IOX2_TEST_CREATION_TIMEOUT_MS")
            && let Ok(ms) = ms_str.parse::<u64>()
        {
            cfg.global.creation_timeout = Duration::from_millis(ms);
        }
        cfg
    }

    fn sha256_hex(data: &[u8]) -> String {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut h: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let bit_len = (data.len() as u64).wrapping_mul(8);
        let mut padded = Vec::with_capacity(data.len() + 72);
        padded.extend_from_slice(data);
        padded.push(0x80);
        while (padded.len() % 64) != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in padded.as_chunks::<64>().0 {
            let mut w = [0u32; 64];
            for (i, word) in w.iter_mut().take(16).enumerate() {
                let o = i * 4;
                *word = u32::from_be_bytes([chunk[o], chunk[o + 1], chunk[o + 2], chunk[o + 3]]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            for (slot, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
                *slot = slot.wrapping_add(val);
            }
        }
        let mut out = String::with_capacity(64);
        for word in h {
            use std::fmt::Write;
            let _ = write!(&mut out, "{word:08x}");
        }
        out
    }

    fn collect_service_lock_files(root: &Path) -> Vec<PathBuf> {
        let locks_dir = root.join("services").join(".service_locks");
        let Ok(buckets) = fs::read_dir(&locks_dir) else {
            return Vec::new();
        };
        let mut files = Vec::new();
        for bucket in buckets.flatten() {
            if let Ok(entries) = fs::read_dir(bucket.path()) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.file_name()
                        .and_then(|s| s.to_str())
                        .map(|s| s.ends_with(".service_lock"))
                        .unwrap_or(false)
                    {
                        files.push(p);
                    }
                }
            }
        }
        files
    }

    fn service_lock_path_for(
        root: &Path,
        prefix: &str,
        hash: &iceoryx2::service::service_hash::ServiceHash,
    ) -> PathBuf {
        let static_name = format!("{prefix}{}.service", hash.as_str());
        let hex = Self::sha256_hex(static_name.as_bytes());
        root.join("services")
            .join(".service_locks")
            .join(&hex[..1])
            .join(format!("{hex}.service_lock"))
    }

    fn service_lock_path(&self) -> PathBuf {
        let svc_name: ServiceName = self.service_name.as_str().try_into().expect("svc name");
        let hash = iceoryx2::service::service_hash::ServiceHash::new::<
            <ipc::Service as iceoryx2::service::Service>::ServiceNameHasher,
        >(&svc_name, MessagingPattern::PublishSubscribe);
        Self::service_lock_path_for(&self.root, &self.prefix, &hash)
    }

    fn spawn_role_with_timeout(
        &self,
        role: &str,
        shim_step: Option<&str>,
        shim_action: Option<&str>,
        bypass_flock: bool,
        creation_timeout_ms: Option<u64>,
    ) -> Child {
        let exe = std::env::current_exe().expect("current_exe");
        let mut cmd = Command::new(exe);
        cmd.args(["--exact", "child_role_entrypoint", "--nocapture"])
            .env("IOX2_TEST_ROLE", role)
            .env("IOX2_TEST_ROOT", &self.root)
            .env("IOX2_TEST_PREFIX", &self.prefix)
            .env("IOX2_TEST_SVC", &self.service_name)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(ms) = creation_timeout_ms {
            cmd.env("IOX2_TEST_CREATION_TIMEOUT_MS", ms.to_string());
        }
        if let (Some(step), Some(action)) = (shim_step, shim_action) {
            cmd.env("LD_PRELOAD", shim_so())
                .env("IOX2_SHIM_PREFIX", &self.prefix)
                .env("IOX2_SHIM_STEP", step)
                .env("IOX2_SHIM_ACTION", action);
            if bypass_flock {
                cmd.env("IOX2_SHIM_BYPASS_FLOCK", "1");
            }
        }
        cmd.spawn().expect("spawn child role")
    }

    fn spawn_role_in_pidns(
        &self,
        unshare_args: &[&str],
        role: &str,
        shim_step: Option<&str>,
        shim_action: Option<&str>,
        bypass_flock: bool,
    ) -> Child {
        let exe = std::env::current_exe().expect("current_exe");
        let mut cmd = Command::new("unshare");
        cmd.args(unshare_args)
            .args(["sh", "-c", "\"$@\"; exit $?", "--", "env"]);
        if let (Some(step), Some(action)) = (shim_step, shim_action) {
            cmd.arg(format!("LD_PRELOAD={}", shim_so().display()))
                .arg(format!("IOX2_SHIM_PREFIX={}", self.prefix))
                .arg(format!("IOX2_SHIM_STEP={step}"))
                .arg(format!("IOX2_SHIM_ACTION={action}"));
            if bypass_flock {
                cmd.arg("IOX2_SHIM_BYPASS_FLOCK=1");
            }
        }
        cmd.arg(exe)
            .args(["--exact", "child_role_entrypoint", "--nocapture"])
            .env("IOX2_TEST_ROLE", role)
            .env("IOX2_TEST_ROOT", &self.root)
            .env("IOX2_TEST_PREFIX", &self.prefix)
            .env("IOX2_TEST_SVC", &self.service_name)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.spawn().expect("spawn child role in pid namespace")
    }

    fn spawn_role(&self, role: &str, shim_step: Option<&str>, shim_action: Option<&str>) -> Child {
        let exe = std::env::current_exe().expect("current_exe");
        let mut cmd = Command::new(exe);
        cmd.args(["--exact", "child_role_entrypoint", "--nocapture"])
            .env("IOX2_TEST_ROLE", role)
            .env("IOX2_TEST_ROOT", &self.root)
            .env("IOX2_TEST_PREFIX", &self.prefix)
            .env("IOX2_TEST_SVC", &self.service_name)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let (Some(step), Some(action)) = (shim_step, shim_action) {
            cmd.env("LD_PRELOAD", shim_so())
                .env("IOX2_SHIM_PREFIX", &self.prefix)
                .env("IOX2_SHIM_STEP", step)
                .env("IOX2_SHIM_ACTION", action);
        }
        cmd.spawn().expect("spawn child role")
    }

    fn service_files(&self) -> Vec<(String, u32, u64)> {
        let mut out = Vec::new();
        let dir = self.root.join("services");
        if let Ok(entries) = fs::read_dir(dir) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.ends_with(".service")
                    && let Ok(meta) = e.metadata()
                {
                    out.push((name, meta.permissions().mode() & 0o777, meta.len()));
                }
            }
        }
        out.sort();
        out
    }

    fn dynamic_files(&self) -> Vec<(String, u32, u64)> {
        let mut out = Vec::new();
        if let Ok(entries) = fs::read_dir("/dev/shm") {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with(&self.prefix)
                    && name.ends_with(".dynamic")
                    && let Ok(meta) = e.metadata()
                {
                    out.push((name, meta.permissions().mode() & 0o777, meta.len()));
                }
            }
        }
        out.sort();
        out
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
        if let Ok(entries) = fs::read_dir("/dev/shm") {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with(&self.prefix) {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
    }
}

fn send_signal(pid: u32, sig: &str) {
    let _ = Command::new("kill").args([sig, &pid.to_string()]).status();
}

fn wait_stopped(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let stat_path = format!("/proc/{pid}/stat");
    while Instant::now() < deadline {
        if let Ok(content) = fs::read_to_string(&stat_path) {
            if let Some(idx) = content.rfind(") ")
                && content.as_bytes().get(idx + 2) == Some(&b'T')
            {
                return true;
            }
        } else {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

fn current_host_pid() -> u32 {
    fs::read_link("/proc/self")
        .ok()
        .and_then(|p| p.to_str().and_then(|s| s.parse::<u32>().ok()))
        .unwrap_or_else(std::process::id)
}

fn wait_for_stdout_line_matching(
    reader: &mut BufReader<std::process::ChildStdout>,
    needle: &str,
) -> Option<String> {
    let mut line = String::new();
    while let Ok(n) = reader.read_line(&mut line) {
        if n == 0 {
            return None;
        }
        if line.contains(needle) {
            return Some(line);
        }
        line.clear();
    }
    None
}

fn parse_str_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    line.split_whitespace()
        .find_map(|tok| tok.strip_prefix(&prefix))
}

fn parse_u32_field(line: &str, key: &str) -> Option<u32> {
    parse_str_field(line, key).and_then(|v| v.parse::<u32>().ok())
}

fn dev_major(dev: u64) -> u64 {
    ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)
}

fn dev_minor(dev: u64) -> u64 {
    (dev & 0xff) | ((dev >> 12) & !0xff)
}

fn detect_pidns_unshare_args() -> Option<Vec<&'static str>> {
    let candidates: [&[&str]; 2] = [
        &["--user", "--map-root-user", "--pid", "--fork"],
        &["--pid", "--fork"],
    ];
    for args in candidates {
        if let Ok(out) = Command::new("unshare")
            .args(args)
            .args(["sh", "-c", "\"$@\"; exit $?", "--", "sh", "-c", "echo $$"])
            .output()
            && out.status.success()
            && String::from_utf8_lossy(&out.stdout).trim() == "2"
        {
            return Some(args.to_vec());
        }
    }
    None
}

fn wait_until_lock_held(lock_path: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(meta) = fs::metadata(lock_path)
            && let Ok(locks) = fs::read_to_string("/proc/locks")
        {
            let dev = meta.dev();
            let target = format!(
                "{:02x}:{:02x}:{}",
                dev_major(dev),
                dev_minor(dev),
                meta.ino()
            );
            if locks.lines().any(|line| {
                let mut fields = line.split_whitespace();
                // Held lock format: "<idx>: FLOCK ADVISORY WRITE <pid> <maj>:<min>:<ino> 0 EOF"
                let lock_type = fields.nth(1);
                let dev_ino = fields.nth(3);
                lock_type == Some("FLOCK") && dev_ino == Some(target.as_str())
            }) {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    false
}

fn wait_for_stdout_line(reader: &mut BufReader<std::process::ChildStdout>, needle: &str) -> bool {
    let mut line = String::new();
    while let Ok(n) = reader.read_line(&mut line) {
        if n == 0 {
            return false;
        }
        if line.contains(needle) {
            return true;
        }
        line.clear();
    }
    false
}

fn wait_child_with_timeout(
    child: &mut Child,
    timeout: Duration,
) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

#[test]
fn child_role_entrypoint() {
    let Ok(role) = std::env::var("IOX2_TEST_ROLE") else {
        return;
    };
    let root = std::env::var("IOX2_TEST_ROOT").expect("IOX2_TEST_ROOT");
    let prefix = std::env::var("IOX2_TEST_PREFIX").expect("IOX2_TEST_PREFIX");
    let svc_name = std::env::var("IOX2_TEST_SVC").expect("IOX2_TEST_SVC");

    match role.as_str() {
        "dead_creator" => {
            let cfg = TestEnv::build_config(&root, &prefix, false);
            let node = NodeBuilder::new()
                .config(&cfg)
                .create::<ipc::Service>()
                .expect("dead node create");
            println!(
                "DEAD_INIT node_id={} ns_pid={} host_pid={}",
                node.id(),
                std::process::id(),
                current_host_pid()
            );
            let _ = std::io::stdout().flush();
            let _svc = node
                .service_builder(&svc_name.as_str().try_into().expect("svc name"))
                .publish_subscribe::<u64>()
                .open_or_create()
                .expect("dead creator open_or_create");
            println!("DEAD_UNEXPECTED_COMPLETE");
        }
        "live_creator" => {
            let cfg = TestEnv::build_config(&root, &prefix, false);
            let node = NodeBuilder::new()
                .config(&cfg)
                .create::<ipc::Service>()
                .expect("live node create");
            println!(
                "LIVE_INIT_DONE node_id={} ns_pid={} host_pid={}",
                node.id(),
                std::process::id(),
                current_host_pid()
            );
            let _ = std::io::stdout().flush();
            let mut buf = String::new();
            std::io::stdin().read_line(&mut buf).expect("read CREATE");
            println!("LIVE_CREATING");
            let _ = std::io::stdout().flush();
            let svc = node
                .service_builder(&svc_name.as_str().try_into().expect("svc name"))
                .publish_subscribe::<u64>()
                .open_or_create()
                .expect("live creator open_or_create");
            let publisher = svc.publisher_builder().create().expect("create publisher");
            println!("PUB_CREATED");
            buf.clear();
            let _ = std::io::stdin().read_line(&mut buf);
            for _ in 0..50 {
                let sample = publisher.loan_uninit().expect("loan");
                let sample = sample.write_payload(PAYLOAD_MAGIC);
                sample.send().expect("send");
                std::thread::sleep(Duration::from_millis(20));
            }
            println!("PUB_DONE");
        }
        "direct_cleanup" => {
            let cfg = TestEnv::build_config(&root, &prefix, false);
            Node::<ipc::Service>::list(&cfg, |state| {
                if let NodeState::Dead(view) = state {
                    let _ = view.try_remove_stale_resources();
                }
                CallbackProgression::Continue
            })
            .expect("list nodes");
            println!("DIRECT_CLEANUP_DONE");
        }
        "startup_cleanup" => {
            let cfg = TestEnv::build_config(&root, &prefix, true);
            let _node = NodeBuilder::new()
                .config(&cfg)
                .create::<ipc::Service>()
                .expect("startup cleanup node");
            println!("STARTUP_CLEANUP_DONE");
        }
        "direct_cleanup_report" => {
            let cfg = TestEnv::build_config(&root, &prefix, false);
            let mut dead_seen = 0usize;
            let mut busy_seen = 0usize;
            let mut cleaned = 0usize;
            Node::<ipc::Service>::list(&cfg, |state| {
                if let NodeState::Dead(view) = state {
                    dead_seen += 1;
                    let id = *view.id();
                    match view.try_remove_stale_resources() {
                        Ok(()) => {
                            cleaned += 1;
                            println!("NODE_RESULT id={id} status=cleaned");
                        }
                        Err(
                            iceoryx2::node::NodeCleanupFailure::AnotherInstanceIsCleaningUpTheNode,
                        ) => {
                            busy_seen += 1;
                            println!("NODE_RESULT id={id} status=busy");
                        }
                        Err(
                            iceoryx2::node::NodeCleanupFailure::ResourcesAlreadyCleanedUp,
                        ) => {
                            let id_str = format!("{id}");
                            let nodes_root = PathBuf::from(&root).join("nodes");
                            let deadline = Instant::now() + Duration::from_secs(2);
                            let mut leftovers: Vec<String> = Vec::new();
                            loop {
                                let mut still_listed = false;
                                Node::<ipc::Service>::list(&cfg, |st| {
                                    let listed_id = match &st {
                                        NodeState::Alive(v) => *v.id(),
                                        NodeState::Dead(v) => *v.id(),
                                        NodeState::Inaccessible(nid)
                                        | NodeState::Undefined(nid) => *nid,
                                    };
                                    if listed_id == id {
                                        still_listed = true;
                                    }
                                    CallbackProgression::Continue
                                })
                                .expect("re-list nodes after ResourcesAlreadyCleanedUp");

                                leftovers.clear();
                                let mut stack = vec![nodes_root.clone()];
                                while let Some(dir) = stack.pop() {
                                    if let Ok(rd) = fs::read_dir(&dir) {
                                        for entry in rd.flatten() {
                                            let p = entry.path();
                                            let p_str = p.to_string_lossy().to_string();
                                            if p_str.contains(&id_str) {
                                                leftovers.push(p_str);
                                            }
                                            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false)
                                            {
                                                stack.push(p);
                                            }
                                        }
                                    }
                                }

                                if !still_listed && leftovers.is_empty() {
                                    break;
                                }
                                if Instant::now() >= deadline {
                                    panic!(
                                        "ResourcesAlreadyCleanedUp for node {id} did not clear within 2s: still_listed={still_listed} leftovers={leftovers:?}"
                                    );
                                }
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            println!("RESOURCES_ALREADY_CLEANED_UP node_id={id}");
                        }
                        Err(e) => panic!("unexpected cleanup error for node {id}: {e:?}"),
                    }
                }
                CallbackProgression::Continue
            })
            .expect("list nodes");
            println!("REPORT dead={dead_seen} cleaned={cleaned} busy={busy_seen}");
        }
        "count_dead" => {
            let cfg = TestEnv::build_config(&root, &prefix, false);
            let mut dead_seen = 0usize;
            Node::<ipc::Service>::list(&cfg, |state| {
                if matches!(state, NodeState::Dead(_)) {
                    dead_seen += 1;
                }
                CallbackProgression::Continue
            })
            .expect("list nodes");
            println!("DEAD_COUNT={dead_seen}");
        }
        "timed_creator" => {
            let mut cfg = TestEnv::build_config(&root, &prefix, false);
            cfg.global.creation_timeout = Duration::from_millis(300);
            let node = NodeBuilder::new()
                .config(&cfg)
                .create::<ipc::Service>()
                .expect("timed creator node");
            let start = Instant::now();
            let res = node
                .service_builder(&svc_name.as_str().try_into().expect("svc name"))
                .publish_subscribe::<u64>()
                .create();
            let elapsed_ms = start.elapsed().as_millis();
            match res {
                Ok(_) => println!("TIMED_OK ms={elapsed_ms}"),
                Err(e) => println!("TIMED_ERR={e:?} ms={elapsed_ms}"),
            }
        }
        "create_and_drop" => {
            let cfg = TestEnv::build_config(&root, &prefix, false);
            let node = NodeBuilder::new()
                .config(&cfg)
                .create::<ipc::Service>()
                .expect("create_and_drop node");
            let svc = node
                .service_builder(&svc_name.as_str().try_into().expect("svc name"))
                .publish_subscribe::<u64>()
                .create()
                .expect("create_and_drop service");
            let _pub = svc.publisher_builder().create().expect("pub");
            println!("CREATED_AND_DROPPING");
            drop(_pub);
            drop(svc);
            drop(node);
            println!("DROPPED_DONE");
        }
        "last_owner_kill" => {
            let cfg = TestEnv::build_config(&root, &prefix, false);
            let node = NodeBuilder::new()
                .config(&cfg)
                .create::<ipc::Service>()
                .expect("last_owner_kill node");
            let svc = node
                .service_builder(&svc_name.as_str().try_into().expect("svc name"))
                .publish_subscribe::<u64>()
                .create()
                .expect("last_owner_kill service");
            let _pub = svc.publisher_builder().create().expect("pub");
            println!("LAST_OWNER_READY");
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
        }
        "opener_once" => {
            let cfg = TestEnv::build_config(&root, &prefix, false);
            let node = NodeBuilder::new()
                .config(&cfg)
                .create::<ipc::Service>()
                .expect("opener_once node");
            println!("OPENER_READY");
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            let res = node
                .service_builder(&svc_name.as_str().try_into().expect("svc name"))
                .publish_subscribe::<u64>()
                .open();
            println!("OPEN_RESULT={:?}", res.err());
        }
        "owner_open_and_close" => {
            let cfg = TestEnv::build_config(&root, &prefix, false);
            let node = NodeBuilder::new()
                .config(&cfg)
                .create::<ipc::Service>()
                .expect("owner2 node");
            let svc = node
                .service_builder(&svc_name.as_str().try_into().expect("svc name"))
                .publish_subscribe::<u64>()
                .open()
                .expect("owner2 open");
            println!("OWNER2_OPENED");
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            drop(svc);
            println!("OWNER2_CLOSED");
            drop(node);
        }
        "open_or_create_loop" => {
            let mut cfg = TestEnv::build_config(&root, &prefix, false);
            if std::env::var("IOX2_TEST_CREATION_TIMEOUT_MS").is_err() {
                cfg.global.creation_timeout = Duration::from_millis(150);
            }
            let node = NodeBuilder::new()
                .config(&cfg)
                .create::<ipc::Service>()
                .expect("ooc node");
            println!(
                "OOC_READY ns_pid={} host_pid={}",
                std::process::id(),
                current_host_pid()
            );
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            println!("OOC_STARTED");
            let _ = std::io::stdout().flush();
            let start = Instant::now();
            let deadline = start + Duration::from_secs(6);
            while Instant::now() < deadline {
                if let Ok(_svc) = node
                    .service_builder(&svc_name.as_str().try_into().expect("svc name"))
                    .publish_subscribe::<u64>()
                    .open_or_create()
                {
                    println!("OOC_OK ms={}", start.elapsed().as_millis());
                    return;
                }
            }
            println!("OOC_TIMEOUT ms={}", start.elapsed().as_millis());
            std::process::exit(1);
        }
        "timed_last_owner_close" => {
            let mut cfg = TestEnv::build_config(&root, &prefix, false);
            cfg.global.creation_timeout = Duration::from_millis(300);
            let node = NodeBuilder::new()
                .config(&cfg)
                .create::<ipc::Service>()
                .expect("timed close node");
            let svc = node
                .service_builder(&svc_name.as_str().try_into().expect("svc name"))
                .publish_subscribe::<u64>()
                .create()
                .expect("timed close service");
            println!("CLOSE_READY");
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            let start = Instant::now();
            drop(svc);
            println!("CLOSE_DONE ms={}", start.elapsed().as_millis());
        }
        "two_topic_dead" => {
            let svc2 = std::env::var("IOX2_TEST_SVC2").expect("IOX2_TEST_SVC2");
            let cfg = TestEnv::build_config(&root, &prefix, false);
            let node = NodeBuilder::new()
                .config(&cfg)
                .create::<ipc::Service>()
                .expect("two_topic_dead node");
            let _s1 = node
                .service_builder(&svc_name.as_str().try_into().expect("svc1"))
                .publish_subscribe::<u64>()
                .create()
                .expect("svc1");
            let _s2 = node
                .service_builder(&svc2.as_str().try_into().expect("svc2"))
                .publish_subscribe::<u64>()
                .create()
                .expect("svc2");
            println!("TWO_TOPICS_READY");
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
        }
        "hold_lock_file" => {
            let lock_path = std::env::var("IOX2_LOCK_PATH").expect("IOX2_LOCK_PATH");
            let file = std::fs::OpenOptions::new()
                .read(true)
                .open(&lock_path)
                .expect("open lock file");
            file.lock().expect("lock file");
            println!("LOCK_HELD");
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            let _ = file.unlock();
        }
        "subscriber" => {
            let cfg = TestEnv::build_config(&root, &prefix, false);
            let node = NodeBuilder::new()
                .config(&cfg)
                .create::<ipc::Service>()
                .expect("sub node create");
            let svc = node
                .service_builder(&svc_name.as_str().try_into().expect("svc name"))
                .publish_subscribe::<u64>()
                .open()
                .expect("subscriber open existing service");
            let subscriber = svc
                .subscriber_builder()
                .create()
                .expect("create subscriber");
            println!("SUB_OPENED");
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut got = false;
            while Instant::now() < deadline {
                if let Ok(Some(sample)) = subscriber.receive()
                    && *sample == PAYLOAD_MAGIC
                {
                    got = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(got, "subscriber did not receive message from live creator");
            println!("MSG_RECEIVED");
        }
        other => panic!("unknown role: {other}"),
    }
}

fn run_dead_tag_live_creator_case(step: &str, cleanup_role: &str) {
    let env = TestEnv::new(&format!("{step}_{cleanup_role}"));

    // 1. Start live creator first (before dead node dies, so it stays alive without sweeping).
    let (live_step, live_action) = if step == "fully_created" {
        (None, None)
    } else {
        (Some(step), Some("stop"))
    };
    let mut live = env.spawn_role("live_creator", live_step, live_action);
    let mut live_stdout = BufReader::new(live.stdout.take().expect("live stdout"));
    assert!(
        wait_for_stdout_line(&mut live_stdout, "LIVE_INIT_DONE"),
        "live creator init failed"
    );

    // 2. Kill dead node right after creating its .service_tag for the same service.
    let mut dead = env.spawn_role("dead_creator", Some("tag_only"), Some("kill"));
    let dead_status = dead.wait().expect("wait dead creator");
    assert!(
        !dead_status.success(),
        "dead creator should be killed by SIGKILL"
    );

    // 3. Advance live creator to the target creation step and SIGSTOP it there.
    writeln!(live.stdin.as_mut().expect("live stdin"), "CREATE").expect("write CREATE");
    if step == "fully_created" {
        assert!(
            wait_for_stdout_line(&mut live_stdout, "PUB_CREATED"),
            "live creator did not reach PUB_CREATED"
        );
        send_signal(live.id(), "-STOP");
    }
    assert!(
        wait_stopped(live.id(), Duration::from_secs(10)),
        "live creator did not stop at {step}"
    );

    let before_svcs = env.service_files();
    let before_dyns = env.dynamic_files();

    // 4. Run the cleanup path alone with a 4s hang timeout.
    let mut cleaner = env.spawn_role(cleanup_role, None, None);
    let cleaner_status = wait_child_with_timeout(&mut cleaner, Duration::from_secs(4));
    let cleaner_hung = cleaner_status.is_none();
    if cleaner_hung {
        let _ = cleaner.kill();
        let _ = cleaner.wait();
    }

    let after_svcs = env.service_files();
    let after_dyns = env.dynamic_files();

    let live_svc_deleted = !before_svcs.is_empty() && after_svcs.is_empty();
    let live_dyn_deleted = !before_dyns.is_empty() && after_dyns.is_empty();

    // 5. Resume live creator, verify it finishes, open from subscriber, and deliver 1 message.
    send_signal(live.id(), "-CONT");
    if step != "fully_created" {
        assert!(
            wait_for_stdout_line(&mut live_stdout, "PUB_CREATED"),
            "live creator failed to finish after SIGCONT at step={step} cleanup={cleanup_role}"
        );
    }

    let mut sub = env.spawn_role("subscriber", None, None);
    let mut sub_stdout = BufReader::new(sub.stdout.take().expect("sub stdout"));
    let sub_opened = wait_for_stdout_line(&mut sub_stdout, "SUB_OPENED");
    let _ = writeln!(live.stdin.as_mut().expect("live stdin"), "PUBLISH");
    let sub_status = wait_child_with_timeout(&mut sub, Duration::from_secs(5));
    if sub_status.is_none() {
        let _ = sub.kill();
        let _ = sub.wait();
    }
    let _ = live.wait();

    assert!(
        !cleaner_hung,
        "cleanup hung (>4s) at step={step} cleanup={cleanup_role}"
    );
    assert!(
        !live_svc_deleted && !live_dyn_deleted,
        "cleanup deleted live creator files at step={step} cleanup={cleanup_role}: before_svcs={before_svcs:?} after_svcs={after_svcs:?} before_dyns={before_dyns:?} after_dyns={after_dyns:?}"
    );
    assert!(
        sub_opened && sub_status.map(|s| s.success()).unwrap_or(false),
        "second process could not open service or receive message after step={step} cleanup={cleanup_role}"
    );
}

#[test]
fn dead_tag_live_creator_tag_only_direct_cleanup() {
    run_dead_tag_live_creator_case("tag_only", "direct_cleanup");
}

#[test]
fn dead_tag_live_creator_tag_only_startup_cleanup() {
    run_dead_tag_live_creator_case("tag_only", "startup_cleanup");
}

#[test]
fn dead_tag_live_creator_service_0600_direct_cleanup() {
    run_dead_tag_live_creator_case("service_0600", "direct_cleanup");
}

#[test]
fn dead_tag_live_creator_service_0600_startup_cleanup() {
    run_dead_tag_live_creator_case("service_0600", "startup_cleanup");
}

#[test]
fn dead_tag_live_creator_service_0400_no_dyn_direct_cleanup() {
    run_dead_tag_live_creator_case("service_0400_no_dyn", "direct_cleanup");
}

#[test]
fn dead_tag_live_creator_service_0400_no_dyn_startup_cleanup() {
    run_dead_tag_live_creator_case("service_0400_no_dyn", "startup_cleanup");
}

#[test]
fn dead_tag_live_creator_dyn_0200_0b_direct_cleanup() {
    run_dead_tag_live_creator_case("dyn_0200_0b", "direct_cleanup");
}

#[test]
fn dead_tag_live_creator_dyn_0200_0b_startup_cleanup() {
    run_dead_tag_live_creator_case("dyn_0200_0b", "startup_cleanup");
}

#[test]
fn dead_tag_live_creator_dyn_0200_sized_direct_cleanup() {
    run_dead_tag_live_creator_case("dyn_0200_sized", "direct_cleanup");
}

#[test]
fn dead_tag_live_creator_dyn_0200_sized_startup_cleanup() {
    run_dead_tag_live_creator_case("dyn_0200_sized", "startup_cleanup");
}

#[test]
fn dead_tag_live_creator_fully_created_direct_cleanup() {
    run_dead_tag_live_creator_case("fully_created", "direct_cleanup");
}

#[test]
fn dead_tag_live_creator_fully_created_startup_cleanup() {
    run_dead_tag_live_creator_case("fully_created", "startup_cleanup");
}

#[test]
fn two_cleaners_race_with_new_live_creator() {
    let env = TestEnv::new("two_cleaners_race");

    // 1. Leave two dead nodes tagged on the same service: d2 at tag_only, d1 at service_0400_no_dyn.
    let mut d2 = env.spawn_role("dead_creator", Some("tag_only"), Some("kill"));
    let _ = d2.wait();
    let mut d1 = env.spawn_role("dead_creator", Some("service_0400_no_dyn"), Some("kill"));
    let _ = d1.wait();

    // 2. Cleaner 1 starts cleaning and pauses right before unlinking the .service file.
    let mut c1 = env.spawn_role(
        "direct_cleanup",
        Some("cleaner_pre_unlink_service"),
        Some("stop"),
    );
    assert!(
        wait_stopped(c1.id(), Duration::from_secs(10)),
        "cleaner 1 did not stop before unlink"
    );

    // 3. Cleaner 2 runs concurrently and removes the stale .service via the other dead node.
    let mut c2 = env.spawn_role("direct_cleanup", None, None);
    let c2_status = wait_child_with_timeout(&mut c2, Duration::from_secs(5));
    assert!(
        c2_status.map(|s| s.success()).unwrap_or(false),
        "cleaner 2 failed"
    );

    // 4. Attempt to create the service while Cleaner 1 is paused mid-delete.
    let mut live = env.spawn_role("live_creator", None, None);
    let mut live_stdout = BufReader::new(live.stdout.take().expect("live stdout"));
    assert!(wait_for_stdout_line(&mut live_stdout, "LIVE_INIT_DONE"));
    writeln!(live.stdin.as_mut().expect("live stdin"), "CREATE").expect("write CREATE");
    let created_while_c1_paused = wait_for_stdout_line(&mut live_stdout, "PUB_CREATED");

    if created_while_c1_paused {
        let before_resume_svcs = env.service_files();
        assert!(
            !before_resume_svcs.is_empty(),
            "live creator .service missing before cleaner 1 resume"
        );

        // 5. Resume Cleaner 1; it must NOT delete the newly created live service.
        send_signal(c1.id(), "-CONT");
        let _ = wait_child_with_timeout(&mut c1, Duration::from_secs(5));

        let after_resume_svcs = env.service_files();
        let live_svc_deleted = after_resume_svcs.is_empty();

        let mut sub = env.spawn_role("subscriber", None, None);
        let mut sub_stdout = BufReader::new(sub.stdout.take().expect("sub stdout"));
        let sub_opened = wait_for_stdout_line(&mut sub_stdout, "SUB_OPENED");
        let _ = writeln!(live.stdin.as_mut().expect("live stdin"), "PUBLISH");
        let sub_status = wait_child_with_timeout(&mut sub, Duration::from_secs(5));
        if sub_status.is_none() {
            let _ = sub.kill();
            let _ = sub.wait();
        }
        let _ = live.wait();

        assert!(
            !live_svc_deleted,
            "stale cleaner 1 deleted newly created live creator's .service file"
        );
        assert!(
            sub_opened && sub_status.map(|s| s.success()).unwrap_or(false),
            "subscriber could not open service or receive message after two-cleaner race"
        );
    } else {
        // Guard held the lock so Cleaner 2 could not remove .service and live creator could not
        // race past Cleaner 1. Resume Cleaner 1, let it finish, then verify recovery.
        let _ = live.wait();
        send_signal(c1.id(), "-CONT");
        let c1_status = wait_child_with_timeout(&mut c1, Duration::from_secs(5));
        assert!(
            c1_status.map(|s| s.success()).unwrap_or(false),
            "cleaner 1 failed after resume"
        );

        let mut c3 = env.spawn_role("direct_cleanup", None, None);
        let c3_status = wait_child_with_timeout(&mut c3, Duration::from_secs(5));
        assert!(
            c3_status.map(|s| s.success()).unwrap_or(false),
            "follow-up cleanup failed"
        );

        let mut live2 = env.spawn_role("live_creator", None, None);
        let mut live2_stdout = BufReader::new(live2.stdout.take().expect("live2 stdout"));
        assert!(wait_for_stdout_line(&mut live2_stdout, "LIVE_INIT_DONE"));
        writeln!(live2.stdin.as_mut().expect("live2 stdin"), "CREATE").expect("write CREATE");
        assert!(wait_for_stdout_line(&mut live2_stdout, "PUB_CREATED"));

        let mut sub = env.spawn_role("subscriber", None, None);
        let mut sub_stdout = BufReader::new(sub.stdout.take().expect("sub stdout"));
        let sub_opened = wait_for_stdout_line(&mut sub_stdout, "SUB_OPENED");
        let _ = writeln!(live2.stdin.as_mut().expect("live2 stdin"), "PUBLISH");
        let sub_status = wait_child_with_timeout(&mut sub, Duration::from_secs(5));
        if sub_status.is_none() {
            let _ = sub.kill();
            let _ = sub.wait();
        }
        let _ = live2.wait();
        assert!(
            sub_opened && sub_status.map(|s| s.success()).unwrap_or(false),
            "subscriber could not open service or receive message after guarded recovery"
        );
    }
}

#[test]
fn last_owner_two_cleaners_race_with_new_creator() {
    let env = TestEnv::new("last_owner_two_cleaners");

    // 1. Dead node d2 holds a stale .service_tag for the service (killed before .service exists).
    let mut d2 = env.spawn_role("dead_creator", Some("tag_only"), Some("kill"));
    let _ = d2.wait();

    // 2. Dead node d1 creates and owns the full service as the last owner (SIGKILLed).
    let mut d1 = env.spawn_role("last_owner_kill", None, None);
    let mut d1_stdout = BufReader::new(d1.stdout.take().expect("d1 stdout"));
    assert!(wait_for_stdout_line(&mut d1_stdout, "LAST_OWNER_READY"));
    let _ = d1.kill();
    let _ = d1.wait();

    // 3. Cleaner 1 starts cleaning and pauses right before unlinking .service on the last-owner path.
    let mut c1 = env.spawn_role(
        "direct_cleanup",
        Some("cleaner_pre_unlink_service"),
        Some("stop"),
    );
    assert!(
        wait_stopped(c1.id(), Duration::from_secs(10)),
        "cleaner 1 did not stop before unlink on last-owner path"
    );

    // 4. Cleaner 2 runs concurrently while Cleaner 1 is paused.
    let mut c2 = env.spawn_role("direct_cleanup", None, None);
    let c2_status = wait_child_with_timeout(&mut c2, Duration::from_secs(5));
    assert!(c2_status.map(|s| s.success()).unwrap_or(false));

    // 5. Attempt to create the service while Cleaner 1 is paused.
    let mut live = env.spawn_role("live_creator", None, None);
    let mut live_stdout = BufReader::new(live.stdout.take().expect("live stdout"));
    assert!(wait_for_stdout_line(&mut live_stdout, "LIVE_INIT_DONE"));
    writeln!(live.stdin.as_mut().expect("live stdin"), "CREATE").expect("write CREATE");
    let created_while_paused = wait_for_stdout_line(&mut live_stdout, "PUB_CREATED");

    if created_while_paused {
        send_signal(c1.id(), "-CONT");
        let _ = wait_child_with_timeout(&mut c1, Duration::from_secs(5));
        let after_svcs = env.service_files();
        let _ = writeln!(live.stdin.as_mut().expect("live stdin"), "PUBLISH");
        let _ = live.wait();
        assert!(
            !after_svcs.is_empty(),
            "last-owner cleaner 1 deleted newly created live creator's .service file"
        );
    } else {
        let _ = live.wait();
        send_signal(c1.id(), "-CONT");
        assert!(
            wait_child_with_timeout(&mut c1, Duration::from_secs(5))
                .map(|s| s.success())
                .unwrap_or(false)
        );
        let mut c3 = env.spawn_role("direct_cleanup", None, None);
        assert!(
            wait_child_with_timeout(&mut c3, Duration::from_secs(5))
                .map(|s| s.success())
                .unwrap_or(false)
        );
        let mut live2 = env.spawn_role("live_creator", None, None);
        let mut live2_stdout = BufReader::new(live2.stdout.take().expect("live2 stdout"));
        assert!(wait_for_stdout_line(&mut live2_stdout, "LIVE_INIT_DONE"));
        writeln!(live2.stdin.as_mut().expect("live2 stdin"), "CREATE").expect("write CREATE");
        assert!(wait_for_stdout_line(&mut live2_stdout, "PUB_CREATED"));
        let mut sub = env.spawn_role("subscriber", None, None);
        let mut sub_stdout = BufReader::new(sub.stdout.take().expect("sub stdout"));
        assert!(wait_for_stdout_line(&mut sub_stdout, "SUB_OPENED"));
        let _ = writeln!(live2.stdin.as_mut().expect("live2 stdin"), "PUBLISH");
        let sub_status = wait_child_with_timeout(&mut sub, Duration::from_secs(5));
        let _ = live2.wait();
        assert!(sub_status.map(|s| s.success()).unwrap_or(false));
    }
}

#[test]
fn busy_lock_keeps_dead_node_and_next_sweep_cleans_it() {
    let env = TestEnv::new("busy_lock_retry");

    let mut live = env.spawn_role("live_creator", Some("service_0400_no_dyn"), Some("stop"));
    let mut live_stdout = BufReader::new(live.stdout.take().expect("live stdout"));
    assert!(wait_for_stdout_line(&mut live_stdout, "LIVE_INIT_DONE"));

    let mut dead = env.spawn_role("dead_creator", Some("tag_only"), Some("kill"));
    let _ = dead.wait();

    writeln!(live.stdin.as_mut().expect("live stdin"), "CREATE").expect("write CREATE");
    assert!(wait_stopped(live.id(), Duration::from_secs(10)));

    // Sweep 1 while live creator holds the per-service lock: must report busy and keep dead node.
    let mut s1 = env.spawn_role("direct_cleanup_report", None, None);
    let mut s1_stdout = BufReader::new(s1.stdout.take().expect("s1 stdout"));
    let mut s1_line = String::new();
    while s1_stdout.read_line(&mut s1_line).unwrap_or(0) > 0 {
        if s1_line.contains("REPORT ") {
            break;
        }
        s1_line.clear();
    }
    let _ = wait_child_with_timeout(&mut s1, Duration::from_secs(5));
    assert!(
        s1_line.contains("busy=1"),
        "expected busy=1 while lock held, got: {s1_line}"
    );

    // Dead node must STILL be listed as dead.
    let mut cnt1 = env.spawn_role("count_dead", None, None);
    let mut cnt1_stdout = BufReader::new(cnt1.stdout.take().expect("cnt1 stdout"));
    assert!(
        wait_for_stdout_line(&mut cnt1_stdout, "DEAD_COUNT=1"),
        "dead node record was lost after busy lock"
    );
    let _ = cnt1.wait();

    // Resume live creator so it finishes creation and releases the lock.
    send_signal(live.id(), "-CONT");
    assert!(wait_for_stdout_line(&mut live_stdout, "PUB_CREATED"));

    // Sweep 2 after lock is released: must clean the dead node cleanly.
    let mut s2 = env.spawn_role("direct_cleanup_report", None, None);
    let mut s2_stdout = BufReader::new(s2.stdout.take().expect("s2 stdout"));
    let mut s2_line = String::new();
    while s2_stdout.read_line(&mut s2_line).unwrap_or(0) > 0 {
        if s2_line.contains("REPORT ") {
            break;
        }
        s2_line.clear();
    }
    let _ = wait_child_with_timeout(&mut s2, Duration::from_secs(5));
    assert!(
        s2_line.contains("cleaned=1") && s2_line.contains("busy=0"),
        "expected cleaned=1 busy=0 on second sweep, got: {s2_line}"
    );

    let mut cnt2 = env.spawn_role("count_dead", None, None);
    let mut cnt2_stdout = BufReader::new(cnt2.stdout.take().expect("cnt2 stdout"));
    assert!(wait_for_stdout_line(&mut cnt2_stdout, "DEAD_COUNT=0"));
    let _ = cnt2.wait();

    let _ = writeln!(live.stdin.as_mut().expect("live stdin"), "PUBLISH");
    let _ = live.wait();
}

#[test]
fn creator_paused_past_timeout_returns_error_within_bound() {
    let env = TestEnv::new("creator_paused_timeout");

    // Creator 1 holds the per-service lock and pauses at tag_only (before .service exists).
    let mut c1 = env.spawn_role("live_creator", Some("tag_only"), Some("stop"));
    let mut c1_stdout = BufReader::new(c1.stdout.take().expect("c1 stdout"));
    assert!(wait_for_stdout_line(&mut c1_stdout, "LIVE_INIT_DONE"));
    writeln!(c1.stdin.as_mut().expect("c1 stdin"), "CREATE").expect("write CREATE");
    assert!(wait_stopped(c1.id(), Duration::from_secs(10)));

    // Creator 2 tries to create with creation_timeout=300ms: must fail cleanly within bound.
    let start = Instant::now();
    let mut c2 = env.spawn_role("timed_creator", None, None);
    let mut c2_stdout = BufReader::new(c2.stdout.take().expect("c2 stdout"));
    let mut line = String::new();
    while c2_stdout.read_line(&mut line).unwrap_or(0) > 0 {
        if line.contains("TIMED_") {
            break;
        }
        line.clear();
    }
    let _ = wait_child_with_timeout(&mut c2, Duration::from_secs(3));
    let elapsed = start.elapsed();

    send_signal(c1.id(), "-CONT");
    let _ = wait_for_stdout_line(&mut c1_stdout, "PUB_CREATED");
    let _ = writeln!(c1.stdin.as_mut().expect("c1 stdin"), "PUBLISH");
    let _ = c1.wait();

    assert!(
        elapsed < Duration::from_secs(2),
        "timed_creator exceeded timeout bound: {elapsed:?}, line={line}"
    );
    assert!(
        line.contains("IsBeingCreatedByAnotherInstance"),
        "expected IsBeingCreatedByAnotherInstance, got: {line}"
    );
}

#[test]
fn fork_while_lock_held_parent_unlocks_allows_other_creator() {
    let env = TestEnv::new("fork_while_lock_held");
    let pidfile = env.root.join("forked_child.pid");

    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.arg("--exact")
        .arg("child_role_entrypoint")
        .arg("--nocapture")
        .env("IOX2_TEST_ROLE", "create_and_drop")
        .env("IOX2_TEST_ROOT", env.root.to_str().expect("root"))
        .env("IOX2_TEST_PREFIX", &env.prefix)
        .env("IOX2_TEST_SVC", &env.service_name)
        .env("LD_PRELOAD", shim_so())
        .env("IOX2_SHIM_PREFIX", &env.prefix)
        .env("IOX2_SHIM_STEP", "fork_on_tag")
        .env(
            "IOX2_SHIM_CHILD_PIDFILE",
            pidfile.to_str().expect("pidfile"),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut parent = cmd.spawn().expect("spawn fork parent");
    let mut p_stdout = BufReader::new(parent.stdout.take().expect("p stdout"));
    assert!(wait_for_stdout_line(&mut p_stdout, "DROPPED_DONE"));
    assert!(
        wait_child_with_timeout(&mut parent, Duration::from_secs(5))
            .map(|s| s.success())
            .unwrap_or(false)
    );

    // Verify forked child is still alive while holding inherited FD.
    let cpid: u32 = fs::read_to_string(&pidfile)
        .expect("read child pidfile")
        .trim()
        .parse()
        .expect("parse child pid");
    assert!(
        Path::new(&format!("/proc/{cpid}")).exists(),
        "forked child {cpid} already exited before second creator ran"
    );

    // Second process must be able to create the topic immediately (parent explicitly unlocked).
    let mut live2 = env.spawn_role("live_creator", None, None);
    let mut live2_stdout = BufReader::new(live2.stdout.take().expect("live2 stdout"));
    assert!(wait_for_stdout_line(&mut live2_stdout, "LIVE_INIT_DONE"));
    writeln!(live2.stdin.as_mut().expect("live2 stdin"), "CREATE").expect("write CREATE");
    assert!(
        wait_for_stdout_line(&mut live2_stdout, "PUB_CREATED"),
        "second creator blocked by forked child holding inherited lock fd"
    );

    let mut sub = env.spawn_role("subscriber", None, None);
    let mut sub_stdout = BufReader::new(sub.stdout.take().expect("sub stdout"));
    assert!(wait_for_stdout_line(&mut sub_stdout, "SUB_OPENED"));
    let _ = writeln!(live2.stdin.as_mut().expect("live2 stdin"), "PUBLISH");
    let sub_status = wait_child_with_timeout(&mut sub, Duration::from_secs(5));
    let _ = live2.wait();
    send_signal(cpid, "-KILL");
    assert!(sub_status.map(|s| s.success()).unwrap_or(false));
}

#[test]
fn creator_then_cleaner_killed_while_holding_lock_next_continues() {
    let env = TestEnv::new("kill_creator_then_cleaner");

    // 1. Creator killed (SIGKILL) while holding the per-service lock at service_0400_no_dyn.
    let mut dead_creator =
        env.spawn_role("dead_creator", Some("service_0400_no_dyn"), Some("kill"));
    let _ = dead_creator.wait();

    // 2. Cleaner 1 acquires the lock and is SIGKILLed mid-delete before unlink(.service).
    let mut dead_cleaner = env.spawn_role(
        "direct_cleanup",
        Some("cleaner_pre_unlink_service"),
        Some("kill"),
    );
    let _ = dead_cleaner.wait();

    // 3. Cleaner 2 must acquire the lock immediately (kernel released both locks) and finish cleanup.
    let mut cleaner2 = env.spawn_role("direct_cleanup", None, None);
    assert!(
        wait_child_with_timeout(&mut cleaner2, Duration::from_secs(5))
            .map(|s| s.success())
            .unwrap_or(false),
        "cleaner 2 blocked or failed after killed creator + killed cleaner"
    );
    assert!(env.service_files().is_empty(), "stale .service not cleaned");

    // 4. New live creator creates the topic and delivers 1 message.
    let mut live = env.spawn_role("live_creator", None, None);
    let mut live_stdout = BufReader::new(live.stdout.take().expect("live stdout"));
    assert!(wait_for_stdout_line(&mut live_stdout, "LIVE_INIT_DONE"));
    writeln!(live.stdin.as_mut().expect("live stdin"), "CREATE").expect("write CREATE");
    assert!(wait_for_stdout_line(&mut live_stdout, "PUB_CREATED"));

    let mut sub = env.spawn_role("subscriber", None, None);
    let mut sub_stdout = BufReader::new(sub.stdout.take().expect("sub stdout"));
    assert!(wait_for_stdout_line(&mut sub_stdout, "SUB_OPENED"));
    let _ = writeln!(live.stdin.as_mut().expect("live stdin"), "PUBLISH");
    let sub_status = wait_child_with_timeout(&mut sub, Duration::from_secs(5));
    let _ = live.wait();
    assert!(sub_status.map(|s| s.success()).unwrap_or(false));
}

#[test]
fn last_user_closes_normally_while_cleaner_sweeps_and_new_node_creates() {
    for round in 0..5 {
        let env = TestEnv::new(&format!("last_user_close_round_{round}"));

        // Dead node leaves a stale tag on the topic.
        let mut dead = env.spawn_role("dead_creator", Some("tag_only"), Some("kill"));
        let _ = dead.wait();

        // Live last user creates the topic.
        let mut owner = env.spawn_role("live_creator", None, None);
        let mut owner_stdout = BufReader::new(owner.stdout.take().expect("owner stdout"));
        assert!(wait_for_stdout_line(&mut owner_stdout, "LIVE_INIT_DONE"));
        writeln!(owner.stdin.as_mut().expect("owner stdin"), "CREATE").expect("write CREATE");
        assert!(wait_for_stdout_line(&mut owner_stdout, "PUB_CREATED"));

        // Close last user normally while cleaner sweeps concurrently.
        let mut cleaner = env.spawn_role("direct_cleanup", None, None);
        let _ = writeln!(owner.stdin.as_mut().expect("owner stdin"), "PUBLISH");
        assert!(
            wait_child_with_timeout(&mut owner, Duration::from_secs(5))
                .map(|s| s.success())
                .unwrap_or(false)
        );
        assert!(
            wait_child_with_timeout(&mut cleaner, Duration::from_secs(5))
                .map(|s| s.success())
                .unwrap_or(false)
        );

        // New node creates the topic cleanly and delivers 1 message.
        let mut live2 = env.spawn_role("live_creator", None, None);
        let mut live2_stdout = BufReader::new(live2.stdout.take().expect("live2 stdout"));
        assert!(wait_for_stdout_line(&mut live2_stdout, "LIVE_INIT_DONE"));
        writeln!(live2.stdin.as_mut().expect("live2 stdin"), "CREATE").expect("write CREATE");
        assert!(wait_for_stdout_line(&mut live2_stdout, "PUB_CREATED"));

        let mut sub = env.spawn_role("subscriber", None, None);
        let mut sub_stdout = BufReader::new(sub.stdout.take().expect("sub stdout"));
        assert!(wait_for_stdout_line(&mut sub_stdout, "SUB_OPENED"));
        let _ = writeln!(live2.stdin.as_mut().expect("live2 stdin"), "PUBLISH");
        let sub_status = wait_child_with_timeout(&mut sub, Duration::from_secs(5));
        let _ = live2.wait();
        assert!(
            sub_status.map(|s| s.success()).unwrap_or(false),
            "round {round}: subscriber failed after last user closed during sweep"
        );
    }
}

#[test]
fn path_a1_dead_last_owner_live_node_paused_in_open() {
    let env = TestEnv::new("path_a1_open_pause");

    // 1. Dead last owner creates the topic and is SIGKILLed.
    let mut d1 = env.spawn_role("last_owner_kill", None, None);
    let mut d1_stdout = BufReader::new(d1.stdout.take().expect("d1 stdout"));
    assert!(wait_for_stdout_line(&mut d1_stdout, "LAST_OWNER_READY"));
    let _ = d1.kill();
    let _ = d1.wait();

    // 2. Live node opens the topic and pauses after creating its .service_tag, before opening .dynamic.
    let mut opener = env.spawn_role("opener_once", Some("opener_pre_dynamic_open"), Some("stop"));
    let mut opener_stdout = BufReader::new(opener.stdout.take().expect("opener stdout"));
    assert!(wait_for_stdout_line(&mut opener_stdout, "OPENER_READY"));
    writeln!(opener.stdin.as_mut().expect("opener stdin"), "OPEN").expect("write OPEN");
    assert!(
        wait_stopped(opener.id(), Duration::from_secs(10)),
        "opener did not stop before opening .dynamic"
    );

    // 3. Sweep 1 runs while opener holds a live .service_tag.
    let mut s1 = env.spawn_role("direct_cleanup_report", None, None);
    let _ = wait_child_with_timeout(&mut s1, Duration::from_secs(5));

    // 4. Resume opener and wait for it to exit.
    send_signal(opener.id(), "-CONT");
    let _ = wait_child_with_timeout(&mut opener, Duration::from_secs(5));

    // 5. Sweep 2 runs after opener exits. Topic must be completely gone.
    let mut s2 = env.spawn_role("direct_cleanup_report", None, None);
    let _ = wait_child_with_timeout(&mut s2, Duration::from_secs(5));

    assert!(
        env.service_files().is_empty(),
        "A1: stale .service file left behind after sweep 2"
    );
    assert!(
        env.dynamic_files().is_empty(),
        "A1: stale .dynamic file left behind after sweep 2"
    );

    // 6. A new node must create the topic and deliver 1 message.
    let mut live = env.spawn_role("live_creator", None, None);
    let mut live_stdout = BufReader::new(live.stdout.take().expect("live stdout"));
    assert!(wait_for_stdout_line(&mut live_stdout, "LIVE_INIT_DONE"));
    writeln!(live.stdin.as_mut().expect("live stdin"), "CREATE").expect("write CREATE");
    assert!(
        wait_for_stdout_line(&mut live_stdout, "PUB_CREATED"),
        "A1: new node could not create topic after sweep 2"
    );

    let mut sub = env.spawn_role("subscriber", None, None);
    let mut sub_stdout = BufReader::new(sub.stdout.take().expect("sub stdout"));
    assert!(wait_for_stdout_line(&mut sub_stdout, "SUB_OPENED"));
    let _ = writeln!(live.stdin.as_mut().expect("live stdin"), "PUBLISH");
    let sub_status = wait_child_with_timeout(&mut sub, Duration::from_secs(5));
    let _ = live.wait();
    assert!(
        sub_status.map(|s| s.success()).unwrap_or(false),
        "A1: message not delivered on recreated topic"
    );
}

#[test]
fn path_a2_dead_last_owner_live_node_paused_in_close() {
    let env = TestEnv::new("path_a2_close_pause");

    // 1. owner1 creates the topic; owner2 opens it (2 owners in dynamic config).
    let mut owner1 = env.spawn_role("last_owner_kill", None, None);
    let mut o1_stdout = BufReader::new(owner1.stdout.take().expect("o1 stdout"));
    assert!(wait_for_stdout_line(&mut o1_stdout, "LAST_OWNER_READY"));

    let mut owner2 = env.spawn_role(
        "owner_open_and_close",
        Some("closer_pre_unlink_tag"),
        Some("stop"),
    );
    let mut o2_stdout = BufReader::new(owner2.stdout.take().expect("o2 stdout"));
    assert!(wait_for_stdout_line(&mut o2_stdout, "OWNER2_OPENED"));

    // 2. owner1 is SIGKILLed (dead owner still registered in .dynamic).
    let _ = owner1.kill();
    let _ = owner1.wait();

    // 3. owner2 closes normally -> deregisters with HasOwners (owner1 still listed),
    //    then pauses right before unlinking its .service_tag.
    writeln!(owner2.stdin.as_mut().expect("o2 stdin"), "CLOSE").expect("write CLOSE");
    assert!(
        wait_stopped(owner2.id(), Duration::from_secs(10)),
        "owner2 did not stop before unlinking .service_tag"
    );

    // 4. Sweep 1 runs while owner2's live .service_tag is still present.
    let mut s1 = env.spawn_role("direct_cleanup_report", None, None);
    let _ = wait_child_with_timeout(&mut s1, Duration::from_secs(5));

    // 5. Resume owner2 so it unlinks its .service_tag and exits.
    send_signal(owner2.id(), "-CONT");
    let _ = wait_child_with_timeout(&mut owner2, Duration::from_secs(5));

    // 6. Sweep 2 runs. Topic must be completely gone.
    let mut s2 = env.spawn_role("direct_cleanup_report", None, None);
    let _ = wait_child_with_timeout(&mut s2, Duration::from_secs(5));

    assert!(
        env.service_files().is_empty(),
        "A2: stale .service file left behind after sweep 2"
    );
    assert!(
        env.dynamic_files().is_empty(),
        "A2: stale .dynamic file left behind after sweep 2"
    );

    // 7. A new node must create the topic and deliver 1 message.
    let mut live = env.spawn_role("live_creator", None, None);
    let mut live_stdout = BufReader::new(live.stdout.take().expect("live stdout"));
    assert!(wait_for_stdout_line(&mut live_stdout, "LIVE_INIT_DONE"));
    writeln!(live.stdin.as_mut().expect("live stdin"), "CREATE").expect("write CREATE");
    assert!(
        wait_for_stdout_line(&mut live_stdout, "PUB_CREATED"),
        "A2: new node could not create topic after sweep 2"
    );

    let mut sub = env.spawn_role("subscriber", None, None);
    let mut sub_stdout = BufReader::new(sub.stdout.take().expect("sub stdout"));
    assert!(wait_for_stdout_line(&mut sub_stdout, "SUB_OPENED"));
    let _ = writeln!(live.stdin.as_mut().expect("live stdin"), "PUBLISH");
    let sub_status = wait_child_with_timeout(&mut sub, Duration::from_secs(5));
    let _ = live.wait();
    assert!(
        sub_status.map(|s| s.success()).unwrap_or(false),
        "A2: message not delivered on recreated topic"
    );
}

fn run_b1_open_or_create_recovery(num_openers: usize) {
    let env = TestEnv::new(&format!("path_b1_ooc_{num_openers}"));

    // 1. Creator killed after .service (0400) and before .dynamic.
    let mut dead = env.spawn_role("dead_creator", Some("service_0400_no_dyn"), Some("kill"));
    let _ = dead.wait();
    assert!(
        !env.service_files().is_empty() && env.dynamic_files().is_empty(),
        "B1 setup did not leave service_0400_no_dyn"
    );

    // 2. Spawn N live nodes ready to hammer open_or_create().
    let mut openers = Vec::with_capacity(num_openers);
    for _ in 0..num_openers {
        let mut p = env.spawn_role("open_or_create_loop", None, None);
        let mut p_stdout = BufReader::new(p.stdout.take().expect("ooc stdout"));
        assert!(wait_for_stdout_line(&mut p_stdout, "OOC_READY"));
        openers.push((p, p_stdout));
    }

    let start = Instant::now();
    for (p, _) in &mut openers {
        writeln!(p.stdin.as_mut().expect("ooc stdin"), "GO").expect("write GO");
    }

    for (_, out) in &mut openers {
        assert!(
            wait_for_stdout_line(out, "OOC_STARTED"),
            "opener did not acknowledge GO"
        );
    }

    // 3. Periodically run cleaner sweeps while openers retry open_or_create().
    let mut sweeps = 0usize;
    let mut recovered = false;
    let deadline = start + Duration::from_secs(6);
    while Instant::now() < deadline {
        sweeps += 1;
        let mut cl = env.spawn_role("direct_cleanup_report", None, None);
        let _ = wait_child_with_timeout(&mut cl, Duration::from_secs(2));

        // Check if any opener succeeded yet.
        let mut any_ok = false;
        for (p, _) in &mut openers {
            if let Ok(Some(st)) = p.try_wait()
                && st.success()
            {
                any_ok = true;
            }
        }
        if any_ok {
            recovered = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    let elapsed_ms = start.elapsed().as_millis();
    let mut ok_count = 0usize;
    for (mut p, _) in openers {
        if let Some(st) = wait_child_with_timeout(&mut p, Duration::from_secs(1)) {
            if st.success() {
                ok_count += 1;
            }
        } else {
            let _ = p.kill();
            let _ = p.wait();
        }
    }
    eprintln!(
        "B1(openers={num_openers}): recovered={recovered} ok_count={ok_count}/{num_openers} sweeps={sweeps} elapsed_ms={elapsed_ms}"
    );
    assert!(
        recovered && ok_count > 0,
        "B1(openers={num_openers}): topic did not recover within 6s (sweeps={sweeps})"
    );
}

#[test]
fn path_b1_missing_dynamic_1_open_or_create_recovers() {
    run_b1_open_or_create_recovery(1);
}

#[test]
fn path_b1_missing_dynamic_10_open_or_create_recovers() {
    run_b1_open_or_create_recovery(10);
}

#[test]
fn path_a3_dead_last_owner_with_10_open_or_create_openers() {
    let env = TestEnv::new("path_a3_10_openers");

    // 1. Dead last owner creates the topic and is SIGKILLed.
    let mut dead = env.spawn_role("last_owner_kill", None, None);
    let mut dead_stdout = BufReader::new(dead.stdout.take().expect("dead stdout"));
    assert!(wait_for_stdout_line(&mut dead_stdout, "LAST_OWNER_READY"));
    let _ = dead.kill();
    let _ = dead.wait();

    // 2. Start 10 live nodes constantly calling open_or_create().
    let mut openers = Vec::new();
    for _ in 0..10 {
        let mut p = env.spawn_role("open_or_create_loop", None, None);
        let mut out = BufReader::new(p.stdout.take().expect("ooc stdout"));
        assert!(wait_for_stdout_line(&mut out, "OOC_READY"));
        openers.push((p, out));
    }
    for (p, _) in &mut openers {
        writeln!(p.stdin.as_mut().expect("ooc stdin"), "GO").expect("GO");
    }

    // 3. Repeatedly sweep dead nodes while all 10 openers hammer open_or_create().
    let start = Instant::now();
    let mut sweeps = 0usize;
    let mut recovered = false;
    let deadline = start + Duration::from_secs(6);
    while Instant::now() < deadline {
        sweeps += 1;
        let mut cl = env.spawn_role("direct_cleanup_report", None, None);
        let _ = wait_child_with_timeout(&mut cl, Duration::from_secs(2));

        let mut any_ok = false;
        for (p, _) in &mut openers {
            if let Ok(Some(st)) = p.try_wait()
                && st.success()
            {
                any_ok = true;
            }
        }
        if any_ok {
            recovered = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    let elapsed_ms = start.elapsed().as_millis();
    let mut ok_count = 0usize;
    for (mut p, _) in openers {
        if let Some(st) = wait_child_with_timeout(&mut p, Duration::from_secs(1)) {
            if st.success() {
                ok_count += 1;
            }
        } else {
            let _ = p.kill();
            let _ = p.wait();
        }
    }
    eprintln!(
        "A3(openers=10): recovered={recovered} ok_count={ok_count}/10 sweeps={sweeps} elapsed_ms={elapsed_ms}"
    );
    assert!(
        recovered && ok_count > 0,
        "A3(openers=10): dead last-owner topic did not recover within 6s (sweeps={sweeps})"
    );
}

#[test]
fn interop_220_creator_paused_between_service_and_dynamic_survives_fixed_cleaner() {
    let env = TestEnv::new("interop_220_creator");

    // 1. A different dead node holds a stale .service_tag for this topic.
    let mut dead = env.spawn_role("dead_creator", Some("tag_only"), Some("kill"));
    let _ = dead.wait();

    // 2. A 2.2.0-style creator (does not hold .service_lock) pauses between .service and .dynamic.
    let exe = std::env::current_exe().expect("current_exe");
    let mut creator = Command::new(exe)
        .args(["--exact", "child_role_entrypoint", "--nocapture"])
        .env("IOX2_TEST_ROLE", "live_creator")
        .env("IOX2_TEST_ROOT", &env.root)
        .env("IOX2_TEST_PREFIX", &env.prefix)
        .env("IOX2_TEST_SVC", &env.service_name)
        .env("LD_PRELOAD", shim_so())
        .env("IOX2_SHIM_PREFIX", &env.prefix)
        .env("IOX2_SHIM_STEP", "service_0400_no_dyn")
        .env("IOX2_SHIM_ACTION", "stop")
        .env("IOX2_SHIM_BYPASS_FLOCK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn 2.2.0-style creator");
    let mut creator_stdout = BufReader::new(creator.stdout.take().expect("creator stdout"));
    assert!(wait_for_stdout_line(&mut creator_stdout, "LIVE_INIT_DONE"));
    writeln!(creator.stdin.as_mut().expect("stdin"), "CREATE").expect("CREATE");
    assert!(
        wait_stopped(creator.id(), Duration::from_secs(10)),
        "2.2.0-style creator did not pause at service_0400_no_dyn"
    );

    // 3. Fixed cleaner sweeps the different dead node while 2.2.0 creator is paused.
    let mut cleaner = env.spawn_role("direct_cleanup_report", None, None);
    let _ = wait_child_with_timeout(&mut cleaner, Duration::from_secs(5));

    // .service MUST survive!
    let svcs_after_sweep = env.service_files();
    assert!(
        !svcs_after_sweep.is_empty(),
        "cleaner deleted 2.2.0 creator's .service while paused between .service and .dynamic"
    );

    // 4. Resume 2.2.0 creator, verify it finishes and delivers a message.
    send_signal(creator.id(), "-CONT");
    assert!(
        wait_for_stdout_line(&mut creator_stdout, "PUB_CREATED"),
        "2.2.0 creator failed to finish after cleaner sweep"
    );

    let mut sub = env.spawn_role("subscriber", None, None);
    let mut sub_stdout = BufReader::new(sub.stdout.take().expect("sub stdout"));
    assert!(wait_for_stdout_line(&mut sub_stdout, "SUB_OPENED"));
    let _ = writeln!(creator.stdin.as_mut().expect("stdin"), "PUBLISH");
    let sub_status = wait_child_with_timeout(&mut sub, Duration::from_secs(5));
    let _ = creator.wait();
    assert!(
        sub_status.map(|s| s.success()).unwrap_or(false),
        "subscriber failed to receive message from 2.2.0 creator"
    );
}

fn run_last_owner_paused_after_no_more_owners(pause_step: &str, label: &str) {
    let env = TestEnv::new(label);

    // 1. Dead node d2 died mid-close / pre-create leaving a stale .service_tag.
    let mut dead = env.spawn_role("dead_creator", Some("tag_only"), Some("kill"));
    let _ = dead.wait();

    // 2. Last owner creates the topic, then closes and pauses at pause_step after NoMoreOwners.
    let mut owner = env.spawn_role("timed_last_owner_close", Some(pause_step), Some("stop"));
    let mut owner_stdout = BufReader::new(owner.stdout.take().expect("owner stdout"));
    assert!(wait_for_stdout_line(&mut owner_stdout, "CLOSE_READY"));
    writeln!(owner.stdin.as_mut().expect("owner stdin"), "CLOSE").expect("CLOSE");
    assert!(
        wait_stopped(owner.id(), Duration::from_secs(10)),
        "{label}: last owner did not pause at {pause_step}"
    );

    // 3. Sweep dead node while owner is paused.
    let mut c1 = env.spawn_role("direct_cleanup_report", None, None);
    let _ = wait_child_with_timeout(&mut c1, Duration::from_secs(5));

    // 4. Third process tries to create the topic again while owner is paused.
    let mut live3 = env.spawn_role("live_creator", None, None);
    let mut live3_stdout = BufReader::new(live3.stdout.take().expect("live3 stdout"));
    assert!(wait_for_stdout_line(&mut live3_stdout, "LIVE_INIT_DONE"));
    writeln!(live3.stdin.as_mut().expect("live3 stdin"), "CREATE").expect("CREATE");
    let created_while_paused = wait_for_stdout_line(&mut live3_stdout, "PUB_CREATED");

    if created_while_paused {
        // Resume the first (stale) last owner; it MUST NOT delete live3's new .service!
        send_signal(owner.id(), "-CONT");
        let _ = wait_child_with_timeout(&mut owner, Duration::from_secs(5));

        let svcs = env.service_files();
        let mut sub = env.spawn_role("subscriber", None, None);
        let mut sub_stdout = BufReader::new(sub.stdout.take().expect("sub stdout"));
        let sub_opened = wait_for_stdout_line(&mut sub_stdout, "SUB_OPENED");
        let _ = writeln!(live3.stdin.as_mut().expect("live3 stdin"), "PUBLISH");
        let sub_status = wait_child_with_timeout(&mut sub, Duration::from_secs(5));
        if sub_status.is_none() {
            let _ = sub.kill();
            let _ = sub.wait();
        }
        let _ = live3.wait();

        assert!(
            !svcs.is_empty(),
            "{label}: resumed stale last owner deleted third process's new .service"
        );
        assert!(
            sub_opened && sub_status.map(|s| s.success()).unwrap_or(false),
            "{label}: subscriber failed after stale last owner resumed"
        );
    } else {
        // Owner held .service_lock, so live3 could not race past it. Resume owner, then verify
        // a fresh third process creates and delivers cleanly.
        let _ = live3.wait();
        send_signal(owner.id(), "-CONT");
        assert!(
            wait_child_with_timeout(&mut owner, Duration::from_secs(5))
                .map(|s| s.success())
                .unwrap_or(false)
        );
        let mut c2 = env.spawn_role("direct_cleanup_report", None, None);
        let _ = wait_child_with_timeout(&mut c2, Duration::from_secs(5));

        let mut live4 = env.spawn_role("live_creator", None, None);
        let mut live4_stdout = BufReader::new(live4.stdout.take().expect("live4 stdout"));
        assert!(wait_for_stdout_line(&mut live4_stdout, "LIVE_INIT_DONE"));
        writeln!(live4.stdin.as_mut().expect("live4 stdin"), "CREATE").expect("CREATE");
        assert!(wait_for_stdout_line(&mut live4_stdout, "PUB_CREATED"));

        let mut sub = env.spawn_role("subscriber", None, None);
        let mut sub_stdout = BufReader::new(sub.stdout.take().expect("sub stdout"));
        assert!(wait_for_stdout_line(&mut sub_stdout, "SUB_OPENED"));
        let _ = writeln!(live4.stdin.as_mut().expect("live4 stdin"), "PUBLISH");
        let sub_status = wait_child_with_timeout(&mut sub, Duration::from_secs(5));
        let _ = live4.wait();
        assert!(sub_status.map(|s| s.success()).unwrap_or(false));
    }
}

#[test]
fn last_owner_paused_after_no_more_owners_before_lock_protects_new_service() {
    run_last_owner_paused_after_no_more_owners("closer_pre_lock", "last_owner_pre_lock");
}

#[test]
fn last_owner_paused_after_no_more_owners_holding_lock_protects_new_service() {
    run_last_owner_paused_after_no_more_owners(
        "cleaner_pre_unlink_service",
        "last_owner_holding_lock",
    );
}

#[test]
fn closing_while_lock_held_finishes_within_creation_timeout() {
    let env = TestEnv::new("close_while_lock_held");

    // 1. Last owner creates the topic (which creates .service_lock).
    let mut owner = env.spawn_role("timed_last_owner_close", None, None);
    let mut owner_stdout = BufReader::new(owner.stdout.take().expect("owner stdout"));
    assert!(wait_for_stdout_line(&mut owner_stdout, "CLOSE_READY"));

    let lock_files: Vec<PathBuf> = TestEnv::collect_service_lock_files(&env.root);
    assert_eq!(lock_files.len(), 1, "expected 1 .service_lock file");

    // 2. Another process holds the .service_lock indefinitely.
    let exe = std::env::current_exe().expect("current_exe");
    let mut holder = Command::new(exe)
        .args(["--exact", "child_role_entrypoint", "--nocapture"])
        .env("IOX2_TEST_ROLE", "hold_lock_file")
        .env("IOX2_TEST_ROOT", &env.root)
        .env("IOX2_TEST_PREFIX", &env.prefix)
        .env("IOX2_TEST_SVC", &env.service_name)
        .env("IOX2_LOCK_PATH", &lock_files[0])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn lock holder");
    let mut holder_stdout = BufReader::new(holder.stdout.take().expect("holder stdout"));
    assert!(wait_for_stdout_line(&mut holder_stdout, "LOCK_HELD"));

    // 3. Tell last owner (creation_timeout=300ms) to close while holder holds the lock.
    let start = Instant::now();
    writeln!(owner.stdin.as_mut().expect("owner stdin"), "CLOSE").expect("CLOSE");
    let mut done_line = String::new();
    while owner_stdout.read_line(&mut done_line).unwrap_or(0) > 0 {
        if done_line.contains("CLOSE_DONE") {
            break;
        }
        done_line.clear();
    }
    let owner_status = wait_child_with_timeout(&mut owner, Duration::from_secs(2));
    let elapsed = start.elapsed();

    let _ = writeln!(holder.stdin.as_mut().expect("holder stdin"), "UNLOCK");
    let _ = holder.wait();

    assert!(
        owner_status.map(|s| s.success()).unwrap_or(false),
        "last owner failed to close while lock held"
    );
    assert!(
        done_line.contains("CLOSE_DONE"),
        "missing CLOSE_DONE: {done_line}"
    );
    assert!(
        elapsed < Duration::from_millis(800),
        "last-owner close hung beyond creation_timeout + margin: {elapsed:?} ({done_line})"
    );
}

#[test]
fn symlink_and_dir_lock_files_are_refused_and_target_untouched() {
    use std::os::unix::fs::symlink;

    for case in ["symlink_to_regular", "dangling_symlink", "directory"] {
        let env = TestEnv::new(&format!("bad_lock_{case}"));
        let cfg = TestEnv::build_config(env.root.to_str().unwrap(), &env.prefix, false);
        let services_dir = env.root.join("services");
        fs::create_dir_all(&services_dir).expect("mkdir services");

        let svc_name: ServiceName = env.service_name.as_str().try_into().expect("svc name");
        let hash = iceoryx2::service::service_hash::ServiceHash::new::<
            <ipc::Service as iceoryx2::service::Service>::ServiceNameHasher,
        >(&svc_name, MessagingPattern::PublishSubscribe);
        let lock_path = TestEnv::service_lock_path_for(&env.root, &env.prefix, &hash);
        fs::create_dir_all(lock_path.parent().expect("lock parent")).expect("mkdir .service_locks");
        let target_path = env.root.join("victim_target.txt");

        match case {
            "symlink_to_regular" => {
                fs::write(&target_path, b"UNTOUCHED_CONTENT").expect("write target");
                symlink(&target_path, &lock_path).expect("symlink to regular");
            }
            "dangling_symlink" => {
                symlink(&target_path, &lock_path).expect("dangling symlink");
            }
            "directory" => {
                fs::create_dir(&lock_path).expect("mkdir lock_path");
            }
            _ => unreachable!(),
        }

        let node = NodeBuilder::new()
            .config(&cfg)
            .create::<ipc::Service>()
            .expect("node");
        let res = node
            .service_builder(&svc_name)
            .publish_subscribe::<u64>()
            .create();
        assert!(
            res.is_err(),
            "{case}: create() must refuse non-regular .service_lock path"
        );

        match case {
            "symlink_to_regular" => {
                assert_eq!(
                    fs::read(&target_path).expect("read target"),
                    b"UNTOUCHED_CONTENT",
                    "symlink target content was modified"
                );
            }
            "dangling_symlink" => {
                assert!(!target_path.exists(), "dangling symlink target was created");
            }
            "directory" => {
                assert!(lock_path.is_dir(), "directory at lock path was altered");
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn one_busy_topic_does_not_block_other_topics_of_same_dead_node() {
    let env = TestEnv::new("one_busy_topic");
    let svc1_name: ServiceName = env.service_name.as_str().try_into().expect("svc1 name");
    let hash1 = iceoryx2::service::service_hash::ServiceHash::new::<
        <ipc::Service as iceoryx2::service::Service>::ServiceNameHasher,
    >(&svc1_name, MessagingPattern::PublishSubscribe);
    let svc2 = format!("{}_second", env.service_name);

    // 1. Dead node creates two topics and is SIGKILLed.
    let exe = std::env::current_exe().expect("current_exe");
    let mut dead = Command::new(&exe)
        .args(["--exact", "child_role_entrypoint", "--nocapture"])
        .env("IOX2_TEST_ROLE", "two_topic_dead")
        .env("IOX2_TEST_ROOT", &env.root)
        .env("IOX2_TEST_PREFIX", &env.prefix)
        .env("IOX2_TEST_SVC", &env.service_name)
        .env("IOX2_TEST_SVC2", &svc2)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn two_topic_dead");
    let mut dead_stdout = BufReader::new(dead.stdout.take().expect("dead stdout"));
    assert!(wait_for_stdout_line(&mut dead_stdout, "TWO_TOPICS_READY"));
    let _ = dead.kill();
    let _ = dead.wait();

    assert_eq!(env.service_files().len(), 2, "expected 2 .service files");

    // 2. Lock topic 1's .service_lock from another process.
    let lock1 = TestEnv::service_lock_path_for(&env.root, &env.prefix, &hash1);

    let mut holder = Command::new(&exe)
        .args(["--exact", "child_role_entrypoint", "--nocapture"])
        .env("IOX2_TEST_ROLE", "hold_lock_file")
        .env("IOX2_TEST_ROOT", &env.root)
        .env("IOX2_TEST_PREFIX", &env.prefix)
        .env("IOX2_TEST_SVC", &env.service_name)
        .env("IOX2_LOCK_PATH", &lock1)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn lock holder");
    let mut holder_stdout = BufReader::new(holder.stdout.take().expect("holder stdout"));
    assert!(wait_for_stdout_line(&mut holder_stdout, "LOCK_HELD"));

    // 3. Sweep 1: must report busy=1 (for topic 1) AND still clean topic 2!
    let mut s1 = env.spawn_role("direct_cleanup_report", None, None);
    let mut s1_stdout = BufReader::new(s1.stdout.take().expect("s1 stdout"));
    let mut s1_line = String::new();
    while s1_stdout.read_line(&mut s1_line).unwrap_or(0) > 0 {
        if s1_line.contains("REPORT ") {
            break;
        }
        s1_line.clear();
    }
    let _ = wait_child_with_timeout(&mut s1, Duration::from_secs(5));
    assert!(s1_line.contains("busy=1"), "expected busy=1: {s1_line}");
    assert_eq!(
        env.service_files().len(),
        1,
        "topic 2 must be cleaned even while topic 1 is busy"
    );

    // 4. Release lock on topic 1; sweep 2 cleans topic 1 and the dead node record.
    let _ = writeln!(holder.stdin.as_mut().expect("holder stdin"), "UNLOCK");
    let _ = holder.wait();

    let mut s2 = env.spawn_role("direct_cleanup_report", None, None);
    let _ = wait_child_with_timeout(&mut s2, Duration::from_secs(5));
    assert!(
        env.service_files().is_empty(),
        "topic 1 not cleaned after lock released"
    );
}

#[test]
fn unreadable_node_folder_does_not_slow_unrelated_open_or_repeat_logs() {
    use std::os::unix::fs::PermissionsExt;

    let env = TestEnv::new("unreadable_node");
    let cfg = TestEnv::build_config(env.root.to_str().unwrap(), &env.prefix, false);

    // Create a node folder with unreadable permissions (000) if not running as root.
    let nodes_dir = env.root.join("nodes");
    fs::create_dir_all(&nodes_dir).expect("mkdir nodes");
    let bad_node_dir = nodes_dir.join("12345678901234567890");
    fs::create_dir_all(&bad_node_dir).expect("mkdir bad node");
    fs::set_permissions(&bad_node_dir, fs::Permissions::from_mode(0o000)).expect("chmod 000");

    // Create an unrelated topic and time 20 opens of it.
    let node = NodeBuilder::new()
        .config(&cfg)
        .create::<ipc::Service>()
        .expect("node");
    let unrelated: ServiceName = format!("{}_unrelated", env.service_name)
        .as_str()
        .try_into()
        .expect("unrelated");
    let _svc = node
        .service_builder(&unrelated)
        .publish_subscribe::<u64>()
        .create()
        .expect("create unrelated");

    let start = Instant::now();
    for _ in 0..20 {
        let opened = node
            .service_builder(&unrelated)
            .publish_subscribe::<u64>()
            .open()
            .expect("open unrelated");
        drop(opened);
    }
    let open_20_ms = start.elapsed().as_millis();

    // Run 3 sweeps and confirm stderr does not grow with repeated logs.
    let mut stderr_lens = Vec::new();
    for _ in 0..3 {
        let out = env
            .spawn_role("direct_cleanup_report", None, None)
            .wait_with_output()
            .expect("sweep output");
        stderr_lens.push(out.stderr.len());
    }

    // Restore permissions so TempDir Drop can clean up.
    let _ = fs::set_permissions(&bad_node_dir, fs::Permissions::from_mode(0o700));

    assert!(
        open_20_ms < 2000,
        "opening unrelated topic slowed down with unreadable node folder: {open_20_ms}ms for 20 opens"
    );
    assert_eq!(
        stderr_lens,
        vec![0, 0, 0],
        "unexpected repeated logs on sweeps with unreadable node folder: {stderr_lens:?}"
    );
}

#[test]
fn services_directory_permissions_stay_0750_on_empty_root() {
    use std::os::unix::fs::PermissionsExt;

    let env = TestEnv::new("services_dir_mode");
    let cfg = TestEnv::build_config(env.root.to_str().unwrap(), &env.prefix, false);
    let services_dir = env.root.join("services");
    assert!(!services_dir.exists(), "root must start without services/");

    let node = NodeBuilder::new()
        .config(&cfg)
        .create::<ipc::Service>()
        .expect("node");
    let svc_name: ServiceName = env.service_name.as_str().try_into().expect("svc name");
    let _svc = node
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("create first service");

    let mode = fs::metadata(&services_dir)
        .expect("stat services dir")
        .permissions()
        .mode()
        & 0o777;
    #[cfg(not(feature = "dev_permissions"))]
    const EXPECTED_SERVICES_DIR_MODE: u32 = 0o750;
    #[cfg(feature = "dev_permissions")]
    const EXPECTED_SERVICES_DIR_MODE: u32 = 0o777;

    assert_eq!(
        mode, EXPECTED_SERVICES_DIR_MODE,
        "services directory mode changed from {EXPECTED_SERVICES_DIR_MODE:#o} to {mode:#o}"
    );
}

#[test]
fn service_list_ignores_service_lock_files() {
    let env = TestEnv::new("list_ignores_locks");
    let cfg = TestEnv::build_config(env.root.to_str().unwrap(), &env.prefix, false);

    let node = NodeBuilder::new()
        .config(&cfg)
        .create::<ipc::Service>()
        .expect("node");
    let svc_name: ServiceName = env.service_name.as_str().try_into().expect("svc name");
    let svc = node
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("create");

    let mut count_alive = 0usize;
    ipc::Service::list(&cfg, |_| {
        count_alive += 1;
        CallbackProgression::Continue
    })
    .expect("list while alive");
    assert_eq!(count_alive, 1, "expected 1 listed service while alive");

    // While alive, the service's .service_lock file exists, and Service::list returns 1.
    let lock_count_alive = TestEnv::collect_service_lock_files(&env.root).len();
    assert_eq!(
        lock_count_alive, 1,
        "expected 1 .service_lock file while service is alive"
    );

    drop(svc);
    // Last-owner close reclaims the .service_lock file.
    let lock_count_after_drop = TestEnv::collect_service_lock_files(&env.root).len();
    assert_eq!(
        lock_count_after_drop, 0,
        "expected .service_lock file to be reclaimed after last-owner close"
    );

    // Even if an orphan .service_lock file exists on disk, Service::list must ignore it.
    let orphan_lock = env.service_lock_path();
    fs::write(&orphan_lock, b"").expect("create orphan .service_lock");

    let mut count_after = 0usize;
    ipc::Service::list(&cfg, |_| {
        count_after += 1;
        CallbackProgression::Continue
    })
    .expect("list after drop");
    assert_eq!(
        count_after, 0,
        "ipc::Service::list must ignore .service_lock files"
    );
}

#[test]
fn fixed_creator_waiting_on_lock_while_cleaner_uses_full_wait_limit_succeeds() {
    const TIMEOUT_MS: u64 = 2400; // cleaner wait limit = 600 ms

    // Part A: cleaner uses the full creation_timeout / 4 (600 ms) wait holding .service_lock
    // and returns busy while a fixed node runs open_or_create; once the paused 2.2.0 creator
    // resumes, both succeed with no error.
    {
        let env = TestEnv::new("r5_full_wait_ooc");
        let lock_path = env.service_lock_path();

        let mut dead = env.spawn_role_with_timeout(
            "dead_creator",
            Some("tag_only"),
            Some("kill"),
            false,
            Some(TIMEOUT_MS),
        );
        let st = wait_child_with_timeout(&mut dead, Duration::from_secs(5));
        assert!(!st.map(|s| s.success()).unwrap_or(true));

        let mut cre220 = env.spawn_role_with_timeout(
            "live_creator",
            Some("service_0400_no_dyn"),
            Some("stop"),
            true,
            Some(TIMEOUT_MS),
        );
        let mut cre_out = BufReader::new(cre220.stdout.take().expect("cre stdout"));
        assert!(wait_for_stdout_line(&mut cre_out, "LIVE_INIT_DONE"));
        writeln!(cre220.stdin.as_mut().expect("cre stdin"), "CREATE").expect("CREATE");
        assert!(wait_stopped(cre220.id(), Duration::from_secs(10)));

        // Pre-spawn fixed opener before starting cleaner so process startup doesn't consume wait budget.
        let mut fixed =
            env.spawn_role_with_timeout("open_or_create_loop", None, None, false, Some(TIMEOUT_MS));
        let mut fixed_out = BufReader::new(fixed.stdout.take().expect("fixed stdout"));
        assert!(wait_for_stdout_line(&mut fixed_out, "OOC_READY"));

        let cleaner = env.spawn_role_with_timeout(
            "direct_cleanup_report",
            None,
            None,
            false,
            Some(TIMEOUT_MS),
        );
        assert!(
            wait_until_lock_held(&lock_path, Duration::from_secs(5)),
            "cleaner was not observed holding .service_lock"
        );
        let lock_seen_at = Instant::now();

        writeln!(fixed.stdin.as_mut().expect("fixed stdin"), "GO").expect("GO");

        let cl_out = cleaner.wait_with_output().expect("cleaner out");
        let held_for = lock_seen_at.elapsed();
        let cl_stdout = String::from_utf8_lossy(&cl_out.stdout);
        assert!(
            cl_stdout.contains("busy=1"),
            "expected cleaner to return busy after full wait, got: {cl_stdout}"
        );
        assert!(
            held_for >= Duration::from_millis(450),
            "expected cleaner to use full ~600ms wait, observed {held_for:?}"
        );

        // Resume the paused 2.2.0 creator; fixed opener must succeed cleanly.
        send_signal(cre220.id(), "-CONT");
        assert!(wait_for_stdout_line(&mut cre_out, "PUB_CREATED"));
        let fixed_st = wait_child_with_timeout(&mut fixed, Duration::from_secs(10));
        assert!(
            fixed_st.map(|s| s.success()).unwrap_or(false),
            "fixed node waiting during full cleaner wait should succeed"
        );
        writeln!(cre220.stdin.as_mut().expect("cre stdin"), "EXIT").ok();
        let _ = wait_child_with_timeout(&mut cre220, Duration::from_secs(5));
    }

    // Part B: fixed create() blocks on .service_lock while cleaner holds it in the 600 ms poll;
    // once the stalled candidate is killed well before the limit, cleaner removes stale .service
    // and unlocks, and fixed create() acquires the lock and succeeds.
    {
        let env = TestEnv::new("r5_full_wait_create");
        let lock_path = env.service_lock_path();

        let mut dead = env.spawn_role_with_timeout(
            "dead_creator",
            Some("tag_only"),
            Some("kill"),
            false,
            Some(TIMEOUT_MS),
        );
        let mut dead_out = BufReader::new(dead.stdout.take().expect("dead stdout"));
        let dead_init_line = wait_for_stdout_line_matching(&mut dead_out, "DEAD_INIT")
            .expect("dead creator did not print DEAD_INIT");
        let dead_node_id = parse_str_field(&dead_init_line, "node_id")
            .expect("parse dead node_id")
            .to_string();
        let st = wait_child_with_timeout(&mut dead, Duration::from_secs(5));
        assert!(!st.map(|s| s.success()).unwrap_or(true));

        let mut cre220 = env.spawn_role_with_timeout(
            "live_creator",
            Some("service_0400_no_dyn"),
            Some("stop"),
            true,
            Some(TIMEOUT_MS),
        );
        let mut cre_out = BufReader::new(cre220.stdout.take().expect("cre stdout"));
        let cre_init_line = wait_for_stdout_line_matching(&mut cre_out, "LIVE_INIT_DONE")
            .expect("2.2.0 creator did not print LIVE_INIT_DONE");
        let cre220_node_id = parse_str_field(&cre_init_line, "node_id")
            .expect("parse cre220 node_id")
            .to_string();
        writeln!(cre220.stdin.as_mut().expect("cre stdin"), "CREATE").expect("CREATE");
        assert!(wait_stopped(cre220.id(), Duration::from_secs(10)));

        // Pre-spawn fixed creator before starting cleaner so startup time is outside the wait window.
        let mut fixed_cre =
            env.spawn_role_with_timeout("live_creator", None, None, false, Some(TIMEOUT_MS));
        let mut fixed_cre_out = BufReader::new(fixed_cre.stdout.take().expect("fixed cre stdout"));
        assert!(wait_for_stdout_line(&mut fixed_cre_out, "LIVE_INIT_DONE"));

        let cleaner = env.spawn_role_with_timeout(
            "direct_cleanup_report",
            None,
            None,
            false,
            Some(TIMEOUT_MS),
        );
        assert!(
            wait_until_lock_held(&lock_path, Duration::from_secs(5)),
            "cleaner was not observed holding .service_lock"
        );

        // Start fixed create() while cleaner is confirmed holding .service_lock.
        writeln!(fixed_cre.stdin.as_mut().expect("fixed cre stdin"), "CREATE").expect("CREATE");
        assert!(
            wait_for_stdout_line(&mut fixed_cre_out, "LIVE_CREATING"),
            "fixed creator did not acknowledge CREATE"
        );

        // Kill stalled candidate with ~500 ms of the 600 ms cleaner budget remaining.
        let _ = cre220.kill();
        let _ = cre220.wait();

        let cl_out = cleaner.wait_with_output().expect("cleaner out");
        assert!(cl_out.status.success(), "first cleaner did not exit 0");
        let cl_stdout = String::from_utf8_lossy(&cl_out.stdout);
        let mut first_dead_cleaned = false;
        for line in cl_stdout.lines() {
            if !line.contains("NODE_RESULT ") {
                continue;
            }
            let id = parse_str_field(line, "id").expect("parse NODE_RESULT id");
            let status = parse_str_field(line, "status").expect("parse NODE_RESULT status");
            if id == dead_node_id {
                assert_eq!(
                    status, "cleaned",
                    "first dead node {dead_node_id} must be cleaned, got: {cl_stdout}"
                );
                first_dead_cleaned = true;
            } else if id == cre220_node_id {
                assert!(
                    status == "cleaned" || status == "busy",
                    "killed creator {cre220_node_id} had unexpected status {status}: {cl_stdout}"
                );
            } else {
                panic!("unexpected dead node {id} in first cleanup: {cl_stdout}");
            }
        }
        assert!(
            first_dead_cleaned,
            "first dead node {dead_node_id} was missing from first cleanup output: {cl_stdout}"
        );

        assert!(
            wait_for_stdout_line(&mut fixed_cre_out, "PUB_CREATED"),
            "fixed create() waiting on .service_lock should succeed after cleaner releases lock"
        );

        // Second cleanup while fixed_cre is still alive: must clean any remaining dead node
        // (including the killed creator) with busy=0 and leave 0 dead nodes.
        let cl2 = env.spawn_role_with_timeout(
            "direct_cleanup_report",
            None,
            None,
            false,
            Some(TIMEOUT_MS),
        );
        let cl2_out = cl2.wait_with_output().expect("second cleaner out");
        assert!(cl2_out.status.success(), "second cleaner did not exit 0");
        let cl2_stdout = String::from_utf8_lossy(&cl2_out.stdout);
        assert!(
            cl2_stdout.contains("busy=0"),
            "expected second cleanup to finish with busy=0, got: {cl2_stdout}"
        );

        let cd = env.spawn_role("count_dead", None, None);
        let cd_out = cd.wait_with_output().expect("count_dead out");
        assert!(cd_out.status.success(), "count_dead did not exit 0");
        let cd_stdout = String::from_utf8_lossy(&cd_out.stdout);
        assert!(
            cd_stdout.contains("DEAD_COUNT=0"),
            "expected 0 dead nodes after second cleanup, got: {cd_stdout}"
        );

        // Confirm second cleanup left fixed_cre's live service intact by receiving a message.
        let mut sub = env.spawn_role("subscriber", None, None);
        let mut sub_out = BufReader::new(sub.stdout.take().expect("sub stdout"));
        assert!(
            wait_for_stdout_line(&mut sub_out, "SUB_OPENED"),
            "subscriber failed to open live service after second cleanup"
        );
        writeln!(
            fixed_cre.stdin.as_mut().expect("fixed cre stdin"),
            "PUBLISH"
        )
        .expect("PUBLISH");
        let sub_st = wait_child_with_timeout(&mut sub, Duration::from_secs(5));
        assert!(
            sub_st.map(|s| s.success()).unwrap_or(false),
            "subscriber failed to receive message from fixed_cre after second cleanup"
        );
        let _ = wait_child_with_timeout(&mut fixed_cre, Duration::from_secs(5));
    }
}

#[test]
fn same_pid_5b_missing_dynamic_3_older_openers_recovers() {
    let opener_count: usize = std::env::var("IOX2_TEST_SAME_PID_OPENERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);
    let Some(unshare_args) = detect_pidns_unshare_args() else {
        eprintln!("skipping same-PID test: PID namespaces are unavailable via unshare");
        return;
    };
    let env = TestEnv::new(&format!("same_pid_5b_{opener_count}_openers"));

    // 1. Start N live openers FIRST in separate PID namespaces so all share NS_PID=2
    //    and have node creation_time <= the dead creator's service creation_time.
    let mut openers = Vec::with_capacity(opener_count);
    for _ in 0..opener_count {
        let mut p =
            env.spawn_role_in_pidns(&unshare_args, "open_or_create_loop", None, None, false);
        let mut p_stdout = BufReader::new(p.stdout.take().expect("ooc stdout"));
        let ready_line = wait_for_stdout_line_matching(&mut p_stdout, "OOC_READY")
            .expect("same-PID opener did not print OOC_READY");
        let ns_pid = parse_u32_field(&ready_line, "ns_pid").expect("parse opener ns_pid");
        assert_eq!(
            ns_pid, 2,
            "expected opener inside PID namespace to be PID 2"
        );
        openers.push((p, p_stdout));
    }

    // 2. Dead creator in its own PID namespace (also NS_PID=2) killed between .service and .dynamic.
    let mut dead = env.spawn_role_in_pidns(
        &unshare_args,
        "dead_creator",
        Some("service_0400_no_dyn"),
        Some("kill"),
        false,
    );
    let mut dead_stdout = BufReader::new(dead.stdout.take().expect("dead stdout"));
    let dead_line = wait_for_stdout_line_matching(&mut dead_stdout, "DEAD_INIT")
        .expect("same-PID dead creator did not print DEAD_INIT");
    let dead_ns_pid = parse_u32_field(&dead_line, "ns_pid").expect("parse dead ns_pid");
    assert_eq!(
        dead_ns_pid, 2,
        "expected dead creator inside PID namespace to share PID 2"
    );
    let _ = dead.wait();
    assert!(
        !env.service_files().is_empty() && env.dynamic_files().is_empty(),
        "same-PID 5b setup did not leave service_0400_no_dyn"
    );

    // 3. Release all 3 same-PID openers to hammer open_or_create().
    let start = Instant::now();
    for (p, _) in &mut openers {
        writeln!(p.stdin.as_mut().expect("ooc stdin"), "GO").expect("write GO");
    }
    for (_, out) in &mut openers {
        assert!(
            wait_for_stdout_line(out, "OOC_STARTED"),
            "opener did not acknowledge GO"
        );
    }

    // 4. Periodically run cleaner sweeps until an opener recovers the topic.
    let mut sweeps = 0usize;
    let mut recovered = false;
    let deadline = start + Duration::from_secs(6);
    while Instant::now() < deadline {
        sweeps += 1;
        let cl = env.spawn_role("direct_cleanup_report", None, None);
        let cl_out = cl.wait_with_output().expect("cleaner out");
        assert!(
            cl_out.status.success(),
            "same-PID 5b cleaner sweep {sweeps} did not exit 0: stderr={}",
            String::from_utf8_lossy(&cl_out.stderr)
        );
        for line in String::from_utf8_lossy(&cl_out.stdout).lines() {
            if line.starts_with("RESOURCES_ALREADY_CLEANED_UP ") {
                println!("{line}");
            }
        }

        let mut any_ok = false;
        for (p, _) in &mut openers {
            if let Ok(Some(st)) = p.try_wait()
                && st.success()
            {
                any_ok = true;
            }
        }
        if any_ok {
            recovered = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    let mut ok_count = 0usize;
    for (mut p, _) in openers {
        if let Some(st) = wait_child_with_timeout(&mut p, Duration::from_secs(1)) {
            if st.success() {
                ok_count += 1;
            }
        } else {
            let _ = p.kill();
            let _ = p.wait();
        }
    }
    assert!(
        recovered && ok_count > 0,
        "same-PID 5b (3 older openers) did not recover within 6s (sweeps={sweeps})"
    );
}

#[test]
fn same_pid_paused_220_creator_with_3_retrying_openers_survives() {
    let Some(unshare_args) = detect_pidns_unshare_args() else {
        eprintln!("skipping same-PID test: PID namespaces are unavailable via unshare");
        return;
    };
    let env = TestEnv::new("same_pid_220_creator_3_openers");

    // 1. Dead node leaves a stale .service_tag on the topic.
    let mut dead = env.spawn_role("dead_creator", Some("tag_only"), Some("kill"));
    let _ = dead.wait();

    // 2. Start 3 older same-PID openers (NS_PID=2) before the 2.2.0-style creator.
    let mut openers = Vec::with_capacity(3);
    for _ in 0..3 {
        let mut p =
            env.spawn_role_in_pidns(&unshare_args, "open_or_create_loop", None, None, false);
        let mut p_stdout = BufReader::new(p.stdout.take().expect("ooc stdout"));
        let ready_line = wait_for_stdout_line_matching(&mut p_stdout, "OOC_READY")
            .expect("same-PID opener did not print OOC_READY");
        let ns_pid = parse_u32_field(&ready_line, "ns_pid").expect("parse opener ns_pid");
        assert_eq!(
            ns_pid, 2,
            "expected opener inside PID namespace to be PID 2"
        );
        openers.push((p, p_stdout));
    }

    // 3. Spawn a 2.2.0-style creator (no .service_lock) in its own PID namespace (NS_PID=2),
    //    paused between .service (0400) and .dynamic.
    let mut creator = env.spawn_role_in_pidns(
        &unshare_args,
        "live_creator",
        Some("service_0400_no_dyn"),
        Some("stop"),
        true,
    );
    let mut creator_stdout = BufReader::new(creator.stdout.take().expect("creator stdout"));
    let init_line = wait_for_stdout_line_matching(&mut creator_stdout, "LIVE_INIT_DONE")
        .expect("same-PID 2.2.0 creator did not print LIVE_INIT_DONE");
    let creator_ns_pid = parse_u32_field(&init_line, "ns_pid").expect("parse creator ns_pid");
    let creator_host_pid = parse_u32_field(&init_line, "host_pid").expect("parse creator host_pid");
    assert_eq!(
        creator_ns_pid, 2,
        "expected 2.2.0 creator inside PID namespace to share PID 2"
    );

    writeln!(creator.stdin.as_mut().expect("creator stdin"), "CREATE").expect("CREATE");
    assert!(
        wait_stopped(creator_host_pid, Duration::from_secs(10)),
        "same-PID 2.2.0 creator did not pause at service_0400_no_dyn"
    );

    let svcs_before_sweeps = env.service_files();
    assert_eq!(
        svcs_before_sweeps.len(),
        1,
        "expected exactly 1 .service file from paused 2.2.0 creator before sweeps"
    );
    let svc_path_before = env.root.join("services").join(&svcs_before_sweeps[0].0);
    // Keep the original .service file open through both cleanups so its inode cannot be reused.
    let _svc_hold = fs::File::open(&svc_path_before).expect("open .service before sweeps");
    let svc_ino_before = fs::metadata(&svc_path_before)
        .expect("stat .service before sweeps")
        .ino();

    // 4. Release all 3 same-PID openers to hammer open_or_create() while creator is paused.
    for (p, _) in &mut openers {
        writeln!(p.stdin.as_mut().expect("ooc stdin"), "GO").expect("write GO");
    }
    for (_, out) in &mut openers {
        assert!(
            wait_for_stdout_line(out, "OOC_STARTED"),
            "opener did not acknowledge GO"
        );
    }

    // 5. Run 2 cleaner sweeps while 2.2.0 creator is paused and 3 same-PID openers are retrying.
    for sweep in 1..=2 {
        let cleaner = env.spawn_role("direct_cleanup_report", None, None);
        let cl_out = cleaner.wait_with_output().expect("cleaner out");
        assert!(
            cl_out.status.success(),
            "cleaner sweep {sweep} did not exit 0: stderr={}",
            String::from_utf8_lossy(&cl_out.stderr)
        );
    }

    let svcs_after_sweeps = env.service_files();
    assert_eq!(
        svcs_after_sweeps.len(),
        1,
        "cleaner deleted paused same-PID 2.2.0 creator's .service while 3 same-PID openers retried"
    );
    let svc_ino_after = fs::metadata(env.root.join("services").join(&svcs_after_sweeps[0].0))
        .expect("stat .service after sweeps")
        .ino();
    assert_eq!(
        svc_ino_after, svc_ino_before,
        "paused same-PID 2.2.0 creator's .service was deleted and replaced during sweeps"
    );

    // 6. Resume the 2.2.0 creator; verify it finishes and delivers a message.
    send_signal(creator_host_pid, "-CONT");
    assert!(
        wait_for_stdout_line(&mut creator_stdout, "PUB_CREATED"),
        "paused same-PID 2.2.0 creator failed to finish after sweeps"
    );

    let mut sub = env.spawn_role("subscriber", None, None);
    let mut sub_stdout = BufReader::new(sub.stdout.take().expect("sub stdout"));
    assert!(wait_for_stdout_line(&mut sub_stdout, "SUB_OPENED"));
    let _ = writeln!(creator.stdin.as_mut().expect("creator stdin"), "PUBLISH");
    let sub_status = wait_child_with_timeout(&mut sub, Duration::from_secs(5));

    for (mut p, _) in openers {
        if wait_child_with_timeout(&mut p, Duration::from_secs(2)).is_none() {
            let _ = p.kill();
            let _ = p.wait();
        }
    }
    let _ = creator.wait();
    assert!(
        sub_status.map(|s| s.success()).unwrap_or(false),
        "subscriber failed to receive message from resumed same-PID 2.2.0 creator"
    );
}

#[test]
fn unfinished_service_0600_killed_creator_cleaned_and_next_create_delivers() {
    let env = TestEnv::new("unfinished_svc_0600_killed_creator");

    // 1. Creator is killed right before fchmod(0400) on .service, leaving a 0600 .service + tag.
    let mut dead = env.spawn_role("dead_creator", Some("service_0600"), Some("kill"));
    let st = wait_child_with_timeout(&mut dead, Duration::from_secs(5));
    assert!(!st.map(|s| s.success()).unwrap_or(true));

    let svcs_before = env.service_files();
    assert_eq!(
        svcs_before.len(),
        1,
        "expected 1 unfinished .service file after kill, got {svcs_before:?}"
    );
    assert_eq!(
        svcs_before[0].1, 0o600,
        "expected unfinished .service mode 0600, got {:o}",
        svcs_before[0].1
    );

    // 2. One dead-node cleanup must remove the unfinished .service and the dead node.
    let cleaner = env.spawn_role("direct_cleanup_report", None, None);
    let cl_out = cleaner.wait_with_output().expect("cleaner out");
    assert!(
        cl_out.status.success(),
        "cleanup did not exit 0: stderr={}",
        String::from_utf8_lossy(&cl_out.stderr)
    );
    let cl_stdout = String::from_utf8_lossy(&cl_out.stdout);
    assert!(
        cl_stdout.contains("REPORT dead=1 cleaned=1 busy=0"),
        "expected one cleanup to clean the dead node with busy=0, got: {cl_stdout}"
    );
    assert!(
        env.service_files().is_empty(),
        "unfinished 0600 .service file was not removed by cleanup: {:?}",
        env.service_files()
    );

    // 3. Next creator succeeds and delivers a message to a subscriber.
    let mut creator = env.spawn_role("live_creator", None, None);
    let mut cre_out = BufReader::new(creator.stdout.take().expect("creator stdout"));
    assert!(wait_for_stdout_line(&mut cre_out, "LIVE_INIT_DONE"));
    writeln!(creator.stdin.as_mut().expect("creator stdin"), "CREATE").expect("CREATE");
    assert!(
        wait_for_stdout_line(&mut cre_out, "PUB_CREATED"),
        "next create() failed after cleaning unfinished 0600 .service"
    );

    let mut sub = env.spawn_role("subscriber", None, None);
    let mut sub_out = BufReader::new(sub.stdout.take().expect("sub stdout"));
    assert!(wait_for_stdout_line(&mut sub_out, "SUB_OPENED"));
    writeln!(creator.stdin.as_mut().expect("creator stdin"), "PUBLISH").expect("PUBLISH");
    let sub_st = wait_child_with_timeout(&mut sub, Duration::from_secs(5));
    let _ = wait_child_with_timeout(&mut creator, Duration::from_secs(5));
    assert!(
        sub_st.map(|s| s.success()).unwrap_or(false),
        "subscriber failed to receive message from next creator"
    );
}

fn run_paused_unfinished_service_0600_survives(label: &str, no_lock: bool) {
    let env = TestEnv::new(label);

    // 1. Dead node leaves a stale .service_tag for the topic.
    let mut dead = env.spawn_role("dead_creator", Some("tag_only"), Some("kill"));
    let st = wait_child_with_timeout(&mut dead, Duration::from_secs(5));
    assert!(!st.map(|s| s.success()).unwrap_or(true));

    // 2. Live creator (fixed or 2.2.0-style lockless) pauses with .service unfinished (0600).
    let mut creator = env.spawn_role_with_timeout(
        "live_creator",
        Some("service_0600"),
        Some("stop"),
        no_lock,
        None,
    );
    let mut cre_out = BufReader::new(creator.stdout.take().expect("creator stdout"));
    assert!(wait_for_stdout_line(&mut cre_out, "LIVE_INIT_DONE"));
    writeln!(creator.stdin.as_mut().expect("creator stdin"), "CREATE").expect("CREATE");
    assert!(
        wait_stopped(creator.id(), Duration::from_secs(10)),
        "live creator did not pause at service_0600"
    );

    let svcs_before = env.service_files();
    assert_eq!(svcs_before.len(), 1);
    assert_eq!(svcs_before[0].1, 0o600);
    let svc_path = env.root.join("services").join(&svcs_before[0].0);
    let _svc_hold = fs::File::open(&svc_path).expect("open unfinished .service");
    let ino_before = fs::metadata(&svc_path).expect("stat before").ino();

    // 3. Cleaner runs while creator is paused; unfinished .service must survive and cleaner returns busy.
    let cleaner = env.spawn_role("direct_cleanup_report", None, None);
    let cl_out = cleaner.wait_with_output().expect("cleaner out");
    assert!(
        cl_out.status.success(),
        "cleaner did not exit 0: stderr={}",
        String::from_utf8_lossy(&cl_out.stderr)
    );
    let cl_stdout = String::from_utf8_lossy(&cl_out.stdout);
    assert!(
        cl_stdout.contains("REPORT dead=1 cleaned=0 busy=1"),
        "expected cleaner to return busy=1 while creator paused at 0600 .service, got: {cl_stdout}"
    );

    let svcs_after = env.service_files();
    assert_eq!(
        svcs_after.len(),
        1,
        "cleaner deleted paused creator's unfinished 0600 .service"
    );
    assert_eq!(svcs_after[0].1, 0o600);
    let ino_after = fs::metadata(&svc_path).expect("stat after").ino();
    assert_eq!(
        ino_after, ino_before,
        "paused creator's unfinished .service inode changed during cleanup"
    );

    // 4. Resume creator; it must finish and deliver a message to a subscriber.
    send_signal(creator.id(), "-CONT");
    assert!(
        wait_for_stdout_line(&mut cre_out, "PUB_CREATED"),
        "resumed creator failed to finish after cleanup"
    );

    let mut sub = env.spawn_role("subscriber", None, None);
    let mut sub_out = BufReader::new(sub.stdout.take().expect("sub stdout"));
    assert!(wait_for_stdout_line(&mut sub_out, "SUB_OPENED"));
    writeln!(creator.stdin.as_mut().expect("creator stdin"), "PUBLISH").expect("PUBLISH");
    let sub_st = wait_child_with_timeout(&mut sub, Duration::from_secs(5));
    let _ = wait_child_with_timeout(&mut creator, Duration::from_secs(5));
    assert!(
        sub_st.map(|s| s.success()).unwrap_or(false),
        "subscriber failed to receive message from resumed creator"
    );
}

#[test]
fn unfinished_service_0600_live_fixed_creator_paused_survives_dead_node_cleanup() {
    run_paused_unfinished_service_0600_survives("unfinished_svc_0600_live_fixed", false);
}

#[test]
fn unfinished_service_0600_live_220_creator_paused_survives_5_of_5() {
    for iter in 1..=5 {
        run_paused_unfinished_service_0600_survives(
            &format!("unfinished_svc_0600_live_220_{iter}"),
            true,
        );
    }
}

#[test]
fn unfinished_service_0600_two_cleaners_and_new_creator_recover() {
    let env = TestEnv::new("unfinished_svc_0600_two_cleaners_creator");

    // 1. Creator killed with .service unfinished (0600).
    let mut dead = env.spawn_role("dead_creator", Some("service_0600"), Some("kill"));
    let st = wait_child_with_timeout(&mut dead, Duration::from_secs(5));
    assert!(!st.map(|s| s.success()).unwrap_or(true));
    assert_eq!(env.service_files().len(), 1);
    assert_eq!(env.service_files()[0].1, 0o600);

    // 2. Spawn two cleaners and a new creator concurrently.
    let cl1 = env.spawn_role("direct_cleanup_report", None, None);
    let cl2 = env.spawn_role("direct_cleanup_report", None, None);
    let mut creator = env.spawn_role("live_creator", None, None);
    let mut cre_out = BufReader::new(creator.stdout.take().expect("creator stdout"));
    assert!(wait_for_stdout_line(&mut cre_out, "LIVE_INIT_DONE"));
    writeln!(creator.stdin.as_mut().expect("creator stdin"), "CREATE").expect("CREATE");

    let cl1_out = cl1.wait_with_output().expect("cl1 out");
    let cl2_out = cl2.wait_with_output().expect("cl2 out");
    assert!(
        cl1_out.status.success(),
        "cleaner 1 failed: stderr={}",
        String::from_utf8_lossy(&cl1_out.stderr)
    );
    assert!(
        cl2_out.status.success(),
        "cleaner 2 failed: stderr={}",
        String::from_utf8_lossy(&cl2_out.stderr)
    );
    assert!(
        wait_for_stdout_line(&mut cre_out, "PUB_CREATED"),
        "new creator failed while racing with two cleaners"
    );

    // 3. Deliver a message from the new creator to verify its live service is intact.
    let mut sub = env.spawn_role("subscriber", None, None);
    let mut sub_out = BufReader::new(sub.stdout.take().expect("sub stdout"));
    assert!(wait_for_stdout_line(&mut sub_out, "SUB_OPENED"));
    writeln!(creator.stdin.as_mut().expect("creator stdin"), "PUBLISH").expect("PUBLISH");
    let sub_st = wait_child_with_timeout(&mut sub, Duration::from_secs(5));
    let _ = wait_child_with_timeout(&mut creator, Duration::from_secs(5));
    assert!(
        sub_st.map(|s| s.success()).unwrap_or(false),
        "subscriber failed to receive message after two-cleaner + new-creator race"
    );

    // 4. Final sweep confirms 0 dead nodes and 0 unfinished 0600 .service files remain.
    let cl3 = env.spawn_role("direct_cleanup_report", None, None);
    let cl3_out = cl3.wait_with_output().expect("cl3 out");
    assert!(cl3_out.status.success());
    let cd = env.spawn_role("count_dead", None, None);
    let cd_out = cd.wait_with_output().expect("count_dead out");
    assert!(
        String::from_utf8_lossy(&cd_out.stdout).contains("DEAD_COUNT=0"),
        "dead nodes remained after final sweep"
    );
    assert!(
        env.service_files()
            .iter()
            .all(|(_, mode, _)| *mode != 0o600),
        "unfinished 0600 .service remained: {:?}",
        env.service_files()
    );
}

#[test]
fn finished_unparseable_service_file_left_untouched_by_dead_node_cleanup() {
    let env = TestEnv::new("finished_unparseable_svc_untouched");

    // 1. Dead node leaves a .service_tag for the topic.
    let mut dead = env.spawn_role("dead_creator", Some("tag_only"), Some("kill"));
    let st = wait_child_with_timeout(&mut dead, Duration::from_secs(5));
    assert!(!st.map(|s| s.success()).unwrap_or(true));

    // Find the topic's service hash from the dead node's .service_tag filename.
    let mut tag_stem: Option<String> = None;
    for entry in fs::read_dir(env.root.join("nodes")).expect("read nodes dir") {
        let node_dir = entry.expect("node entry").path();
        if !node_dir.is_dir() {
            continue;
        }
        for f in fs::read_dir(&node_dir).expect("read node dir") {
            let name = f
                .expect("file entry")
                .file_name()
                .to_string_lossy()
                .into_owned();
            if let Some(stem) = name.strip_suffix(".service_tag") {
                tag_stem = Some(stem.to_string());
                break;
            }
        }
    }
    let tag_stem = tag_stem.expect("dead node did not leave a .service_tag");

    #[cfg(not(feature = "dev_permissions"))]
    const EXPECTED_FINAL_MODE: u32 = 0o400;
    #[cfg(feature = "dev_permissions")]
    const EXPECTED_FINAL_MODE: u32 = 0o444;

    // 2. Write a finished static .service file with unparseable contents.
    let svc_dir = env.root.join("services");
    fs::create_dir_all(&svc_dir).expect("create services dir");
    let svc_path = svc_dir.join(format!("{tag_stem}.service"));
    let corrupt_bytes = b"not valid toml = = = [[[\n";
    fs::write(&svc_path, corrupt_bytes).expect("write corrupt .service");
    fs::set_permissions(&svc_path, fs::Permissions::from_mode(EXPECTED_FINAL_MODE))
        .expect("chmod final static mode");
    let _svc_hold = fs::File::open(&svc_path).expect("open corrupt .service");
    let ino_before = fs::metadata(&svc_path).expect("stat before").ino();

    // 3. Run dead-node cleanup; it must NOT delete the finished unparseable .service file.
    let cfg = TestEnv::build_config(&env.root.to_string_lossy(), &env.prefix, false);
    let mut cleanup_saw_err = false;
    Node::<ipc::Service>::list(&cfg, |state| {
        if let NodeState::Dead(view) = state
            && view.try_remove_stale_resources().is_err()
        {
            cleanup_saw_err = true;
        }
        CallbackProgression::Continue
    })
    .expect("list nodes");

    assert!(
        cleanup_saw_err,
        "expected cleanup to report an error on a finished unparseable .service"
    );
    assert!(
        svc_path.exists(),
        "finished unparseable .service file was deleted by cleanup"
    );
    let meta_after = fs::metadata(&svc_path).expect("stat after");
    assert_eq!(meta_after.ino(), ino_before);
    assert_eq!(meta_after.permissions().mode() & 0o777, EXPECTED_FINAL_MODE);
    assert_eq!(
        fs::read(&svc_path).expect("read corrupt .service after"),
        corrupt_bytes
    );
}

#[test]
fn local_services_do_not_create_filesystem_lock_files() {
    let env = TestEnv::new("local_no_fs_lock");
    // Point IPC root under a regular file so any filesystem mkdir/open under it would fail.
    let blocking_file = env.root.join("not_a_dir");
    fs::write(&blocking_file, b"x").expect("write blocking file");
    let impossible_root = blocking_file.join("nested_root");
    let cfg = TestEnv::build_config(impossible_root.to_str().unwrap(), &env.prefix, false);

    let local_node = NodeBuilder::new()
        .config(&cfg)
        .create::<local::Service>()
        .expect("create local node");
    let svc_name: ServiceName = env.service_name.as_str().try_into().expect("svc name");
    let local_svc = local_node
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("create local service without filesystem lock");
    drop(local_svc);
    drop(local_node);

    let ts_node = NodeBuilder::new()
        .config(&cfg)
        .create::<local_threadsafe::Service>()
        .expect("create local_threadsafe node");
    let ts_svc = ts_node
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("create local_threadsafe service without filesystem lock");
    drop(ts_svc);
    drop(ts_node);
}

#[test]
fn service_lock_files_are_per_topic_and_have_restricted_permissions() {
    let env = TestEnv::new("per_topic_lock_files");
    let cfg = TestEnv::build_config(env.root.to_str().unwrap(), &env.prefix, false);

    let node = NodeBuilder::new()
        .config(&cfg)
        .create::<ipc::Service>()
        .expect("create node");

    const NUM_TOPICS: usize = 10;
    let mut services = Vec::with_capacity(NUM_TOPICS);
    for i in 0..NUM_TOPICS {
        let name_str = format!("{}_topic_{i}", env.service_name);
        let svc_name: ServiceName = name_str.as_str().try_into().expect("svc name");
        let svc = node
            .service_builder(&svc_name)
            .publish_subscribe::<u64>()
            .create()
            .expect("create service");
        services.push(svc);
    }

    #[cfg(not(feature = "dev_permissions"))]
    const EXPECTED_LOCK_MODE: u32 = 0o600;
    #[cfg(feature = "dev_permissions")]
    const EXPECTED_LOCK_MODE: u32 = 0o666;

    let lock_files: Vec<_> = TestEnv::collect_service_lock_files(&env.root);

    assert_eq!(
        lock_files.len(),
        NUM_TOPICS,
        "expected one .service_lock per live topic, got {}",
        lock_files.len()
    );
    for lock_path in &lock_files {
        let mode = fs::metadata(lock_path)
            .expect("stat lock file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode,
            EXPECTED_LOCK_MODE,
            "lock file {} mode was {mode:#o}, expected {EXPECTED_LOCK_MODE:#o}",
            lock_path.display()
        );
    }
    drop(services);

    let remaining_locks = TestEnv::collect_service_lock_files(&env.root).len();
    assert_eq!(
        remaining_locks, 0,
        "expected all .service_lock files to be reclaimed after last-owner close"
    );
    drop(node);
}

#[test]
fn dead_node_preserved_when_service_lock_open_fails() {
    let env = TestEnv::new("dead_node_lock_error");

    // 1. Dead node creates a service and is SIGKILLed.
    let mut dead = env.spawn_role("dead_creator", Some("service_0400_no_dyn"), Some("kill"));
    let _ = dead.wait();
    assert_eq!(env.service_files().len(), 1, "expected 1 .service file");

    // 2. Replace the topic .service_lock file with a directory so opening the lock fails with InternalError.
    let lock_path = env.service_lock_path();
    if lock_path.exists() {
        fs::remove_file(&lock_path).expect("remove existing lock file");
    }
    fs::create_dir(&lock_path).expect("obstruct lock path with directory");

    // 3. First dead-node cleanup must fail AND preserve the dead node record for retry.
    let cfg = TestEnv::build_config(env.root.to_str().unwrap(), &env.prefix, false);
    let mut saw_dead = false;
    let mut saw_err = false;
    Node::<ipc::Service>::list(&cfg, |state| {
        if let NodeState::Dead(view) = state {
            saw_dead = true;
            if view.try_remove_stale_resources().is_err() {
                saw_err = true;
            }
        }
        CallbackProgression::Continue
    })
    .expect("list nodes 1");
    assert!(saw_dead, "expected dead node on first sweep");
    assert!(
        saw_err,
        "expected cleanup error when lock path is obstructed"
    );

    // 4. Dead node must still be listed after the failed sweep.
    let mut dead_after_fail = 0usize;
    Node::<ipc::Service>::list(&cfg, |state| {
        if matches!(state, NodeState::Dead(_)) {
            dead_after_fail += 1;
        }
        CallbackProgression::Continue
    })
    .expect("list nodes 2");
    assert_eq!(
        dead_after_fail, 1,
        "dead node monitoring record was lost after service lock open error"
    );

    // 5. Remove the obstruction; retry must clean up the dead node and its service.
    fs::remove_dir(&lock_path).expect("remove obstructing directory");
    let mut cleaned_on_retry = false;
    Node::<ipc::Service>::list(&cfg, |state| {
        if let NodeState::Dead(view) = state {
            view.try_remove_stale_resources()
                .expect("retry cleanup after removing obstruction");
            cleaned_on_retry = true;
        }
        CallbackProgression::Continue
    })
    .expect("list nodes 3");
    assert!(
        cleaned_on_retry,
        "expected dead node to be cleaned on retry"
    );
    assert!(
        env.service_files().is_empty(),
        "expected .service file to be removed on retry"
    );
}
