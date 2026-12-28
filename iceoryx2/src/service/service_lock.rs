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

//! Per-service advisory file lock coordinating service creation, last-owner close,
//! and dead-node cleanup for filesystem-backed IPC services.
//!
//! ## Lock-file lifecycle & reclaim
//!
//! A `*.service_lock` file lives in a 16-bucket sharded `.service_locks/<hex>/`
//! hierarchy under the service directory. Its filename is `<sha256_hex>.service_lock`
//! (77 bytes, well under the 255-byte filesystem limit), derived from the raw bytes of
//! the full static config file name (`<prefix><hash><static_suffix>`). While holding
//! the exclusive advisory lock, the raw static config file name bytes are stored inside
//! the lock file so orphan sweeps can check the exact static config file without
//! risking `ENAMETOOLONG` or cross-suffix collisions.
//!
//! A lock file is unlinked only while holding its advisory lock, only when no
//! corresponding static config file remains for that service identity (and the lock
//! path still resolves to the locked regular-file inode inside validated non-symlink
//! directories), and always **before** unlocking. Any concurrent caller that opened the
//! unlinked inode detects the inode/path mismatch after acquiring `flock`, unlocks, and
//! retries with a bound so locking never splits across distinct inodes.
//!
//! Unlink-while-held runs on:
//! - last-owner close (after `static_storage` drops, only if that close removed its own
//!   `unique_service_id`),
//! - dead-node cleanup (`remove_node_from_service`, including `Missing` and `Unfinished`
//!   early returns),
//! - force removal (`__internal_force_remove_service`, when the static file exists), and
//! - failed service creation.
//!
//! To recover lock files orphaned by crashes (for example, between creating the lock and
//! creating a tag, or between removing `.service` and unlinking `.service_lock`),
//! [`reclaim_orphan_service_locks`] rotates across the 16 hex buckets per namespace using
//! a resumable `ReadDir` iterator (capped at 4 live iterators process-wide) and reads at
//! most 2048 directory entries / 512 lock candidates / 64 `flock` attempts per call.
//! Symlinks at `.service_locks`, bucket directories, or lock file paths are always
//! refused without following symlinks or touching targets.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(all(unix, feature = "std")), allow(dead_code))]
pub(crate) enum ServiceLockError {
    Busy,
    InsufficientPermissions,
    InternalError,
}

#[cfg(all(unix, feature = "std"))]
mod imp {
    use super::ServiceLockError;
    use crate::{config::Config, service::Service, service::service_hash::ServiceHash};
    use alloc::borrow::Cow;
    use core::time::Duration;
    use iceoryx2_bb_concurrency::atomic::{AtomicU64, AtomicUsize, Ordering};
    use iceoryx2_bb_container::semantic_string::SemanticString;
    use iceoryx2_bb_posix::directory::{Directory, DirectoryCreateError};
    use iceoryx2_bb_posix::permission::Permission;
    use iceoryx2_log::warn;
    use std::collections::HashMap;
    use std::ffi::{OsStr, OsString};
    use std::fs::{DirBuilder, File, OpenOptions, Permissions, ReadDir};
    use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};
    use std::time::Instant;

    #[cfg(not(feature = "dev_permissions"))]
    const SERVICE_DIR_PERMISSIONS: Permission =
        Permission::OWNER_ALL.const_bitor(Permission::GROUP_READ_EXEC);
    #[cfg(feature = "dev_permissions")]
    const SERVICE_DIR_PERMISSIONS: Permission = Permission::ALL;

    #[cfg(not(feature = "dev_permissions"))]
    const LOCK_FILE_MODE: u32 = 0o600;
    #[cfg(feature = "dev_permissions")]
    const LOCK_FILE_MODE: u32 = 0o666;

    const MAX_IDENTITY_RETRIES: usize = 64;
    const MAX_ORPHAN_RECLAIM_DIR_ENTRIES: usize = 512;
    const MAX_ORPHAN_RECLAIM_ATTEMPTS: usize = 64;
    pub(super) const MAX_SWEEP_SCAN_ENTRIES: usize = 2048;
    const MAX_TRACKED_SWEEP_NAMESPACES: usize = 64;
    const MAX_LIVE_SWEEP_ITERATORS: usize = 4;
    const MAX_STATIC_FILENAME_BYTES: usize = 255;
    const LOCK_DIR_NAME: &str = ".service_locks";
    const LOCK_FILE_SUFFIX: &str = ".service_lock";
    const HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        )
    ))]
    const O_NOFOLLOW_FLAG: i32 = 0o400000;

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    const O_NOFOLLOW_FLAG: i32 = 0o100000;

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    const O_NOFOLLOW_FLAG: i32 = 0x0100;

    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    const O_NOFOLLOW_FLAG: i32 = 0x20000;

    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64",
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "powerpc",
                target_arch = "powerpc64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "solaris",
        target_os = "illumos"
    )))]
    const O_NOFOLLOW_FLAG: i32 = 0;

    static GLOBAL_BUCKET_SEED: AtomicUsize = AtomicUsize::new(0);
    static SWEEP_LRU_CLOCK: AtomicU64 = AtomicU64::new(0);

    struct ActiveBucketIter {
        bucket_idx: usize,
        read_dir: ReadDir,
        last_used: u64,
    }

    struct NamespaceSweepState {
        next_bucket: usize,
        last_used: u64,
        active_iter: Option<ActiveBucketIter>,
    }

    impl NamespaceSweepState {
        fn new(now: u64) -> Self {
            let seed = GLOBAL_BUCKET_SEED.fetch_add(1, Ordering::Relaxed);
            Self {
                next_bucket: (std::process::id() as usize).wrapping_add(seed) & 0x0f,
                last_used: now,
                active_iter: None,
            }
        }
    }

    static SWEEP_STATES: OnceLock<Mutex<HashMap<OsString, NamespaceSweepState>>> = OnceLock::new();

    #[derive(Debug)]
    pub(crate) struct ServiceLockGuard {
        file: Option<File>,
        owner_pid: u32,
        lock_dir: Option<PathBuf>,
        bucket_dir: Option<PathBuf>,
        lock_path: Option<PathBuf>,
        service_path: Option<PathBuf>,
        unlink_on_drop_if_no_service: bool,
    }

    impl Drop for ServiceLockGuard {
        fn drop(&mut self) {
            if let Some(ref file) = self.file
                && std::process::id() == self.owner_pid
            {
                if self.unlink_on_drop_if_no_service
                    && let (Some(lock_dir), Some(bucket_dir), Some(lock_path), Some(service_path)) = (
                        self.lock_dir.as_deref(),
                        self.bucket_dir.as_deref(),
                        self.lock_path.as_deref(),
                        self.service_path.as_deref(),
                    )
                    && service_file_absent(service_path)
                    && matches!(validate_real_directory(lock_dir), Ok(true))
                    && matches!(validate_real_directory(bucket_dir), Ok(true))
                    && matches!(verify_locked_file_identity(lock_path, file), Ok(true))
                {
                    let _ = std::fs::remove_file(lock_path);
                }
                let _ = file.unlock();
            }
        }
    }

    /// Pure safe Rust SHA-256 (FIPS 180-4) returning 32 raw digest bytes.
    pub(super) fn sha256(data: &[u8]) -> [u8; 32] {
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
                let offset = i * 4;
                *word = u32::from_be_bytes([
                    chunk[offset],
                    chunk[offset + 1],
                    chunk[offset + 2],
                    chunk[offset + 3],
                ]);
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
                let temp1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let temp2 = s0.wrapping_add(maj);

                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(temp1);
                d = c;
                c = b;
                b = a;
                a = temp1.wrapping_add(temp2);
            }

            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
            h[5] = h[5].wrapping_add(f);
            h[6] = h[6].wrapping_add(g);
            h[7] = h[7].wrapping_add(hh);
        }

        let mut out = [0u8; 32];
        for (i, word) in h.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub(super) fn sha256_hex(data: &[u8]) -> [u8; 64] {
        let digest = sha256(data);
        let mut hex = [0u8; 64];
        for (i, &byte) in digest.iter().enumerate() {
            hex[i * 2] = HEX_DIGITS[(byte >> 4) as usize];
            hex[i * 2 + 1] = HEX_DIGITS[(byte & 0x0f) as usize];
        }
        hex
    }

    fn path_buf_from_bytes(bytes: &[u8]) -> PathBuf {
        PathBuf::from(OsStr::from_bytes(bytes))
    }

    fn service_directory(
        config: &Config,
    ) -> Result<iceoryx2_bb_system_types::path::Path, ServiceLockError> {
        let mut service_dir = *config.global.root_path();
        if service_dir
            .add_path_entry(&config.global.service.directory)
            .is_err()
        {
            return Err(ServiceLockError::InternalError);
        }
        Ok(service_dir)
    }

    fn service_file_name_from_parts(prefix: &[u8], hash_bytes: &[u8], suffix: &[u8]) -> Vec<u8> {
        let mut name = Vec::with_capacity(prefix.len() + hash_bytes.len() + suffix.len());
        name.extend_from_slice(prefix);
        name.extend_from_slice(hash_bytes);
        name.extend_from_slice(suffix);
        name
    }

    fn lock_file_name_from_hex(digest_hex: &[u8; 64]) -> Vec<u8> {
        let mut name = Vec::with_capacity(64 + LOCK_FILE_SUFFIX.len());
        name.extend_from_slice(digest_hex);
        name.extend_from_slice(LOCK_FILE_SUFFIX.as_bytes());
        name
    }

    pub(super) struct LockPaths {
        pub(super) lock_dir: PathBuf,
        pub(super) bucket_dir: PathBuf,
        pub(super) lock_path: PathBuf,
        pub(super) service_path: PathBuf,
        pub(super) static_name: Vec<u8>,
    }

    #[cfg(any(target_os = "macos", test))]
    pub(super) fn probe_case_insensitive_lock_dir(service_dir: &Path) -> Option<bool> {
        let lower = service_dir.join(LOCK_DIR_NAME);
        let lm = std::fs::symlink_metadata(&lower).ok()?;
        if lm.file_type().is_symlink() || !lm.file_type().is_dir() {
            return None;
        }
        let upper = service_dir.join(".SERVICE_LOCKS");
        match std::fs::symlink_metadata(&upper) {
            Ok(um) => Some(lm.dev() == um.dev() && lm.ino() == um.ino()),
            Err(e) if e.kind() == ErrorKind::NotFound => Some(false),
            Err(_) => None,
        }
    }

    fn lock_key_bytes<'a>(_service_dir: &Path, static_name: &'a [u8]) -> Cow<'a, [u8]> {
        #[cfg(target_os = "windows")]
        {
            Cow::Owned(static_name.to_ascii_lowercase())
        }
        #[cfg(target_os = "macos")]
        {
            if probe_case_insensitive_lock_dir(_service_dir) == Some(true) {
                Cow::Owned(static_name.to_ascii_lowercase())
            } else {
                Cow::Borrowed(static_name)
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Cow::Borrowed(static_name)
        }
    }

    pub(super) fn build_lock_and_service_paths_from_bytes(
        service_dir: &[u8],
        prefix: &[u8],
        hash_bytes: &[u8],
        suffix: &[u8],
    ) -> LockPaths {
        let service_dir_path = path_buf_from_bytes(service_dir);
        let static_name = service_file_name_from_parts(prefix, hash_bytes, suffix);
        let key_bytes = lock_key_bytes(&service_dir_path, &static_name);
        let digest_hex = sha256_hex(&key_bytes);
        let bucket_byte = [digest_hex[0]];
        let lock_dir = service_dir_path.join(LOCK_DIR_NAME);
        let bucket_dir = lock_dir.join(OsStr::from_bytes(&bucket_byte));
        let lock_name = lock_file_name_from_hex(&digest_hex);
        let lock_path = bucket_dir.join(OsStr::from_bytes(&lock_name));
        let service_path = service_dir_path.join(OsStr::from_bytes(&static_name));
        LockPaths {
            lock_dir,
            bucket_dir,
            lock_path,
            service_path,
            static_name,
        }
    }

    fn lock_paths_for_config(
        config: &Config,
        service_hash: &ServiceHash,
    ) -> Result<LockPaths, ServiceLockError> {
        let service_dir = service_directory(config)?;
        Ok(build_lock_and_service_paths_from_bytes(
            service_dir.as_bytes(),
            config.global.prefix.as_bytes(),
            service_hash.as_str().as_bytes(),
            config
                .global
                .service
                .static_config_storage_suffix
                .as_bytes(),
        ))
    }

    pub(super) fn prepare_lock_paths_for_config(
        config: &Config,
        service_hash: &ServiceHash,
    ) -> Result<LockPaths, ServiceLockError> {
        ensure_lock_root_directory(config)?;
        lock_paths_for_config(config, service_hash)
    }

    pub(crate) fn static_service_file_is_absent(
        config: &Config,
        service_hash: &ServiceHash,
    ) -> bool {
        let Ok(service_dir) = service_directory(config) else {
            return false;
        };
        let static_name = service_file_name_from_parts(
            config.global.prefix.as_bytes(),
            service_hash.as_str().as_bytes(),
            config
                .global
                .service
                .static_config_storage_suffix
                .as_bytes(),
        );
        let service_path =
            path_buf_from_bytes(service_dir.as_bytes()).join(OsStr::from_bytes(&static_name));
        service_file_absent(&service_path)
    }

    fn service_file_absent(service_path: &Path) -> bool {
        matches!(
            std::fs::symlink_metadata(service_path),
            Err(e) if e.kind() == ErrorKind::NotFound
        )
    }

    fn map_io_err(err: std::io::Error) -> ServiceLockError {
        match err.kind() {
            ErrorKind::PermissionDenied => ServiceLockError::InsufficientPermissions,
            _ => ServiceLockError::InternalError,
        }
    }

    /// Returns `Ok(true)` if `path` exists as a real (non-symlink) directory,
    /// `Ok(false)` if `path` does not exist, or `Err` if `path` is a symlink or
    /// non-directory (or metadata cannot be read).
    fn validate_real_directory(path: &Path) -> Result<bool, ServiceLockError> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if !meta.file_type().is_symlink() && meta.file_type().is_dir() {
                    Ok(true)
                } else {
                    Err(ServiceLockError::InternalError)
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(map_io_err(e)),
        }
    }

    fn verify_directory_readable(path: &Path) -> Result<(), ServiceLockError> {
        match OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW_FLAG)
            .open(path)
        {
            Ok(dir_file) => {
                let fstat = dir_file.metadata().map_err(map_io_err)?;
                if fstat.file_type().is_dir() {
                    Ok(())
                } else {
                    Err(ServiceLockError::InternalError)
                }
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                warn!(
                    from "service_lock",
                    "Cannot open service lock directory {:?} due to insufficient permissions (check process umask).",
                    path
                );
                Err(ServiceLockError::InsufficientPermissions)
            }
            Err(e) => Err(map_io_err(e)),
        }
    }

    fn ensure_real_directory(path: &Path, mode: u32) -> Result<(), ServiceLockError> {
        if validate_real_directory(path)? {
            return verify_directory_readable(path);
        }
        match DirBuilder::new().mode(mode).create(path) {
            Ok(()) => verify_directory_readable(path),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                if validate_real_directory(path)? {
                    verify_directory_readable(path)
                } else {
                    Err(ServiceLockError::InternalError)
                }
            }
            Err(e) => Err(map_io_err(e)),
        }
    }

    fn ensure_lock_root_directory(config: &Config) -> Result<(PathBuf, u32), ServiceLockError> {
        let service_dir_bb = service_directory(config)?;
        let service_dir_path = path_buf_from_bytes(service_dir_bb.as_bytes());

        // Allow the configured service_dir itself to be a symlink to a real directory;
        // symlink rejection applies strictly to .service_locks, its buckets, and lock files.
        let service_dir_meta = match std::fs::metadata(&service_dir_path) {
            Ok(meta) if meta.is_dir() => meta,
            Ok(_) => return Err(ServiceLockError::InternalError),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                match Directory::create(&service_dir_bb, SERVICE_DIR_PERMISSIONS) {
                    Ok(_) | Err(DirectoryCreateError::DirectoryAlreadyExists) => {}
                    Err(DirectoryCreateError::InsufficientPermissions) => {
                        return Err(ServiceLockError::InsufficientPermissions);
                    }
                    Err(_) => return Err(ServiceLockError::InternalError),
                }
                let meta = std::fs::metadata(&service_dir_path).map_err(map_io_err)?;
                if !meta.is_dir() {
                    return Err(ServiceLockError::InternalError);
                }
                meta
            }
            Err(e) => return Err(map_io_err(e)),
        };

        // Preserve shared group/other permissions, sticky bit, and setgid bit from
        // service_dir while guaranteeing owner rwx.
        let dir_mode = (service_dir_meta.permissions().mode() & 0o3777) | 0o700;
        let lock_dir = service_dir_path.join(LOCK_DIR_NAME);
        ensure_real_directory(&lock_dir, dir_mode)?;
        Ok((lock_dir, dir_mode))
    }

    fn ensure_lock_directories(
        config: &Config,
        lock_dir: &Path,
        bucket_dir: &Path,
    ) -> Result<(), ServiceLockError> {
        let (ensured_lock_dir, dir_mode) = ensure_lock_root_directory(config)?;
        if ensured_lock_dir != lock_dir {
            ensure_real_directory(lock_dir, dir_mode)?;
        }
        ensure_real_directory(bucket_dir, dir_mode)?;
        Ok(())
    }

    fn open_existing_lock_file(
        lock_dir: &Path,
        bucket_dir: &Path,
        path: &Path,
    ) -> Result<Option<File>, ServiceLockError> {
        for _ in 0..MAX_IDENTITY_RETRIES {
            if !validate_real_directory(lock_dir)? || !validate_real_directory(bucket_dir)? {
                return Ok(None);
            }

            let lstat = match std::fs::symlink_metadata(path) {
                Ok(m) => m,
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(map_io_err(e)),
            };

            if lstat.file_type().is_symlink() || !lstat.file_type().is_file() {
                return Err(ServiceLockError::InternalError);
            }

            let file = match OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(O_NOFOLLOW_FLAG)
                .open(path)
            {
                Ok(file) => file,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    std::thread::yield_now();
                    continue;
                }
                Err(e) => return Err(map_io_err(e)),
            };

            let fstat = file.metadata().map_err(map_io_err)?;
            if !fstat.file_type().is_file() {
                return Err(ServiceLockError::InternalError);
            }
            if fstat.dev() == lstat.dev() && fstat.ino() == lstat.ino() {
                return Ok(Some(file));
            }
            std::thread::yield_now();
        }
        Err(ServiceLockError::Busy)
    }

    fn open_lock_file(
        config: &Config,
        lock_dir: &Path,
        bucket_dir: &Path,
        path: &Path,
    ) -> Result<File, ServiceLockError> {
        for _ in 0..MAX_IDENTITY_RETRIES {
            if let Some(file) = open_existing_lock_file(lock_dir, bucket_dir, path)? {
                return Ok(file);
            }

            ensure_lock_directories(config, lock_dir, bucket_dir)?;

            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .custom_flags(O_NOFOLLOW_FLAG)
                .mode(LOCK_FILE_MODE)
                .open(path)
            {
                Ok(file) => {
                    let _ = file.set_permissions(Permissions::from_mode(LOCK_FILE_MODE));
                    return Ok(file);
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    if let Some(file) = open_existing_lock_file(lock_dir, bucket_dir, path)? {
                        return Ok(file);
                    }
                    std::thread::yield_now();
                }
                Err(e) => return Err(map_io_err(e)),
            }
        }
        Err(ServiceLockError::Busy)
    }

    fn verify_locked_file_identity(path: &Path, file: &File) -> Result<bool, ServiceLockError> {
        let fstat = file.metadata().map_err(map_io_err)?;
        let lstat = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(map_io_err(e)),
        };
        if lstat.file_type().is_symlink() || !lstat.file_type().is_file() {
            return Err(ServiceLockError::InternalError);
        }
        Ok(fstat.file_type().is_file() && fstat.dev() == lstat.dev() && fstat.ino() == lstat.ino())
    }

    fn ensure_static_name_payload(
        file: &mut File,
        static_name: &[u8],
    ) -> Result<(), ServiceLockError> {
        if let Ok(meta) = file.metadata()
            && meta.len() == static_name.len() as u64
        {
            let mut existing = Vec::with_capacity(static_name.len());
            if file.seek(SeekFrom::Start(0)).is_ok()
                && file.read_to_end(&mut existing).is_ok()
                && existing == static_name
            {
                return Ok(());
            }
        }
        file.seek(SeekFrom::Start(0)).map_err(map_io_err)?;
        file.set_len(0).map_err(map_io_err)?;
        file.write_all(static_name).map_err(map_io_err)?;
        Ok(())
    }

    fn read_valid_static_name_payload(
        service_dir: &Path,
        file: &mut File,
        expected_hex: &[u8],
    ) -> Option<Vec<u8>> {
        if file.seek(SeekFrom::Start(0)).is_err() {
            return None;
        }
        let mut buf = Vec::with_capacity(MAX_STATIC_FILENAME_BYTES + 1);
        if Read::by_ref(file)
            .take((MAX_STATIC_FILENAME_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .is_err()
        {
            return None;
        }
        if !is_valid_static_filename(&buf) {
            return None;
        }
        let key_bytes = lock_key_bytes(service_dir, &buf);
        let digest_hex = sha256_hex(&key_bytes);
        if digest_hex.as_slice() != expected_hex {
            return None;
        }
        Some(buf)
    }

    fn is_valid_static_filename(bytes: &[u8]) -> bool {
        !bytes.is_empty()
            && bytes.len() <= MAX_STATIC_FILENAME_BYTES
            && bytes != b"."
            && bytes != b".."
            && !bytes.contains(&b'/')
            && !bytes.contains(&0)
    }

    fn is_valid_hex_stem(stem: &[u8], expected_bucket: u8) -> bool {
        stem.len() == 64
            && stem[0] == expected_bucket
            && stem.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    fn open_lock_file_with_timeout(
        config: &Config,
        lock_dir: &Path,
        bucket_dir: &Path,
        path: &Path,
        start: Instant,
        timeout: Duration,
    ) -> Result<File, ServiceLockError> {
        loop {
            match open_lock_file(config, lock_dir, bucket_dir, path) {
                Ok(file) => return Ok(file),
                Err(ServiceLockError::Busy) => {
                    if start.elapsed() >= timeout {
                        return Err(ServiceLockError::Busy);
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => return Err(e),
            }
        }
    }

    impl ServiceLockGuard {
        fn unlocked() -> Self {
            Self {
                file: None,
                owner_pid: 0,
                lock_dir: None,
                bucket_dir: None,
                lock_path: None,
                service_path: None,
                unlink_on_drop_if_no_service: false,
            }
        }

        pub(crate) fn arm_unlink_if_no_service(&mut self) {
            if self.file.is_some() {
                self.unlink_on_drop_if_no_service = true;
            }
        }

        pub(crate) fn disarm_unlink_if_no_service(&mut self) {
            self.unlink_on_drop_if_no_service = false;
        }

        pub(crate) fn try_lock<S: Service>(
            config: &Config,
            service_hash: &ServiceHash,
        ) -> Result<Self, ServiceLockError> {
            if !S::__internal_uses_filesystem_service_lock() {
                return Ok(Self::unlocked());
            }
            let paths = prepare_lock_paths_for_config(config, service_hash)?;

            for _ in 0..MAX_IDENTITY_RETRIES {
                let mut file =
                    open_lock_file(config, &paths.lock_dir, &paths.bucket_dir, &paths.lock_path)?;
                match file.try_lock() {
                    Ok(()) => {
                        if verify_locked_file_identity(&paths.lock_path, &file)? {
                            if let Err(e) =
                                ensure_static_name_payload(&mut file, &paths.static_name)
                            {
                                let _ = file.unlock();
                                return Err(e);
                            }
                            return Ok(Self {
                                file: Some(file),
                                owner_pid: std::process::id(),
                                lock_dir: Some(paths.lock_dir),
                                bucket_dir: Some(paths.bucket_dir),
                                lock_path: Some(paths.lock_path),
                                service_path: Some(paths.service_path),
                                unlink_on_drop_if_no_service: false,
                            });
                        }
                        let _ = file.unlock();
                        std::thread::yield_now();
                    }
                    Err(std::fs::TryLockError::WouldBlock) => return Err(ServiceLockError::Busy),
                    Err(std::fs::TryLockError::Error(e)) => return Err(map_io_err(e)),
                }
            }
            Err(ServiceLockError::Busy)
        }

        pub(crate) fn try_lock_with_timeout<S: Service>(
            config: &Config,
            service_hash: &ServiceHash,
            timeout: Duration,
        ) -> Result<Self, ServiceLockError> {
            if !S::__internal_uses_filesystem_service_lock() {
                return Ok(Self::unlocked());
            }
            let paths = prepare_lock_paths_for_config(config, service_hash)?;
            let start = Instant::now();
            let mut file = open_lock_file_with_timeout(
                config,
                &paths.lock_dir,
                &paths.bucket_dir,
                &paths.lock_path,
                start,
                timeout,
            )?;
            loop {
                match file.try_lock() {
                    Ok(()) => {
                        if !verify_locked_file_identity(&paths.lock_path, &file)? {
                            let _ = file.unlock();
                            if start.elapsed() >= timeout {
                                return Err(ServiceLockError::Busy);
                            }
                            file = open_lock_file_with_timeout(
                                config,
                                &paths.lock_dir,
                                &paths.bucket_dir,
                                &paths.lock_path,
                                start,
                                timeout,
                            )?;
                            continue;
                        }
                        if let Err(e) = ensure_static_name_payload(&mut file, &paths.static_name) {
                            let _ = file.unlock();
                            return Err(e);
                        }
                        return Ok(Self {
                            file: Some(file),
                            owner_pid: std::process::id(),
                            lock_dir: Some(paths.lock_dir),
                            bucket_dir: Some(paths.bucket_dir),
                            lock_path: Some(paths.lock_path),
                            service_path: Some(paths.service_path),
                            unlink_on_drop_if_no_service: false,
                        });
                    }
                    Err(std::fs::TryLockError::WouldBlock) => {
                        if start.elapsed() >= timeout {
                            return Err(ServiceLockError::Busy);
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(std::fs::TryLockError::Error(e)) => return Err(map_io_err(e)),
                }
            }
        }
    }

    pub(crate) fn reclaim_orphan_service_locks<S: Service>(config: &Config) {
        if !S::__internal_uses_filesystem_service_lock() {
            return;
        }
        let Ok(service_dir) = service_directory(config) else {
            return;
        };
        reclaim_orphan_service_locks_from_bytes(service_dir.as_bytes());
    }

    pub(super) fn reclaim_orphan_service_locks_from_bytes(service_dir: &[u8]) {
        let _ = reclaim_orphan_service_locks_from_bytes_with_stats(service_dir);
    }

    pub(super) fn reclaim_orphan_service_locks_from_bytes_with_stats(service_dir: &[u8]) -> usize {
        let key = OsStr::from_bytes(service_dir).to_os_string();
        let states = SWEEP_STATES.get_or_init(|| Mutex::new(HashMap::new()));
        let (bucket_idx, existing_read_dir) = {
            let mut guard = states
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let now = SWEEP_LRU_CLOCK.fetch_add(1, Ordering::Relaxed);
            if guard.len() >= MAX_TRACKED_SWEEP_NAMESPACES
                && !guard.contains_key(&key)
                && let Some(lru_key) = guard
                    .iter()
                    .min_by_key(|(_, state)| state.last_used)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&lru_key);
            }
            let state = guard
                .entry(key.clone())
                .or_insert_with(|| NamespaceSweepState::new(now));
            state.last_used = now;
            if let Some(active) = state.active_iter.take() {
                (active.bucket_idx, Some(active.read_dir))
            } else {
                let bucket_idx = state.next_bucket & 0x0f;
                state.next_bucket = (bucket_idx + 1) & 0x0f;
                (bucket_idx, None)
            }
        };

        let (remaining_iter, entries_read) =
            sweep_bucket_step(service_dir, bucket_idx, existing_read_dir);

        if let Some(read_dir) = remaining_iter {
            let mut guard = states
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            while guard.values().filter(|s| s.active_iter.is_some()).count()
                >= MAX_LIVE_SWEEP_ITERATORS
            {
                let Some(lru_iter_key) = guard
                    .iter()
                    .filter(|(k, s)| *k != &key && s.active_iter.is_some())
                    .min_by_key(|(_, s)| s.active_iter.as_ref().map_or(u64::MAX, |i| i.last_used))
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                if let Some(evicted_state) = guard.get_mut(&lru_iter_key)
                    && let Some(evicted_iter) = evicted_state.active_iter.take()
                {
                    // Restart the evicted bucket from the beginning on its next visit.
                    evicted_state.next_bucket = evicted_iter.bucket_idx;
                }
            }
            if let Some(state) = guard.get_mut(&key) {
                let now = SWEEP_LRU_CLOCK.fetch_add(1, Ordering::Relaxed);
                state.last_used = now;
                state.active_iter = Some(ActiveBucketIter {
                    bucket_idx,
                    read_dir,
                    last_used: now,
                });
            }
        }

        entries_read
    }

    #[cfg(test)]
    pub(super) fn live_sweep_iterator_count() -> usize {
        let Some(states) = SWEEP_STATES.get() else {
            return 0;
        };
        let guard = states
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.values().filter(|s| s.active_iter.is_some()).count()
    }

    fn sweep_bucket_step(
        service_dir: &[u8],
        bucket_idx: usize,
        existing_read_dir: Option<ReadDir>,
    ) -> (Option<ReadDir>, usize) {
        let service_dir_path = path_buf_from_bytes(service_dir);
        if !std::fs::metadata(&service_dir_path)
            .map(|m| m.is_dir())
            .unwrap_or(false)
        {
            return (None, 0);
        }
        let lock_dir_path = service_dir_path.join(LOCK_DIR_NAME);
        if !matches!(validate_real_directory(&lock_dir_path), Ok(true)) {
            return (None, 0);
        }

        let bucket_byte = HEX_DIGITS[bucket_idx & 0x0f];
        let bucket_dir_path = lock_dir_path.join(OsStr::from_bytes(&[bucket_byte]));
        if !matches!(validate_real_directory(&bucket_dir_path), Ok(true)) {
            return (None, 0);
        }

        let mut read_dir = match existing_read_dir {
            Some(rd) => rd,
            None => match std::fs::read_dir(&bucket_dir_path) {
                Ok(rd) => rd,
                Err(_) => return (None, 0),
            },
        };
        let lock_suffix_bytes = LOCK_FILE_SUFFIX.as_bytes();

        let mut entries_read = 0usize;
        let mut candidates = 0usize;
        let mut attempts = 0usize;

        loop {
            if entries_read >= MAX_SWEEP_SCAN_ENTRIES
                || candidates >= MAX_ORPHAN_RECLAIM_DIR_ENTRIES
                || attempts >= MAX_ORPHAN_RECLAIM_ATTEMPTS
            {
                return (Some(read_dir), entries_read);
            }

            let entry = match read_dir.next() {
                Some(Ok(entry)) => entry,
                Some(Err(_)) | None => return (None, entries_read),
            };
            entries_read += 1;

            let file_name = entry.file_name();
            let name_bytes = file_name.as_bytes();
            let Some(stem_bytes) = name_bytes.strip_suffix(lock_suffix_bytes) else {
                continue;
            };
            if !is_valid_hex_stem(stem_bytes, bucket_byte) {
                continue;
            }
            candidates += 1;

            let lock_path = bucket_dir_path.join(&file_name);
            let Ok(Some(mut file)) =
                open_existing_lock_file(&lock_dir_path, &bucket_dir_path, &lock_path)
            else {
                continue;
            };

            let is_empty_regular = file
                .metadata()
                .map(|m| m.is_file() && m.len() == 0)
                .unwrap_or(false);

            if !is_empty_regular {
                let Some(static_name) =
                    read_valid_static_name_payload(&service_dir_path, &mut file, stem_bytes)
                else {
                    continue;
                };
                let service_path = service_dir_path.join(OsStr::from_bytes(&static_name));
                if !service_file_absent(&service_path) {
                    continue;
                }
            }

            attempts += 1;
            if file.try_lock().is_ok() {
                if matches!(validate_real_directory(&lock_dir_path), Ok(true))
                    && matches!(validate_real_directory(&bucket_dir_path), Ok(true))
                    && matches!(verify_locked_file_identity(&lock_path, &file), Ok(true))
                {
                    let confirmed_empty = file
                        .metadata()
                        .map(|m| m.is_file() && m.len() == 0)
                        .unwrap_or(false);
                    let confirmed_orphan_payload = if confirmed_empty {
                        false
                    } else {
                        read_valid_static_name_payload(&service_dir_path, &mut file, stem_bytes)
                            .map(|confirmed_name| {
                                service_file_absent(
                                    &service_dir_path.join(OsStr::from_bytes(&confirmed_name)),
                                )
                            })
                            .unwrap_or(false)
                    };
                    if confirmed_empty || confirmed_orphan_payload {
                        let _ = std::fs::remove_file(&lock_path);
                    }
                }
                let _ = file.unlock();
            }
        }
    }
}

/// Fallback without `unix` and `std`: a no-op stub that provides no cross-process locking.
#[cfg(not(all(unix, feature = "std")))]
mod imp {
    use super::ServiceLockError;
    use crate::{config::Config, service::Service, service::service_hash::ServiceHash};
    use core::time::Duration;

    #[derive(Debug)]
    pub(crate) struct ServiceLockGuard;

    impl Drop for ServiceLockGuard {
        fn drop(&mut self) {}
    }

    impl ServiceLockGuard {
        pub(crate) fn arm_unlink_if_no_service(&mut self) {}

        pub(crate) fn disarm_unlink_if_no_service(&mut self) {}

        pub(crate) fn try_lock<S: Service>(
            _config: &Config,
            _service_hash: &ServiceHash,
        ) -> Result<Self, ServiceLockError> {
            let _ = S::__internal_uses_filesystem_service_lock();
            Ok(Self)
        }

        pub(crate) fn try_lock_with_timeout<S: Service>(
            _config: &Config,
            _service_hash: &ServiceHash,
            _timeout: Duration,
        ) -> Result<Self, ServiceLockError> {
            let _ = S::__internal_uses_filesystem_service_lock();
            Ok(Self)
        }
    }

    pub(crate) fn static_service_file_is_absent(
        _config: &Config,
        _service_hash: &ServiceHash,
    ) -> bool {
        false
    }

    pub(crate) fn reclaim_orphan_service_locks<S: Service>(_config: &Config) {
        let _ = S::__internal_uses_filesystem_service_lock();
    }
}

pub(crate) use imp::{
    ServiceLockGuard, reclaim_orphan_service_locks, static_service_file_is_absent,
};

#[cfg(all(test, unix, feature = "std"))]
mod tests {
    use super::{ServiceLockError, ServiceLockGuard, reclaim_orphan_service_locks};
    use crate::config::Config;
    use crate::service::ipc;
    use crate::service::messaging_pattern::MessagingPattern;
    use crate::service::service_hash::ServiceHash;
    use crate::service::service_name::ServiceName;
    use alloc::sync::Arc;
    use core::time::Duration;
    use iceoryx2_bb_concurrency::atomic::{AtomicUsize, Ordering};
    use iceoryx2_bb_container::semantic_string::SemanticString;
    use std::fs::Permissions;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::sync::Barrier;

    fn test_config(tag: &str) -> (PathBuf, Config) {
        let root = std::env::temp_dir().join(format!(
            "iox2_service_lock_unit_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create test root");

        let mut config = Config::default();
        config
            .global
            .set_root_path(&root.to_str().unwrap().try_into().unwrap());
        config.global.prefix = format!("ut_{}_", std::process::id())
            .as_str()
            .try_into()
            .unwrap();
        config.global.creation_timeout = Duration::from_secs(5);
        (root, config)
    }

    fn count_sharded_locks(locks_dir: &Path) -> usize {
        let Ok(buckets) = std::fs::read_dir(locks_dir) else {
            return 0;
        };
        let mut count = 0usize;
        for bucket in buckets.flatten() {
            if let Ok(entries) = std::fs::read_dir(bucket.path()) {
                for entry in entries.flatten() {
                    if entry
                        .file_name()
                        .to_str()
                        .map(|s| s.ends_with(".service_lock"))
                        .unwrap_or(false)
                    {
                        count += 1;
                    }
                }
            }
        }
        count
    }

    #[test]
    fn sha256_matches_standard_vectors() {
        assert_eq!(
            core::str::from_utf8(&super::imp::sha256_hex(b"")).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            core::str::from_utf8(&super::imp::sha256_hex(b"abc")).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn concurrent_lock_and_unlink_never_splits_inodes_or_returns_internal_error() {
        let (root, config) = test_config("no_inode_split");
        let name = ServiceName::new("service_lock/unit/churn").unwrap();
        let hash = ServiceHash::new::<<ipc::Service as crate::service::Service>::ServiceNameHasher>(
            &name,
            MessagingPattern::PublishSubscribe,
        );

        const NUM_THREADS: usize = 8;
        const ITERS_PER_THREAD: usize = 120;

        let barrier = Arc::new(Barrier::new(NUM_THREADS));
        let active_holders = Arc::new(AtomicUsize::new(0));
        let overlap_detected = Arc::new(AtomicUsize::new(0));
        let internal_errors = Arc::new(AtomicUsize::new(0));
        let acquisitions = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::with_capacity(NUM_THREADS);
        for tid in 0..NUM_THREADS {
            let config = config.clone();
            let barrier = Arc::clone(&barrier);
            let active_holders = Arc::clone(&active_holders);
            let overlap_detected = Arc::clone(&overlap_detected);
            let internal_errors = Arc::clone(&internal_errors);
            let acquisitions = Arc::clone(&acquisitions);

            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for iter in 0..ITERS_PER_THREAD {
                    let res = if (tid + iter) % 3 == 0 {
                        ServiceLockGuard::try_lock::<ipc::Service>(&config, &hash)
                    } else {
                        ServiceLockGuard::try_lock_with_timeout::<ipc::Service>(
                            &config,
                            &hash,
                            Duration::from_secs(2),
                        )
                    };

                    match res {
                        Ok(mut guard) => {
                            let prev = active_holders.fetch_add(1, Ordering::SeqCst);
                            if prev != 0 {
                                overlap_detected.fetch_add(1, Ordering::SeqCst);
                            }
                            acquisitions.fetch_add(1, Ordering::Relaxed);
                            // Hold briefly to widen any split-inode window.
                            std::thread::yield_now();
                            let after = active_holders.fetch_sub(1, Ordering::SeqCst);
                            if after != 1 {
                                overlap_detected.fetch_add(1, Ordering::SeqCst);
                            }
                            // Unlink while held on drop (no .service file exists).
                            guard.arm_unlink_if_no_service();
                        }
                        Err(ServiceLockError::Busy) => {}
                        Err(ServiceLockError::InternalError) => {
                            internal_errors.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(ServiceLockError::InsufficientPermissions) => {
                            panic!("unexpected InsufficientPermissions");
                        }
                    }

                    if iter % 15 == 0 {
                        reclaim_orphan_service_locks::<ipc::Service>(&config);
                    }
                }
            }));
        }

        for h in handles {
            h.join().expect("thread panicked");
        }

        assert_eq!(
            overlap_detected.load(Ordering::SeqCst),
            0,
            "lock split across two inodes: two threads held the lock concurrently"
        );
        assert_eq!(
            internal_errors.load(Ordering::SeqCst),
            0,
            "lock acquisition returned InternalError under concurrent unlink churn"
        );
        assert!(
            acquisitions.load(Ordering::Relaxed) >= NUM_THREADS * (ITERS_PER_THREAD / 2),
            "expected substantial successful acquisitions"
        );

        let locks_dir = root.join("services").join(".service_locks");
        assert_eq!(
            count_sharded_locks(&locks_dir),
            0,
            "expected 0 .service_lock files remaining after churn"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unicode_root_prefix_and_suffix_lock_and_orphan_sweep_work() {
        let root = std::env::temp_dir().join(format!("iox2_café_lock_unit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let services_dir = root.join("services");
        std::fs::create_dir_all(&services_dir).expect("create unicode services dir");

        let name = ServiceName::new("service_lock/unit/unicode").unwrap();
        let hash = ServiceHash::new::<<ipc::Service as crate::service::Service>::ServiceNameHasher>(
            &name,
            MessagingPattern::PublishSubscribe,
        );

        let service_dir_bytes = services_dir.to_str().unwrap().as_bytes();
        let prefix_bytes = "prê_".as_bytes();
        let suffix_bytes = ".sérv".as_bytes();

        let paths = super::imp::build_lock_and_service_paths_from_bytes(
            service_dir_bytes,
            prefix_bytes,
            hash.as_str().as_bytes(),
            suffix_bytes,
        );
        std::fs::create_dir_all(&paths.bucket_dir).expect("create unicode bucket dir");

        let expected_service = services_dir.join(format!("prê_{}.sérv", hash.as_str()));
        assert_eq!(paths.service_path, expected_service);
        assert!(
            paths.lock_path.file_name().unwrap().len() <= 77,
            "hashed lock filename must stay <= 77 bytes"
        );

        // Create an orphan lock with raw-byte Unicode payload and ensure the sweep reclaims it.
        std::fs::write(&paths.lock_path, &paths.static_name).expect("create unicode orphan lock");
        assert!(paths.lock_path.exists());

        for _ in 0..16 {
            super::imp::reclaim_orphan_service_locks_from_bytes(service_dir_bytes);
            if !paths.lock_path.exists() {
                break;
            }
        }
        assert!(
            !paths.lock_path.exists(),
            "orphan sweep should reclaim raw-byte Unicode lock file {:?}",
            paths.lock_path
        );

        // When the corresponding Unicode static service file exists, the lock must NOT be reclaimed.
        std::fs::write(&paths.service_path, b"live").expect("create unicode service file");
        std::fs::write(&paths.lock_path, &paths.static_name).expect("create unicode live lock");
        for _ in 0..16 {
            super::imp::reclaim_orphan_service_locks_from_bytes(service_dir_bytes);
        }
        assert!(
            paths.lock_path.exists(),
            "orphan sweep must preserve Unicode lock when corresponding service file exists"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn long_250_byte_static_filename_hashes_under_255_bytes_and_reclaims() {
        let root = std::env::temp_dir().join(format!("iox2_long_name_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let services_dir = root.join("services");
        std::fs::create_dir_all(&services_dir).expect("create services dir");

        let prefix = vec![b'p'; 100];
        let hash_bytes = vec![b'h'; 50];
        let suffix = vec![b's'; 100];
        assert_eq!(prefix.len() + hash_bytes.len() + suffix.len(), 250);

        let service_dir_bytes = services_dir.to_str().unwrap().as_bytes();
        let paths = super::imp::build_lock_and_service_paths_from_bytes(
            service_dir_bytes,
            &prefix,
            &hash_bytes,
            &suffix,
        );
        assert_eq!(paths.static_name.len(), 250);
        let lock_fname_len = paths.lock_path.file_name().unwrap().len();
        assert_eq!(lock_fname_len, 77, "expected 64 hex + 13 suffix = 77 bytes");

        std::fs::create_dir_all(&paths.bucket_dir).expect("create bucket dir");
        std::fs::write(&paths.lock_path, &paths.static_name).expect("write long-name lock");

        // When the 250-byte static service file exists, sweep preserves the lock.
        std::fs::write(&paths.service_path, b"live").expect("write 250-byte static file");
        for _ in 0..16 {
            super::imp::reclaim_orphan_service_locks_from_bytes(service_dir_bytes);
        }
        assert!(
            paths.lock_path.exists(),
            "lock for live 250-byte static file must be preserved"
        );

        // Once the 250-byte static service file is removed, sweep reclaims the lock.
        std::fs::remove_file(&paths.service_path).expect("remove 250-byte static file");
        for _ in 0..16 {
            super::imp::reclaim_orphan_service_locks_from_bytes(service_dir_bytes);
            if !paths.lock_path.exists() {
                break;
            }
        }
        assert!(
            !paths.lock_path.exists(),
            "orphan lock for 250-byte static file must be reclaimed"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn symlinked_lock_dir_and_bucket_dir_are_refused_without_touching_victim() {
        let (root, config) = test_config("symlink_lock_dir");
        let services_dir = root.join("services");
        let victim_dir = root.join("victim");
        std::fs::create_dir_all(&services_dir).expect("create services dir");
        std::fs::create_dir_all(&victim_dir).expect("create victim dir");

        // Plant a victim file inside a bucket-shaped subdir in victim_dir with a valid lock name.
        let victim_bucket = victim_dir.join("0");
        std::fs::create_dir_all(&victim_bucket).expect("create victim bucket");
        let fake_static = b"victim_service.service";
        let hex = super::imp::sha256_hex(fake_static);
        let bucket_char = core::str::from_utf8(&hex[..1]).unwrap();
        let victim_bucket_real = victim_dir.join(bucket_char);
        std::fs::create_dir_all(&victim_bucket_real).expect("create real victim bucket");
        let victim_file = victim_bucket_real.join(format!(
            "{}.service_lock",
            core::str::from_utf8(&hex).unwrap()
        ));
        std::fs::write(&victim_file, fake_static).expect("write victim file");

        // Case 1: .service_locks itself is a symlink to victim_dir.
        let locks_dir = services_dir.join(".service_locks");
        symlink(&victim_dir, &locks_dir).expect("symlink .service_locks -> victim_dir");

        for _ in 0..16 {
            reclaim_orphan_service_locks::<ipc::Service>(&config);
        }
        assert!(
            victim_file.exists(),
            "orphan sweep must never touch or delete files through symlinked .service_locks"
        );

        let name = ServiceName::new("service_lock/unit/symlink_dir").unwrap();
        let hash = ServiceHash::new::<<ipc::Service as crate::service::Service>::ServiceNameHasher>(
            &name,
            MessagingPattern::PublishSubscribe,
        );
        assert_eq!(
            ServiceLockGuard::try_lock::<ipc::Service>(&config, &hash).unwrap_err(),
            ServiceLockError::InternalError,
            "try_lock must refuse symlinked .service_locks"
        );

        // Case 2: .service_locks is a real dir, but a bucket subdir is a symlink to victim_bucket_real.
        std::fs::remove_file(&locks_dir).expect("remove .service_locks symlink");
        std::fs::create_dir_all(&locks_dir).expect("create real .service_locks");
        let bucket_symlink = locks_dir.join(bucket_char);
        symlink(&victim_bucket_real, &bucket_symlink).expect("symlink bucket -> victim_bucket");

        for _ in 0..16 {
            reclaim_orphan_service_locks::<ipc::Service>(&config);
        }
        assert!(
            victim_file.exists(),
            "orphan sweep must never touch or delete files through symlinked bucket dir"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn lock_dir_creation_respects_umask_0077_child() {
        let Ok(root_str) = std::env::var("IOX2_UMASK_TEST_ROOT") else {
            return;
        };
        let root = PathBuf::from(root_str);
        let mut config = Config::default();
        config.global.set_root_path(
            &iceoryx2_bb_system_types::path::Path::new(root.to_str().unwrap().as_bytes()).unwrap(),
        );
        let services_dir = root.join("services");
        std::fs::create_dir_all(&services_dir).expect("create services dir");
        std::fs::set_permissions(&services_dir, Permissions::from_mode(0o770))
            .expect("chmod 0770 services dir");

        let name = ServiceName::new("service_lock/unit/umask_0077").unwrap();
        let hash = ServiceHash::new::<<ipc::Service as crate::service::Service>::ServiceNameHasher>(
            &name,
            MessagingPattern::PublishSubscribe,
        );
        let guard = ServiceLockGuard::try_lock::<ipc::Service>(&config, &hash)
            .expect("acquire lock under umask 0077");

        let expected_mode = 0o770 & !0o077;
        let locks_dir = services_dir.join(".service_locks");
        let locks_mode = std::fs::symlink_metadata(&locks_dir)
            .expect("stat .service_locks")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            locks_mode, expected_mode,
            ".service_locks mode must equal inherited & !umask (expected {:o}, got {:o})",
            expected_mode, locks_mode
        );

        let paths = super::imp::build_lock_and_service_paths_from_bytes(
            services_dir.to_str().unwrap().as_bytes(),
            config.global.prefix.as_bytes(),
            hash.as_str().as_bytes(),
            config
                .global
                .service
                .static_config_storage_suffix
                .as_bytes(),
        );
        let bucket_mode = std::fs::symlink_metadata(&paths.bucket_dir)
            .expect("stat bucket dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            bucket_mode, expected_mode,
            "bucket dir mode must equal inherited & !umask (expected {:o}, got {:o})",
            expected_mode, bucket_mode
        );

        drop(guard);
    }

    #[test]
    fn lock_dir_creation_respects_umask_0077() {
        let (root, _config) = test_config("umask_0077");
        let exe = std::env::current_exe().expect("current test exe");
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg("umask 0077 && exec \"$1\" --exact service::service_lock::tests::lock_dir_creation_respects_umask_0077_child --nocapture")
            .arg("sh")
            .arg(&exe)
            .env("IOX2_UMASK_TEST_ROOT", &root)
            .status()
            .expect("spawn umask 0077 child");
        let _ = std::fs::remove_dir_all(&root);
        assert!(status.success(), "umask 0077 child test failed");
    }

    #[test]
    fn sharded_orphan_sweep_reaches_all_buckets_past_512_live_entries() {
        let (root, config) = test_config("sharded_sweep");
        let services_dir = root.join("services");
        std::fs::create_dir_all(&services_dir).expect("create services dir");
        let service_dir_bytes = services_dir.to_str().unwrap().as_bytes();
        let prefix_bytes = config.global.prefix.as_bytes();
        let suffix_bytes = config
            .global
            .service
            .static_config_storage_suffix
            .as_bytes();

        const LIVE_COUNT: usize = 600;
        for i in 0..LIVE_COUNT {
            let hash_like = format!("live_{i:04}");
            let paths = super::imp::build_lock_and_service_paths_from_bytes(
                service_dir_bytes,
                prefix_bytes,
                hash_like.as_bytes(),
                suffix_bytes,
            );
            std::fs::create_dir_all(&paths.bucket_dir).expect("create bucket");
            std::fs::write(&paths.service_path, b"live").expect("write live service");
            std::fs::write(&paths.lock_path, &paths.static_name).expect("write live lock");
        }

        // Plant orphans across multiple distinct buckets.
        let mut orphan_paths = Vec::new();
        for i in 0..32 {
            let hash_like = format!("orphan_multi_bucket_{i:03}");
            let paths = super::imp::build_lock_and_service_paths_from_bytes(
                service_dir_bytes,
                prefix_bytes,
                hash_like.as_bytes(),
                suffix_bytes,
            );
            std::fs::create_dir_all(&paths.bucket_dir).expect("create orphan bucket");
            std::fs::write(&paths.lock_path, &paths.static_name).expect("write orphan lock");
            orphan_paths.push(paths.lock_path);
        }

        // 16 calls cover all 16 hex buckets deterministically.
        for _ in 0..16 {
            reclaim_orphan_service_locks::<ipc::Service>(&config);
        }

        for p in &orphan_paths {
            assert!(
                !p.exists(),
                "sharded orphan sweep should have reclaimed {:?}",
                p
            );
        }
        assert_eq!(
            count_sharded_locks(&services_dir.join(".service_locks")),
            LIVE_COUNT
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn symlinked_service_dir_is_allowed_while_symlinked_lock_dir_is_refused() {
        let (root, config) = test_config("symlink_service_dir");
        let real_services_dir = root.join("real_services");
        std::fs::create_dir_all(&real_services_dir).expect("create real services dir");
        let symlink_services_dir = root.join("services");
        std::os::unix::fs::symlink(&real_services_dir, &symlink_services_dir)
            .expect("create services dir symlink");

        let hash = ServiceHash::new::<<ipc::Service as crate::service::Service>::ServiceNameHasher>(
            &ServiceName::new("symlink-service-dir-test").unwrap(),
            MessagingPattern::Event,
        );
        let mut guard = ServiceLockGuard::try_lock::<ipc::Service>(&config, &hash)
            .expect("symlinked service_dir pointing to real dir must be allowed");
        guard.arm_unlink_if_no_service();
        drop(guard);

        // Orphan sweep must also succeed through a symlinked service_dir.
        let paths = super::imp::build_lock_and_service_paths_from_bytes(
            symlink_services_dir.to_str().unwrap().as_bytes(),
            config.global.prefix.as_bytes(),
            hash.as_str().as_bytes(),
            config
                .global
                .service
                .static_config_storage_suffix
                .as_bytes(),
        );
        std::fs::create_dir_all(&paths.bucket_dir).expect("create bucket");
        std::fs::write(&paths.lock_path, &paths.static_name).expect("write orphan lock");
        for _ in 0..16 {
            reclaim_orphan_service_locks::<ipc::Service>(&config);
        }
        assert!(
            !paths.lock_path.exists(),
            "orphan sweep should reclaim lock inside symlinked service_dir"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn single_bucket_with_over_512_entries_resumes_and_reclaims_later_orphan() {
        let (root, config) = test_config("single_bucket_resume");
        let services_dir = root.join("services");
        std::fs::create_dir_all(&services_dir).expect("create services dir");
        let service_dir_bytes = services_dir.to_str().unwrap().as_bytes();
        let prefix_bytes = config.global.prefix.as_bytes();
        let suffix_bytes = config
            .global
            .service
            .static_config_storage_suffix
            .as_bytes();

        // Find 521 distinct names that all hash into bucket '0', keeping the
        // lexicographically largest lock filename as the orphan so it is guaranteed
        // to sit past the first 512-entry batch.
        const TARGET_COUNT: usize = 521;
        let mut bucket0_paths = Vec::with_capacity(TARGET_COUNT);
        let mut candidate = 0usize;
        while bucket0_paths.len() < TARGET_COUNT {
            let hash_like = format!("single_b0_{candidate}");
            candidate += 1;
            let paths = super::imp::build_lock_and_service_paths_from_bytes(
                service_dir_bytes,
                prefix_bytes,
                hash_like.as_bytes(),
                suffix_bytes,
            );
            if paths.bucket_dir.file_name().and_then(|n| n.to_str()) == Some("0") {
                bucket0_paths.push(paths);
            }
        }
        bucket0_paths.sort_by(|a, b| a.lock_path.cmp(&b.lock_path));
        let orphan = bucket0_paths.pop().expect("orphan entry");

        std::fs::create_dir_all(&orphan.bucket_dir).expect("create bucket 0");
        for live in &bucket0_paths {
            std::fs::write(&live.service_path, b"live").expect("write live service");
            std::fs::write(&live.lock_path, &live.static_name).expect("write live lock");
        }
        std::fs::write(&orphan.lock_path, &orphan.static_name).expect("write orphan lock");

        // 16 calls visit bucket 0 once (first 512 entries); 16 more calls resume past 512
        // and reach the orphan at position 521.
        for _ in 0..32 {
            reclaim_orphan_service_locks::<ipc::Service>(&config);
        }

        assert!(
            !orphan.lock_path.exists(),
            "within-bucket resume_after must advance past 512 entries and reclaim orphan"
        );
        assert_eq!(
            count_sharded_locks(&services_dir.join(".service_locks")),
            TARGET_COUNT - 1
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn zero_byte_orphan_lock_file_is_reclaimed_by_sweep() {
        let (root, config) = test_config("zero_byte_orphan");
        let services_dir = root.join("services");
        std::fs::create_dir_all(&services_dir).expect("create services dir");
        let service_dir_bytes = services_dir.to_str().unwrap().as_bytes();
        let prefix_bytes = config.global.prefix.as_bytes();
        let suffix_bytes = config
            .global
            .service
            .static_config_storage_suffix
            .as_bytes();

        let orphan_paths = super::imp::build_lock_and_service_paths_from_bytes(
            service_dir_bytes,
            prefix_bytes,
            b"crashed_before_payload",
            suffix_bytes,
        );
        std::fs::create_dir_all(&orphan_paths.bucket_dir).expect("create bucket");
        std::fs::write(&orphan_paths.lock_path, b"").expect("write 0-byte orphan lock");

        let busy_paths = super::imp::build_lock_and_service_paths_from_bytes(
            service_dir_bytes,
            prefix_bytes,
            b"active_creator_before_payload",
            suffix_bytes,
        );
        std::fs::create_dir_all(&busy_paths.bucket_dir).expect("create busy bucket");
        let busy_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&busy_paths.lock_path)
            .expect("create busy 0-byte lock");
        busy_file.try_lock().expect("lock busy 0-byte file");

        for _ in 0..16 {
            reclaim_orphan_service_locks::<ipc::Service>(&config);
        }

        assert!(
            !orphan_paths.lock_path.exists(),
            "unlocked 0-byte orphan lock file must be reclaimed"
        );
        assert!(
            busy_paths.lock_path.exists(),
            "exclusively flocked 0-byte lock file must not be removed"
        );

        let _ = busy_file.unlock();
        drop(busy_file);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn lock_key_is_stable_across_first_and_second_call_on_fresh_dir() {
        let (root, config) = test_config("fresh_key_stability");
        let services_dir = root.join("services");
        assert!(
            super::imp::probe_case_insensitive_lock_dir(&services_dir).is_none(),
            "probe must return None before .service_locks exists"
        );

        let hash = ServiceHash::new::<<ipc::Service as crate::service::Service>::ServiceNameHasher>(
            &ServiceName::new("FreshKeyStabilityService").unwrap(),
            MessagingPattern::Event,
        );
        let first = super::imp::prepare_lock_paths_for_config(&config, &hash)
            .expect("first prepare_lock_paths_for_config");
        assert!(
            services_dir.join(".service_locks").is_dir(),
            ".service_locks must be created before probing and computing key"
        );
        assert!(
            super::imp::probe_case_insensitive_lock_dir(&services_dir).is_some(),
            "probe must succeed once .service_locks exists"
        );

        let second = super::imp::prepare_lock_paths_for_config(&config, &hash)
            .expect("second prepare_lock_paths_for_config");
        assert_eq!(first.lock_path, second.lock_path);
        assert_eq!(first.bucket_dir, second.bucket_dir);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn single_bucket_with_over_2048_entries_advances_past_scan_cap_and_reclaims_orphan() {
        let (root, config) = test_config("over_2048_scan_cap");
        let services_dir = root.join("services");
        std::fs::create_dir_all(&services_dir).expect("create services dir");
        let service_dir_bytes = services_dir.to_str().unwrap().as_bytes();
        let prefix_bytes = config.global.prefix.as_bytes();
        let suffix_bytes = config
            .global
            .service
            .static_config_storage_suffix
            .as_bytes();

        // Find one orphan key in bucket 0.
        let mut idx = 0u64;
        let orphan = loop {
            let name = format!("scan_cap_orphan_{idx}");
            let paths = super::imp::build_lock_and_service_paths_from_bytes(
                service_dir_bytes,
                prefix_bytes,
                name.as_bytes(),
                suffix_bytes,
            );
            if paths.bucket_dir.file_name().and_then(|s| s.to_str()) == Some("0") {
                break paths;
            }
            idx += 1;
        };

        std::fs::create_dir_all(&orphan.bucket_dir).expect("create bucket 0");
        const FILLER_COUNT: usize = 2500;
        for i in 0..FILLER_COUNT {
            std::fs::write(orphan.bucket_dir.join(format!("filler_{i:04}.tmp")), b"")
                .expect("write filler");
        }
        std::fs::write(&orphan.lock_path, &orphan.static_name).expect("write orphan lock");

        let max_calls = 16 + (FILLER_COUNT + 1).div_ceil(super::imp::MAX_SWEEP_SCAN_ENTRIES) + 1;
        let mut saw_capped_call = false;
        let mut total_entries_read = 0usize;
        for _ in 0..max_calls {
            let read =
                super::imp::reclaim_orphan_service_locks_from_bytes_with_stats(service_dir_bytes);
            assert!(
                read <= super::imp::MAX_SWEEP_SCAN_ENTRIES,
                "single sweep call read {read} entries (> {})",
                super::imp::MAX_SWEEP_SCAN_ENTRIES
            );
            if read == super::imp::MAX_SWEEP_SCAN_ENTRIES {
                saw_capped_call = true;
            }
            total_entries_read += read;
            if !orphan.lock_path.exists() && saw_capped_call && total_entries_read > FILLER_COUNT {
                break;
            }
        }

        assert!(
            saw_capped_call,
            "expected at least one call to hit MAX_SWEEP_SCAN_ENTRIES"
        );
        assert!(
            !orphan.lock_path.exists(),
            "resumable ReadDir must advance past MAX_SWEEP_SCAN_ENTRIES (2048) and reclaim orphan"
        );
        assert!(total_entries_read > FILLER_COUNT);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn live_sweep_iterators_capped_at_four_process_wide() {
        let mut roots = Vec::new();
        for ns in 0..6 {
            let (root, _config) = test_config(&format!("iter_cap_{ns}"));
            let services_dir = root.join("services");
            let locks_dir = services_dir.join(".service_locks");
            for b in b"0123456789abcdef" {
                let bucket_dir = locks_dir.join(core::str::from_utf8(&[*b]).unwrap());
                std::fs::create_dir_all(&bucket_dir).expect("create bucket");
                for i in 0..2050 {
                    std::fs::write(bucket_dir.join(format!("f_{i:04}.tmp")), b"")
                        .expect("write filler");
                }
            }
            super::imp::reclaim_orphan_service_locks_from_bytes_with_stats(
                services_dir.to_str().unwrap().as_bytes(),
            );
            assert!(
                super::imp::live_sweep_iterator_count() <= 4,
                "live ReadDir iterators must never exceed 4 process-wide"
            );
            roots.push(root);
        }

        for root in roots {
            let _ = std::fs::remove_dir_all(&root);
        }
    }
}
