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
//! ## Lock-file location, permissions & lifecycle
//!
//! Lock files live directly in the service directory (`<service_dir>/.sl.<32-hex>`,
//! 36 bytes — always shorter than the >=40-byte static config filename so any directory that fits
//! `FilePath` for static config also fits for the lock file), where `<32-hex>` is the 128-bit
//! truncated SHA-256 digest of the static config file name (`<prefix><hash><static_suffix>`). Both
//! the service directory and lock files are created through the same `iceoryx2-bb-posix` helpers
//! (`Directory::create` and `FileBuilder::create`) and `Permission` constants from
//! `iceoryx2_cal::static_storage::file` as the service's static config file, so
//! `dev_permissions` is inherited automatically with no custom `chmod`/`fchmod` or extra
//! subdirectories.
//!
//! A lock file is unlinked only while holding its advisory lock, only when no corresponding
//! static config file remains for that service identity (and the lock path still resolves to
//! the locked regular-file inode), and always **before** unlocking. Any concurrent caller that
//! opened the unlinked inode detects the inode/path mismatch after acquiring `flock`, unlocks,
//! and retries with a bound so locking never splits across distinct inodes.
//!
//! Orphan locks left by a crashed process are reclaimed strictly on `open()` / `create()` of
//! that specific service (plus last-owner close, dead-node cleanup, and force removal).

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
    use iceoryx2_bb_container::semantic_string::SemanticString;
    use iceoryx2_bb_posix::directory::{Directory, DirectoryCreateError};
    use iceoryx2_bb_posix::file::{CreationMode, FileBuilder, FileCreationError};
    use iceoryx2_bb_posix::metadata::MetadataFromPathError;
    use iceoryx2_bb_system_types::file_name::FileName;
    use iceoryx2_bb_system_types::file_path::FilePath;
    use iceoryx2_cal::static_storage::file::{DIR_PERMISSIONS, LOCK_FILE_PERMISSIONS};
    use std::ffi::OsStr;
    use std::fs::{File, OpenOptions};
    use std::io::ErrorKind;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};
    use std::time::Instant;

    const MAX_IDENTITY_RETRIES: usize = 64;
    const LOCK_FILE_PREFIX: &str = ".sl.";
    const LOCK_FILE_HEX_LEN: usize = 32;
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

    #[derive(Debug)]
    pub(crate) struct ServiceLockGuard {
        file: Option<File>,
        owner_pid: u32,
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
                    && let (Some(lock_path), Some(service_path)) =
                        (self.lock_path.as_deref(), self.service_path.as_deref())
                    && service_file_absent(service_path)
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
        let mut name = Vec::with_capacity(LOCK_FILE_PREFIX.len() + LOCK_FILE_HEX_LEN);
        name.extend_from_slice(LOCK_FILE_PREFIX.as_bytes());
        name.extend_from_slice(&digest_hex[..LOCK_FILE_HEX_LEN]);
        name
    }

    pub(super) struct LockPaths {
        pub(super) lock_file_path: FilePath,
        pub(super) lock_path: PathBuf,
        pub(super) service_path: PathBuf,
    }

    fn lock_key_bytes(static_name: &[u8]) -> Cow<'_, [u8]> {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            Cow::Owned(static_name.to_ascii_lowercase())
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Cow::Borrowed(static_name)
        }
    }

    pub(super) fn build_lock_and_service_paths(
        service_dir: &iceoryx2_bb_system_types::path::Path,
        prefix: &[u8],
        hash_bytes: &[u8],
        suffix: &[u8],
    ) -> Result<LockPaths, ServiceLockError> {
        let service_dir_path = path_buf_from_bytes(service_dir.as_bytes());
        let static_name = service_file_name_from_parts(prefix, hash_bytes, suffix);
        let key_bytes = lock_key_bytes(&static_name);
        let digest_hex = sha256_hex(&key_bytes);
        let lock_name_bytes = lock_file_name_from_hex(&digest_hex);
        let lock_file_name =
            FileName::new(&lock_name_bytes).map_err(|_| ServiceLockError::InternalError)?;
        let lock_file_path = FilePath::from_path_and_file(service_dir, &lock_file_name)
            .map_err(|_| ServiceLockError::InternalError)?;
        let lock_path = service_dir_path.join(OsStr::from_bytes(&lock_name_bytes));
        let service_path = service_dir_path.join(OsStr::from_bytes(&static_name));
        Ok(LockPaths {
            lock_file_path,
            lock_path,
            service_path,
        })
    }

    pub(crate) fn service_lock_path(
        config: &Config,
        service_hash: &ServiceHash,
    ) -> Option<PathBuf> {
        lock_paths_for_config(config, service_hash)
            .ok()
            .map(|paths| paths.lock_path)
    }

    pub(super) fn lock_paths_for_config(
        config: &Config,
        service_hash: &ServiceHash,
    ) -> Result<LockPaths, ServiceLockError> {
        let service_dir = service_directory(config)?;
        build_lock_and_service_paths(
            &service_dir,
            config.global.prefix.as_bytes(),
            service_hash.as_str().as_bytes(),
            config
                .global
                .service
                .static_config_storage_suffix
                .as_bytes(),
        )
    }

    pub(crate) fn static_service_file_is_absent(
        config: &Config,
        service_hash: &ServiceHash,
    ) -> bool {
        lock_paths_for_config(config, service_hash)
            .map(|paths| service_file_absent(&paths.service_path))
            .unwrap_or(false)
    }

    fn map_io_err(e: std::io::Error) -> ServiceLockError {
        if e.kind() == ErrorKind::PermissionDenied {
            ServiceLockError::InsufficientPermissions
        } else {
            ServiceLockError::InternalError
        }
    }

    fn service_file_absent(service_path: &Path) -> bool {
        matches!(
            std::fs::symlink_metadata(service_path),
            Err(e) if e.kind() == ErrorKind::NotFound
        )
    }

    fn ensure_service_directory(config: &Config) -> Result<(), ServiceLockError> {
        let service_dir_bb = service_directory(config)?;
        match Directory::does_exist(&service_dir_bb) {
            Ok(true) => Ok(()),
            Ok(false) => match Directory::create(&service_dir_bb, DIR_PERMISSIONS) {
                Ok(_) | Err(DirectoryCreateError::DirectoryAlreadyExists) => Ok(()),
                Err(DirectoryCreateError::InsufficientPermissions) => {
                    Err(ServiceLockError::InsufficientPermissions)
                }
                Err(_) => Err(ServiceLockError::InternalError),
            },
            Err(MetadataFromPathError::InsufficientPermissions) => {
                Err(ServiceLockError::InsufficientPermissions)
            }
            Err(_) => Err(ServiceLockError::InternalError),
        }
    }

    fn open_existing_lock_file(path: &Path) -> Result<Option<File>, ServiceLockError> {
        for _ in 0..MAX_IDENTITY_RETRIES {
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
        lock_file_path: &FilePath,
        path: &Path,
    ) -> Result<File, ServiceLockError> {
        for _ in 0..MAX_IDENTITY_RETRIES {
            if let Some(file) = open_existing_lock_file(path)? {
                return Ok(file);
            }

            ensure_service_directory(config)?;

            match FileBuilder::new(lock_file_path)
                .has_ownership(false)
                .creation_mode(CreationMode::CreateExclusive)
                .permission(LOCK_FILE_PERMISSIONS)
                .create()
            {
                Ok(_created) => {
                    if let Some(file) = open_existing_lock_file(path)? {
                        return Ok(file);
                    }
                    std::thread::yield_now();
                }
                Err(FileCreationError::FileAlreadyExists) => {
                    if let Some(file) = open_existing_lock_file(path)? {
                        return Ok(file);
                    }
                    std::thread::yield_now();
                }
                Err(FileCreationError::InsufficientPermissions) => {
                    return Err(ServiceLockError::InsufficientPermissions);
                }
                Err(_) => return Err(ServiceLockError::InternalError),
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

    fn open_lock_file_with_timeout(
        config: &Config,
        lock_file_path: &FilePath,
        path: &Path,
        start: Instant,
        timeout: Duration,
    ) -> Result<File, ServiceLockError> {
        loop {
            match open_lock_file(config, lock_file_path, path) {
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
            ensure_service_directory(config)?;
            let paths = lock_paths_for_config(config, service_hash)?;

            for _ in 0..MAX_IDENTITY_RETRIES {
                let file = open_lock_file(config, &paths.lock_file_path, &paths.lock_path)?;
                match file.try_lock() {
                    Ok(()) => {
                        if verify_locked_file_identity(&paths.lock_path, &file)? {
                            return Ok(Self {
                                file: Some(file),
                                owner_pid: std::process::id(),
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
            ensure_service_directory(config)?;
            let paths = lock_paths_for_config(config, service_hash)?;
            let start = Instant::now();
            let mut file = open_lock_file_with_timeout(
                config,
                &paths.lock_file_path,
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
                                &paths.lock_file_path,
                                &paths.lock_path,
                                start,
                                timeout,
                            )?;
                            continue;
                        }
                        return Ok(Self {
                            file: Some(file),
                            owner_pid: std::process::id(),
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

    pub(crate) fn try_reclaim_orphan_lock_for_service<S: Service>(
        config: &Config,
        service_hash: &ServiceHash,
    ) {
        if !S::__internal_uses_filesystem_service_lock() {
            return;
        }
        let Ok(paths) = lock_paths_for_config(config, service_hash) else {
            return;
        };
        let Ok(Some(file)) = open_existing_lock_file(&paths.lock_path) else {
            return;
        };
        if file.try_lock().is_ok() {
            if matches!(
                verify_locked_file_identity(&paths.lock_path, &file),
                Ok(true)
            ) && service_file_absent(&paths.service_path)
            {
                let _ = std::fs::remove_file(&paths.lock_path);
            }
            let _ = file.unlock();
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

    pub(crate) fn try_reclaim_orphan_lock_for_service<S: Service>(
        _config: &Config,
        _service_hash: &ServiceHash,
    ) {
        let _ = S::__internal_uses_filesystem_service_lock();
    }
}

#[cfg(all(unix, feature = "std"))]
pub(crate) use imp::service_lock_path;
pub(crate) use imp::{
    ServiceLockGuard, static_service_file_is_absent, try_reclaim_orphan_lock_for_service,
};

#[cfg(all(test, unix, feature = "std"))]
mod tests {
    use super::{ServiceLockError, ServiceLockGuard, try_reclaim_orphan_lock_for_service};
    use crate::config::Config;
    use crate::service::ipc;
    use crate::service::messaging_pattern::MessagingPattern;
    use crate::service::service_hash::ServiceHash;
    use crate::service::service_name::ServiceName;
    use alloc::sync::Arc;
    use core::time::Duration;
    use iceoryx2_bb_concurrency::atomic::{AtomicUsize, Ordering};
    use iceoryx2_bb_container::semantic_string::SemanticString;
    use std::os::unix::fs::symlink;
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

    fn count_service_locks(services_dir: &Path) -> usize {
        let Ok(entries) = std::fs::read_dir(services_dir) else {
            return 0;
        };
        entries
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .map(|s| s.starts_with(".sl."))
                    .unwrap_or(false)
            })
            .count()
    }

    #[test]
    fn drop_preserves_lock_file_when_service_file_exists_even_when_armed() {
        let (root, config) = test_config("drop_preserves_when_service_exists");
        let name = ServiceName::new("service_lock/unit/drop_guard_check").unwrap();
        let hash = ServiceHash::new::<<ipc::Service as crate::service::Service>::ServiceNameHasher>(
            &name,
            MessagingPattern::PublishSubscribe,
        );

        let mut guard = ServiceLockGuard::try_lock::<ipc::Service>(&config, &hash)
            .expect("acquire initial lock");
        let paths = super::imp::lock_paths_for_config(&config, &hash).expect("lock paths");
        assert!(paths.lock_path.exists());

        // Simulate a live service static config file existing on disk.
        std::fs::write(&paths.service_path, b"live-service").expect("write .service");
        guard.arm_unlink_if_no_service();
        drop(guard);

        // Because service_file_absent(&service_path) is false, Drop must NOT unlink the lock file.
        assert!(
            paths.lock_path.exists(),
            "ServiceLockGuard::drop must preserve the lock file while .service exists"
        );

        // Once the .service file is gone, dropping an armed guard must unlink the lock file.
        std::fs::remove_file(&paths.service_path).expect("remove .service");
        let mut guard2 =
            ServiceLockGuard::try_lock::<ipc::Service>(&config, &hash).expect("re-acquire lock");
        guard2.arm_unlink_if_no_service();
        drop(guard2);
        assert!(
            !paths.lock_path.exists(),
            "ServiceLockGuard::drop must unlink the lock file once .service is absent"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn concurrent_lock_churn_and_unlink_never_returns_internal_error_or_leaks() {
        let (root, config) = test_config("churn");
        let name = ServiceName::new("service_lock/unit/churn").unwrap();
        let hash = ServiceHash::new::<<ipc::Service as crate::service::Service>::ServiceNameHasher>(
            &name,
            MessagingPattern::PublishSubscribe,
        );

        const THREADS: usize = 8;
        const ITERS: usize = 250;
        let barrier = Arc::new(Barrier::new(THREADS));
        let active_holders = Arc::new(AtomicUsize::new(0));
        let overlap_detected = Arc::new(AtomicUsize::new(0));
        let internal_errors = Arc::new(AtomicUsize::new(0));
        let permission_errors = Arc::new(AtomicUsize::new(0));
        let acquired = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::with_capacity(THREADS);
        for tid in 0..THREADS {
            let barrier = Arc::clone(&barrier);
            let active_holders = Arc::clone(&active_holders);
            let overlap_detected = Arc::clone(&overlap_detected);
            let internal_errors = Arc::clone(&internal_errors);
            let permission_errors = Arc::clone(&permission_errors);
            let acquired = Arc::clone(&acquired);
            let config = config.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for iter in 0..ITERS {
                    let res = if (tid + iter).is_multiple_of(2) {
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
                            acquired.fetch_add(1, Ordering::Relaxed);
                            // Hold briefly to widen any split-inode window.
                            std::thread::yield_now();
                            let after = active_holders.fetch_sub(1, Ordering::SeqCst);
                            if after != 1 {
                                overlap_detected.fetch_add(1, Ordering::SeqCst);
                            }
                            // Unlink while held on drop (no .service file exists).
                            guard.arm_unlink_if_no_service();
                            drop(guard);
                        }
                        Err(ServiceLockError::Busy) => {}
                        Err(ServiceLockError::InternalError) => {
                            internal_errors.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(ServiceLockError::InsufficientPermissions) => {
                            permission_errors.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    if iter.is_multiple_of(13) {
                        try_reclaim_orphan_lock_for_service::<ipc::Service>(&config, &hash);
                    }
                }
            }));
        }

        for h in handles {
            h.join().expect("worker thread panicked");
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
        assert_eq!(permission_errors.load(Ordering::SeqCst), 0);
        assert!(
            acquired.load(Ordering::Relaxed) >= THREADS * (ITERS / 4),
            "expected substantial successful acquisitions"
        );

        let mut final_guard = ServiceLockGuard::try_lock_with_timeout::<ipc::Service>(
            &config,
            &hash,
            Duration::from_secs(1),
        )
        .expect("final lock acquire");
        final_guard.arm_unlink_if_no_service();
        drop(final_guard);

        let services_dir = root.join("services");
        assert_eq!(
            count_service_locks(&services_dir),
            0,
            "expected 0 .sl.* files remaining after churn"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn custom_root_with_spaces_prefix_and_suffix_lock_and_on_open_reclaim_work() {
        let root = std::env::temp_dir().join(format!("iox2 svc lock {}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create custom root");

        let mut config = Config::default();
        config.global.set_root_path(
            &iceoryx2_bb_system_types::path::Path::new(root.to_str().unwrap().as_bytes()).unwrap(),
        );
        config.global.prefix =
            iceoryx2_bb_system_types::file_name::FileName::new(b"pre@_").unwrap();
        config.global.service.static_config_storage_suffix =
            iceoryx2_bb_system_types::file_name::FileName::new(b".srv~1").unwrap();

        let name = ServiceName::new("service_lock/unit/custom_path").unwrap();
        let hash = ServiceHash::new::<<ipc::Service as crate::service::Service>::ServiceNameHasher>(
            &name,
            MessagingPattern::PublishSubscribe,
        );

        let guard = ServiceLockGuard::try_lock::<ipc::Service>(&config, &hash)
            .expect("acquire lock under custom root/prefix/suffix");
        let paths = super::imp::lock_paths_for_config(&config, &hash).expect("lock paths");
        assert!(paths.lock_path.exists());
        drop(guard);

        // Orphan lock (no .srv~1 file) is reclaimed on open/reclaim for this service.
        try_reclaim_orphan_lock_for_service::<ipc::Service>(&config, &hash);
        assert!(
            !paths.lock_path.exists(),
            "orphan lock under custom path must be reclaimed"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sha256_matches_standard_vectors() {
        let empty = super::imp::sha256_hex(b"");
        assert_eq!(
            core::str::from_utf8(&empty).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let abc = super::imp::sha256_hex(b"abc");
        assert_eq!(
            core::str::from_utf8(&abc).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn long_250_byte_static_filename_hashes_under_255_bytes_and_reclaims() {
        let (root, _config) = test_config("long_250_byte_name");
        let services_dir = root.join("services");
        std::fs::create_dir_all(&services_dir).expect("create services dir");
        let services_dir_bb =
            iceoryx2_bb_system_types::path::Path::new(services_dir.to_str().unwrap().as_bytes())
                .unwrap();

        let prefix = vec![b'p'; 200];
        let hash_bytes = b"0123456789abcdef0123456789abcdef0123456789";
        let suffix = b".service";
        let paths =
            super::imp::build_lock_and_service_paths(&services_dir_bb, &prefix, hash_bytes, suffix)
                .expect("build long lock paths");

        let lock_file_name_len = paths.lock_path.file_name().unwrap().len();
        assert_eq!(lock_file_name_len, 36);
        assert!(lock_file_name_len < 255);
        assert_eq!(paths.lock_path.parent().unwrap(), services_dir.as_path());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn symlinked_lock_file_is_refused_without_touching_target() {
        let (root, config) = test_config("symlink_lock_file");
        let services_dir = root.join("services");
        std::fs::create_dir_all(&services_dir).expect("create services dir");

        let victim_file = root.join("victim.txt");
        std::fs::write(&victim_file, b"untouched").expect("write victim");

        let name = ServiceName::new("service_lock/unit/symlink_lock").unwrap();
        let hash = ServiceHash::new::<<ipc::Service as crate::service::Service>::ServiceNameHasher>(
            &name,
            MessagingPattern::PublishSubscribe,
        );
        let paths = super::imp::lock_paths_for_config(&config, &hash).expect("lock paths");
        symlink(&victim_file, &paths.lock_path).expect("symlink lock_path -> victim");

        assert_eq!(
            ServiceLockGuard::try_lock::<ipc::Service>(&config, &hash).unwrap_err(),
            ServiceLockError::InternalError,
            "try_lock must refuse symlinked lock file"
        );
        try_reclaim_orphan_lock_for_service::<ipc::Service>(&config, &hash);
        assert!(
            victim_file.exists(),
            "victim file must remain untouched when lock path is a symlink"
        );
        assert_eq!(
            std::fs::read(&victim_file).expect("read victim"),
            b"untouched"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn symlinked_service_dir_is_allowed() {
        let (root, config) = test_config("symlink_service_dir");
        let real_services = root.join("real_services");
        std::fs::create_dir_all(&real_services).expect("create real_services");
        symlink(&real_services, root.join("services")).expect("symlink services -> real_services");

        let name = ServiceName::new("service_lock/unit/symlink_service_dir").unwrap();
        let hash = ServiceHash::new::<<ipc::Service as crate::service::Service>::ServiceNameHasher>(
            &name,
            MessagingPattern::PublishSubscribe,
        );
        let mut guard = ServiceLockGuard::try_lock::<ipc::Service>(&config, &hash)
            .expect("symlinked service_dir pointing to real dir must be allowed");
        assert_eq!(count_service_locks(&real_services), 1);
        guard.arm_unlink_if_no_service();
        drop(guard);
        assert_eq!(count_service_locks(&real_services), 0);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn try_reclaim_orphan_lock_for_service_reclaims_dead_and_skips_busy_or_live() {
        let (root, config) = test_config("on_open_reclaim");
        let name = ServiceName::new("service_lock/unit/on_open_reclaim").unwrap();
        let hash = ServiceHash::new::<<ipc::Service as crate::service::Service>::ServiceNameHasher>(
            &name,
            MessagingPattern::PublishSubscribe,
        );

        // 1. Busy (held) lock is NOT reclaimed.
        let guard = ServiceLockGuard::try_lock::<ipc::Service>(&config, &hash).expect("lock");
        let paths = super::imp::lock_paths_for_config(&config, &hash).expect("lock paths");
        try_reclaim_orphan_lock_for_service::<ipc::Service>(&config, &hash);
        assert!(paths.lock_path.exists(), "busy lock must not be reclaimed");
        drop(guard);

        // 2. Live service (.service file exists) is NOT reclaimed.
        std::fs::write(&paths.service_path, b"live").expect("write .service");
        try_reclaim_orphan_lock_for_service::<ipc::Service>(&config, &hash);
        assert!(
            paths.lock_path.exists(),
            "live service lock must not be reclaimed"
        );

        // 3. Orphan lock (unlocked, no .service file) IS reclaimed.
        std::fs::remove_file(&paths.service_path).expect("remove .service");
        try_reclaim_orphan_lock_for_service::<ipc::Service>(&config, &hash);
        assert!(!paths.lock_path.exists(), "orphan lock must be reclaimed");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn long_service_directory_near_filepath_limit_succeeds() {
        let base = std::env::temp_dir().join(format!("iox2_long_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // Build a root whose `<root>/services` path is 200 bytes long so that the default
        // 53-byte static config filename (`iox2_<40-hex>.service`) reaches 254 bytes
        // (right at FilePath's 255-byte limit) while the 36-byte `.sl.<32-hex>` lock name
        // stays strictly shorter (237 bytes) and always fits.
        let mut root = base.clone();
        while root.join("services").to_str().unwrap().len() < 185 {
            root = root.join("abcdefghij");
        }
        let services_len = root.join("services").to_str().unwrap().len();
        let pad = 200usize.saturating_sub(services_len + 1);
        if pad > 0 {
            root = root.join("x".repeat(pad));
        }
        let services_dir = root.join("services");
        assert_eq!(services_dir.to_str().unwrap().len(), 200);
        std::fs::create_dir_all(&services_dir).expect("create long services dir");

        let mut config = Config::default();
        config
            .global
            .set_root_path(&root.to_str().unwrap().try_into().unwrap());

        let name = ServiceName::new("service_lock/unit/long_dir").unwrap();
        let hash = ServiceHash::new::<<ipc::Service as crate::service::Service>::ServiceNameHasher>(
            &name,
            MessagingPattern::PublishSubscribe,
        );

        let paths = super::imp::lock_paths_for_config(&config, &hash)
            .expect("lock path must fit whenever static config path fits");
        assert_eq!(paths.lock_path.file_name().unwrap().len(), 36);
        assert!(
            paths.lock_path.as_os_str().len() < paths.service_path.as_os_str().len(),
            "lock path must be strictly shorter than static config path"
        );

        let guard = ServiceLockGuard::try_lock::<ipc::Service>(&config, &hash)
            .expect("acquire lock in 200-byte service directory");
        assert!(paths.lock_path.exists());
        drop(guard);

        try_reclaim_orphan_lock_for_service::<ipc::Service>(&config, &hash);
        assert!(!paths.lock_path.exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn numeric_symlink_alias_contends_on_same_lock() {
        use std::os::unix::fs::MetadataExt;

        let root = std::env::temp_dir().join(format!("iox2_alias_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let real_services = root.join("services");
        std::fs::create_dir_all(&real_services).expect("create services");
        let numeric_alias = root.join("123");
        symlink(&real_services, &numeric_alias).expect("symlink 123 -> services");

        let mut cfg_real = Config::default();
        cfg_real
            .global
            .set_root_path(&root.to_str().unwrap().try_into().unwrap());
        cfg_real.global.prefix = "App_".try_into().unwrap();
        cfg_real.global.service.directory = "services".try_into().unwrap();

        let mut cfg_alias = cfg_real.clone();
        cfg_alias.global.service.directory = "123".try_into().unwrap();

        let name = ServiceName::new("service_lock/unit/numeric_alias").unwrap();
        let hash = ServiceHash::new::<<ipc::Service as crate::service::Service>::ServiceNameHasher>(
            &name,
            MessagingPattern::PublishSubscribe,
        );

        let paths_real = super::imp::lock_paths_for_config(&cfg_real, &hash).expect("real paths");
        let paths_alias =
            super::imp::lock_paths_for_config(&cfg_alias, &hash).expect("alias paths");
        assert_eq!(
            paths_real.lock_path.file_name(),
            paths_alias.lock_path.file_name(),
            "directory and numeric symlink alias must derive the exact same lock filename"
        );

        let guard = ServiceLockGuard::try_lock::<ipc::Service>(&cfg_real, &hash)
            .expect("acquire lock via real services dir");
        assert_eq!(
            ServiceLockGuard::try_lock::<ipc::Service>(&cfg_alias, &hash).err(),
            Some(ServiceLockError::Busy),
            "numeric symlink alias must contend on the same lock"
        );
        let real_meta = std::fs::metadata(&paths_real.lock_path).expect("real meta");
        let alias_meta = std::fs::metadata(&paths_alias.lock_path).expect("alias meta");
        assert_eq!(
            (real_meta.dev(), real_meta.ino()),
            (alias_meta.dev(), alias_meta.ino())
        );

        drop(guard);
        try_reclaim_orphan_lock_for_service::<ipc::Service>(&cfg_alias, &hash);
        assert!(!paths_real.lock_path.exists());

        let _ = std::fs::remove_dir_all(&root);
    }
}
