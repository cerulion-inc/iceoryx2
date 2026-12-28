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
//! A `*.service_lock` file lives in a dedicated `.service_locks` subdirectory under the
//! service directory and is keyed by the full static config file name (prefix, hash, and
//! static config storage suffix). It is unlinked only while holding its advisory lock,
//! only when no corresponding static config file remains for that service identity (and
//! the lock path still resolves to the locked regular-file inode), and always **before**
//! unlocking. Any concurrent caller that opened the unlinked inode detects the inode/path
//! mismatch after acquiring `flock`, unlocks, and retries with a bound so locking never
//! splits across distinct inodes.
//!
//! Unlink-while-held runs on:
//! - last-owner close (after `static_storage` drops, only if that close removed its own
//!   `unique_service_id`),
//! - dead-node cleanup (`remove_node_from_service`, including `Missing` and `Unfinished`
//!   early returns),
//! - force removal (`__internal_force_remove_service`), and
//! - failed service creation.
//!
//! To recover lock files orphaned by crashes (for example, between creating the lock and
//! creating a tag, or between removing `.service` and unlinking `.service_lock`),
//! [`reclaim_orphan_service_locks`] performs a bounded sweep over existing lock files
//! without creating new ones, applying the same non-blocking held-lock + no-`.service`
//! invariant. Symlinks and directories at lock paths are always refused without following
//! symlinks or touching targets.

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
    use core::time::Duration;
    use iceoryx2_bb_container::semantic_string::SemanticString;
    use iceoryx2_bb_posix::directory::{Directory, DirectoryCreateError};
    use iceoryx2_bb_posix::permission::Permission;
    use iceoryx2_bb_system_types::file_name::FileName;
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::fs::{File, OpenOptions, Permissions};
    use std::io::ErrorKind;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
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
    const MAX_ORPHAN_SWEEP_CURSORS: usize = 256;
    const LOCK_DIR_NAME: &str = ".service_locks";
    const LOCK_FILE_SUFFIX: &str = ".service_lock";

    type OrphanSweepKey = (PathBuf, Vec<u8>, Vec<u8>);

    fn orphan_sweep_cursors() -> &'static Mutex<HashMap<OrphanSweepKey, usize>> {
        static CURSORS: OnceLock<Mutex<HashMap<OrphanSweepKey, usize>>> = OnceLock::new();
        CURSORS.get_or_init(|| Mutex::new(HashMap::new()))
    }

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

    fn lock_directory(
        config: &Config,
    ) -> Result<iceoryx2_bb_system_types::path::Path, ServiceLockError> {
        let mut lock_dir = service_directory(config)?;
        let dir_name =
            FileName::new(LOCK_DIR_NAME.as_bytes()).map_err(|_| ServiceLockError::InternalError)?;
        if lock_dir.add_path_entry(&dir_name.into()).is_err() {
            return Err(ServiceLockError::InternalError);
        }
        Ok(lock_dir)
    }

    fn service_file_name_from_parts(prefix: &[u8], hash_bytes: &[u8], suffix: &[u8]) -> Vec<u8> {
        let mut name = Vec::with_capacity(prefix.len() + hash_bytes.len() + suffix.len());
        name.extend_from_slice(prefix);
        name.extend_from_slice(hash_bytes);
        name.extend_from_slice(suffix);
        name
    }

    fn lock_file_name_from_parts(prefix: &[u8], hash_bytes: &[u8], suffix: &[u8]) -> Vec<u8> {
        let mut name = service_file_name_from_parts(prefix, hash_bytes, suffix);
        name.extend_from_slice(LOCK_FILE_SUFFIX.as_bytes());
        name
    }

    pub(super) fn build_lock_and_service_paths_from_bytes(
        service_dir: &[u8],
        prefix: &[u8],
        hash_bytes: &[u8],
        suffix: &[u8],
    ) -> (PathBuf, PathBuf) {
        let service_dir_path = path_buf_from_bytes(service_dir);
        let lock_dir_path = service_dir_path.join(LOCK_DIR_NAME);
        let lock_name = lock_file_name_from_parts(prefix, hash_bytes, suffix);
        let service_name = service_file_name_from_parts(prefix, hash_bytes, suffix);
        (
            lock_dir_path.join(OsStr::from_bytes(&lock_name)),
            service_dir_path.join(OsStr::from_bytes(&service_name)),
        )
    }

    fn lock_file_path(
        config: &Config,
        service_hash: &ServiceHash,
    ) -> Result<PathBuf, ServiceLockError> {
        let service_dir = service_directory(config)?;
        let (lock_path, _) = build_lock_and_service_paths_from_bytes(
            service_dir.as_bytes(),
            config.global.prefix.as_bytes(),
            service_hash.as_str().as_bytes(),
            config
                .global
                .service
                .static_config_storage_suffix
                .as_bytes(),
        );
        Ok(lock_path)
    }

    fn service_file_path(config: &Config, hash_bytes: &[u8]) -> Result<PathBuf, ServiceLockError> {
        let service_dir = service_directory(config)?;
        let (_, service_path) = build_lock_and_service_paths_from_bytes(
            service_dir.as_bytes(),
            config.global.prefix.as_bytes(),
            hash_bytes,
            config
                .global
                .service
                .static_config_storage_suffix
                .as_bytes(),
        );
        Ok(service_path)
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

    fn ensure_lock_directory(config: &Config) -> Result<(), ServiceLockError> {
        let lock_dir = lock_directory(config)?;

        match Directory::does_exist(&lock_dir) {
            Ok(true) => Ok(()),
            Ok(false) => match Directory::create(&lock_dir, SERVICE_DIR_PERMISSIONS) {
                Ok(_) | Err(DirectoryCreateError::DirectoryAlreadyExists) => Ok(()),
                Err(DirectoryCreateError::InsufficientPermissions) => {
                    Err(ServiceLockError::InsufficientPermissions)
                }
                Err(_) => Err(ServiceLockError::InternalError),
            },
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

            if !lstat.file_type().is_file() {
                return Err(ServiceLockError::InternalError);
            }

            let file = match OpenOptions::new().read(true).write(true).open(path) {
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

    fn open_lock_file(config: &Config, path: &Path) -> Result<File, ServiceLockError> {
        for _ in 0..MAX_IDENTITY_RETRIES {
            if let Some(file) = open_existing_lock_file(path)? {
                return Ok(file);
            }

            ensure_lock_directory(config)?;

            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(LOCK_FILE_MODE)
                .open(path)
            {
                Ok(file) => {
                    let _ = file.set_permissions(Permissions::from_mode(LOCK_FILE_MODE));
                    return Ok(file);
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    if let Some(file) = open_existing_lock_file(path)? {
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
        if !lstat.file_type().is_file() {
            return Err(ServiceLockError::InternalError);
        }
        Ok(fstat.file_type().is_file() && fstat.dev() == lstat.dev() && fstat.ino() == lstat.ino())
    }

    fn open_lock_file_with_timeout(
        config: &Config,
        path: &Path,
        start: Instant,
        timeout: Duration,
    ) -> Result<File, ServiceLockError> {
        loop {
            match open_lock_file(config, path) {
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
            let path = lock_file_path(config, service_hash)?;
            let service_path = service_file_path(config, service_hash.as_str().as_bytes())?;

            for _ in 0..MAX_IDENTITY_RETRIES {
                let file = open_lock_file(config, &path)?;
                match file.try_lock() {
                    Ok(()) => {
                        if verify_locked_file_identity(&path, &file)? {
                            return Ok(Self {
                                file: Some(file),
                                owner_pid: std::process::id(),
                                lock_path: Some(path),
                                service_path: Some(service_path),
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
            let path = lock_file_path(config, service_hash)?;
            let service_path = service_file_path(config, service_hash.as_str().as_bytes())?;
            let start = Instant::now();
            let mut file = open_lock_file_with_timeout(config, &path, start, timeout)?;
            loop {
                match file.try_lock() {
                    Ok(()) => {
                        if !verify_locked_file_identity(&path, &file)? {
                            let _ = file.unlock();
                            if start.elapsed() >= timeout {
                                return Err(ServiceLockError::Busy);
                            }
                            file = open_lock_file_with_timeout(config, &path, start, timeout)?;
                            continue;
                        }
                        return Ok(Self {
                            file: Some(file),
                            owner_pid: std::process::id(),
                            lock_path: Some(path),
                            service_path: Some(service_path),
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
        reclaim_orphan_service_locks_from_bytes(
            service_dir.as_bytes(),
            config.global.prefix.as_bytes(),
            config
                .global
                .service
                .static_config_storage_suffix
                .as_bytes(),
        );
    }

    pub(super) fn reclaim_orphan_service_locks_from_bytes(
        service_dir: &[u8],
        prefix_bytes: &[u8],
        service_suffix_bytes: &[u8],
    ) {
        let service_dir_path = path_buf_from_bytes(service_dir);
        let lock_dir_path = service_dir_path.join(LOCK_DIR_NAME);
        let Ok(entries) = std::fs::read_dir(&lock_dir_path) else {
            return;
        };
        let lock_suffix_bytes = LOCK_FILE_SUFFIX.as_bytes();

        let key: OrphanSweepKey = (
            lock_dir_path.clone(),
            prefix_bytes.to_vec(),
            service_suffix_bytes.to_vec(),
        );
        let cursor = orphan_sweep_cursors()
            .lock()
            .ok()
            .and_then(|map| map.get(&key).copied())
            .unwrap_or(0);

        let mut skipped = 0usize;
        let mut inspected = 0usize;
        let mut attempts = 0usize;
        let mut removed = 0usize;
        let mut hit_bound = false;

        for entry in entries {
            if skipped < cursor {
                skipped += 1;
                continue;
            }
            if inspected >= MAX_ORPHAN_RECLAIM_DIR_ENTRIES
                || attempts >= MAX_ORPHAN_RECLAIM_ATTEMPTS
            {
                hit_bound = true;
                break;
            }
            inspected += 1;

            let Ok(entry) = entry else {
                continue;
            };
            let file_name = entry.file_name();
            let name_bytes = file_name.as_bytes();
            let Some(after_prefix) = name_bytes.strip_prefix(prefix_bytes) else {
                continue;
            };
            let Some(without_lock_suffix) = after_prefix.strip_suffix(lock_suffix_bytes) else {
                continue;
            };
            let Some(hash_bytes) = without_lock_suffix.strip_suffix(service_suffix_bytes) else {
                continue;
            };
            if hash_bytes.is_empty() {
                continue;
            }

            let mut service_name =
                Vec::with_capacity(prefix_bytes.len() + without_lock_suffix.len());
            service_name.extend_from_slice(prefix_bytes);
            service_name.extend_from_slice(without_lock_suffix);
            let service_path = service_dir_path.join(OsStr::from_bytes(&service_name));
            if !service_file_absent(&service_path) {
                continue;
            }

            attempts += 1;
            let lock_path = lock_dir_path.join(&file_name);
            let Ok(Some(file)) = open_existing_lock_file(&lock_path) else {
                continue;
            };
            if file.try_lock().is_ok() {
                if matches!(verify_locked_file_identity(&lock_path, &file), Ok(true))
                    && service_file_absent(&service_path)
                    && std::fs::remove_file(&lock_path).is_ok()
                {
                    removed += 1;
                }
                let _ = file.unlock();
            }
        }

        let next_cursor = if hit_bound {
            cursor.saturating_add(inspected.saturating_sub(removed))
        } else {
            0
        };
        if let Ok(mut map) = orphan_sweep_cursors().lock() {
            if next_cursor == 0 {
                map.remove(&key);
            } else {
                if map.len() >= MAX_ORPHAN_SWEEP_CURSORS && !map.contains_key(&key) {
                    map.clear();
                }
                map.insert(key, next_cursor);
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

    pub(crate) fn reclaim_orphan_service_locks<S: Service>(_config: &Config) {
        let _ = S::__internal_uses_filesystem_service_lock();
    }
}

pub(crate) use imp::{ServiceLockGuard, reclaim_orphan_service_locks};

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
    use std::path::PathBuf;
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
        let remaining_locks = std::fs::read_dir(&locks_dir)
            .expect("read locks dir")
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .map(|s| s.ends_with(".service_lock"))
                    .unwrap_or(false)
            })
            .count();
        assert_eq!(
            remaining_locks, 0,
            "expected 0 .service_lock files remaining after churn"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unicode_root_prefix_and_suffix_lock_and_orphan_sweep_work() {
        let root = std::env::temp_dir().join(format!("iox2_café_lock_unit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let services_dir = root.join("services");
        let locks_dir = services_dir.join(".service_locks");
        std::fs::create_dir_all(&locks_dir).expect("create unicode locks dir");

        let name = ServiceName::new("service_lock/unit/unicode").unwrap();
        let hash = ServiceHash::new::<<ipc::Service as crate::service::Service>::ServiceNameHasher>(
            &name,
            MessagingPattern::PublishSubscribe,
        );

        let service_dir_bytes = services_dir.to_str().unwrap().as_bytes();
        let prefix_bytes = "prê_".as_bytes();
        let suffix_bytes = ".sérv".as_bytes();

        let (lock_path, service_path) = super::imp::build_lock_and_service_paths_from_bytes(
            service_dir_bytes,
            prefix_bytes,
            hash.as_str().as_bytes(),
            suffix_bytes,
        );

        let expected_lock = locks_dir.join(format!("prê_{}.sérv.service_lock", hash.as_str()));
        let expected_service = services_dir.join(format!("prê_{}.sérv", hash.as_str()));
        assert_eq!(lock_path, expected_lock);
        assert_eq!(service_path, expected_service);

        // Create an orphan lock at the raw-byte Unicode path and ensure the sweep reclaims it.
        std::fs::write(&lock_path, b"").expect("create unicode orphan lock");
        assert!(lock_path.exists());

        super::imp::reclaim_orphan_service_locks_from_bytes(
            service_dir_bytes,
            prefix_bytes,
            suffix_bytes,
        );
        assert!(
            !lock_path.exists(),
            "orphan sweep should reclaim raw-byte Unicode lock file {:?}",
            lock_path
        );

        // When the corresponding Unicode static service file exists, the lock must NOT be reclaimed.
        std::fs::write(&service_path, b"live").expect("create unicode service file");
        std::fs::write(&lock_path, b"").expect("create unicode live lock");
        super::imp::reclaim_orphan_service_locks_from_bytes(
            service_dir_bytes,
            prefix_bytes,
            suffix_bytes,
        );
        assert!(
            lock_path.exists(),
            "orphan sweep must preserve Unicode lock when corresponding service file exists"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn orphan_sweep_advances_cursor_past_more_than_512_non_deletable_entries() {
        let (root, config) = test_config("cursor_advance");
        let services_dir = root.join("services");
        let locks_dir = services_dir.join(".service_locks");
        std::fs::create_dir_all(&locks_dir).expect("create locks dir");

        let prefix = core::str::from_utf8(config.global.prefix.as_bytes()).unwrap();
        const LIVE_COUNT: usize = 600;
        for i in 0..LIVE_COUNT {
            let hash_like = format!("live_{i:04}");
            std::fs::write(
                services_dir.join(format!("{prefix}{hash_like}.service")),
                b"live",
            )
            .expect("write live service");
            std::fs::write(
                locks_dir.join(format!("{prefix}{hash_like}.service.service_lock")),
                b"",
            )
            .expect("write live lock");
        }

        let orphan_lock = locks_dir.join(format!("{prefix}tail_orphan.service.service_lock"));
        std::fs::write(&orphan_lock, b"").expect("write tail orphan lock");

        let mut reclaimed = false;
        for _ in 0..4 {
            reclaim_orphan_service_locks::<ipc::Service>(&config);
            if !orphan_lock.exists() {
                reclaimed = true;
                break;
            }
        }
        assert!(
            reclaimed,
            "resumable orphan sweep should advance past >512 live entries and reclaim tail orphan"
        );

        let remaining_live = std::fs::read_dir(&locks_dir)
            .expect("read locks dir")
            .flatten()
            .count();
        assert_eq!(remaining_live, LIVE_COUNT);

        let _ = std::fs::remove_dir_all(&root);
    }
}
