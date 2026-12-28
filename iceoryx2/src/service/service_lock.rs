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
//! A `*.service_lock` file is unlinked only while holding its advisory lock, only when
//! no corresponding `.service` file remains for that service hash (and the lock path still
//! resolves to the locked regular-file inode), and always **before** unlocking. Any
//! concurrent caller that opened the unlinked inode detects the inode/path mismatch after
//! acquiring `flock`, unlocks, and retries with a bound so locking never splits across
//! distinct inodes.
//!
//! Unlink-while-held runs on:
//! - last-owner close (after `static_storage` drops, only if that close removed its own
//!   `unique_service_id`),
//! - dead-node cleanup (`remove_node_from_service`, including `Missing` and `Unfinished`
//!   early returns), and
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
    use std::fs::{File, OpenOptions, Permissions};
    use std::io::ErrorKind;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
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

    const LOCK_FILE_SUFFIX: &str = ".service_lock";
    const FALLBACK_LOCK_FILE_SUFFIX: &str = ".service_lock.lock";

    fn lock_file_suffix(config: &Config) -> &'static str {
        if config
            .global
            .service
            .static_config_storage_suffix
            .as_bytes()
            == LOCK_FILE_SUFFIX.as_bytes()
        {
            FALLBACK_LOCK_FILE_SUFFIX
        } else {
            LOCK_FILE_SUFFIX
        }
    }

    fn lock_file_path(
        config: &Config,
        service_hash: &ServiceHash,
    ) -> Result<PathBuf, ServiceLockError> {
        let service_dir = service_directory(config)?;
        let mut dir = PathBuf::from(service_dir.to_string());
        dir.push(format!(
            "{}{}{}",
            config.global.prefix,
            service_hash.as_str(),
            lock_file_suffix(config)
        ));
        Ok(dir)
    }

    fn service_file_path(config: &Config, hash_str: &str) -> Result<PathBuf, ServiceLockError> {
        let service_dir = service_directory(config)?;
        let mut dir = PathBuf::from(service_dir.to_string());
        dir.push(format!(
            "{}{}{}",
            config.global.prefix, hash_str, config.global.service.static_config_storage_suffix
        ));
        Ok(dir)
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

    fn ensure_service_directory(config: &Config) -> Result<(), ServiceLockError> {
        let service_dir = service_directory(config)?;

        match Directory::does_exist(&service_dir) {
            Ok(true) => Ok(()),
            Ok(false) => match Directory::create(&service_dir, SERVICE_DIR_PERMISSIONS) {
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

            ensure_service_directory(config)?;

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
            let service_path = service_file_path(config, service_hash.as_str())?;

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
            let service_path = service_file_path(config, service_hash.as_str())?;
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
        let service_dir_path = PathBuf::from(service_dir.to_string());
        let Ok(entries) = std::fs::read_dir(&service_dir_path) else {
            return;
        };

        let Ok(prefix) = core::str::from_utf8(config.global.prefix.as_bytes()) else {
            return;
        };
        let lock_suffix = lock_file_suffix(config);
        let Ok(service_suffix) = core::str::from_utf8(
            config
                .global
                .service
                .static_config_storage_suffix
                .as_bytes(),
        ) else {
            return;
        };

        let mut attempts = 0usize;
        for entry in entries.take(MAX_ORPHAN_RECLAIM_DIR_ENTRIES).flatten() {
            if attempts >= MAX_ORPHAN_RECLAIM_ATTEMPTS {
                break;
            }
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let Some(rest) = name.strip_prefix(prefix) else {
                continue;
            };
            let Some(hash_str) = rest.strip_suffix(lock_suffix) else {
                continue;
            };
            if hash_str.is_empty() {
                continue;
            }

            let service_path = service_dir_path.join(format!("{prefix}{hash_str}{service_suffix}"));
            if !service_file_absent(&service_path) {
                continue;
            }

            attempts += 1;
            let lock_path = service_dir_path.join(name);
            let Ok(Some(file)) = open_existing_lock_file(&lock_path) else {
                continue;
            };
            if file.try_lock().is_ok() {
                if matches!(verify_locked_file_identity(&lock_path, &file), Ok(true))
                    && service_file_absent(&service_path)
                {
                    let _ = std::fs::remove_file(&lock_path);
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

        let services_dir = root.join("services");
        let remaining_locks = std::fs::read_dir(&services_dir)
            .expect("read services dir")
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
}
