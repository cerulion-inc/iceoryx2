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
//! Lock files (`*.service_lock`) are intentionally never deleted: unlinking a lock file
//! while processes may still open it by path would split locking across distinct inodes.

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

    const MAX_IDENTITY_RETRIES: usize = 8;

    #[derive(Debug)]
    pub(crate) struct ServiceLockGuard {
        file: Option<File>,
        owner_pid: u32,
    }

    impl Drop for ServiceLockGuard {
        fn drop(&mut self) {
            if let Some(ref file) = self.file
                && std::process::id() == self.owner_pid
            {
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
        let lstat = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(map_io_err(e)),
        };

        if !lstat.file_type().is_file() {
            return Err(ServiceLockError::InternalError);
        }

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(map_io_err)?;
        let fstat = file.metadata().map_err(map_io_err)?;
        if !fstat.file_type().is_file() {
            return Err(ServiceLockError::InternalError);
        }
        if fstat.dev() != lstat.dev() || fstat.ino() != lstat.ino() {
            return Err(ServiceLockError::InternalError);
        }

        Ok(Some(file))
    }

    fn open_lock_file(config: &Config, path: &Path) -> Result<File, ServiceLockError> {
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
                Ok(file)
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                open_existing_lock_file(path)?.ok_or(ServiceLockError::InternalError)
            }
            Err(e) => Err(map_io_err(e)),
        }
    }

    fn verify_locked_file_identity(path: &Path, file: &File) -> Result<bool, ServiceLockError> {
        let fstat = file.metadata().map_err(map_io_err)?;
        let lstat = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(map_io_err(e)),
        };
        Ok(lstat.file_type().is_file()
            && fstat.file_type().is_file()
            && fstat.dev() == lstat.dev()
            && fstat.ino() == lstat.ino())
    }

    impl ServiceLockGuard {
        fn unlocked() -> Self {
            Self {
                file: None,
                owner_pid: 0,
            }
        }

        pub(crate) fn try_lock<S: Service>(
            config: &Config,
            service_hash: &ServiceHash,
        ) -> Result<Self, ServiceLockError> {
            if !S::__internal_uses_filesystem_service_lock() {
                return Ok(Self::unlocked());
            }
            let path = lock_file_path(config, service_hash)?;

            for _ in 0..MAX_IDENTITY_RETRIES {
                let file = open_lock_file(config, &path)?;
                match file.try_lock() {
                    Ok(()) => {
                        if verify_locked_file_identity(&path, &file)? {
                            return Ok(Self {
                                file: Some(file),
                                owner_pid: std::process::id(),
                            });
                        }
                        let _ = file.unlock();
                    }
                    Err(std::fs::TryLockError::WouldBlock) => return Err(ServiceLockError::Busy),
                    Err(std::fs::TryLockError::Error(e)) => return Err(map_io_err(e)),
                }
            }
            Err(ServiceLockError::InternalError)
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
            let mut file = open_lock_file(config, &path)?;
            let start = Instant::now();
            loop {
                match file.try_lock() {
                    Ok(()) => {
                        if !verify_locked_file_identity(&path, &file)? {
                            let _ = file.unlock();
                            if start.elapsed() >= timeout {
                                return Err(ServiceLockError::Busy);
                            }
                            file = open_lock_file(config, &path)?;
                            continue;
                        }
                        return Ok(Self {
                            file: Some(file),
                            owner_pid: std::process::id(),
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
}

pub(crate) use imp::ServiceLockGuard;
