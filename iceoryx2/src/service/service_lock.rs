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
#[cfg_attr(not(feature = "std"), allow(dead_code))]
pub(crate) enum ServiceLockError {
    Busy,
    InsufficientPermissions,
    InternalError,
}

#[cfg(feature = "std")]
mod imp {
    use super::ServiceLockError;
    use crate::{config::Config, service::Service, service::service_hash::ServiceHash};
    use core::time::Duration;
    use iceoryx2_bb_posix::directory::{Directory, DirectoryCreateError};
    use iceoryx2_bb_posix::permission::Permission;
    #[cfg(unix)]
    use std::fs::Permissions;
    use std::fs::{File, OpenOptions};
    use std::io::ErrorKind;
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    #[cfg(windows)]
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};
    use std::time::Instant;

    #[cfg(not(feature = "dev_permissions"))]
    const SERVICE_DIR_PERMISSIONS: Permission =
        Permission::OWNER_ALL.const_bitor(Permission::GROUP_READ_EXEC);
    #[cfg(feature = "dev_permissions")]
    const SERVICE_DIR_PERMISSIONS: Permission = Permission::ALL;

    #[cfg(all(unix, not(feature = "dev_permissions")))]
    const LOCK_FILE_MODE: u32 = 0o600;
    #[cfg(all(unix, feature = "dev_permissions"))]
    const LOCK_FILE_MODE: u32 = 0o666;

    // Omit FILE_SHARE_DELETE on Windows so the lock file cannot be unlinked or renamed
    // while any process holds it open.
    #[cfg(windows)]
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    #[cfg(windows)]
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;

    #[cfg(unix)]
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

    fn lock_file_path(config: &Config, service_hash: &ServiceHash) -> PathBuf {
        let mut dir = PathBuf::from(config.global.root_path().to_string());
        dir.push(config.global.service.directory.to_string());
        dir.push(format!(
            "{}{}.service_lock",
            config.global.prefix,
            service_hash.as_str()
        ));
        dir
    }

    fn map_io_err(err: std::io::Error) -> ServiceLockError {
        match err.kind() {
            ErrorKind::PermissionDenied => ServiceLockError::InsufficientPermissions,
            _ => ServiceLockError::InternalError,
        }
    }

    fn ensure_service_directory(config: &Config) -> Result<(), ServiceLockError> {
        let mut service_dir = *config.global.root_path();
        if service_dir
            .add_path_entry(&config.global.service.directory)
            .is_err()
        {
            return Err(ServiceLockError::InternalError);
        }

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

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(not(unix))]
        opts.write(true);
        #[cfg(windows)]
        opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);

        let file = opts.open(path).map_err(map_io_err)?;
        let fstat = file.metadata().map_err(map_io_err)?;
        if !fstat.file_type().is_file() {
            return Err(ServiceLockError::InternalError);
        }
        #[cfg(unix)]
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

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(LOCK_FILE_MODE);
        #[cfg(windows)]
        opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);

        match opts.open(path) {
            Ok(file) => {
                #[cfg(unix)]
                let _ = file.set_permissions(Permissions::from_mode(LOCK_FILE_MODE));
                Ok(file)
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                open_existing_lock_file(path)?.ok_or(ServiceLockError::InternalError)
            }
            Err(e) => Err(map_io_err(e)),
        }
    }

    #[cfg(unix)]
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
            let path = lock_file_path(config, service_hash);

            #[cfg(unix)]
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
            #[cfg(unix)]
            return Err(ServiceLockError::InternalError);

            #[cfg(not(unix))]
            {
                let file = open_lock_file(config, &path)?;
                match file.try_lock() {
                    Ok(()) => Ok(Self {
                        file: Some(file),
                        owner_pid: std::process::id(),
                    }),
                    Err(std::fs::TryLockError::WouldBlock) => Err(ServiceLockError::Busy),
                    Err(std::fs::TryLockError::Error(e)) => Err(map_io_err(e)),
                }
            }
        }

        pub(crate) fn try_lock_with_timeout<S: Service>(
            config: &Config,
            service_hash: &ServiceHash,
            timeout: Duration,
        ) -> Result<Self, ServiceLockError> {
            if !S::__internal_uses_filesystem_service_lock() {
                return Ok(Self::unlocked());
            }
            let path = lock_file_path(config, service_hash);
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut file = open_lock_file(config, &path)?;
            let start = Instant::now();
            loop {
                match file.try_lock() {
                    Ok(()) => {
                        #[cfg(unix)]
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

/// `no_std` fallback: this is a no-op stub that provides no cross-process locking.
#[cfg(not(feature = "std"))]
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
