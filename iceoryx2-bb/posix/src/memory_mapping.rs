// Copyright (c) 2025 Contributors to the Eclipse Foundation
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

//! Safe abstraction of the POSIX calls `mmap`, `munmap` and `mprotect`.
//!
//! # Examples
//!
//! ## Mapping Anonymous Memory (`malloc` equivalent)
//!
//! ```
//! # extern crate iceoryx2_bb_loggers;
//!
//! use iceoryx2_log::set_log_level;
//! use iceoryx2_bb_posix::memory_mapping::*;
//!
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! let mut mmap = MemoryMappingBuilder::from_anonymous()
//!     .initial_mapping_permission(MappingPermission::ReadWrite)
//!     .size(65536)
//!     .create()?;
//!
//! // access memory
//! let some_ptr = mmap.base_address_mut();
//! # Ok(())
//! # }
//! ```
//!
//! ## Opening A File And Mapping It Into Memory
//!
//! ```no_run
//! # extern crate iceoryx2_bb_loggers;
//!
//! use iceoryx2_bb_posix::memory_mapping::*;
//!
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! let mmap = MemoryMappingBuilder::from_file(&FilePath::new(b"some_mapable_file")?)
//!     .file_access_mode(AccessMode::ReadWrite)
//!     .mapping_behavior(MappingBehavior::Shared)
//!     .initial_mapping_permission(MappingPermission::ReadWrite)
//!     .size(65536)
//!     .create()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Mapping [`FileDescriptor`] Contents Into Memory
//!
//! ```no_run
//! # extern crate iceoryx2_bb_loggers;
//!
//! use iceoryx2_bb_posix::memory_mapping::*;
//! use iceoryx2_bb_posix::file_descriptor::FileDescriptor;
//!
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! # let file_descriptor = FileDescriptor::new(12).unwrap();
//! let mmap = MemoryMappingBuilder::from_file_descriptor(file_descriptor)
//!     .mapping_behavior(MappingBehavior::Private)
//!     .initial_mapping_permission(MappingPermission::ReadWrite)
//!     .size(65536)
//!     .create()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Update Permissions To Mapped Memory (`mprotect`)
//!
//! ```
//! # extern crate iceoryx2_bb_loggers;
//!
//! use iceoryx2_bb_posix::memory_mapping::*;
//!
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! let mut mmap = MemoryMappingBuilder::from_anonymous()
//!     .initial_mapping_permission(MappingPermission::ReadWrite)
//!     .size(65536)
//!     .create()?;
//!
//! // update permission from 0 to 32768
//! mmap.set_permission(0)
//!     .region_size(32768)
//!     .apply(MappingPermission::Read)?;
//!
//! # Ok(())
//! # }
//! ```

pub use crate::access_mode::AccessMode;
pub use iceoryx2_bb_container::semantic_string::SemanticString;
use iceoryx2_bb_elementary::enum_gen;
pub use iceoryx2_bb_system_types::file_path::FilePath;

use crate::{file_descriptor::FileDescriptor, system_configuration::SystemInfo};
use iceoryx2_log::{fail, fatal_panic, trace};
use iceoryx2_pal_posix::posix::{self, Errno, MAP_FAILED};

enum_gen! {
    /// Error that can occur when a new [`MemoryMapping`] is created with [`MemoryMappingBuilder::create()`].
    MemoryMappingCreationError
  entry:
    InsufficientPermissions,
    MappingSizeIsZero,
    ExceedsTheMaximumNumberOfMappedRegions,
    FileDescriptorDoesNotSupportMemoryMappings,
    InsufficientResources,
    MappingLargerThanCorrespondingFile,
    FailedToEnforceAddressHint,
    SynchronizedIONotSupported,
    InterruptSignal,
    FileIsADirectory,
    TooManySymbolicLinksInPath,
    PerProcessFileHandleLimitReached,
    SystemWideFileHandleLimitReached,
    FileDoesNotExist,
    FileTooBig,
    OpenReturnedBrokedFileDescriptor,
    UnknownFailure(i32)
}

enum_gen! {
    /// Error that can occur when the [`MappingPermission`] is updated with
    /// [`MemoryMapping::set_permission()`].
    MemoryMappingPermissionUpdateError
  entry:
    SizeNotAlignedToPageSize,
    RegionOffsetNotAlignedToPageSize,
    InsufficientPermissions,
    InsufficientMemory,
    InvalidAddressRange,
    RegionSizeIsZero,
    UnknownFailure(i32)
}

/// Defines the access permission of the process to the [`MemoryMapping`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum MappingPermission {
    /// The process can only read, writing memory will terminate the process.
    Read = posix::PROT_READ,
    /// The process can only write, reading memory will terminate the process.
    Write = posix::PROT_WRITE,
    /// The process can read and write
    ReadWrite = posix::PROT_READ | posix::PROT_WRITE,
    /// The process can execute the contents of the memory
    Exec = posix::PROT_EXEC,
    /// Read and execute the contents
    ReadExec = posix::PROT_READ | posix::PROT_EXEC,
    /// Write and execute the contents
    WriteExec = posix::PROT_WRITE | posix::PROT_EXEC,
    /// Provide all permissions to the mapping
    ReadWriteExec = posix::PROT_READ | posix::PROT_WRITE | posix::PROT_EXEC,
    /// Just map the memory but do not grant any access permission
    None = posix::PROT_NONE,
}

impl From<AccessMode> for MappingPermission {
    fn from(value: AccessMode) -> Self {
        match value {
            AccessMode::None => MappingPermission::None,
            AccessMode::Read => MappingPermission::Read,
            AccessMode::Write => MappingPermission::Write,
            AccessMode::ReadWrite => MappingPermission::ReadWrite,
        }
    }
}

/// Defines the memory synchronization behavior
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum MappingBehavior {
    /// Memory changes are written back and are visible to other processes
    Shared = posix::MAP_SHARED,
    /// Changes are local to the process.
    Private = posix::MAP_PRIVATE,
}

#[allow(clippy::large_enum_variant)] // `Box` is not allowed in a mission-critical context
#[derive(Debug)]
enum MappingOrigin {
    FileDescriptor(FileDescriptor),
    File((FilePath, AccessMode)),
    Anonymous,
}

#[derive(Debug)]
struct MemoryMappingBuilderSettings {
    mapping_permission: MappingPermission,
    mapping_behavior: MappingBehavior,
    address_hint: usize,
    size: usize,
    offset: isize,
    enforce_address_hint: bool,
}

impl MemoryMappingBuilderSettings {
    fn new() -> Self {
        Self {
            mapping_behavior: MappingBehavior::Private,
            mapping_permission: MappingPermission::None,
            address_hint: 0,
            enforce_address_hint: false,
            offset: 0,
            size: 0,
        }
    }
}

/// Helper struct to create a new [`MemoryMapping`] based on an existing
/// file.
pub struct FileMappingBuilder {
    file_path: FilePath,
    access_mode: AccessMode,
    settings: MemoryMappingBuilderSettings,
}

impl FileMappingBuilder {
    /// Defines the [`AccessMode`] under which the file shall be opened.
    pub fn file_access_mode(mut self, access_mode: AccessMode) -> Self {
        self.access_mode = access_mode;
        self
    }

    /// Defines the [`MappingBehavior`] under which the memory shall be mapped
    /// into the process space.
    pub fn mapping_behavior(mut self, value: MappingBehavior) -> MemoryMappingBuilder {
        self.settings.mapping_behavior = value;
        MemoryMappingBuilder {
            settings: self.settings,
            origin: MappingOrigin::File((self.file_path, self.access_mode)),
        }
    }
}

/// Helper struct to create a new [`MemoryMapping`] based on an existing
/// [`FileDescriptor`].
pub struct FileDescriptorMappingBuilder {
    file_descriptor: FileDescriptor,
    settings: MemoryMappingBuilderSettings,
}

impl FileDescriptorMappingBuilder {
    /// Defines the [`MappingBehavior`] under which the memory shall be mapped
    /// into the process space.
    pub fn mapping_behavior(mut self, value: MappingBehavior) -> MemoryMappingBuilder {
        self.settings.mapping_behavior = value;
        MemoryMappingBuilder {
            settings: self.settings,
            origin: MappingOrigin::FileDescriptor(self.file_descriptor),
        }
    }
}

/// Builder to create a new [`MemoryMapping`].
#[derive(Debug)]
pub struct MemoryMappingBuilder {
    settings: MemoryMappingBuilderSettings,
    origin: MappingOrigin,
}

impl MemoryMappingBuilder {
    /// Creates an anonymous [`MemoryMapping`]. Is equivalent to `malloc`
    pub fn from_anonymous() -> Self {
        Self {
            settings: MemoryMappingBuilderSettings::new(),
            origin: MappingOrigin::Anonymous,
        }
    }

    /// Opens an existing file and maps its content into the process space
    pub fn from_file(file_path: &FilePath) -> FileMappingBuilder {
        FileMappingBuilder {
            file_path: *file_path,
            access_mode: AccessMode::None,
            settings: MemoryMappingBuilderSettings::new(),
        }
    }

    /// Maps the contents of the file descriptor into the process space
    pub fn from_file_descriptor(file_descriptor: FileDescriptor) -> FileDescriptorMappingBuilder {
        FileDescriptorMappingBuilder {
            file_descriptor,
            settings: MemoryMappingBuilderSettings::new(),
        }
    }

    /// Defines the initial [`MappingPermission`]s that shall be used for the
    /// [`MemoryMapping`]
    pub fn initial_mapping_permission(mut self, value: MappingPermission) -> Self {
        self.settings.mapping_permission = value;
        self
    }

    /// Provides an optional address hint to which the memory shall be mapped to.
    /// It is just a hint and the operating system is allowed to use a different
    /// address if it is not available. With
    /// [`MemoryMappingBuilder::enforce_mapping_address_hint()`] it will be enforced.
    pub fn mapping_address_hint(mut self, value: usize) -> Self {
        self.settings.address_hint = value;
        self
    }

    /// Tries to enforce the provided address hint. If it is not possible to enforce
    /// it, the creation of the [`MemoryMapping`] will fail.
    pub fn enforce_mapping_address_hint(mut self, value: bool) -> Self {
        self.settings.enforce_address_hint = value;
        self
    }

    /// Defines the size of the [`MemoryMapping`]
    pub fn size(mut self, value: usize) -> Self {
        self.settings.size = value;
        self
    }

    /// Defines the optional offset for the [`MemoryMapping`]
    pub fn offset(mut self, value: isize) -> Self {
        self.settings.offset = value;
        self
    }

    /// Tries to create a new [`MemoryMapping`].
    pub fn create(self) -> Result<MemoryMapping, MemoryMappingCreationError> {
        match self.origin {
            MappingOrigin::Anonymous => Self::create_mapping(
                &self.settings,
                posix::MAP_ANONYMOUS | posix::MAP_PRIVATE,
                None,
                None,
            ),
            MappingOrigin::FileDescriptor(file_descriptor) => Self::create_mapping(
                &self.settings,
                self.settings.mapping_behavior as _,
                Some(file_descriptor),
                None,
            ),
            MappingOrigin::File((ref file_path, access_mode)) => {
                let msg = "Unable to create memory mapping since the corresponding file could not be opened";
                let mem_fd = unsafe {
                    posix::open(file_path.as_c_str(), access_mode.as_oflag() | posix::O_SYNC)
                };

                if mem_fd == -1 {
                    match Errno::get() {
                        Errno::EACCES => {
                            fail!(from self, with MemoryMappingCreationError::InsufficientPermissions,
                                "{msg} due to insufficient permissions.");
                        }
                        Errno::EINTR => {
                            fail!(from self, with MemoryMappingCreationError::InterruptSignal,
                                "{msg} since an interrupt signal was raised.");
                        }
                        Errno::EINVAL => {
                            fail!(from self, with MemoryMappingCreationError::SynchronizedIONotSupported,
                                "{msg} since the file does not support synchronized IO.");
                        }
                        Errno::EIO => {
                            fail!(from self, with MemoryMappingCreationError::FileDescriptorDoesNotSupportMemoryMappings,
                                "{msg} since the file does not support memory mappings.");
                        }
                        Errno::EISDIR => {
                            fail!(from self, with MemoryMappingCreationError::FileIsADirectory,
                                "{msg} since the file is a directory.");
                        }
                        Errno::ELOOP => {
                            fail!(from self, with MemoryMappingCreationError::TooManySymbolicLinksInPath,
                                "{msg} since there are too many symbolic links in the path.");
                        }
                        Errno::EMFILE => {
                            fail!(from self, with MemoryMappingCreationError::PerProcessFileHandleLimitReached,
                                "{msg} since the process wide file handle limit was reached.");
                        }
                        Errno::ENFILE => {
                            fail!(from self, with MemoryMappingCreationError::SystemWideFileHandleLimitReached,
                                "{msg} since the system wide file handle limit was reached.");
                        }
                        Errno::ENOENT => {
                            fail!(from self, with MemoryMappingCreationError::FileDoesNotExist,
                                "{msg} since the file does not exist.");
                        }
                        Errno::EOVERFLOW => {
                            fail!(from self, with MemoryMappingCreationError::FileTooBig,
                                "{msg} since the file is too big.");
                        }
                        Errno::ENOMEM => {
                            fail!(from self, with MemoryMappingCreationError::InsufficientResources,
                                "{msg} due to insufficient resources.");
                        }
                        e => {
                            fail!(from self, with MemoryMappingCreationError::UnknownFailure(e as i32),
                                "{msg} due to an unknown failure ({e:?}).");
                        }
                    }
                }

                let fd = match FileDescriptor::new(mem_fd) {
                    Some(fd) => fd,
                    None => {
                        fail!(from self, with MemoryMappingCreationError::OpenReturnedBrokedFileDescriptor,
                            "{msg} since open returned a broken file descriptor.");
                    }
                };

                trace!(from self, "opened file");

                Self::create_mapping(
                    &self.settings,
                    self.settings.mapping_behavior as _,
                    Some(fd),
                    Some(*file_path),
                )
            }
        }
    }

    fn create_mapping(
        settings: &MemoryMappingBuilderSettings,
        mapping_behavior: i32,
        file_descriptor: Option<FileDescriptor>,
        file_path: Option<FilePath>,
    ) -> Result<MemoryMapping, MemoryMappingCreationError> {
        let fd_value = if let Some(fd) = &file_descriptor {
            unsafe { fd.native_handle() }
        } else {
            -1
        };
        let msg = "Failed to create memory mapping";
        if settings.size == 0 {
            fail!(from settings, with MemoryMappingCreationError::MappingSizeIsZero,
                "{msg} since the size must be greater than 0.");
        }

        let ret_val = unsafe {
            posix::mmap(
                settings.address_hint as *mut posix::void,
                settings.size,
                settings.mapping_permission as _,
                mapping_behavior,
                fd_value,
                settings.offset as _,
            )
        };

        if ret_val == MAP_FAILED {
            match Errno::get() {
                Errno::EACCES => {
                    fail!(from settings, with MemoryMappingCreationError::InsufficientPermissions,
                        "{msg} due to insufficient permissions.");
                }
                Errno::EMFILE => {
                    fail!(from settings, with MemoryMappingCreationError::ExceedsTheMaximumNumberOfMappedRegions,
                        "{msg} since it would exceed the maximum supported number of memory mappings.");
                }
                Errno::ENODEV => {
                    fail!(from settings, with MemoryMappingCreationError::FileDescriptorDoesNotSupportMemoryMappings,
                        "{msg} since the provided file or file descriptor do not support memory mappings.");
                }
                Errno::ENOMEM => {
                    fail!(from settings, with MemoryMappingCreationError::InsufficientResources,
                        "{msg} due to insufficient resources.");
                }
                Errno::EOVERFLOW => {
                    fail!(from settings, with MemoryMappingCreationError::MappingLargerThanCorrespondingFile,
                        "{msg} since the mapping size is larger than the corresponding file.");
                }
                e => {
                    fail!(from settings, with MemoryMappingCreationError::UnknownFailure(e as i32),
                        "{msg} due to an unknown failure ({e:?}).");
                }
            }
        }

        let mapping = MemoryMapping {
            file_descriptor,
            file_path,
            base_address: ret_val.cast(),
            size: settings.size,
            offset: settings.offset,
        };

        if settings.enforce_address_hint && ret_val as usize != settings.address_hint {
            fail!(from settings, with MemoryMappingCreationError::FailedToEnforceAddressHint,
                "{msg} since the address hint of {:#x?} could not be enforced.",
                settings.address_hint);
        }

        trace!(from mapping, "mapped");

        #[cfg(any(target_os = "linux", target_os = "android"))]
        advise_shared_memory_block(&mapping, mapping_behavior, &mapping.file_descriptor);

        Ok(mapping)
    }
}

/// Linux `MADV_DONTFORK` from `<asm-generic/mman.h>`: a `fork` child does not
/// inherit the range. `libc` is not a dependency of this crate, so the value is
/// named here.
#[cfg(any(target_os = "linux", target_os = "android"))]
const MADV_DONTFORK: core::ffi::c_int = 10;

/// Linux `MADV_NOHUGEPAGE` from `<asm-generic/mman.h>`: the range is never
/// backed by transparent huge pages.
#[cfg(any(target_os = "linux", target_os = "android"))]
const MADV_NOHUGEPAGE: core::ffi::c_int = 15;

#[cfg(any(target_os = "linux", target_os = "android"))]
unsafe extern "C" {
    fn madvise(
        addr: *mut core::ffi::c_void,
        len: usize,
        advice: core::ffi::c_int,
    ) -> core::ffi::c_int;
    fn readlink(
        path: *const core::ffi::c_char,
        buf: *mut core::ffi::c_char,
        bufsiz: usize,
    ) -> isize;
}

#[cfg(target_os = "android")]
unsafe extern "C" {
    fn getenv(name: *const core::ffi::c_char) -> *const core::ffi::c_char;
}

/// Outcomes of the `MADV_DONTFORK` calls this process made on iceoryx2 shared
/// memory blocks as they were mapped. Attempts, not live blocks: a block
/// mapped again at a reused address is a new attempt.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SharedMemoryDontforkOutcomes {
    /// Calls that excluded the block from `fork` inheritance.
    pub excluded: u32,
    /// Calls that failed.
    pub failed: u32,
    /// The `errno` of the last failed call, 0 when none failed.
    pub last_errno: i32,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
static SHM_DONTFORK_EXCLUDED: iceoryx2_bb_concurrency::atomic::AtomicU32 =
    iceoryx2_bb_concurrency::atomic::AtomicU32::new(0);
#[cfg(any(target_os = "linux", target_os = "android"))]
static SHM_DONTFORK_FAILED: iceoryx2_bb_concurrency::atomic::AtomicU32 =
    iceoryx2_bb_concurrency::atomic::AtomicU32::new(0);
#[cfg(any(target_os = "linux", target_os = "android"))]
static SHM_DONTFORK_LAST_ERRNO: iceoryx2_bb_concurrency::atomic::AtomicI32 =
    iceoryx2_bb_concurrency::atomic::AtomicI32::new(0);

/// The `MADV_DONTFORK` outcomes recorded so far for iceoryx2 shared memory
/// blocks mapped in this linkage unit. Linux and Android only; other targets
/// report zeros.
pub fn shared_memory_dontfork_outcomes() -> SharedMemoryDontforkOutcomes {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use iceoryx2_bb_concurrency::atomic::Ordering;
        SharedMemoryDontforkOutcomes {
            excluded: SHM_DONTFORK_EXCLUDED.load(Ordering::Relaxed),
            failed: SHM_DONTFORK_FAILED.load(Ordering::Relaxed),
            last_errno: SHM_DONTFORK_LAST_ERRNO.load(Ordering::Relaxed),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        SharedMemoryDontforkOutcomes::default()
    }
}

/// Whether `path`, the backing path of a mapped file, names a POSIX shared
/// memory object: one under `/dev/shm/` on Linux, or under the directory the
/// Android `shm_open` stores objects in.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn is_shared_memory_object_path(path: &[u8]) -> bool {
    #[cfg(target_os = "linux")]
    {
        path.starts_with(b"/dev/shm/")
    }
    #[cfg(target_os = "android")]
    {
        android_shared_memory_dir_contains(path)
    }
}

/// Mirrors the directory choice of the Android `shm_open`: `CERULION_SHM_DIR`
/// when it is an absolute path, else `TMPDIR/cerulion-shm` when `TMPDIR` is
/// absolute, else `/data/local/tmp/cerulion-shm`. A `..` component makes the
/// directory invalid there, and then no object can be mapped, so it matches
/// nothing here.
#[cfg(target_os = "android")]
fn android_shared_memory_dir_contains(path: &[u8]) -> bool {
    fn env(name: &core::ffi::CStr) -> Option<alloc::vec::Vec<u8>> {
        // SAFETY: `name` is a NUL-terminated constant. `getenv` returns a
        // pointer to a NUL-terminated string owned by the environment, or
        // null. The bytes are copied before any call that could change the
        // environment.
        let value = unsafe { getenv(name.as_ptr()) };
        if value.is_null() {
            return None;
        }
        Some(
            unsafe { core::ffi::CStr::from_ptr(value) }
                .to_bytes()
                .to_vec(),
        )
    }
    fn absolute_non_empty(value: Option<alloc::vec::Vec<u8>>) -> Option<alloc::vec::Vec<u8>> {
        value.filter(|v| v.first() == Some(&b'/'))
    }
    let dir = absolute_non_empty(env(c"CERULION_SHM_DIR"))
        .or_else(|| {
            absolute_non_empty(env(c"TMPDIR")).map(|mut d| {
                while d.len() > 1 && d.last() == Some(&b'/') {
                    d.pop();
                }
                d.extend_from_slice(b"/cerulion-shm");
                d
            })
        })
        .unwrap_or_else(|| b"/data/local/tmp/cerulion-shm".to_vec());
    if dir.split(|b| *b == b'/').any(|part| part == b"..") {
        return false;
    }
    let dir = dir.strip_suffix(b"/").unwrap_or(&dir);
    path.len() > dir.len() + 1 && path.starts_with(dir) && path[dir.len()] == b'/'
}

/// The backing path of `fd`, read through `/proc/self/fd/<fd>`. `readlink`
/// opens nothing, so no file descriptor is taken. `Err` carries the `errno`
/// when the link cannot be read, or `ENAMETOOLONG` when it is empty or does
/// not fit the buffer.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn backing_path_of(fd: i32, buf: &mut [u8; 4096]) -> Result<usize, i32> {
    const PREFIX: &[u8] = b"/proc/self/fd/";
    let mut link = [0u8; 32];
    link[..PREFIX.len()].copy_from_slice(PREFIX);
    let mut digits = [0u8; 10];
    let mut n = 0;
    let mut v = fd.unsigned_abs();
    loop {
        digits[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
        if v == 0 {
            break;
        }
    }
    let mut len = PREFIX.len();
    if fd < 0 {
        link[len] = b'-';
        len += 1;
    }
    for i in (0..n).rev() {
        link[len] = digits[i];
        len += 1;
    }
    link[len] = 0;
    // SAFETY: `link` is NUL-terminated and `buf` is writable for its full
    // length, which is passed as `bufsiz`. `readlink` writes at most that many
    // bytes and does not NUL-terminate.
    let written = unsafe { readlink(link.as_ptr().cast(), buf.as_mut_ptr().cast(), buf.len()) };
    if written < 0 {
        // Read errno before anything else can overwrite it.
        return Err(Errno::get() as i32);
    }
    if written == 0 || written as usize >= buf.len() {
        // An empty or truncated link cannot be matched against the directory.
        return Err(Errno::ENAMETOOLONG as i32);
    }
    Ok(written as usize)
}

/// Applies `MADV_NOHUGEPAGE` and `MADV_DONTFORK` to a newly mapped shared
/// iceoryx2 shared memory block, before its creator can write to it.
///
/// Only a `MAP_SHARED` mapping of a POSIX shared memory object qualifies, which
/// is the set the `/proc/self/maps` scan in `cerulion_core` advises: shared
/// mappings whose path names an iceoryx2 segment. Anonymous mappings and
/// mappings of regular files are left alone. Neither advice can fail the
/// mapping: a kernel without huge pages returns `EINVAL` for
/// `MADV_NOHUGEPAGE`, and that is ignored. The `MADV_DONTFORK` outcome is
/// recorded for [`shared_memory_dontfork_outcomes`].
#[cfg(any(target_os = "linux", target_os = "android"))]
fn advise_shared_memory_block(
    mapping: &MemoryMapping,
    mapping_behavior: i32,
    file_descriptor: &Option<FileDescriptor>,
) {
    if mapping_behavior != posix::MAP_SHARED {
        return;
    }
    let Some(fd) = file_descriptor else {
        return;
    };
    let is_shm = match &mapping.file_path {
        Some(path) => is_shared_memory_object_path(path.as_bytes()),
        None => {
            // SAFETY: the handle is only read, and the descriptor stays open
            // while `mapping` holds it.
            let raw_fd = unsafe { fd.native_handle() };
            let mut buf = [0u8; 4096];
            match backing_path_of(raw_fd, &mut buf) {
                Ok(len) => is_shared_memory_object_path(&buf[..len]),
                Err(errno) => {
                    // The block cannot be told apart from a regular file, so it
                    // is not advised. Count it as a failed fork exclusion so
                    // the capture check sees that it may be inherited.
                    record_dontfork_failure(errno);
                    return;
                }
            }
        }
    };
    if !is_shm {
        return;
    }
    advise_range(mapping.base_address, mapping.size);
}

/// The two advice calls on `[addr, addr + len)`, with the `MADV_DONTFORK`
/// result recorded.
///
/// # Safety contract upheld by the caller
///
/// `addr`/`len` describe a live mapping owned by this process.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn advise_range(addr: *mut u8, len: usize) {
    use iceoryx2_bb_concurrency::atomic::Ordering;
    // SAFETY: the caller passes a live mapping this process owns. Both
    // advice values only set per-VMA flags; neither unmaps nor changes bytes.
    unsafe {
        madvise(addr.cast(), len, MADV_NOHUGEPAGE);
    }
    // SAFETY: as above.
    let rc = unsafe { madvise(addr.cast(), len, MADV_DONTFORK) };
    if rc == 0 {
        SHM_DONTFORK_EXCLUDED.fetch_add(1, Ordering::Relaxed);
    } else {
        // Read errno before anything else can overwrite it.
        let errno = Errno::get() as i32;
        record_dontfork_failure(errno);
    }
}

/// Counts one failed fork exclusion with its `errno`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn record_dontfork_failure(errno: i32) {
    use iceoryx2_bb_concurrency::atomic::Ordering;
    SHM_DONTFORK_FAILED.fetch_add(1, Ordering::Relaxed);
    SHM_DONTFORK_LAST_ERRNO.store(errno, Ordering::Relaxed);
}

/// A memory mapping that was created with [`MemoryMappingBuilder`]. Abstraction
/// over `mmap`.
///
/// When it goes out of scope all resources are cleaned up.
#[derive(Debug)]
pub struct MemoryMapping {
    file_descriptor: Option<FileDescriptor>,
    file_path: Option<FilePath>,
    base_address: *mut u8,
    size: usize,
    offset: isize,
}

impl Drop for MemoryMapping {
    fn drop(&mut self) {
        if unsafe { posix::munmap(self.base_address.cast(), self.size) } == -1 {
            fatal_panic!(from self,
                "This should never happen! Unable to unmap a mapped memory region.");
        }
        trace!(from self, "removed");
    }
}

impl MemoryMapping {
    /// Updates the permissions of a region of the [`MemoryMapping`]. The start
    /// offset must be a multiple of page size.
    pub fn set_permission(&mut self, region_offset: usize) -> ProtectBuilder {
        ProtectBuilder {
            mapping_base_address: self.base_address as usize,
            mapping_size: self.size,
            region_size: 0,
            region_offset,
        }
    }

    /// Returns a [`FileDescriptor`] when it is not an anonymous [`MemoryMapping`].
    pub fn file_descriptor(&self) -> &Option<FileDescriptor> {
        &self.file_descriptor
    }

    /// Closes the underlying [`FileDescriptor`] while keeping the memory mapping intact.
    ///
    /// Per POSIX `mmap(2)`, closing the file descriptor after mapping does not unmap the
    /// region. Callers must not invoke descriptor-based operations (such as `fstat`/`fchmod`)
    /// after calling this method.
    pub fn close_file_descriptor(&mut self) {
        self.file_descriptor = None;
    }

    /// Returns the const base address of the [`MemoryMapping`]
    pub fn base_address(&self) -> *const u8 {
        self.base_address
    }

    /// Returns the mutable base address of the [`MemoryMapping`]
    pub fn base_address_mut(&mut self) -> *mut u8 {
        self.base_address
    }

    /// Returns a const slice to the underlying memory
    pub fn as_slice(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.base_address(), self.size()) }
    }

    /// Returns a mutable slice to the underlying memory
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.base_address_mut(), self.size()) }
    }

    /// Returns the [`FilePath`] if the [`MemoryMapping`] was created from a
    /// file
    pub fn file_path(&self) -> &Option<FilePath> {
        &self.file_path
    }

    /// Returns the size of the [`MemoryMapping`]
    pub fn size(&self) -> usize {
        self.size
    }

    /// Returns the offset of the [`MemoryMapping`]
    pub fn offset(&self) -> isize {
        self.offset
    }
}

/// Helper struct to update the [`MappingPermission`]s of a part of the
/// [`MemoryMapping`].
#[derive(Debug)]
pub struct ProtectBuilder {
    mapping_base_address: usize,
    mapping_size: usize,
    region_size: usize,
    region_offset: usize,
}

impl ProtectBuilder {
    /// Defines the size of the memory range. Must be a multiple of the page size.
    pub fn region_size(mut self, value: usize) -> Self {
        self.region_size = value;
        self
    }

    /// Applies the defined [`MappingPermission`]s to the memory range.
    pub fn apply(
        self,
        mapping_permission: MappingPermission,
    ) -> Result<(), MemoryMappingPermissionUpdateError> {
        let msg = "Failed to adjust the permissions of the memory mapping";
        let page_size = SystemInfo::PageSize.value();
        if !self.region_size.is_multiple_of(page_size) {
            fail!(from self, with MemoryMappingPermissionUpdateError::SizeNotAlignedToPageSize,
                "{msg} since the region size is not aligned to the page size of {page_size}.");
        }

        if !self.region_offset.is_multiple_of(page_size) {
            fail!(from self, with MemoryMappingPermissionUpdateError::RegionOffsetNotAlignedToPageSize,
                "{msg} since the region offset {} is not aligned to the page size of {page_size}.",
                self.region_offset);
        }

        if self.region_offset >= self.mapping_size
            || self.mapping_size - self.region_offset < self.region_size
        {
            fail!(from self, with MemoryMappingPermissionUpdateError::InvalidAddressRange,
                "{msg} since it contains an address range outside of the mapped memory range.");
        }

        if self.region_size == 0 {
            fail!(from self, with MemoryMappingPermissionUpdateError::RegionSizeIsZero,
                "{msg} since the provided size is zero.");
        }

        if unsafe {
            posix::mprotect(
                (self.mapping_base_address + self.region_offset) as *mut posix::void,
                self.region_size,
                mapping_permission as _,
            )
        } == -1
        {
            match Errno::get() {
                Errno::EACCES => {
                    fail!(from self, with MemoryMappingPermissionUpdateError::InsufficientPermissions,
                        "{msg} due to insufficient permissions.");
                }
                Errno::EAGAIN | Errno::ENOMEM => {
                    fail!(from self, with MemoryMappingPermissionUpdateError::InsufficientMemory,
                        "{msg} due to insufficient memory.");
                }
                e => {
                    fail!(from self, with MemoryMappingPermissionUpdateError::UnknownFailure(e as _),
                        "{msg} due to an unknown failure ({e:?}).");
                }
            }
        }

        Ok(())
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod shm_advice_tests {
    use super::*;
    use crate::creation_mode::CreationMode;
    use crate::file_descriptor::FileDescriptorBased;
    use crate::permission::Permission;
    use crate::shared_memory::SharedMemoryBuilder;
    use iceoryx2_bb_container::semantic_string::SemanticString;
    use iceoryx2_bb_system_types::file_name::FileName;

    /// The `VmFlags:` tokens of the `/proc/self/smaps` block that starts at
    /// `addr`.
    fn vmflags_at(addr: *const u8) -> Vec<String> {
        let smaps = std::fs::read_to_string("/proc/self/smaps").expect("read smaps");
        let want = format!("{:x}-", addr as usize);
        let mut inside = false;
        for line in smaps.lines() {
            let header = line
                .split_whitespace()
                .next()
                .is_some_and(|f| f.contains('-'));
            if header {
                inside = line.starts_with(&want);
            } else if !inside {
                continue;
            } else if let Some(rest) = line.strip_prefix("VmFlags:") {
                return rest.split_whitespace().map(str::to_string).collect();
            }
        }
        panic!("no smaps block starts at {want}");
    }

    fn has(flags: &[String], flag: &str) -> bool {
        flags.iter().any(|f| f == flag)
    }

    fn shm_name(tag: &str) -> FileName {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        FileName::new(format!("ceradv_{tag}_{}_{nanos}", std::process::id()).as_bytes()).unwrap()
    }

    fn create_shm(name: &FileName) -> crate::shared_memory::SharedMemory {
        SharedMemoryBuilder::new(name)
            .creation_mode(CreationMode::PurgeAndCreate)
            .size(SystemInfo::PageSize.value() * 2)
            .permission(Permission::OWNER_READ_WRITE)
            .create()
            .unwrap()
    }

    #[test]
    fn a_shared_memory_block_gets_nh_and_dc_when_it_is_mapped() {
        let name = shm_name("block");
        let before = shared_memory_dontfork_outcomes();
        let shm = create_shm(&name);
        let flags = vmflags_at(shm.base_address().as_ptr());
        assert!(has(&flags, "nh"), "MADV_NOHUGEPAGE missing: {flags:?}");
        assert!(has(&flags, "dc"), "MADV_DONTFORK missing: {flags:?}");
        let after = shared_memory_dontfork_outcomes();
        assert!(after.excluded > before.excluded);
        drop(shm);
    }

    #[test]
    fn a_block_opened_by_a_second_mapping_gets_nh_and_dc_too() {
        let name = shm_name("open");
        let owner = create_shm(&name);
        let opened = SharedMemoryBuilder::new(&name)
            .open_existing(AccessMode::ReadWrite)
            .unwrap();
        let flags = vmflags_at(opened.base_address().as_ptr());
        assert!(has(&flags, "nh") && has(&flags, "dc"), "{flags:?}");
        drop(opened);
        drop(owner);
    }

    #[test]
    fn anonymous_and_regular_file_mappings_are_not_advised() {
        let size = SystemInfo::PageSize.value() * 2;
        let anon = MemoryMappingBuilder::from_anonymous()
            .initial_mapping_permission(MappingPermission::ReadWrite)
            .size(size)
            .create()
            .unwrap();
        let flags = vmflags_at(anon.base_address());
        assert!(!has(&flags, "dc"), "anonymous mapping excluded: {flags:?}");

        let path = crate::testing::generate_file_path();
        let mut file = crate::file::FileBuilder::new(&path)
            .has_ownership(true)
            .creation_mode(CreationMode::PurgeAndCreate)
            .create()
            .unwrap();
        file.write_at(0, &vec![0u8; size]).unwrap();
        let fd = file.file_descriptor().clone();
        let shared_file = MemoryMappingBuilder::from_file_descriptor(fd)
            .mapping_behavior(MappingBehavior::Shared)
            .initial_mapping_permission(MappingPermission::ReadWrite)
            .size(size)
            .create()
            .unwrap();
        let flags = vmflags_at(shared_file.base_address());
        assert!(
            !has(&flags, "dc"),
            "regular file mapping excluded: {flags:?}"
        );
    }

    #[test]
    fn a_block_mapped_again_at_a_reused_address_gets_nh_and_dc() {
        let first_name = shm_name("reuse_a");
        let first = create_shm(&first_name);
        let address = first.base_address().as_ptr() as u64;
        drop(first);

        // Map a new block at exactly the address the dropped block had.
        let second_name = shm_name("reuse_b");
        let second = SharedMemoryBuilder::new(&second_name)
            .enforce_base_address(address)
            .creation_mode(CreationMode::PurgeAndCreate)
            .size(SystemInfo::PageSize.value() * 2)
            .permission(Permission::OWNER_READ_WRITE)
            .create()
            .expect("map a new shared memory block at the freed address");
        assert_eq!(
            second.base_address().as_ptr() as u64,
            address,
            "the new block must sit at the reused address"
        );
        let flags = vmflags_at(second.base_address().as_ptr());
        assert!(has(&flags, "nh"), "reused address lacks nh: {flags:?}");
        assert!(has(&flags, "dc"), "reused address lacks dc: {flags:?}");
    }

    #[test]
    fn a_failed_dontfork_is_counted_and_does_not_fail_anything() {
        // An address that is not mapped: reserve nothing, use a range the
        // kernel refuses with ENOMEM.
        let before = shared_memory_dontfork_outcomes();
        advise_range(core::ptr::null_mut(), SystemInfo::PageSize.value());
        let after = shared_memory_dontfork_outcomes();
        assert_eq!(after.failed, before.failed + 1);
        assert_ne!(after.last_errno, 0);

        let name = shm_name("afterfail");
        let shm = create_shm(&name);
        let flags = vmflags_at(shm.base_address().as_ptr());
        assert!(has(&flags, "dc"), "{flags:?}");
    }
}
