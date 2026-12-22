// Copyright (c) 2023 Contributors to the Eclipse Foundation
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

//! Abstraction of datagram based unix domain sockets. The [`UnixDatagramReceiver`] creates a
//! socket and the [`UnixDatagramSender`] can connect to it and send messages.
//!
//! # Example
//!
//! ## Transfer data
//!
//! ```
//! # extern crate iceoryx2_bb_loggers;
//!
//! use iceoryx2_bb_posix::unix_datagram_socket::*;
//! use iceoryx2_bb_posix::permission::*;
//! use iceoryx2_bb_system_types::file_path::FilePath;
//! use iceoryx2_bb_container::semantic_string::SemanticString;
//!
//! let socket_name = FilePath::new(b"mySocket").unwrap();
//! let receiver = UnixDatagramReceiverBuilder::new(&socket_name)
//!                         .permission(Permission::OWNER_READ_WRITE)
//!                         .creation_mode(CreationMode::PurgeAndCreate)
//!                         .create().unwrap();
//!
//! let sender = UnixDatagramSenderBuilder::new(&socket_name)
//!                         .create().unwrap();
//!
//! // send some data
//! let data: Vec<u8> = vec![1u8, 2u8, 3u8, 4u8, 5u8];
//! sender.try_send(data.as_slice()).unwrap();
//!
//! // receive some data
//! let mut recv_data: Vec<u8> = vec![];
//! recv_data.resize(5, 0);
//! receiver.try_receive(recv_data.as_mut_slice()).unwrap();
//! ```
//!
//! ## Transfer [`SocketCred`]s
//!
//! ```ignore
//! # extern crate iceoryx2_bb_loggers;
//!
//! use iceoryx2_bb_posix::unix_datagram_socket::*;
//! use iceoryx2_bb_posix::socket_ancillary::*;
//! use iceoryx2_bb_system_types::file_path::FilePath;
//! use iceoryx2_bb_container::semantic_string::SemanticString;
//!
//! let socket_name = FilePath::new(b"myFunSocket").unwrap();
//! let receiver = UnixDatagramReceiverBuilder::new(&socket_name)
//!                         .creation_mode(CreationMode::PurgeAndCreate)
//!                         .create().unwrap();
//!
//! let sender = UnixDatagramSenderBuilder::new(&socket_name)
//!                         .create().unwrap();
//!
//! // send credentials (pid, uid and gid of the connected sender)
//! let mut msg = SocketAncillary::new();
//! msg.set_creds(&SocketCred::new());
//! sender.try_send_msg(&mut msg).unwrap();
//!
//! // receive credentials
//! let mut recv_msg = SocketAncillary::new();
//! receiver.try_receive_msg(&mut recv_msg).unwrap();
//!
//! match recv_msg.get_creds() {
//!     Some(cred) => { println!("received credentials {}", cred); }
//!     None => { println!("No message received."); }
//! };
//! ```
//!
//! ## Transfer [`FileDescriptor`]s
//!
//! ```no_run
//! # extern crate iceoryx2_bb_loggers;
//!
//! use iceoryx2_bb_posix::unix_datagram_socket::*;
//! use iceoryx2_bb_posix::socket_ancillary::*;
//! use iceoryx2_bb_posix::access_mode::*;
//! use iceoryx2_bb_posix::file::*;
//! use iceoryx2_bb_posix::file_descriptor::*;
//! use iceoryx2_bb_system_types::file_path::FilePath;
//! use iceoryx2_bb_container::semantic_string::SemanticString;
//!
//! let socket_name = FilePath::new(b"mySocket").unwrap();
//! let file_name = FilePath::new(b"udsExampleFile").unwrap();
//! let receiver = UnixDatagramReceiverBuilder::new(&socket_name)
//!                         .creation_mode(CreationMode::PurgeAndCreate)
//!                         .create().unwrap();
//!
//! let sender = UnixDatagramSenderBuilder::new(&socket_name)
//!                         .create().unwrap();
//!
//! let file = FileBuilder::new(&file_name)
//!                     .creation_mode(CreationMode::PurgeAndCreate)
//!                     .create().unwrap();
//!
//! // send credentials (pid, uid and gid of the connected sender)
//! let mut msg = SocketAncillary::new();
//! if msg.add_fd(file.file_descriptor().clone()) {
//!     println!("No more space left in message for another file descriptor.");
//! }
//! sender.try_send_msg(&mut msg).unwrap();
//!
//! // receive credentials
//! let mut recv_msg = SocketAncillary::new();
//! receiver.blocking_receive_msg(&mut recv_msg).unwrap();
//!
//! let mut fd_vec = recv_msg.extract_fds();
//! if fd_vec.is_empty() {
//!     println!("No file descriptors received.");
//! }
//! let recv_file = File::from_file_descriptor(fd_vec.remove(0), AccessMode::ReadWrite);
//!
//! // cleanup
//! File::remove(&file_name);
//! ```

use core::mem::MaybeUninit;
#[cfg(not(target_os = "android"))]
use core::mem::size_of;
use core::ptr::NonNull;
use core::time::Duration;

use alloc::format;

use iceoryx2_bb_concurrency::atomic::AtomicBool;
use iceoryx2_bb_concurrency::atomic::Ordering;
#[cfg(not(target_os = "android"))]
use iceoryx2_bb_container::semantic_string::*;
use iceoryx2_bb_elementary::enum_gen;
use iceoryx2_bb_elementary_traits::testing::abandonable::Abandonable;
use iceoryx2_bb_system_types::file_path::FilePath;
#[cfg(not(target_os = "android"))]
use iceoryx2_log::fatal_panic;
use iceoryx2_log::{fail, trace};
use iceoryx2_pal_posix::posix::{MemZeroedStruct, errno::Errno};

use crate::clock::AsTimeval;
use crate::file_descriptor::{FileDescriptor, FileDescriptorBased, FileDescriptorManagement};
use crate::file_descriptor_set::SynchronousMultiplexing;
#[cfg(not(target_os = "android"))]
use crate::file_type::FileType;
#[cfg(not(target_os = "android"))]
use crate::metadata::Metadata;
use crate::metadata::MetadataFromPathError;
use crate::socket_ancillary::*;
use crate::{config::UNIX_DOMAIN_SOCKET_PATH_LENGTH, file::*, permission::Permission};

pub use crate::creation_mode::CreationMode;
use iceoryx2_pal_posix::*;

enum_gen! { UnixDatagramCreationError
  entry:
    SocketNameTooLong,
    InsufficientPermissions,
    InsufficientResources,
    InsufficientMemory,
    PerProcessFileHandleLimitReached,
    SystemWideFileHandleLimitReached,
    DatagramProtocolNotSupported,
    UnixDomainSocketsNotSupported,
    UnknownError(i32)
}

enum_gen! {
    UnixDatagramSenderCreationError
  entry:
    InsufficientPermissions,
    InsufficientResources,
    AlreadyConnected,
    ConnectionRefused,
    Interrupt,
    ConnectionReset,
    WouldBlock,
    DoesNotExist,
    UnknownError(i32)
  mapping:
    UnixDatagramCreationError
}

enum_gen! {
    UnixDatagramReceiverCreationError
  entry:
    SocketFileAlreadyExists,
    InsufficientResources,
    InsufficientPermissions,
    AddressAlreadyInUse,
    PathDoesNotExist,
    ReadOnlyFileSytem,
    UnknownError(i32)
  mapping:
    UnixDatagramSetSocketOptionError,
    UnixDatagramCreationError,
    MetadataFromPathError,
    FileRemoveError
}

enum_gen! {
    UnixDatagramSendError
  entry:
    MessageTooLarge,
    ConnectionReset,
    ConnectionRefused,
    Interrupt,
    IOerror,
    InsufficientPermissions,
    InsufficientResources,
    InsufficientMemory,
    NotConnected,
    MessagePartiallySend(u64),
    UnknownError(i32)
  mapping:
    UnixDatagramSetPropertyError,
    UnixDatagramSetSocketOptionError
}

enum_gen! {
    UnixDatagramSendMsgError
  entry:
    MessageTooLarge,
    ConnectionReset,
    Interrupt,
    IOerror,
    InsufficientPermissions,
    InsufficientResources,
    InsufficientMemory,
    NotConnected,
    MaximumSupportedMessagesExceeded,
    MessagePartiallySend(u64),
    UnknownError(i32)
  mapping:
    UnixDatagramSetPropertyError,
    UnixDatagramSetSocketOptionError
}

enum_gen! {
    UnixDatagramReceiveError
  entry:
    ConnectionReset,
    Interrupt,
    NotConnected,
    IOerror,
    InsufficientResources,
    InsufficientMemory,
    UnknownError(i32)
  mapping:
    UnixDatagramSetPropertyError,
    UnixDatagramSetSocketOptionError
}

enum_gen! {
    UnixDatagramReceiveFdError
  entry:
    WouldBlock,
    ConnectionReset,
    Interrupt,
    NotConnected,
    IOerror,
    InsufficientResources,
    InsufficientMemory,
    ReceivedUnexpectedMessage,
    ReceivedInvalidFileDescriptor,
    UnknownError(i32)
  mapping:
    UnixDatagramSetPropertyError,
    UnixDatagramSetSocketOptionError
}

enum_gen! { UnixDatagramSetSocketOptionError
  entry:
    InsufficientMemory,
    InsufficientResources,
    UnknownError(i32)
}

enum_gen! { UnixDatagramGetSocketOptionError
  entry:
    InsufficientPermissions,
    InsufficientResources,
    SocketHasBeenShutDown,
    UnknownError(i32)
}

enum_gen! { UnixDatagramSetPropertyError
  entry:
    Interrupt,
    WouldCauseOverflow,
    UnknownError(i32)
}

enum_gen! {
    /// The UnixDatagramError enum is a generalization when one doesn't require the fine-grained error
    /// handling enums. One can forward UnixDatagramError as more generic return value when a method
    /// returns a UnixDatagram***Error.
    /// On a higher level it is again convertible to [`crate::Error`].
    UnixDatagramError
  generalization:
    CreationFailed <= UnixDatagramSenderCreationError; UnixDatagramReceiverCreationError,
    SetupFailure <= UnixDatagramSetSocketOptionError; UnixDatagramSetPropertyError,
    SendFailed <= UnixDatagramSendError,
    ReceiveFailed <= UnixDatagramReceiveError
}

const BLOCKING_TIMEOUT: Duration = Duration::from_secs(i16::MAX as _);

#[cfg(target_os = "android")]
fn create_android_socket_address(
    name: &FilePath,
) -> Option<(posix::sockaddr_un, posix::socklen_t)> {
    let mut socket_address = posix::sockaddr_un::new_zeroed();
    socket_address.sun_family = posix::AF_UNIX;

    let name_bytes = name.as_str().as_bytes();
    let path_capacity = core::mem::size_of_val(&socket_address.sun_path);
    if name_bytes.len() + 1 > path_capacity {
        return None;
    }

    for (index, byte) in name_bytes.iter().enumerate() {
        socket_address.sun_path[index + 1] = *byte as _;
    }

    let address_length = core::mem::offset_of!(posix::sockaddr_un, sun_path) + 1 + name_bytes.len();
    Some((socket_address, address_length as posix::socklen_t))
}

#[derive(Debug)]
struct UnixDatagramSocket {
    name: FilePath,
    is_non_blocking: AtomicBool,
    file_descriptor: FileDescriptor,
}

impl UnixDatagramSocket {
    fn fcntl(
        &self,
        command: i32,
        value: i32,
        msg: &str,
    ) -> Result<i32, UnixDatagramSetPropertyError> {
        let result =
            unsafe { posix::fcntl_int(self.file_descriptor.native_handle(), command, value) };

        if result >= 0 {
            return Ok(result);
        }

        handle_errno!(UnixDatagramSetPropertyError, from self,
            fatal Errno::EBADF => ("This should never happen! {} since the file descriptor is invalid.", msg);
            fatal Errno::EINVAL => ("This should never happen! {} since an internal argument was invalid.", msg),
            Errno::EOVERFLOW => (WouldCauseOverflow, "{} since the operation would cause an overflow.", msg),
            Errno::EINTR => (Interrupt, "{} due to an interrupt signal.", msg),
            v => (UnknownError(v as i32), "{} since an unknown error occurred ({}).", msg, v)
        );
    }

    fn set_non_blocking(&self, value: bool) -> Result<(), UnixDatagramSetPropertyError> {
        if self.is_non_blocking.load(Ordering::Relaxed) == value {
            return Ok(());
        }

        let current_flags = self.fcntl(
            posix::F_GETFL,
            0,
            "Unable to acquire current socket filedescriptor flags",
        )?;
        let new_flags = match value {
            true => current_flags | posix::O_NONBLOCK,
            false => current_flags & !posix::O_NONBLOCK,
        };

        self.fcntl(posix::F_SETFL, new_flags, "Unable to set blocking mode")?;
        self.is_non_blocking.store(value, Ordering::Relaxed);
        Ok(())
    }

    fn set_socket_option<T>(
        &self,
        msg: &str,
        value: &T,
        socket_option: posix::int,
    ) -> Result<(), UnixDatagramSetSocketOptionError> {
        if unsafe {
            posix::setsockopt(
                self.file_descriptor.native_handle(),
                CMSG_SOCKET_LEVEL,
                socket_option,
                (value as *const T) as *const posix::void,
                core::mem::size_of::<T>() as u32,
            )
        } == 0
        {
            return Ok(());
        }

        handle_errno!(UnixDatagramSetSocketOptionError, from self,
            Errno::ENOMEM => (InsufficientMemory, "{} due to insufficient memory.", msg),
            Errno::ENOBUFS => (InsufficientResources, "{} due to insufficient resources.", msg),
            v => (UnknownError(v as i32), "{} caused by an unknown error ({}).", msg, v)
        );
    }

    fn get_socket_option<T>(
        &self,
        msg: &str,
        socket_option: posix::int,
    ) -> Result<T, UnixDatagramGetSocketOptionError> {
        let mut value: MaybeUninit<T> = MaybeUninit::uninit();
        let mut value_len: posix::socklen_t = core::mem::size_of::<T>() as posix::socklen_t;

        if unsafe {
            posix::getsockopt(
                self.file_descriptor.native_handle(),
                CMSG_SOCKET_LEVEL,
                socket_option,
                value.as_mut_ptr() as *mut posix::void,
                &mut value_len,
            )
        } == 0
        {
            return Ok(unsafe { value.assume_init() });
        }

        handle_errno!(UnixDatagramGetSocketOptionError, from self,
            Errno::EACCES => (InsufficientPermissions, "{} due to insufficient permissions.", msg),
            Errno::ENOBUFS => (InsufficientResources, "{} due to insufficient resources.", msg),
            Errno::EINVAL => (SocketHasBeenShutDown, "{} since the socket has been shut down.", msg),
            v => (UnknownError(v as i32), "{} caused by an unknown error ({}).", msg, v)
        );
    }

    #[cfg(target_os = "android")]
    fn bind(&self, _permission: Permission) -> Result<(), UnixDatagramReceiverCreationError> {
        let (socket_address, socket_address_length) = create_android_socket_address(&self.name)
            .expect("socket name was validated at creation");
        let ptr: *const posix::sockaddr_un = &socket_address;

        // SAFETY: the socket descriptor is valid and the address is initialized.
        if unsafe {
            posix::bind(
                self.file_descriptor.native_handle(),
                ptr as *const posix::sockaddr,
                socket_address_length,
            )
        } == 0
        {
            // On Android, access to the socket is governed by SELinux, not file mode.
            return Ok(());
        }

        let msg = "Failed to bind socket";
        handle_errno!(UnixDatagramReceiverCreationError, from self,
            Errno::EACCES => (InsufficientPermissions, "{} due to insufficient permissions.", msg),
            Errno::EADDRINUSE => (AddressAlreadyInUse, "{} since the address is already in use.", msg),
            Errno::ENOENT => (PathDoesNotExist, "{} since the path does not exist.", msg),
            Errno::ENOTDIR => (PathDoesNotExist, "{} since the path does not exist.", msg),
            Errno::ENOBUFS => (InsufficientResources, "{} due to insufficient resources.", msg),
            Errno::EROFS => (ReadOnlyFileSytem, "{} since it would reside on an read-only file system.", msg),
            v => (UnknownError(v as i32), "{} since an unknown error has occurred ({}).", msg, v)
        );
    }

    #[cfg(not(target_os = "android"))]
    fn create_socket_address(&self) -> posix::sockaddr_un {
        let mut socket_address = posix::sockaddr_un::new_zeroed();
        socket_address.sun_family = posix::AF_UNIX;

        unsafe {
            posix::strncpy(
                socket_address.sun_path.as_mut_ptr(),
                self.name.as_c_str(),
                self.name.len(),
            );
        }

        socket_address
    }

    #[cfg(not(target_os = "android"))]
    fn bind(&self, permission: Permission) -> Result<(), UnixDatagramReceiverCreationError> {
        let socket_address = self.create_socket_address();
        let ptr: *const posix::sockaddr_un = &socket_address;

        // The permission is applied AFTER the bind, with `chmod`, rather than by
        // moving the process umask around it.
        //
        // `umask` is per PROCESS, not per thread and not per call. Installing
        // one for the duration of a bind reaches every other thread: a thread
        // that calls `mkdir` in that window gets whatever this mask leaves it,
        // and with `OWNER_READ_WRITE` the mask is `0o177`, which clears the
        // OWNER SEARCH bit. The directory is created `0o600`, and every later
        // `stat` of a path inside it fails with `EACCES`, in a thread that has
        // nothing to do with iceoryx2.
        //
        // The window this trades it for is smaller and is the caller's own
        // socket only: between `bind` and `chmod` the socket file exists at the
        // ambient `0o777 & !umask`. Closing that fully needs the socket to be
        // bound inside a directory only this user can reach, which is a layout
        // change rather than a fix to this function.
        if unsafe {
            posix::bind(
                self.file_descriptor.native_handle(),
                ptr as *const posix::sockaddr,
                size_of::<posix::sockaddr_un>() as u32,
            )
        } == 0
        {
            if unsafe { posix::chmod(self.name.as_c_str(), permission.bits()) } != 0 {
                let msg = "Failed to set the socket permission after bind";
                handle_errno!(UnixDatagramReceiverCreationError, from self,
                    Errno::EACCES => (InsufficientPermissions, "{} due to insufficient permissions.", msg),
                    v => (UnknownError(v as i32), "{} since an unknown error occurred ({}).", msg, v)
                );
            }
            return Ok(());
        }

        let msg = "Failed to bind socket";
        handle_errno!(UnixDatagramReceiverCreationError, from self,
            Errno::EACCES => (InsufficientPermissions, "{} due to insufficient permissions.", msg),
            Errno::EADDRINUSE => (AddressAlreadyInUse, "{} since the address is already in use.", msg),
            Errno::ENOENT => (PathDoesNotExist, "{} since the path does not exist.", msg),
            Errno::ENOTDIR => (PathDoesNotExist, "{} since the path does not exist.", msg),
            Errno::ENOBUFS => (InsufficientResources, "{} due to insufficient resources.", msg),
            Errno::EROFS => (ReadOnlyFileSytem, "{} since it would reside on an read-only file system.", msg),
            v => (UnknownError(v as i32), "{} since an unknown error has occurred ({}).", msg, v)
        );
    }

    #[cfg(target_os = "android")]
    fn connect(&self) -> Result<(), UnixDatagramSenderCreationError> {
        let (socket_address, socket_address_length) = create_android_socket_address(&self.name)
            .expect("socket name was validated at creation");
        let ptr: *const posix::sockaddr_un = &socket_address;
        // SAFETY: the socket descriptor is valid and the address is initialized.
        if unsafe {
            posix::connect(
                self.file_descriptor.native_handle(),
                ptr as *const posix::sockaddr,
                socket_address_length,
            )
        } == 0
        {
            return Ok(());
        }

        let msg = "Failed to connect";
        handle_errno!(UnixDatagramSenderCreationError, from self,
            Errno::ENOENT => (DoesNotExist, "{} since the unix datagram receiver does not exist.", msg),
            Errno::ECONNREFUSED => (DoesNotExist, "{} since the unix datagram receiver does not exist.", msg),
            Errno::EACCES => (InsufficientPermissions, "{} due to insufficient permissions.", msg),
            Errno::EADDRINUSE => (AlreadyConnected, "{} since it is already connected.", msg),
            Errno::EINTR => (Interrupt, "{} since an interrupt was received.", msg),
            Errno::ECONNRESET => (ConnectionReset, "{} since the host reset the connection request.", msg),
            Errno::ENOBUFS => (InsufficientResources, "{} since there is no buffer space available.", msg),
            Errno::EINPROGRESS => (WouldBlock, "{} since the operation would block the process. Allow blocking and the connection can may be established.", msg),
            v => (UnknownError(v as i32), "{} caused by an unknown error ({}).", msg, v)
        );
    }

    #[cfg(not(target_os = "android"))]
    fn connect(&self) -> Result<(), UnixDatagramSenderCreationError> {
        let socket_address = self.create_socket_address();
        let ptr: *const posix::sockaddr_un = &socket_address;
        if unsafe {
            posix::connect(
                self.file_descriptor.native_handle(),
                ptr as *const posix::sockaddr,
                size_of::<posix::sockaddr_un>() as u32,
            )
        } == 0
        {
            return Ok(());
        }

        let msg = "Failed to connect";
        handle_errno!(UnixDatagramSenderCreationError, from self,
            Errno::ENOENT => (DoesNotExist, "{} since the unix datagram receiver does not exist.", msg),
            Errno::EACCES => (InsufficientPermissions, "{} due to insufficient permissions.", msg),
            Errno::EADDRINUSE => (AlreadyConnected, "{} since it is already connected.", msg),
            Errno::ECONNREFUSED => (ConnectionRefused, "{} since the connection was refused.", msg),
            Errno::EINTR => (Interrupt, "{} since an interrupt was received.", msg),
            Errno::ECONNRESET => (ConnectionReset, "{} since the host reset the connection request.", msg),
            Errno::ENOBUFS => (InsufficientResources, "{} since there is no buffer space available.", msg),
            Errno::EINPROGRESS => (WouldBlock, "{} since the operation would block the process. Allow blocking and the connection can may be established.", msg),
            v => (UnknownError(v as i32), "{} caused by an unknown error ({}).", msg, v)
        );
    }

    fn new(name: &FilePath) -> Result<Self, UnixDatagramCreationError> {
        #[cfg(target_os = "android")]
        let name_is_too_long = create_android_socket_address(name).is_none();
        #[cfg(target_os = "android")]
        let max_name_length = UNIX_DOMAIN_SOCKET_PATH_LENGTH - 1;
        #[cfg(not(target_os = "android"))]
        let name_is_too_long = name.len() > UNIX_DOMAIN_SOCKET_PATH_LENGTH;
        #[cfg(not(target_os = "android"))]
        let max_name_length = UNIX_DOMAIN_SOCKET_PATH_LENGTH;

        if name_is_too_long {
            fail!(with UnixDatagramCreationError::SocketNameTooLong,
                "The name \"{}\" is too long for a UnixDatagramSocket name. Maximum supported length is {}.", name, max_name_length);
        }

        let raw_fd = unsafe { posix::socket(posix::PF_UNIX as posix::int, posix::SOCK_DGRAM, 0) };

        let msg = format!("Unable to create UnixDatagramSocket named \"{name}\"");
        if raw_fd < 0 {
            handle_errno!(UnixDatagramCreationError, from "UnixDatagramSocket::new",
                Errno::EACCES => (InsufficientPermissions, "{} due to insufficient permissions.", msg),
                Errno::EMFILE => (PerProcessFileHandleLimitReached, "{} since the per-process limit of file descriptors was reached.", msg),
                Errno::ENFILE => (SystemWideFileHandleLimitReached, "{} since system-wide limit of file descriptors was reached.", msg),
                Errno::ENOBUFS => (InsufficientResources, "{} due to insufficient resources.", msg),
                Errno::ENOMEM => (InsufficientMemory, "{} due to insufficient memory.", msg),
                Errno::EPROTONOSUPPORT => (DatagramProtocolNotSupported, "{} since the datagram protocol is not supported by the system.", msg),
                Errno::EPROTOTYPE => (UnixDomainSocketsNotSupported, "{} since UnixDomainSockets are not supported by the system.", msg),
                v => (UnknownError(v as i32), "Unable to create socket since an unknown error occurred ({}).", v)
            );
        }

        Ok(Self {
            name: *name,
            is_non_blocking: AtomicBool::new(false),
            file_descriptor: FileDescriptor::new(raw_fd).unwrap(),
        })
    }
}

/// Creates a [`UnixDatagramSender`]. It requires that a [`UnixDatagramReceiver`] has already
/// created the socket, otherwise a connection failure will occur.
#[derive(Debug)]
pub struct UnixDatagramSenderBuilder {
    name: FilePath,
}

impl UnixDatagramSenderBuilder {
    pub fn new(name: &FilePath) -> Self {
        Self { name: *name }
    }

    /// Creates a new [`UnixDatagramSender`].
    pub fn create(self) -> Result<UnixDatagramSender, UnixDatagramSenderCreationError> {
        UnixDatagramSender::new(self)
    }
}

/// Created by the [`UnixDatagramSenderBuilder`]. Connect to an existing socket and sends data with
/// [`UnixDatagramSender::try_send()`] or message which contain [`FileDescriptor`]s or [`SocketCred`]
/// with [`UnixDatagramSender::try_send_msg()`].
#[derive(Debug)]
pub struct UnixDatagramSender {
    socket: UnixDatagramSocket,
}

impl Abandonable for UnixDatagramSender {
    unsafe fn abandon_in_place(mut this: NonNull<Self>) {
        let this = unsafe { this.as_mut() };
        unsafe { core::ptr::drop_in_place(&mut this.socket) };
    }
}

impl Drop for UnixDatagramSender {
    fn drop(&mut self) {
        trace!(from self, "disconnected");
    }
}

impl UnixDatagramSender {
    fn new(config: UnixDatagramSenderBuilder) -> Result<Self, UnixDatagramSenderCreationError> {
        let msg = "Failed to created UnixDatagramSender";
        let new_socket = UnixDatagramSender {
            socket: fail!(from config, when UnixDatagramSocket::new(&config.name), "{}.", msg),
        };

        match new_socket.socket.connect() {
            Err(UnixDatagramSenderCreationError::DoesNotExist) => {
                fail!(from config, with UnixDatagramSenderCreationError::DoesNotExist,
                    "{} since the connection could not be established.", msg);
            }
            Err(v) => {
                return Err(v);
            }
            Ok(_) => (),
        };

        trace!(from new_socket, "connected");

        Ok(new_socket)
    }

    /// Returns the name of the socket
    pub fn name(&self) -> &FilePath {
        &self.socket.name
    }

    fn set_non_blocking(&self, value: bool) -> Result<(), UnixDatagramSetPropertyError> {
        self.socket.set_non_blocking(value)
    }

    fn _set_timeout(&self, timeout: Duration) -> Result<(), UnixDatagramSetSocketOptionError> {
        self.socket.set_socket_option(
            "Unable to set send timeout",
            &timeout.as_timeval(),
            posix::SO_SNDTIMEO,
        )
    }

    /// Sets the send buffer minimum size. The operating system is allowed to increase the value
    /// but it is guaranteed that the buffer size is at least the provided value.
    pub fn set_send_buffer_min_size(
        &mut self,
        value: usize,
    ) -> Result<(), UnixDatagramSetSocketOptionError> {
        let temp = value as posix::int;
        self.socket
            .set_socket_option("Unable to set send buffer size", &temp, posix::SO_SNDBUF)
    }

    /// Returns the send buffer size
    pub fn get_send_buffer_size(&self) -> Result<usize, UnixDatagramGetSocketOptionError> {
        Ok(self.socket.get_socket_option::<posix::int>(
            "Unable to acquire send buffer size",
            posix::SO_SNDBUF,
        )? as usize)
    }

    fn send_msg(&self, uds_msg: &mut SocketAncillary) -> Result<bool, UnixDatagramSendMsgError> {
        uds_msg.prepare_for_send();

        let msg = "Unable to send unix domain socket message";
        const FLAGS: i32 = 0;
        let bytes_sent = unsafe {
            posix::sendmsg(
                self.socket.file_descriptor.native_handle(),
                uds_msg.get(),
                FLAGS,
            )
        };

        if bytes_sent > 0 {
            if bytes_sent as usize == uds_msg.len() {
                fail!(from self, with UnixDatagramSendMsgError::MessagePartiallySend(bytes_sent as u64),
                    "{} since only {} bytes were sent. {} bytes remain unsent.", msg, bytes_sent, uds_msg.len() - bytes_sent as usize );
            }

            return Ok(true);
        }

        handle_errno!(UnixDatagramSendMsgError, from self,
            success Errno::EAGAIN => false,
            fatal Errno::EINVAL => ("{} {} due to an implementation error. The msghdr.msg_controllen size does not fit the used cmsghdrs.", msg, uds_msg),
            Errno::ECONNRESET => (ConnectionReset, "{} {} since the connection was reset by peer.", msg, uds_msg),
            Errno::EINTR => (Interrupt, "{} {} since an interrupt signal was received.", msg, uds_msg),
            Errno::EMSGSIZE => (MessageTooLarge, "{} {} since the message size of {} bytes is too large to be send in one package.", msg, uds_msg, uds_msg.len()),
            Errno::EIO => (IOerror, "{} {} since an I/O error occurred while writing to the file system.", msg, uds_msg),
            Errno::EACCES => (InsufficientPermissions, "{} {} due to insufficient permissions.", msg, uds_msg),
            Errno::EPERM => (InsufficientPermissions, "{} {} due to insufficient permissions.", msg, uds_msg),
            Errno::ENOBUFS => (InsufficientResources, "{} {} due to insufficient resources.", msg, uds_msg),
            Errno::ENOMEM => (InsufficientMemory, "{} {} due to insufficient memory.", msg, uds_msg),
            Errno::ENOTCONN => (NotConnected, "{} {} since the socket is not yet connected.", msg, uds_msg),
            v => (UnknownError(v as i32), "{} {} since an unknown error occurred ({}).", msg, uds_msg, v)
        );
    }

    /// Tries to send a [`SocketAncillary`] message that can contain [`FileDescriptor`]s and [`SocketCred`].
    /// Returns true if the message was sent, otherwise false.
    pub fn try_send_msg(
        &self,
        uds_msg: &mut SocketAncillary,
    ) -> Result<bool, UnixDatagramSendMsgError> {
        fail!(from self, when self.set_non_blocking(true),
                "Unable to try send message since the socket could not bet set into unblocking state.");
        self.send_msg(uds_msg)
    }

    // NOTE: 'timed_send_msg' and 'blocking_send_msg' do not work on all platforms, most notably FreeBSD and Windows;
    //       on FreeBSD, instead of blocking when the buffer is full, the `send` call immediately returns with ENOBUFS;
    //       since theses calls are not used in our code base, they were removed

    fn send(&self, data: &[u8]) -> Result<bool, UnixDatagramSendError> {
        let bytes_sent = unsafe {
            posix::sendto(
                self.socket.file_descriptor.native_handle(),
                data.as_ptr() as *const posix::void,
                data.len(),
                0,
                core::ptr::null::<posix::sockaddr>(),
                0,
            )
        };

        let msg = "Unable to send message";
        if bytes_sent < 0 {
            handle_errno!(UnixDatagramSendError, from self,
                success Errno::EAGAIN => false,
                Errno::ECONNRESET => (ConnectionReset, "{} since the connection was reset by peer.", msg),
                Errno::ECONNREFUSED => (ConnectionRefused, "{} since the connection was refused by peer.", msg),
                Errno::EINTR => (Interrupt, "{} since an interrupt signal was received.", msg),
                Errno::EMSGSIZE => (MessageTooLarge, "{} since the message size of {} bytes is too large to be send in one package.", msg, data.len()),
                Errno::EIO => (IOerror, "{} since an I/O error occurred while writing to the file system.", msg),
                Errno::EACCES => (InsufficientPermissions, "{} due to insufficient permissions.", msg),
                Errno::ENOBUFS => (InsufficientResources, "{} due to insufficient resources.", msg),
                Errno::ENOMEM => (InsufficientMemory, "{} due to insufficient memory.", msg),
                Errno::ENOTCONN => (NotConnected, "{} since the socket is not yet connected.", msg),
                v => (UnknownError(v as i32), "{} since an unknown error occurred ({}).", msg,v)
            );
        }

        if data.len() != bytes_sent as usize {
            fail!(from self, with UnixDatagramSendError::MessagePartiallySend(bytes_sent as u64),
                "{} since only parts of the message of length {}. {} bytes were sent and {} remain unsent.", msg, data.len(), bytes_sent, data.len() - bytes_sent as usize );
        }

        Ok(true)
    }

    /// Tries to sent data in a non-blocking way.
    /// If the data was sent it returns true, otherwise false.
    pub fn try_send(&self, data: &[u8]) -> Result<bool, UnixDatagramSendError> {
        fail!(from self, when self.set_non_blocking(true),
                "Unable to try send data since the socket could not bet set into unblocking state.");
        self.send(data)
    }

    // NOTE: 'timed_send' and 'blocking_send' do not work on all platforms, most notably FreeBSD and Windows;
    //       on FreeBSD, instead of blocking when the buffer is full, the `send` call immediately returns with ENOBUFS;
    //       since theses calls are not used in our code base, they were removed
}

impl FileDescriptorBased for UnixDatagramSender {
    fn file_descriptor(&self) -> &FileDescriptor {
        &self.socket.file_descriptor
    }
}

impl FileDescriptorManagement for UnixDatagramSender {}

impl SynchronousMultiplexing for UnixDatagramSender {}

/// Creates a [`UnixDatagramReceiver`]. Must be created before the [`UnixDatagramSender`] since the
/// sender connects to the receiver.
#[derive(Debug)]
pub struct UnixDatagramReceiverBuilder {
    name: FilePath,
    permission: Permission,
    creation_mode: CreationMode,
}

impl UnixDatagramReceiverBuilder {
    pub fn new(name: &FilePath) -> Self {
        Self {
            name: *name,
            permission: Permission::OWNER_READ_WRITE,
            creation_mode: CreationMode::CreateExclusive,
        }
    }

    /// Sets the permission of the corresponding socket file
    pub fn permission(mut self, permission: Permission) -> Self {
        self.permission = permission;
        self
    }

    /// Defines the creation mode
    pub fn creation_mode(mut self, value: CreationMode) -> Self {
        self.creation_mode = value;
        self
    }

    pub fn create(self) -> Result<UnixDatagramReceiver, UnixDatagramReceiverCreationError> {
        UnixDatagramReceiver::new(self)
    }
}

/// Created by the [`UnixDatagramReceiverBuilder`]. Creates a new socket to which a sender can
/// connect. It can either receive data with [`UnixDatagramReceiver::try_receive()`] or
/// [`SocketAncillary`] messages which can contain [`SocketCred`] or [`FileDescriptor`] with
/// [`UnixDatagramReceiver::try_receive_msg()`].
#[derive(Debug)]
pub struct UnixDatagramReceiver {
    socket: UnixDatagramSocket,
}

impl Abandonable for UnixDatagramReceiver {
    unsafe fn abandon_in_place(mut this: NonNull<Self>) {
        let this = unsafe { this.as_mut() };
        unsafe { core::ptr::drop_in_place(&mut this.socket) };
    }
}

impl Drop for UnixDatagramReceiver {
    fn drop(&mut self) {
        #[cfg(not(target_os = "android"))]
        {
            fatal_panic!(from self, when File::remove(&self.socket.name), "Failed to remove socket file.");
            trace!(from self, "removed and stop listening");
        }
        #[cfg(target_os = "android")]
        trace!(from self, "stopped listening");
    }
}

impl UnixDatagramReceiver {
    fn new(config: UnixDatagramReceiverBuilder) -> Result<Self, UnixDatagramReceiverCreationError> {
        let msg = "Unable to create new socket";
        let new_socket = Self {
            socket: fail!(from config, when UnixDatagramSocket::new(&config.name), "{}.", msg),
        };

        #[cfg(not(target_os = "android"))]
        {
            let does_file_exist = fail!(from new_socket, when Self::does_exist(&config.name), "Unable to determine if socket exists.");

            if config.creation_mode == CreationMode::PurgeAndCreate && does_file_exist {
                fail!(from new_socket, when File::remove(&config.name), "{} since the already existing socket could not be removed.", msg);
            } else if config.creation_mode == CreationMode::CreateExclusive && does_file_exist {
                fail!(from new_socket, with UnixDatagramReceiverCreationError::SocketFileAlreadyExists, "{} since it already exists.", msg);
            }
        }
        #[cfg(target_os = "android")]
        let _ = &config.creation_mode;

        fail!(from new_socket, when new_socket.socket.bind(config.permission), "{} since the socket could not be bind.", msg);

        if posix::POSIX_SUPPORT_UNIX_DATAGRAM_SOCKETS_ANCILLARY_DATA {
            fail!(from new_socket, when new_socket.socket.set_socket_option("Unable to activate credential support", &1u32, posix::SO_PASSCRED),
                "{} since the credential support could not be activated.", msg);
        }

        trace!(from new_socket, "created and listening");
        Ok(new_socket)
    }

    pub fn does_exist(file_path: &FilePath) -> Result<bool, MetadataFromPathError> {
        #[cfg(target_os = "android")]
        {
            let (socket_address, socket_address_length) = create_android_socket_address(file_path)
                .ok_or(MetadataFromPathError::MaxSupportedPathLengthExceeded)?;
            // SAFETY: AF_UNIX and SOCK_DGRAM are valid socket arguments.
            let probe_fd = unsafe {
                posix::socket(
                    posix::PF_UNIX as posix::int,
                    posix::SOCK_DGRAM | posix::SOCK_NONBLOCK,
                    0,
                )
            };
            if probe_fd < 0 {
                return Err(MetadataFromPathError::UnknownError(Errno::get() as i32));
            }

            // SAFETY: the address is initialized and its exact length was computed above.
            let connect_result = unsafe {
                posix::connect(
                    probe_fd,
                    &socket_address as *const posix::sockaddr_un as *const posix::sockaddr,
                    socket_address_length,
                )
            };
            let connect_error = if connect_result == 0 {
                None
            } else {
                Some(Errno::get())
            };

            // SAFETY: probe_fd is the descriptor returned by socket above.
            if unsafe { posix::close(probe_fd) } == -1 {
                return Err(MetadataFromPathError::UnknownError(Errno::get() as i32));
            }

            match connect_error {
                None => Ok(true),
                Some(Errno::ECONNREFUSED) => Ok(false),
                Some(Errno::EACCES) | Some(Errno::EPERM) => {
                    Err(MetadataFromPathError::InsufficientPermissions)
                }
                Some(error) => Err(MetadataFromPathError::UnknownError(error as i32)),
            }
        }

        #[cfg(not(target_os = "android"))]
        {
            let origin = "UnixDatagramReceiver::does_exist()";
            let msg = format!("Unable to determine if unix datagram socket \"{file_path}\" exists");
            Metadata::does_exist(&file_path.into(), origin, &msg, FileType::Socket)
        }
    }

    /// Returns the name of the socket
    pub fn name(&self) -> &FilePath {
        &self.socket.name
    }

    fn set_non_blocking(&self, value: bool) -> Result<(), UnixDatagramSetPropertyError> {
        self.socket.set_non_blocking(value)
    }

    fn set_timeout(&self, timeout: Duration) -> Result<(), UnixDatagramSetSocketOptionError> {
        self.socket.set_socket_option(
            "Unable to set receive timeout",
            &timeout.as_timeval(),
            posix::SO_RCVTIMEO,
        )
    }

    /// Sets the receive buffer minimum size. The operating system is allowed to increase the value
    /// but it is guaranteed that the buffer size is at least the provided value.
    pub fn set_receive_buffer_min_size(
        &mut self,
        value: usize,
    ) -> Result<(), UnixDatagramSetSocketOptionError> {
        let temp = value as posix::int;
        self.socket
            .set_socket_option("Unable to set receive buffer size", &temp, posix::SO_RCVBUF)
    }

    /// Returns the receive buffer size
    pub fn get_receive_buffer_size(&self) -> Result<usize, UnixDatagramGetSocketOptionError> {
        Ok(self.socket.get_socket_option::<posix::int>(
            "Unable to acquire receive buffer size",
            posix::SO_RCVBUF,
        )? as usize)
    }

    /// Tries to receive data from a [`UnixDatagramSender`]. If no data is present it will not
    /// block and return 0.
    pub fn try_receive(&self, buffer: &mut [u8]) -> Result<u64, UnixDatagramReceiveError> {
        fail!(from self, when self.set_non_blocking(true),
                "Unable to try receive data since the socket could not bet set into unblocking state.");
        self.internal_receive(0, buffer)
    }

    /// Tries to receive data from a [`UnixDatagramSender`] and blocks until either the timeout has
    /// passed or data has been received. If no data was received it returns 0.
    pub fn timed_receive(
        &self,
        buffer: &mut [u8],
        timeout: Duration,
    ) -> Result<u64, UnixDatagramReceiveError> {
        let msg = "Unable to timed receive data";
        fail!(from self, when self.set_non_blocking(false),
                "{} since the socket could not bet set into blocking state.", msg);
        fail!(from self, when  self.set_timeout(timeout),
                "{} since the socket timeout could not be set.", msg);
        self.internal_receive(0, buffer)
    }

    /// Blocks until data was received from the [`UnixDatagramSender`].
    pub fn blocking_receive(&self, buffer: &mut [u8]) -> Result<u64, UnixDatagramReceiveError> {
        let msg = "Unable to blocking receive data";

        loop {
            fail!(from self, when self.set_non_blocking(false),
                "{} since the socket could not bet set into blocking state.", msg);
            fail!(from self, when self.set_timeout(BLOCKING_TIMEOUT),
                "{} since the socket blocking timeout could not be set.", msg);

            match self.internal_receive(0, buffer) {
                Ok(0) => (),
                Ok(v) => return Ok(v),
                Err(e) => return Err(e),
            }
        }
    }

    /// Tries to peek data. It is like [`UnixDatagramReceiver::try_receive()`] but the data is not removed from
    /// the queue and remains to be peeked or received again. If no data present it returns 0.
    pub fn try_peek(&self, buffer: &mut [u8]) -> Result<u64, UnixDatagramReceiveError> {
        fail!(from self, when self.set_non_blocking(true),
                "Unable to try peek data since the socket could not bet set into unblocking state.");
        self.internal_receive(posix::MSG_PEEK, buffer)
    }

    /// Tries to peek data. It is like [`UnixDatagramReceiver::timed_receive()`] but the data is not removed from
    /// the queue and remains to be peeked or received again. If no data present it returns 0.
    pub fn timed_peek(
        &self,
        buffer: &mut [u8],
        timeout: Duration,
    ) -> Result<u64, UnixDatagramReceiveError> {
        let msg = "Unable to timed peek data";
        fail!(from self, when self.set_non_blocking(false),
                "{} since the socket could not bet set into blocking state.", msg);
        fail!(from self, when  self.set_timeout(timeout),
                "{} since the socket timeout could not be set.", msg);
        self.internal_receive(posix::MSG_PEEK, buffer)
    }

    /// Blocks until data can be peeked. It is like [`UnixDatagramReceiver::blocking_receive()`] but the data
    /// is not removed from the queue and remains to be peeked or received again.
    pub fn blocking_peek(&self, buffer: &mut [u8]) -> Result<u64, UnixDatagramReceiveError> {
        let msg = "Unable to blocking peek data";
        fail!(from self, when self.set_non_blocking(false),
                "{} since the socket could not bet set into blocking state.", msg);
        fail!(from self, when  self.set_timeout(BLOCKING_TIMEOUT),
                "{} since the socket blocking timeout could not be set.", msg);
        self.internal_receive(posix::MSG_PEEK, buffer)
    }

    fn receive_msg(
        &self,
        socket_msg: &mut SocketAncillary,
    ) -> Result<bool, UnixDatagramReceiveFdError> {
        socket_msg.clear();

        let msg = "Unable to receive file descriptor";
        match unsafe {
            posix::recvmsg(
                self.socket.file_descriptor.native_handle(),
                socket_msg.get_mut(),
                0,
            )
        } {
            1..=isize::MAX => {
                socket_msg.extract_received_data(self);
                Ok(true)
            }
            _ => {
                handle_errno!(UnixDatagramReceiveFdError, from self,
                    success Errno::ETIMEDOUT => false;
                    success Errno::EAGAIN => false,
                    Errno::ECONNRESET => (ConnectionReset, "{} since connection was forcibly closed.", msg),
                    Errno::EINTR => (Interrupt, "{} since an interrupt signal was received.", msg),
                    Errno::ENOTCONN => (NotConnected, "{} since socket is not connected.", msg),
                    Errno::EIO => (IOerror, "{} since an I/O error occurred while reading from the file system.", msg),
                    Errno::ENOBUFS => (InsufficientResources, "{} due to insufficient resources.", msg),
                    Errno::ENOMEM => (InsufficientMemory, "{} due to insufficient memory.", msg),
                    v => (UnknownError(v as i32), "{} due to an unknown error ({}).", msg, v)
                )
            }
        }
    }

    /// Tries to receives a [`SocketAncillary`] message which can contain [`FileDescriptor`]s or
    /// [`SocketCred`]. It returns true when a message was received, otherwise false.
    pub fn try_receive_msg(
        &self,
        socket_msg: &mut SocketAncillary,
    ) -> Result<bool, UnixDatagramReceiveFdError> {
        fail!(from self, when self.set_non_blocking(true),
                "Unable to try receive message since the socket could not bet set into unblocking state.");
        self.receive_msg(socket_msg)
    }

    /// Blocks until it receives a [`SocketAncillary`] message which can contain [`FileDescriptor`]s or
    /// [`SocketCred`] or the timeout has passed. It returns true when a message was received,
    /// otherwise false.
    pub fn timed_receive_msg(
        &self,
        socket_msg: &mut SocketAncillary,
        timeout: Duration,
    ) -> Result<bool, UnixDatagramReceiveFdError> {
        let msg = "Unable to timed receive message";
        fail!(from self, when self.set_non_blocking(false),
                "{} since the socket could not bet set into blocking state.", msg);
        fail!(from self, when  self.set_timeout(timeout),
                "{} since the socket timeout could not be set.", msg);
        self.receive_msg(socket_msg)
    }

    /// Blocks until it receives a [`SocketAncillary`] message which can contain [`FileDescriptor`]s or
    /// [`SocketCred`]. It returns true when a message was received, otherwise false.
    pub fn blocking_receive_msg(
        &self,
        socket_msg: &mut SocketAncillary,
    ) -> Result<bool, UnixDatagramReceiveFdError> {
        let msg = "Unable to blocking receive message";
        fail!(from self, when self.set_non_blocking(false),
                "{} since the socket could not bet set into blocking state.", msg);
        fail!(from self, when  self.set_timeout(BLOCKING_TIMEOUT),
                "{} since the socket blocking timeout could not be set.", msg);
        self.receive_msg(socket_msg)
    }

    fn internal_receive(
        &self,
        flags: posix::int,
        buffer: &mut [u8],
    ) -> Result<u64, UnixDatagramReceiveError> {
        let bytes_received = unsafe {
            posix::recvfrom(
                self.socket.file_descriptor.native_handle(),
                buffer.as_mut_ptr() as *mut posix::void,
                buffer.len(),
                flags,
                core::ptr::null_mut::<posix::sockaddr>(),
                core::ptr::null_mut::<u32>(),
            )
        };

        if bytes_received >= 0 {
            return Ok(bytes_received as u64);
        }

        let msg = "Unable to receive data";
        handle_errno!(UnixDatagramReceiveError, from self,
            success Errno::ETIMEDOUT => 0;
            success Errno::EAGAIN => 0,
            Errno::ECONNRESET => (ConnectionReset, "{} since connection was forcibly closed.", msg),
            Errno::EINTR => (Interrupt, "{} since an interrupt signal was received.", msg),
            Errno::EIO => (IOerror, "{} since an I/O error occurred while reading from the file system.", msg),
            Errno::ENOBUFS => (InsufficientResources, "{} due to insufficient resources.", msg),
            Errno::ENOMEM => (InsufficientMemory, "{} due to insufficient memory.", msg),
            v => (UnknownError(v as i32), "{} due to an unknown error({}).", msg, v)
        );
    }
}

impl FileDescriptorBased for UnixDatagramReceiver {
    fn file_descriptor(&self) -> &FileDescriptor {
        &self.socket.file_descriptor
    }
}

impl FileDescriptorManagement for UnixDatagramReceiver {}

impl SynchronousMultiplexing for UnixDatagramReceiver {}


#[cfg(unix)]
static SHARED_UNBOUND_DATAGRAM_SENDER_FD: iceoryx2_bb_concurrency::atomic::AtomicI32 =
    iceoryx2_bb_concurrency::atomic::AtomicI32::new(-1);

#[cfg(unix)]
fn get_or_init_shared_unbound_datagram_sender_fd() -> Result<i32, UnixDatagramCreationError> {
    use iceoryx2_bb_concurrency::atomic::Ordering;

    let existing = SHARED_UNBOUND_DATAGRAM_SENDER_FD.load(Ordering::Acquire);
    if existing >= 0 {
        return Ok(existing);
    }

    let raw_fd = unsafe { posix::socket(posix::PF_UNIX as posix::int, posix::SOCK_DGRAM, 0) };
    let msg = "Unable to create shared unbound UnixDatagramSender socket";
    if raw_fd < 0 {
        handle_errno!(UnixDatagramCreationError, from "SharedUnixDatagramSender::init",
            Errno::EACCES => (InsufficientPermissions, "{} due to insufficient permissions.", msg),
            Errno::EMFILE => (PerProcessFileHandleLimitReached, "{} since the per-process limit of file descriptors was reached.", msg),
            Errno::ENFILE => (SystemWideFileHandleLimitReached, "{} since system-wide limit of file descriptors was reached.", msg),
            Errno::ENOBUFS => (InsufficientResources, "{} due to insufficient resources.", msg),
            Errno::ENOMEM => (InsufficientMemory, "{} due to insufficient memory.", msg),
            Errno::EPROTONOSUPPORT => (DatagramProtocolNotSupported, "{} since the datagram protocol is not supported by the system.", msg),
            Errno::EPROTOTYPE => (UnixDomainSocketsNotSupported, "{} since UnixDomainSockets are not supported by the system.", msg),
            v => (UnknownError(v as i32), "{} since an unknown error occurred ({}).", msg, v)
        );
    }

    let flags = unsafe { posix::fcntl_int(raw_fd, posix::F_GETFL, 0) };
    if flags < 0
        || unsafe { posix::fcntl_int(raw_fd, posix::F_SETFL, flags | posix::O_NONBLOCK) } < 0
    {
        let err = Errno::get() as i32;
        unsafe { posix::close(raw_fd) };
        return Err(UnixDatagramCreationError::UnknownError(err));
    }

    match SHARED_UNBOUND_DATAGRAM_SENDER_FD.compare_exchange(
        -1,
        raw_fd,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => Ok(raw_fd),
        Err(winner) => {
            unsafe { posix::close(raw_fd) };
            Ok(winner)
        }
    }
}

/// A lightweight sender handle that reuses one process-wide unbound non-blocking
/// `AF_UNIX` `SOCK_DGRAM` socket and delivers datagrams with `sendto(2)`.
///
/// Using a single shared unbound socket avoids opening one file descriptor per
/// destination listener while preserving non-blocking datagram delivery semantics.
/// Unlike a connected socket (which binds to the receiver's kernel socket inode),
/// `sendto(2)` resolves the destination path on each send; callers relying on
/// unique per-listener paths (such as iceoryx2's `UniqueListenerId`) do not
/// reuse socket paths across distinct listeners.
#[cfg(unix)]
#[derive(Debug)]
pub struct SharedUnixDatagramSender {
    shared_fd: FileDescriptor,
    name: FilePath,
    addr: posix::sockaddr_un,
    addr_len: posix::socklen_t,
}

#[cfg(unix)]
impl Abandonable for SharedUnixDatagramSender {
    unsafe fn abandon_in_place(_this: NonNull<Self>) {
        // The underlying socket is process-wide and intentionally never closed per handle.
    }
}

#[cfg(unix)]
impl FileDescriptorBased for SharedUnixDatagramSender {
    fn file_descriptor(&self) -> &FileDescriptor {
        &self.shared_fd
    }
}

#[cfg(unix)]
impl SynchronousMultiplexing for SharedUnixDatagramSender {}

#[cfg(unix)]
impl SharedUnixDatagramSender {
    /// Opens a shared unbound sender targeting the bound unix datagram socket at `name`.
    pub fn open(name: &FilePath) -> Result<Self, UnixDatagramSenderCreationError> {
        let origin = "SharedUnixDatagramSender::open()";
        let msg = "Unable to open shared unix datagram sender";

        #[cfg(target_os = "android")]
        let (addr, addr_len) = match create_android_socket_address(name) {
            Some(v) => v,
            None => {
                fail!(from origin, with UnixDatagramSenderCreationError::from(UnixDatagramCreationError::SocketNameTooLong),
                    "{msg} since \"{name}\" exceeds the maximum socket path length.");
            }
        };

        #[cfg(not(target_os = "android"))]
        let (addr, addr_len) = {
            if name.len() > UNIX_DOMAIN_SOCKET_PATH_LENGTH {
                fail!(from origin, with UnixDatagramSenderCreationError::from(UnixDatagramCreationError::SocketNameTooLong),
                    "{msg} since \"{name}\" exceeds the maximum socket path length of {}.", UNIX_DOMAIN_SOCKET_PATH_LENGTH);
            }
            match Metadata::does_exist(&name.into(), origin, msg, FileType::Socket) {
                Ok(true) => {}
                Ok(false) => {
                    fail!(from origin, with UnixDatagramSenderCreationError::DoesNotExist,
                        "{msg} since unix datagram socket \"{name}\" does not exist.");
                }
                Err(MetadataFromPathError::InsufficientPermissions) => {
                    fail!(from origin, with UnixDatagramSenderCreationError::InsufficientPermissions,
                        "{msg} due to insufficient permissions for \"{name}\".");
                }
                Err(e) => {
                    fail!(from origin, with UnixDatagramSenderCreationError::UnknownError(0),
                        "{msg} due to metadata lookup failure for \"{name}\" ({e:?}).");
                }
            }
            let mut socket_address = posix::sockaddr_un::new_zeroed();
            socket_address.sun_family = posix::AF_UNIX;
            unsafe {
                posix::strncpy(
                    socket_address.sun_path.as_mut_ptr(),
                    name.as_c_str(),
                    name.len(),
                );
            }
            (socket_address, size_of::<posix::sockaddr_un>() as posix::socklen_t)
        };

        let raw_fd = match get_or_init_shared_unbound_datagram_sender_fd() {
            Ok(fd) => fd,
            Err(e) => {
                fail!(from origin, with UnixDatagramSenderCreationError::from(e),
                    "{msg} since the process-wide unbound socket could not be created ({e:?}).");
            }
        };
        let shared_fd = unsafe { FileDescriptor::non_owning_new_unchecked(raw_fd) };

        Ok(Self {
            shared_fd,
            name: *name,
            addr,
            addr_len,
        })
    }

    /// Returns the destination socket path.
    pub fn name(&self) -> &FilePath {
        &self.name
    }

    /// Tries to send `data` to the destination socket without blocking.
    pub fn try_send(&self, data: &[u8]) -> Result<bool, UnixDatagramSendError> {
        let bytes_sent = unsafe {
            posix::sendto(
                self.shared_fd.native_handle(),
                data.as_ptr() as *const posix::void,
                data.len(),
                0,
                (&self.addr as *const posix::sockaddr_un).cast::<posix::sockaddr>(),
                self.addr_len,
            )
        };

        let msg = "Unable to send message";
        if bytes_sent < 0 {
            handle_errno!(UnixDatagramSendError, from self,
                success Errno::EAGAIN => false,
                Errno::ENOENT => (ConnectionRefused, "{} since the destination socket no longer exists.", msg),
                Errno::ECONNRESET => (ConnectionReset, "{} since the connection was reset by peer.", msg),
                Errno::ECONNREFUSED => (ConnectionRefused, "{} since the connection was refused by peer.", msg),
                Errno::EINTR => (Interrupt, "{} since an interrupt signal was received.", msg),
                Errno::EMSGSIZE => (MessageTooLarge, "{} since the message size of {} bytes is too large to be send in one package.", msg, data.len()),
                Errno::EIO => (IOerror, "{} since an I/O error occurred while writing to the file system.", msg),
                Errno::EACCES => (InsufficientPermissions, "{} due to insufficient permissions.", msg),
                Errno::EPERM => (InsufficientPermissions, "{} due to insufficient permissions.", msg),
                Errno::ENOBUFS => (InsufficientResources, "{} due to insufficient resources.", msg),
                Errno::ENOMEM => (InsufficientMemory, "{} due to insufficient memory.", msg),
                Errno::ENOTCONN => (NotConnected, "{} since the socket is not yet connected.", msg),
                v => (UnknownError(v as i32), "{} since an unknown error occurred ({}).", msg, v)
            );
        }

        if data.len() != bytes_sent as usize {
            fail!(from self, with UnixDatagramSendError::MessagePartiallySend(bytes_sent as u64),
                "{} since only parts of the message of length {}. {} bytes were sent and {} remain unsent.",
                msg, data.len(), bytes_sent, data.len() - bytes_sent as usize);
        }

        Ok(true)
    }
}
