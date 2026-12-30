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

#![cfg(unix)]

// Provides the default logger the log crate links against.
extern crate iceoryx2_bb_loggers;

use iceoryx2_bb_container::semantic_string::SemanticString;
use iceoryx2_bb_posix::config::UNIX_DOMAIN_SOCKET_PATH_LENGTH;
use iceoryx2_bb_posix::creation_mode::CreationMode;
use iceoryx2_bb_posix::file_descriptor::FileDescriptorBased;
use iceoryx2_bb_posix::permission::Permission;
use iceoryx2_bb_posix::unix_datagram_socket::{
    SharedUnixDatagramSender, UnixDatagramCreationError, UnixDatagramReceiverBuilder,
    UnixDatagramSendError, UnixDatagramSenderCreationError,
};
use iceoryx2_bb_system_types::file_path::FilePath;

// The posix platform layer does not wrap these calls, so the fork test declares them itself.
unsafe extern "C" {
    fn fork() -> i32;
    fn _exit(status: i32) -> !;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
}

fn unique_socket_path(tag: &str) -> FilePath {
    let p = format!("/tmp/iox2_shared_uds_{}_{}.sock", std::process::id(), tag);
    let _ = std::fs::remove_file(&p);
    FilePath::new(p.as_bytes()).expect("valid FilePath")
}

#[test]
fn shared_sender_reuses_one_fd_and_reports_receiver_gone() {
    let p1 = unique_socket_path("gone1");
    let p2 = unique_socket_path("gone2");

    let r1 = UnixDatagramReceiverBuilder::new(&p1)
        .permission(Permission::OWNER_READ_WRITE)
        .creation_mode(CreationMode::PurgeAndCreate)
        .create()
        .expect("create r1");
    let r2 = UnixDatagramReceiverBuilder::new(&p2)
        .permission(Permission::OWNER_READ_WRITE)
        .creation_mode(CreationMode::PurgeAndCreate)
        .create()
        .expect("create r2");

    let s1 = SharedUnixDatagramSender::open(&p1).expect("open s1");
    let s2 = SharedUnixDatagramSender::open(&p2).expect("open s2");
    assert_eq!(
        unsafe { s1.file_descriptor().native_handle() },
        unsafe { s2.file_descriptor().native_handle() },
        "both handles must share one unbound socket fd"
    );

    assert!(s1.try_send(&[1u8]).unwrap());
    let mut buf = [0u8; 4];
    assert_eq!(r1.try_receive(&mut buf).unwrap(), 1);
    assert_eq!(buf[0], 1);

    drop(r1);
    let err = s1
        .try_send(&[2u8])
        .expect_err("send after receiver drop must fail");
    assert_eq!(err, UnixDatagramSendError::ConnectionRefused);

    // Other receiver still works on the same shared fd
    assert!(s2.try_send(&[3u8]).unwrap());
    assert_eq!(r2.try_receive(&mut buf).unwrap(), 1);
    assert_eq!(buf[0], 3);
    drop(r2);
}

#[test]
fn shared_sender_path_replacement_delivers_to_new_receiver_at_same_path() {
    // Documented difference vs connected socket: path-based sendto() resolves the
    // destination path on each call, so replacing a receiver at the exact same path
    // delivers to the replacement receiver. (iceoryx2 listeners use UniqueListenerId
    // paths and do not reuse paths across distinct listeners.)
    let p = unique_socket_path("replace");
    let r1 = UnixDatagramReceiverBuilder::new(&p)
        .permission(Permission::OWNER_READ_WRITE)
        .creation_mode(CreationMode::PurgeAndCreate)
        .create()
        .expect("create r1");
    let s = SharedUnixDatagramSender::open(&p).expect("open s");
    drop(r1);

    let r2 = UnixDatagramReceiverBuilder::new(&p)
        .permission(Permission::OWNER_READ_WRITE)
        .creation_mode(CreationMode::PurgeAndCreate)
        .create()
        .expect("create r2 at same path");

    assert!(s.try_send(&[9u8]).unwrap());
    let mut buf = [0u8; 4];
    assert_eq!(r2.try_receive(&mut buf).unwrap(), 1);
    assert_eq!(buf[0], 9);
    drop(r2);
}

#[test]
fn shared_sender_handles_full_queue_nonblocking() {
    let p = unique_socket_path("fullq");
    let _r = UnixDatagramReceiverBuilder::new(&p)
        .permission(Permission::OWNER_READ_WRITE)
        .creation_mode(CreationMode::PurgeAndCreate)
        .create()
        .expect("create receiver");
    let s = SharedUnixDatagramSender::open(&p).expect("open sender");

    let payload = [0xABu8; 512];
    let mut saw_backpressure = false;
    for _ in 0..100_000 {
        match s.try_send(&payload) {
            Ok(true) => continue,
            Ok(false) | Err(UnixDatagramSendError::InsufficientResources) => {
                saw_backpressure = true;
                break;
            }
            Err(e) => panic!("unexpected send error while filling queue: {e:?}"),
        }
    }
    assert!(
        saw_backpressure,
        "expected non-blocking EAGAIN/ENOBUFS on full receiver queue"
    );
}

#[test]
fn shared_sender_rejects_overlong_path_and_missing_socket() {
    let missing = unique_socket_path("missing");
    assert_eq!(
        SharedUnixDatagramSender::open(&missing).unwrap_err(),
        UnixDatagramSenderCreationError::DoesNotExist
    );

    let long_bytes = vec![b'a'; UNIX_DOMAIN_SOCKET_PATH_LENGTH + 5];
    let mut raw = b"/tmp/".to_vec();
    raw.extend_from_slice(&long_bytes);
    if let Ok(long_path) = FilePath::new(&raw) {
        assert_eq!(
            SharedUnixDatagramSender::open(&long_path).unwrap_err(),
            UnixDatagramSenderCreationError::from(UnixDatagramCreationError::SocketNameTooLong)
        );
    }
}

#[test]
fn shared_sender_works_across_fork_and_threads() {
    let p = unique_socket_path("fork_thr");
    let r = UnixDatagramReceiverBuilder::new(&p)
        .permission(Permission::OWNER_READ_WRITE)
        .creation_mode(CreationMode::PurgeAndCreate)
        .create()
        .expect("create receiver");
    let s = SharedUnixDatagramSender::open(&p).expect("open sender");

    // Multi-thread concurrent sends
    let s_arc = std::sync::Arc::new(s);
    let mut handles = Vec::new();
    for t in 0..4u8 {
        let sc = s_arc.clone();
        handles.push(std::thread::spawn(move || {
            assert!(sc.try_send(&[t + 10]).unwrap());
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Fork test: child sends on inherited unbound socket fd without disrupting parent
    let pid = unsafe { fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let ok = s_arc.try_send(&[99u8]).unwrap_or(false);
        unsafe { _exit(if ok { 0 } else { 1 }) };
    }
    let mut status = 0;
    assert_eq!(
        unsafe { waitpid(pid, &mut status, 0) },
        pid,
        "waiting for the child failed"
    );
    assert_eq!(status, 0, "child send after fork failed");
    assert!(s_arc.try_send(&[100u8]).unwrap());

    let mut received = Vec::new();
    let mut buf = [0u8; 4];
    for _ in 0..6 {
        let n = r.try_receive(&mut buf).unwrap();
        assert_eq!(n, 1);
        received.push(buf[0]);
    }
    received.sort();
    assert_eq!(received, vec![10, 11, 12, 13, 99, 100]);
    drop(r);
}
