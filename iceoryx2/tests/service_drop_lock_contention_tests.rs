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

#![cfg(all(unix, feature = "std"))]

use iceoryx2::config::Config;
use iceoryx2::prelude::*;
use iceoryx2_bb_concurrency::atomic::{AtomicUsize, Ordering};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Barrier, Condvar, Mutex};
use std::time::Duration;

struct Signal {
    done: Mutex<bool>,
    cv: Condvar,
}

impl Signal {
    fn new() -> Self {
        Self {
            done: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    fn notify(&self) {
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        *done = true;
        self.cv.notify_all();
    }

    fn wait(&self) {
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        while !*done {
            done = self.cv.wait(done).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct NotifyOnDrop<'a>(&'a Signal);

impl Drop for NotifyOnDrop<'_> {
    fn drop(&mut self) {
        self.0.notify();
    }
}

static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempRoot {
    root: PathBuf,
    prefix: String,
    service_name: String,
}

impl TempRoot {
    fn new(label: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = std::env::temp_dir().join(format!("iox2_drop_lock_{label}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create temp root");
        Self {
            root,
            prefix: format!("dl_{pid}_{id}_"),
            service_name: format!("drop_lock/{label}_{pid}_{id}"),
        }
    }

    fn build_config(&self, creation_timeout: Duration) -> Config {
        let mut cfg = Config::default();
        cfg.global.set_root_path(
            &iceoryx2::prelude::Path::new(self.root.to_str().expect("utf8 root").as_bytes())
                .expect("valid path"),
        );
        cfg.global.prefix = FileName::new(self.prefix.as_bytes()).expect("valid prefix");
        cfg.global.creation_timeout = creation_timeout;
        cfg.global.node.cleanup_dead_nodes_on_creation = false;
        cfg.global.node.cleanup_dead_nodes_on_destruction = false;
        cfg
    }

    fn find_files_with_suffix(&self, suffix: &str) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![self.root.clone()];
        while let Some(dir) = stack.pop() {
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(|s| s.ends_with(suffix))
                        .unwrap_or(false)
                    {
                        out.push(p);
                    }
                }
            }
        }
        out.sort();
        out
    }

    fn find_service_lock_files(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![self.root.clone()];
        while let Some(dir) = stack.pop() {
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(|s| {
                            s.starts_with(".sl.")
                                && s.len() == 36
                                && s[4..].bytes().all(|b| b.is_ascii_hexdigit())
                        })
                        .unwrap_or(false)
                    {
                        out.push(p);
                    }
                }
            }
        }
        out.sort();
        out
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn file_identity(path: &Path) -> Option<(u64, u64)> {
    let meta = fs::symlink_metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

#[test]
fn service_drop_lock_timeout_preserves_live_creator_service_file() {
    let env = TempRoot::new("timeout_preserves_live");
    let cfg = env.build_config(Duration::from_millis(50));

    let node = NodeBuilder::new()
        .config(&cfg)
        .create::<ipc::Service>()
        .expect("create node");
    let svc = node
        .service_builder(&env.service_name.as_str().try_into().expect("service name"))
        .publish_subscribe::<u64>()
        .create()
        .expect("create service");

    let svc_files = env.find_files_with_suffix(".service");
    assert_eq!(svc_files.len(), 1, "expected 1 .service file");
    let svc_path = svc_files[0].clone();

    let lock_files = env.find_service_lock_files();
    assert_eq!(lock_files.len(), 1, "expected 1 .sl.<32-hex> lock file");
    let lock_path = lock_files[0].clone();

    assert_eq!(
        env.find_files_with_suffix(".service_tag").len(),
        1,
        "expected 1 .service_tag file before drop"
    );

    let lock_acquired = Signal::new();
    let drop_finished = Signal::new();
    let mut live_creator_identity = None;

    std::thread::scope(|s| {
        let lock_acquired_ref = &lock_acquired;
        let drop_finished_ref = &drop_finished;
        let svc_path_ref = &svc_path;
        let lock_path_ref = &lock_path;
        let live_id_ref = &mut live_creator_identity;

        s.spawn(move || {
            let _notify_acquired = NotifyOnDrop(lock_acquired_ref);

            // Hold the per-topic advisory lock as a concurrent live creator would.
            let lock_file = File::open(lock_path_ref).expect("open .service_lock");
            lock_file.lock().expect("acquire .service_lock");

            // Keep the original inode open while replacing .service so the OS cannot reuse
            // its inode number, simulating a new live creator's .service file under the lock.
            let _old_svc_hold = File::open(svc_path_ref).expect("open original .service");
            let old_id = file_identity(svc_path_ref).expect("original .service identity");
            fs::remove_file(svc_path_ref).expect("remove original .service");
            let _new_svc = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(svc_path_ref)
                .expect("create live creator .service");
            let new_id = file_identity(svc_path_ref).expect("live creator .service identity");
            assert_ne!(new_id, old_id, "replacement .service must have a new inode");
            *live_id_ref = Some(new_id);

            lock_acquired_ref.notify();
            drop_finished_ref.wait();

            // While the live creator still holds .service_lock, its .service file must survive.
            let after_id = file_identity(svc_path_ref);
            assert_eq!(
                after_id,
                Some(new_id),
                "ServiceState::drop() unlinked a live creator's .service file after lock timeout"
            );

            lock_file.unlock().expect("unlock .service_lock");
        });

        let _notify_finished = NotifyOnDrop(&drop_finished);
        lock_acquired.wait();
        // Hits ServiceState::drop() -> NoMoreOwners -> try_lock_with_timeout -> Err(Busy).
        drop(svc);
        drop_finished.notify();
    });

    assert_eq!(
        file_identity(&svc_path),
        live_creator_identity,
        "live creator .service file must still exist after dropping old ServiceState"
    );

    assert!(
        env.find_files_with_suffix(".service_tag").is_empty(),
        "dropping node's .service_tag should still be removed"
    );
    drop(node);
}

#[test]
fn service_drop_uncontended_removes_own_service_file() {
    let env = TempRoot::new("uncontended_removes");
    let cfg = env.build_config(Duration::from_millis(50));

    let node = NodeBuilder::new()
        .config(&cfg)
        .create::<ipc::Service>()
        .expect("create node");
    let svc = node
        .service_builder(&env.service_name.as_str().try_into().expect("service name"))
        .publish_subscribe::<u64>()
        .create()
        .expect("create service");

    assert_eq!(env.find_files_with_suffix(".service").len(), 1);

    assert_eq!(env.find_files_with_suffix(".service_tag").len(), 1);

    drop(svc);

    assert!(
        env.find_files_with_suffix(".service").is_empty(),
        "uncontended drop must remove its own .service file"
    );

    assert!(
        env.find_files_with_suffix(".service_tag").is_empty(),
        "uncontended drop must remove its own .service_tag file"
    );
    drop(node);
}

#[test]
fn service_drop_lock_timeout_with_original_service_file_cleans_up_on_node_drop() {
    let env = TempRoot::new("timeout_original_node_drop");
    let cfg = env.build_config(Duration::from_millis(50));

    let node = NodeBuilder::new()
        .config(&cfg)
        .create::<ipc::Service>()
        .expect("create node");
    let svc_name: ServiceName = env.service_name.as_str().try_into().expect("service name");
    let svc = node
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("create service");

    let lock_files = env.find_service_lock_files();
    assert_eq!(lock_files.len(), 1, "expected 1 .sl.<32-hex> lock file");
    let lock_path = lock_files[0].clone();

    let lock_acquired = Signal::new();
    let drop_finished = Signal::new();

    std::thread::scope(|s| {
        let lock_acquired_ref = &lock_acquired;
        let drop_finished_ref = &drop_finished;
        let lock_path_ref = &lock_path;

        s.spawn(move || {
            let _notify_acquired = NotifyOnDrop(lock_acquired_ref);
            let lock_file = File::open(lock_path_ref).expect("open .service_lock");
            lock_file.lock().expect("acquire .service_lock");
            lock_acquired_ref.notify();
            drop_finished_ref.wait();
            lock_file.unlock().expect("unlock .service_lock");
        });

        let _notify_finished = NotifyOnDrop(&drop_finished);
        lock_acquired.wait();
        // Original .service is untouched while lock is held -> timeout defers cleanup.
        drop(svc);
        drop_finished.notify();
    });

    assert_eq!(
        env.find_files_with_suffix(".service").len(),
        1,
        "original .service remains until lock is released"
    );
    assert_eq!(
        env.find_files_with_suffix(".service_tag").len(),
        1,
        ".service_tag must be retained while original .service cleanup is deferred"
    );

    // Once lock is released, normal node drop retries deferred cleanup and removes .service + .service_tag.
    drop(node);

    assert!(
        env.find_files_with_suffix(".service").is_empty(),
        "deferred cleanup on node drop must remove orphaned .service file"
    );
    assert!(
        env.find_files_with_suffix(".service_tag").is_empty(),
        "deferred cleanup on node drop must remove .service_tag file"
    );

    // Subsequent create on the same topic name must succeed immediately.
    let node2 = NodeBuilder::new()
        .config(&cfg)
        .create::<ipc::Service>()
        .expect("create second node");
    let svc2 = node2
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("recreate service after deferred cleanup");
    drop(svc2);
    drop(node2);
}

#[test]
fn service_drop_lock_timeout_across_node_drop_preserves_node_record() {
    let env = TempRoot::new("timeout_across_node_drop");
    let cfg = env.build_config(Duration::from_millis(50));

    let node = NodeBuilder::new()
        .config(&cfg)
        .create::<ipc::Service>()
        .expect("create node");
    let svc_name: ServiceName = env.service_name.as_str().try_into().expect("service name");
    let svc = node
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("create service");

    let lock_files = env.find_service_lock_files();
    assert_eq!(lock_files.len(), 1, "expected 1 .sl.<32-hex> lock file");
    let lock_path = lock_files[0].clone();

    let lock_acquired = Signal::new();
    let node_dropped = Signal::new();

    std::thread::scope(|s| {
        let lock_acquired_ref = &lock_acquired;
        let node_dropped_ref = &node_dropped;
        let lock_path_ref = &lock_path;

        s.spawn(move || {
            let _notify_acquired = NotifyOnDrop(lock_acquired_ref);
            let lock_file = File::open(lock_path_ref).expect("open .service_lock");
            lock_file.lock().expect("acquire .service_lock");
            lock_acquired_ref.notify();
            node_dropped_ref.wait();
            lock_file.unlock().expect("unlock .service_lock");
        });

        let _notify_dropped = NotifyOnDrop(&node_dropped);
        lock_acquired.wait();
        drop(svc);
        drop(node);
        node_dropped.notify();
    });

    assert_eq!(
        env.find_files_with_suffix(".service").len(),
        1,
        "original .service must still be present"
    );
    assert_eq!(
        env.find_files_with_suffix(".service_tag").len(),
        1,
        ".service_tag must be preserved when node drop cannot acquire lock"
    );
    assert!(
        !env.find_files_with_suffix(".node_monitor").is_empty(),
        "node monitoring record must be preserved so dead-node cleanup can reclaim .service"
    );

    // Monitoring token must have been released (abandoned, not forgotten) so dead-node
    // cleanup can reclaim the node and its orphaned .service file in the same process.
    let mut cleaned_dead_nodes = 0usize;
    Node::<ipc::Service>::list(&cfg, |state| {
        if let NodeState::Dead(view) = state {
            view.try_remove_stale_resources()
                .expect("dead-node cleanup must reclaim node with released monitoring token");
            cleaned_dead_nodes += 1;
        }
        CallbackProgression::Continue
    })
    .expect("list nodes");
    assert_eq!(
        cleaned_dead_nodes, 1,
        "expected preserved dead node to be reclaimed"
    );
    assert!(
        env.find_files_with_suffix(".service").is_empty(),
        "orphaned .service must be removed by dead-node cleanup"
    );
    assert!(
        env.find_files_with_suffix(".service_tag").is_empty(),
        ".service_tag must be removed by dead-node cleanup"
    );

    let node2 = NodeBuilder::new()
        .config(&cfg)
        .create::<ipc::Service>()
        .expect("create second node");
    let svc2 = node2
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("recreate service after dead-node cleanup");
    drop(svc2);
    drop(node2);
}

#[test]
fn service_drop_waiting_on_lock_does_not_block_other_service_creation_on_same_node() {
    let env = TempRoot::new("drop_no_mutex_inversion");
    let cfg = env.build_config(Duration::from_millis(300));

    let node = NodeBuilder::new()
        .config(&cfg)
        .create::<ipc_threadsafe::Service>()
        .expect("create threadsafe node");
    let svc1_name: ServiceName = env.service_name.as_str().try_into().expect("service1 name");
    let svc2_name: ServiceName = format!("{}_other", env.service_name)
        .as_str()
        .try_into()
        .expect("service2 name");

    let svc1 = node
        .service_builder(&svc1_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("create svc1");

    let lock_files = env.find_service_lock_files();
    assert_eq!(
        lock_files.len(),
        1,
        "expected 1 .sl.<32-hex> lock file for svc1"
    );
    let lock1_path = lock_files[0].clone();

    let lock_held = Signal::new();
    let svc2_created = Signal::new();
    let drop_started = Signal::new();

    std::thread::scope(|s| {
        let lock_held_ref = &lock_held;
        let svc2_created_ref = &svc2_created;
        let lock1_path_ref = &lock1_path;
        s.spawn(move || {
            let _notify_held = NotifyOnDrop(lock_held_ref);
            let lock_file = File::open(lock1_path_ref).expect("open svc1 .service_lock");
            lock_file.lock().expect("lock svc1 .service_lock");
            lock_held_ref.notify();
            svc2_created_ref.wait();
            lock_file.unlock().expect("unlock svc1 .service_lock");
        });

        let _notify_svc2_created = NotifyOnDrop(&svc2_created);
        lock_held.wait();

        let drop_started_ref = &drop_started;
        let dropper = s.spawn(move || {
            let _notify_started = NotifyOnDrop(drop_started_ref);
            drop_started_ref.notify();
            drop(svc1);
        });

        drop_started.wait();
        std::thread::sleep(Duration::from_millis(30));

        // Creating an unrelated service on the same node must not block on svc1's lock timeout.
        let start = std::time::Instant::now();
        let svc2_res = node
            .service_builder(&svc2_name)
            .publish_subscribe::<u64>()
            .create();
        let elapsed = start.elapsed();

        // Release the lock-holder thread before asserting so any failure cannot hang the scope.
        svc2_created.notify();
        dropper.join().expect("join dropper");

        let svc2 = svc2_res.expect("create svc2 while svc1 drop waits on its service lock");
        assert!(
            elapsed < Duration::from_millis(200),
            "creating svc2 waited on registered_services mutex held by svc1 drop ({elapsed:?})",
        );
        drop(svc2);
    });

    drop(node);
}

#[test]
fn abandoned_service_does_not_keep_abandoned_node_alive() {
    use iceoryx2_bb_elementary_traits::testing::abandonable::Abandonable;

    let env = TempRoot::new("abandoned_svc_node_dead");
    let cfg = env.build_config(Duration::from_millis(200));

    let node = NodeBuilder::new()
        .config(&cfg)
        .create::<ipc::Service>()
        .expect("create node");
    let svc_name: ServiceName = env.service_name.as_str().try_into().expect("service name");
    let svc = node
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("create service");

    svc.abandon();
    node.abandon();

    let mut cleaned_dead_nodes = 0usize;
    Node::<ipc::Service>::list(&cfg, |state| {
        if let NodeState::Dead(view) = state {
            view.try_remove_stale_resources()
                .expect("dead-node cleanup must reclaim abandoned node");
            cleaned_dead_nodes += 1;
        }
        CallbackProgression::Continue
    })
    .expect("list nodes");
    assert_eq!(
        cleaned_dead_nodes, 1,
        "abandoned service must not leak a SharedNode reference keeping the node alive"
    );
}

#[test]
fn same_node_concurrent_drop_and_reopen_preserves_service_tag() {
    let env = TempRoot::new("concurrent_drop_reopen_tag");
    let cfg = env.build_config(Duration::from_millis(500));

    let node = NodeBuilder::new()
        .config(&cfg)
        .create::<ipc_threadsafe::Service>()
        .expect("create threadsafe node");
    let svc_name: ServiceName = env.service_name.as_str().try_into().expect("service name");

    for _ in 0..40 {
        let svc1 = node
            .service_builder(&svc_name)
            .publish_subscribe::<u64>()
            .open_or_create()
            .expect("initial create");
        let start = Barrier::new(2);
        let svc2 = std::thread::scope(|s| {
            let start_ref = &start;
            let node_ref = &node;
            let svc_name_ref = &svc_name;
            let handle = s.spawn(move || {
                start_ref.wait();
                node_ref
                    .service_builder(svc_name_ref)
                    .publish_subscribe::<u64>()
                    .open_or_create()
                    .expect("concurrent reopen")
            });
            start.wait();
            drop(svc1);
            handle.join().expect("join reopen thread")
        });

        assert_eq!(
            env.find_files_with_suffix(".service_tag").len(),
            1,
            "reopened service on the same node lost its .service_tag"
        );
        drop(svc2);
    }
    drop(node);
}
