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
use std::sync::Barrier;
use std::time::Duration;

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

    let lock_files = env.find_files_with_suffix(".service_lock");
    assert_eq!(lock_files.len(), 1, "expected 1 .service_lock file");
    let lock_path = lock_files[0].clone();

    assert_eq!(
        env.find_files_with_suffix(".service_tag").len(),
        1,
        "expected 1 .service_tag file before drop"
    );

    let lock_acquired = Barrier::new(2);
    let drop_finished = Barrier::new(2);
    let mut live_creator_identity = None;

    std::thread::scope(|s| {
        let lock_acquired_ref = &lock_acquired;
        let drop_finished_ref = &drop_finished;
        let svc_path_ref = &svc_path;
        let lock_path_ref = &lock_path;
        let live_id_ref = &mut live_creator_identity;

        s.spawn(move || {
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

            lock_acquired_ref.wait();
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

        lock_acquired.wait();
        // Hits ServiceState::drop() -> NoMoreOwners -> try_lock_with_timeout -> Err(Busy).
        drop(svc);
        drop_finished.wait();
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
