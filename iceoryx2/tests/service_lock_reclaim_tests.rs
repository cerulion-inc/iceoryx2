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

use core::time::Duration;
use iceoryx2::config::Config;
use iceoryx2::node::NodeState;
use iceoryx2::prelude::*;
use iceoryx2::service::builder::publish_subscribe::{
    PublishSubscribeCreateError, PublishSubscribeOpenError,
};
use iceoryx2::service::messaging_pattern::MessagingPattern;
use iceoryx2::service::service_hash::ServiceHash;
use iceoryx2_bb_concurrency::atomic::{AtomicUsize, Ordering};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};

struct ReclaimTestEnv {
    root: PathBuf,
    prefix: String,
    config: Config,
}

impl ReclaimTestEnv {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = std::env::temp_dir().join(format!("iox2_lock_reclaim_{tag}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create root");
        let prefix = format!("lr_{pid}_{id}_");

        let mut config = Config::default();
        config
            .global
            .set_root_path(&root.to_str().unwrap().try_into().unwrap());
        config.global.prefix = prefix.as_str().try_into().unwrap();
        config.global.node.cleanup_dead_nodes_on_creation = false;
        config.global.node.cleanup_dead_nodes_on_destruction = false;
        config.global.service.cleanup_dead_nodes_on_open = false;
        config.global.creation_timeout = Duration::from_secs(2);

        Self {
            root,
            prefix,
            config,
        }
    }

    fn services_dir(&self) -> PathBuf {
        self.root.join("services")
    }

    fn lock_files(&self) -> Vec<PathBuf> {
        let Ok(entries) = fs::read_dir(self.services_dir()) else {
            return Vec::new();
        };
        entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.ends_with(".service_lock"))
                    .unwrap_or(false)
            })
            .collect()
    }

    fn service_files(&self) -> Vec<PathBuf> {
        let Ok(entries) = fs::read_dir(self.services_dir()) else {
            return Vec::new();
        };
        entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.ends_with(".service"))
                    .unwrap_or(false)
            })
            .collect()
    }

    fn lock_path_for_hash(&self, hash: &ServiceHash) -> PathBuf {
        self.services_dir()
            .join(format!("{}{}.service_lock", self.prefix, hash.as_str()))
    }

    fn service_path_for_hash(&self, hash: &ServiceHash) -> PathBuf {
        self.services_dir()
            .join(format!("{}{}.service", self.prefix, hash.as_str()))
    }

    fn hash_for(name: &ServiceName) -> ServiceHash {
        ServiceHash::new::<<ipc::Service as iceoryx2::service::Service>::ServiceNameHasher>(
            name,
            MessagingPattern::PublishSubscribe,
        )
    }

    fn spawn_dead_node_helper(&self, mode: &str, service_name: &str) {
        let exe = std::env::current_exe().expect("current_exe");
        let status = Command::new(exe)
            .arg("--exact")
            .arg("dead_node_helper_entrypoint")
            .arg("--nocapture")
            .env("IOX2_RECLAIM_HELPER_MODE", mode)
            .env("IOX2_RECLAIM_ROOT", self.root.to_str().unwrap())
            .env("IOX2_RECLAIM_PREFIX", &self.prefix)
            .env("IOX2_RECLAIM_SERVICE", service_name)
            .status()
            .expect("spawn dead_node_helper");
        assert!(
            !status.success(),
            "helper mode {mode} should terminate via SIGKILL/abort without dropping node"
        );
    }

    fn cleanup_all_dead_nodes_via_list(&self) -> usize {
        let mut cleaned = 0usize;
        Node::<ipc::Service>::list(&self.config, |state| {
            if let NodeState::Dead(view) = state {
                view.blocking_remove_stale_resources(Duration::ZERO)
                    .expect("blocking_remove_stale_resources");
                cleaned += 1;
            }
            CallbackProgression::Continue
        })
        .expect("Node::list");
        cleaned
    }
}

impl Drop for ReclaimTestEnv {
    fn drop(&mut self) {
        // Restore writable permissions on any node dirs in case a test panicked mid-way.
        if let Ok(entries) = fs::read_dir(self.root.join("nodes")) {
            for entry in entries.flatten() {
                if entry.path().is_dir() {
                    let _ = fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o700));
                }
            }
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn dead_node_helper_entrypoint() {
    let Ok(mode) = std::env::var("IOX2_RECLAIM_HELPER_MODE") else {
        return;
    };
    let root = PathBuf::from(std::env::var("IOX2_RECLAIM_ROOT").unwrap());
    let prefix = std::env::var("IOX2_RECLAIM_PREFIX").unwrap();
    let svc_name_str = std::env::var("IOX2_RECLAIM_SERVICE").unwrap();

    let mut config = Config::default();
    config
        .global
        .set_root_path(&root.to_str().unwrap().try_into().unwrap());
    config.global.prefix = prefix.as_str().try_into().unwrap();
    config.global.node.cleanup_dead_nodes_on_creation = false;
    config.global.node.cleanup_dead_nodes_on_destruction = false;
    config.global.service.cleanup_dead_nodes_on_open = false;

    let node = NodeBuilder::new()
        .config(&config)
        .create::<ipc::Service>()
        .expect("helper create node");
    let svc_name: ServiceName = svc_name_str.as_str().try_into().expect("svc name");
    let hash = ReclaimTestEnv::hash_for(&svc_name);
    let services_dir = root.join("services");
    let service_path = services_dir.join(format!("{prefix}{}.service", hash.as_str()));
    let lock_path = services_dir.join(format!("{prefix}{}.service_lock", hash.as_str()));

    match mode.as_str() {
        "create_and_die" => {
            let svc = node
                .service_builder(&svc_name)
                .publish_subscribe::<u64>()
                .create()
                .expect("helper create service");
            std::mem::forget(svc);
            std::mem::forget(node);
            std::process::abort();
        }
        "tag_and_missing_service_and_die" => {
            let svc = node
                .service_builder(&svc_name)
                .publish_subscribe::<u64>()
                .create()
                .expect("helper create service");
            // Remove .service while leaving .service_tag and .service_lock intact to force
            // the StaticServiceConfigState::Missing early return in remove_node_from_service.
            fs::remove_file(&service_path).expect("remove .service");
            assert!(
                lock_path.exists(),
                ".service_lock should exist before crash"
            );
            std::mem::forget(svc);
            std::mem::forget(node);
            std::process::abort();
        }
        "tag_and_unfinished_service_and_die" => {
            let svc = node
                .service_builder(&svc_name)
                .publish_subscribe::<u64>()
                .create()
                .expect("helper create service");
            // Turn .service into an unfinished 0o600 file to force the
            // StaticServiceConfigState::Unfinished path in remove_node_from_service.
            fs::set_permissions(&service_path, fs::Permissions::from_mode(0o600))
                .expect("chmod 0600 .service");
            assert!(
                lock_path.exists(),
                ".service_lock should exist before crash"
            );
            std::mem::forget(svc);
            std::mem::forget(node);
            std::process::abort();
        }
        "node_only_no_tags_and_die" => {
            std::mem::forget(node);
            std::process::abort();
        }
        other => panic!("unknown helper mode: {other}"),
    }
}

#[test]
fn last_owner_close_reclaims_service_lock_and_preserves_while_owners_remain() {
    let env = ReclaimTestEnv::new("last_owner_close");
    let node1 = NodeBuilder::new()
        .config(&env.config)
        .create::<ipc::Service>()
        .expect("node1");
    let node2 = NodeBuilder::new()
        .config(&env.config)
        .create::<ipc::Service>()
        .expect("node2");

    let svc_name: ServiceName = "reclaim/last_owner".try_into().unwrap();
    let svc1 = node1
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("create");
    let svc2 = node2
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .open()
        .expect("open");

    assert_eq!(env.lock_files().len(), 1);
    assert_eq!(env.service_files().len(), 1);

    // First owner drops: service still has an owner, so .service and .service_lock must remain.
    drop(svc1);
    assert_eq!(env.service_files().len(), 1);
    assert_eq!(
        env.lock_files().len(),
        1,
        ".service_lock must remain while another owner holds the service"
    );

    // Last owner drops: both .service and .service_lock must be gone.
    drop(svc2);
    assert_eq!(env.service_files().len(), 0);
    assert_eq!(
        env.lock_files().len(),
        0,
        "no .service_lock files may remain after last-owner close"
    );
}

#[test]
fn dead_node_cleanup_reclaims_service_lock_across_normal_missing_and_unfinished_paths() {
    for mode in [
        "create_and_die",
        "tag_and_missing_service_and_die",
        "tag_and_unfinished_service_and_die",
    ] {
        let env = ReclaimTestEnv::new(&format!("dead_{mode}"));
        let svc_name = format!("reclaim/dead/{mode}");
        env.spawn_dead_node_helper(mode, &svc_name);

        assert_eq!(
            env.lock_files().len(),
            1,
            "{mode}: expected 1 .service_lock before dead-node cleanup"
        );

        let cleaned = env.cleanup_all_dead_nodes_via_list();
        assert_eq!(cleaned, 1, "{mode}: expected 1 dead node cleaned");
        assert_eq!(
            env.service_files().len(),
            0,
            "{mode}: expected 0 .service files after cleanup"
        );
        assert_eq!(
            env.lock_files().len(),
            0,
            "{mode}: no .service_lock files may remain after dead-node cleanup"
        );
    }
}

#[test]
fn failed_creation_reclaims_service_lock_when_no_service_exists() {
    let env = ReclaimTestEnv::new("failed_create");
    let node = NodeBuilder::new()
        .config(&env.config)
        .create::<ipc::Service>()
        .expect("node");

    // Locate the node's directory and make it read-only so create_service_tag fails
    // AFTER BuilderWithServiceType::create acquires ServiceLockGuard.
    let node_dirs: Vec<PathBuf> = fs::read_dir(env.root.join("nodes"))
        .expect("read nodes dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    assert_eq!(node_dirs.len(), 1, "expected 1 node directory");
    let node_dir = &node_dirs[0];
    fs::set_permissions(node_dir, fs::Permissions::from_mode(0o500)).expect("chmod 0500 node_dir");

    let svc_name: ServiceName = "reclaim/failed_create".try_into().unwrap();
    let res = node
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create();

    // Restore permissions before asserting so drop always cleans up.
    fs::set_permissions(node_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700 node_dir");

    assert!(
        res.is_err(),
        "create() must fail when node dir is read-only"
    );
    assert_eq!(env.service_files().len(), 0);
    assert_eq!(
        env.lock_files().len(),
        0,
        "no .service_lock files may remain after failed creation"
    );

    // Also verify that AlreadyExists on an existing service does NOT unlink its .service_lock.
    let live_svc = node
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("create live service");
    assert_eq!(env.lock_files().len(), 1);

    let dup_res = node
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create();
    assert!(matches!(
        dup_res,
        Err(PublishSubscribeCreateError::AlreadyExists)
    ));
    assert_eq!(
        env.lock_files().len(),
        1,
        "AlreadyExists must not unlink an active service's .service_lock"
    );

    drop(live_svc);
    assert_eq!(env.lock_files().len(), 0);
}

#[test]
fn orphan_lock_sweep_via_dead_node_cleanup_respects_live_busy_and_symlink_locks() {
    let env = ReclaimTestEnv::new("orphan_dead_cleanup");
    let live_node = NodeBuilder::new()
        .config(&env.config)
        .create::<ipc::Service>()
        .expect("live node");

    // 1. Live service whose .service_lock MUST survive.
    let live_svc_name: ServiceName = "reclaim/orphan/live".try_into().unwrap();
    let live_svc = live_node
        .service_builder(&live_svc_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("live svc");
    let live_hash = ReclaimTestEnv::hash_for(&live_svc_name);
    let live_lock = env.lock_path_for_hash(&live_hash);
    assert!(live_lock.exists());

    // 2. Orphan .service_lock files with no .service file and no tags (simulating crash
    //    between lock creation and tag creation).
    let orphan1 = env
        .services_dir()
        .join(format!("{}orphan_hash_1.service_lock", env.prefix));
    let orphan2 = env
        .services_dir()
        .join(format!("{}orphan_hash_2.service_lock", env.prefix));
    fs::write(&orphan1, b"").expect("write orphan1");
    fs::write(&orphan2, b"").expect("write orphan2");

    // 3. Busy (held-flock) orphan .service_lock MUST NOT be unlinked.
    let busy_lock_path = env
        .services_dir()
        .join(format!("{}busy_orphan.service_lock", env.prefix));
    let busy_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&busy_lock_path)
        .expect("create busy_lock");
    busy_file.lock().expect("lock busy_lock");

    // 4. Symlink at a .service_lock path MUST NOT be unlinked and its target MUST stay untouched.
    let victim_target = env.root.join("victim_target.txt");
    fs::write(&victim_target, b"DO_NOT_TOUCH").expect("write victim");
    let symlink_lock = env
        .services_dir()
        .join(format!("{}symlink_orphan.service_lock", env.prefix));
    symlink(&victim_target, &symlink_lock).expect("create symlink lock");

    // 5. Spawn a dead node with NO service tags, then clean it via blocking_remove_stale_resources(Duration::ZERO).
    env.spawn_dead_node_helper("node_only_no_tags_and_die", "reclaim/orphan/unused");
    let cleaned = env.cleanup_all_dead_nodes_via_list();
    assert_eq!(cleaned, 1);

    assert!(!orphan1.exists(), "orphan1 should be reclaimed");
    assert!(!orphan2.exists(), "orphan2 should be reclaimed");
    assert!(live_lock.exists(), "live service lock must survive");
    assert!(busy_lock_path.exists(), "busy lock must survive");
    assert!(
        fs::symlink_metadata(&symlink_lock).is_ok(),
        "symlink lock must not be unlinked"
    );
    assert_eq!(
        fs::read(&victim_target).expect("read victim"),
        b"DO_NOT_TOUCH",
        "symlink target must be untouched"
    );

    // Release busy lock and clean up remaining files.
    busy_file.unlock().expect("unlock busy");
    drop(busy_file);
    let _ = fs::remove_file(&symlink_lock);
    drop(live_svc);
    // Next node creation sweeps the now-unlocked busy_lock_path too.
    let _node2 = NodeBuilder::new()
        .config(&env.config)
        .create::<ipc::Service>()
        .expect("node2");
    assert_eq!(
        env.lock_files().len(),
        0,
        "all regular orphan locks should be reclaimed"
    );
}

#[test]
fn orphan_lock_sweep_on_node_creation_with_no_dead_nodes_and_is_bounded() {
    let env = ReclaimTestEnv::new("orphan_node_create");
    fs::create_dir_all(env.services_dir()).expect("mkdir services");

    // Plant 80 orphan .service_lock files (exceeds single-sweep cap of 64) with ZERO dead nodes.
    const TOTAL_ORPHANS: usize = 80;
    for i in 0..TOTAL_ORPHANS {
        let p = env
            .services_dir()
            .join(format!("{}bounded_orphan_{i:03}.service_lock", env.prefix));
        fs::write(&p, b"").expect("write orphan");
    }
    assert_eq!(env.lock_files().len(), TOTAL_ORPHANS);

    // First NodeBuilder::create (with cleanup_dead_nodes_on_creation = false) runs a bounded sweep:
    // reclaims at most 64 entries so startup cost stays bounded.
    let _n1 = NodeBuilder::new()
        .config(&env.config)
        .create::<ipc::Service>()
        .expect("n1");
    let after_first = env.lock_files().len();
    assert!(
        after_first > 0 && after_first < TOTAL_ORPHANS,
        "expected bounded sweep to reclaim a cap of entries (remaining={after_first})"
    );

    // Second NodeBuilder::create (with cleanup_dead_nodes_on_creation = true) reclaims the rest.
    let mut cfg_cleanup = env.config.clone();
    cfg_cleanup.global.node.cleanup_dead_nodes_on_creation = true;
    let _n2 = NodeBuilder::new()
        .config(&cfg_cleanup)
        .create::<ipc::Service>()
        .expect("n2");
    assert_eq!(
        env.lock_files().len(),
        0,
        "second sweep should reclaim all remaining orphan .service_lock files"
    );
}

#[test]
fn concurrent_create_close_cleanup_churn_never_returns_internal_error_or_leaks_locks() {
    let env = ReclaimTestEnv::new("concurrent_churn");
    let svc_name: ServiceName = "reclaim/concurrent/churn_one_service".try_into().unwrap();
    let hash = ReclaimTestEnv::hash_for(&svc_name);
    let service_path = env.service_path_for_hash(&hash);

    const NUM_THREADS: usize = 6;
    const ITERS: usize = 80;

    let barrier = Arc::new(Barrier::new(NUM_THREADS));
    let internal_errors = Arc::new(AtomicUsize::new(0));
    let successes = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::with_capacity(NUM_THREADS);
    for tid in 0..NUM_THREADS {
        let cfg = env.config.clone();
        let barrier = Arc::clone(&barrier);
        let internal_errors = Arc::clone(&internal_errors);
        let successes = Arc::clone(&successes);

        handles.push(std::thread::spawn(move || {
            let node = NodeBuilder::new()
                .config(&cfg)
                .create::<ipc::Service>()
                .expect("thread node");
            barrier.wait();

            for iter in 0..ITERS {
                if (tid + iter) % 5 == 0 {
                    // Interleave dead-node + orphan-lock sweeps during create/close churn.
                    let _ = node.try_cleanup_dead_nodes();
                }

                match node
                    .service_builder(&svc_name)
                    .publish_subscribe::<u64>()
                    .create()
                {
                    Ok(svc) => {
                        successes.fetch_add(1, Ordering::Relaxed);
                        std::thread::yield_now();
                        drop(svc);
                    }
                    Err(
                        PublishSubscribeCreateError::AlreadyExists
                        | PublishSubscribeCreateError::IsBeingCreatedByAnotherInstance,
                    ) => {
                        match node
                            .service_builder(&svc_name)
                            .publish_subscribe::<u64>()
                            .open()
                        {
                            Ok(svc) => {
                                successes.fetch_add(1, Ordering::Relaxed);
                                drop(svc);
                            }
                            Err(
                                PublishSubscribeOpenError::DoesNotExist
                                | PublishSubscribeOpenError::IsMarkedForDestruction
                                | PublishSubscribeOpenError::HangsInCreation,
                            ) => {}
                            Err(e) => {
                                eprintln!("unexpected open error: {e:?}");
                                internal_errors.fetch_add(1, Ordering::SeqCst);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("unexpected create error: {e:?}");
                        internal_errors.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("churn thread panicked");
    }

    assert_eq!(
        internal_errors.load(Ordering::SeqCst),
        0,
        "concurrent create/close/cleanup churn must never return InternalFailure/InternalError"
    );
    assert!(
        successes.load(Ordering::Relaxed) > 0,
        "expected successful create/open operations during churn"
    );
    assert!(
        !Path::new(&service_path).exists(),
        ".service file must not remain after all owners close"
    );
    assert_eq!(
        env.lock_files().len(),
        0,
        "no .service_lock files may remain after concurrent churn completes"
    );
}

#[test]
fn publisher_create_send_drop_churn_leaves_no_service_lock_files() {
    let env = ReclaimTestEnv::new("publisher_churn");
    let node = NodeBuilder::new()
        .config(&env.config)
        .create::<ipc::Service>()
        .expect("node");

    for idx in 0..32u64 {
        let name: ServiceName = format!("reclaim/publisher/churn_{idx}")
            .as_str()
            .try_into()
            .unwrap();
        let service = node
            .service_builder(&name)
            .publish_subscribe::<u64>()
            .create()
            .expect("create service");
        let publisher = service
            .publisher_builder()
            .create()
            .expect("create publisher");
        publisher.send_copy(idx).expect("send sample");
        drop(publisher);
        drop(service);
    }

    assert_eq!(
        env.service_files().len(),
        0,
        "no .service files may remain after publisher churn"
    );
    assert_eq!(
        env.lock_files().len(),
        0,
        "no .service_lock files may remain after publisher churn"
    );
}
