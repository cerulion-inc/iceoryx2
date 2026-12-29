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
use std::fs;
use std::os::unix::fs::PermissionsExt;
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

    fn sha256_hex(data: &[u8]) -> String {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut h: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let bit_len = (data.len() as u64).wrapping_mul(8);
        let mut padded = Vec::with_capacity(data.len() + 72);
        padded.extend_from_slice(data);
        padded.push(0x80);
        while (padded.len() % 64) != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in padded.as_chunks::<64>().0 {
            let mut w = [0u32; 64];
            for (i, word) in w.iter_mut().take(16).enumerate() {
                let o = i * 4;
                *word = u32::from_be_bytes([chunk[o], chunk[o + 1], chunk[o + 2], chunk[o + 3]]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            for (slot, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
                *slot = slot.wrapping_add(val);
            }
        }
        let mut out = String::with_capacity(64);
        for word in h {
            use std::fmt::Write;
            let _ = write!(&mut out, "{word:08x}");
        }
        out
    }

    fn direct_lock_path(services_dir: &Path, static_name: &[u8]) -> PathBuf {
        let hex = Self::sha256_hex(static_name);
        services_dir.join(format!(".sl.{}", &hex[..32]))
    }

    fn write_orphan_lock(&self, static_name: &str) -> PathBuf {
        let p = Self::direct_lock_path(&self.services_dir(), static_name.as_bytes());
        fs::create_dir_all(self.services_dir()).expect("mkdir services");
        fs::write(&p, b"").expect("write orphan lock");
        p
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
                    .map(|s| s.starts_with(".sl."))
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
        let static_name = format!("{}{}.service", self.prefix, hash.as_str());
        Self::direct_lock_path(&self.services_dir(), static_name.as_bytes())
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
    let static_name = format!("{prefix}{}.service", hash.as_str());
    let service_path = services_dir.join(&static_name);
    let lock_path = ReclaimTestEnv::direct_lock_path(&services_dir, static_name.as_bytes());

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

    // Locate the node's directory and replace it with a regular file so create_service_tag
    // fails with ENOTDIR (privilege-independent, works even under root / CAP_DAC_OVERRIDE)
    // AFTER BuilderWithServiceType::create acquires ServiceLockGuard.
    let node_dirs: Vec<PathBuf> = fs::read_dir(env.root.join("nodes"))
        .expect("read nodes dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    assert_eq!(node_dirs.len(), 1, "expected 1 node directory");
    let node_dir = &node_dirs[0];
    let node_dir_backup = env.root.join("node_dir_backup");
    fs::rename(node_dir, &node_dir_backup).expect("move node_dir aside");
    fs::write(node_dir, b"not a directory").expect("create regular file blocker at node_dir");

    let svc_name: ServiceName = "reclaim/failed_create".try_into().unwrap();
    let res = node
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create();

    // Restore node directory before asserting so drop always cleans up.
    fs::remove_file(node_dir).expect("remove regular file blocker");
    fs::rename(&node_dir_backup, node_dir).expect("restore node_dir");

    assert!(
        res.is_err(),
        "create() must fail when node dir is blocked by a regular file"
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
fn open_and_create_reclaim_orphan_lock_for_that_service_only() {
    let env = ReclaimTestEnv::new("open_create_reclaim");
    let node = NodeBuilder::new()
        .config(&env.config)
        .create::<ipc::Service>()
        .expect("node");

    let target_name: ServiceName = "reclaim/on_open/target".try_into().unwrap();
    let target_hash = ReclaimTestEnv::hash_for(&target_name);
    let target_static = format!("{}{}.service", env.prefix, target_hash.as_str());
    let target_orphan = env.write_orphan_lock(&target_static);

    let other_name: ServiceName = "reclaim/on_open/other".try_into().unwrap();
    let other_hash = ReclaimTestEnv::hash_for(&other_name);
    let other_static = format!("{}{}.service", env.prefix, other_hash.as_str());
    let other_orphan = env.write_orphan_lock(&other_static);

    // Opening the missing target service reclaims ONLY target's orphan lock.
    let open_res = node
        .service_builder(&target_name)
        .publish_subscribe::<u64>()
        .open();
    assert!(open_res.is_err());
    assert!(
        !target_orphan.exists(),
        "open() on missing service must reclaim that service's orphan lock"
    );
    assert!(
        other_orphan.exists(),
        "open() on target must not sweep other services' locks"
    );

    // Creating a service whose previous holder died leaving an orphan lock succeeds
    // by acquiring that lock, and dropping the last owner cleans it up.
    let svc = node
        .service_builder(&other_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("create() must reclaim dead holder's orphan lock");
    assert!(other_orphan.exists());
    drop(svc);
    assert!(!other_orphan.exists());
}

#[test]
fn shared_0777_service_dir_allows_second_identity_create_and_open() {
    // Simulates a dev_permissions-style 0777 shared service directory without requiring
    // setuid/root user switching: pre-creates `services/` with mode 0o777, verifies no
    // restrictive subdirectory is created inside it, verifies the service directory stays
    // 0o777, verifies the lock file is created directly in `services/` with the exact
    // static_storage::file permission mode (0o666 under `dev_permissions`, 0o600 otherwise),
    // and verifies a second node can both create a new service and open the existing service.
    let env = ReclaimTestEnv::new("shared_0777");
    let services_dir = env.services_dir();
    fs::create_dir_all(&services_dir).expect("create services dir");
    fs::set_permissions(&services_dir, fs::Permissions::from_mode(0o777))
        .expect("chmod 0777 services dir");

    let node1 = NodeBuilder::new()
        .config(&env.config)
        .create::<ipc::Service>()
        .expect("node1");
    let svc1_name: ServiceName = "reclaim/shared_0777/svc1".try_into().unwrap();
    let svc1_hash = ReclaimTestEnv::hash_for(&svc1_name);
    let svc1 = node1
        .service_builder(&svc1_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("identity 1 creates svc1");

    // 1. services_dir stays 0o777 and has NO extra lock subdirectory.
    let dir_mode = fs::symlink_metadata(&services_dir)
        .expect("stat services_dir")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        dir_mode, 0o777,
        "shared 0777 services_dir mode must be preserved"
    );
    assert!(
        !services_dir.join(".service_locks").exists(),
        "no extra lock subdirectory may be created inside services_dir"
    );

    // 2. Lock file lives directly in services_dir with static_storage::file's permission mode.
    let svc1_lock = env.lock_path_for_hash(&svc1_hash);
    assert!(svc1_lock.exists());
    assert_eq!(svc1_lock.parent().unwrap(), services_dir.as_path());
    let lock_mode = fs::symlink_metadata(&svc1_lock)
        .expect("stat svc1 lock")
        .permissions()
        .mode()
        & 0o777;
    #[cfg(feature = "dev_permissions")]
    assert_eq!(
        lock_mode, 0o666,
        "under dev_permissions, lock file must be 0o666 for cross-identity flock"
    );
    #[cfg(not(feature = "dev_permissions"))]
    assert_eq!(
        lock_mode, 0o600,
        "without dev_permissions, lock file must match static_storage::file INIT_PERMISSIONS (0o600)"
    );

    // 3. Second node opens svc1 and creates svc2 in the same shared 0777 directory.
    let node2 = NodeBuilder::new()
        .config(&env.config)
        .create::<ipc::Service>()
        .expect("node2");
    let svc1_opened = node2
        .service_builder(&svc1_name)
        .publish_subscribe::<u64>()
        .open()
        .expect("second identity opens svc1");
    let svc2_name: ServiceName = "reclaim/shared_0777/svc2".try_into().unwrap();
    let svc2 = node2
        .service_builder(&svc2_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("second identity creates svc2");

    drop(svc2);
    drop(svc1_opened);
    drop(svc1);
    assert_eq!(env.lock_files().len(), 0);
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

#[test]
fn custom_root_with_spaces_prefix_and_suffix_reclaims_lock() {
    let pid = std::process::id();
    let root = std::env::temp_dir().join(format!("iox2 space@root_{pid}"));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("create custom root");

    let mut config = Config::default();
    config.global.set_root_path(
        &iceoryx2::prelude::Path::new(root.to_str().unwrap().as_bytes()).expect("custom root path"),
    );
    config.global.prefix =
        iceoryx2::prelude::FileName::new(format!("pre@{pid}_").as_bytes()).expect("custom prefix");
    config.global.service.static_config_storage_suffix =
        iceoryx2::prelude::FileName::new(".srv~1".as_bytes()).expect("custom suffix");
    config.global.node.cleanup_dead_nodes_on_creation = false;
    config.global.node.cleanup_dead_nodes_on_destruction = false;
    config.global.service.cleanup_dead_nodes_on_open = false;

    let node = NodeBuilder::new()
        .config(&config)
        .create::<ipc::Service>()
        .expect("create node under custom root");
    let svc_name: ServiceName = "reclaim/custom_root/topic".try_into().unwrap();
    let hash = ReclaimTestEnv::hash_for(&svc_name);
    let svc = node
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("create service under custom root");

    let static_name = format!("pre@{pid}_{}.srv~1", hash.as_str());
    let expected_lock =
        ReclaimTestEnv::direct_lock_path(&root.join("services"), static_name.as_bytes());
    assert!(
        expected_lock.exists(),
        "lock file must exist at {:?}",
        expected_lock
    );

    drop(svc);
    assert!(
        !expected_lock.exists(),
        "lock file at custom path must be reclaimed on last-owner drop"
    );
    drop(node);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn configs_with_service_and_service_lock_suffixes_do_not_collide() {
    let env = ReclaimTestEnv::new("suffix_collision");
    let mut cfg_a = env.config.clone();
    cfg_a.global.service.static_config_storage_suffix =
        iceoryx2::prelude::FileName::new(b".service").unwrap();

    let mut cfg_b = env.config.clone();
    cfg_b.global.service.static_config_storage_suffix =
        iceoryx2::prelude::FileName::new(b".service_lock").unwrap();

    let node_a = NodeBuilder::new()
        .config(&cfg_a)
        .create::<ipc::Service>()
        .expect("node_a");
    let node_b = NodeBuilder::new()
        .config(&cfg_b)
        .create::<ipc::Service>()
        .expect("node_b");

    let svc_name: ServiceName = "reclaim/shared/same_name".try_into().unwrap();
    let hash = ReclaimTestEnv::hash_for(&svc_name);

    let svc_a = node_a
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("create .service");
    let svc_b = node_b
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("create .service_lock");

    let static_a_name = format!("{}{}.service", env.prefix, hash.as_str());
    let static_b_name = format!("{}{}.service_lock", env.prefix, hash.as_str());
    let static_a = env.services_dir().join(&static_a_name);
    let static_b = env.services_dir().join(&static_b_name);
    let lock_a = ReclaimTestEnv::direct_lock_path(&env.services_dir(), static_a_name.as_bytes());
    let lock_b = ReclaimTestEnv::direct_lock_path(&env.services_dir(), static_b_name.as_bytes());

    assert!(static_a.exists(), "config A static file must exist");
    assert!(static_b.exists(), "config B static file must exist");
    assert!(lock_a.exists(), "config A lock file must exist");
    assert!(lock_b.exists(), "config B lock file must exist");

    // Dropping config A's service must reclaim only config A's static & lock files,
    // never touching config B's static file or lock file.
    drop(svc_a);
    assert!(!static_a.exists(), "config A static file must be removed");
    assert!(!lock_a.exists(), "config A lock file must be reclaimed");
    assert!(
        static_b.exists(),
        "config B .service_lock static file must survive config A drop"
    );
    assert!(
        lock_b.exists(),
        "config B lock file must survive config A drop"
    );

    // Orphan sweep under config A must NOT sweep config B's lock or static file.
    let _sweep_node = NodeBuilder::new()
        .config(&cfg_a)
        .create::<ipc::Service>()
        .expect("sweep_node");
    assert!(static_b.exists());
    assert!(lock_b.exists());

    drop(svc_b);
    assert!(!static_b.exists());
    assert!(!lock_b.exists());
}

#[test]
fn dead_node_cleanup_preserves_retry_record_when_static_config_read_fails() {
    let env = ReclaimTestEnv::new("preserve_retry");
    let svc_name_str = "reclaim/dead/preserve_retry";
    let svc_name: ServiceName = svc_name_str.try_into().unwrap();
    let hash = ReclaimTestEnv::hash_for(&svc_name);
    let service_path = env.service_path_for_hash(&hash);

    env.spawn_dead_node_helper("create_and_die", svc_name_str);
    assert!(service_path.exists());

    // Corrupt the static config file so read_static_service_config fails.
    let original_bytes = fs::read(&service_path).expect("read original .service");
    let original_perms = fs::metadata(&service_path)
        .expect("metadata .service")
        .permissions();
    fs::set_permissions(&service_path, fs::Permissions::from_mode(0o644)).expect("chmod writable");
    fs::write(&service_path, b"corrupted_static_config").expect("corrupt .service");
    fs::set_permissions(&service_path, original_perms.clone()).expect("restore mode");

    let mut failed = false;
    Node::<ipc::Service>::list(&env.config, |state| {
        if let NodeState::Dead(view) = state {
            let res = view.blocking_remove_stale_resources(Duration::ZERO);
            assert!(
                res.is_err(),
                "cleanup must return error when static config cannot be read"
            );
            failed = true;
        }
        CallbackProgression::Continue
    })
    .expect("list dead nodes");
    assert!(failed, "expected to find dead node");

    // Dead node monitoring record must still be present for retry.
    let mut still_dead = 0usize;
    Node::<ipc::Service>::list(&env.config, |state| {
        if matches!(state, NodeState::Dead(_)) {
            still_dead += 1;
        }
        CallbackProgression::Continue
    })
    .expect("list dead nodes after failure");
    assert_eq!(
        still_dead, 1,
        "dead node record must be preserved when cleanup fails"
    );

    // Restore valid static config and verify retry succeeds cleanly.
    fs::set_permissions(&service_path, fs::Permissions::from_mode(0o644)).expect("chmod writable");
    fs::write(&service_path, &original_bytes).expect("restore .service");
    fs::set_permissions(&service_path, original_perms).expect("restore mode");

    let cleaned = env.cleanup_all_dead_nodes_via_list();
    assert_eq!(cleaned, 1);
    assert!(!service_path.exists());
    assert_eq!(env.lock_files().len(), 0);
}

#[test]
fn process_local_dead_node_cleanup_does_not_touch_filesystem_root() {
    let pid = std::process::id();
    let blocker_file = std::env::temp_dir().join(format!("iox2_local_root_blocker_{pid}"));
    fs::write(&blocker_file, b"regular file blocking root path").expect("write blocker file");

    let mut config = Config::default();
    config.global.set_root_path(
        &iceoryx2::prelude::Path::new(blocker_file.to_str().unwrap().as_bytes())
            .expect("blocker path"),
    );
    config.global.prefix =
        iceoryx2::prelude::FileName::new(format!("loc_{pid}_").as_bytes()).expect("prefix");
    config.global.node.cleanup_dead_nodes_on_creation = false;
    config.global.node.cleanup_dead_nodes_on_destruction = false;
    config.global.service.cleanup_dead_nodes_on_open = false;

    // Test both local::Service and local_threadsafe::Service: abandoning a dead node with a
    // service and running dead-node cleanup must succeed without probing the filesystem root.
    {
        use iceoryx2_bb_elementary_traits::testing::abandonable::Abandonable;

        let dead_node = NodeBuilder::new()
            .config(&config)
            .create::<local::Service>()
            .expect("create local dead node");
        let svc_name: ServiceName = "reclaim/local/no_fs".try_into().unwrap();
        let dead_svc = dead_node
            .service_builder(&svc_name)
            .publish_subscribe::<u64>()
            .create()
            .expect("create local service");
        dead_svc.abandon();
        dead_node.abandon();

        let cleaner_node = NodeBuilder::new()
            .config(&config)
            .create::<local::Service>()
            .expect("create local cleaner node");
        let cleanup_state = cleaner_node.try_cleanup_dead_nodes();
        assert_eq!(cleanup_state.cleanups, 1);
        assert_eq!(cleanup_state.failed_cleanups, 0);
    }

    {
        use iceoryx2_bb_elementary_traits::testing::abandonable::Abandonable;

        let dead_node = NodeBuilder::new()
            .config(&config)
            .create::<local_threadsafe::Service>()
            .expect("create local_threadsafe dead node");
        let svc_name: ServiceName = "reclaim/local_ts/no_fs".try_into().unwrap();
        let dead_svc = dead_node
            .service_builder(&svc_name)
            .publish_subscribe::<u64>()
            .create()
            .expect("create local_threadsafe service");
        dead_svc.abandon();
        dead_node.abandon();

        let cleaner_node = NodeBuilder::new()
            .config(&config)
            .create::<local_threadsafe::Service>()
            .expect("create local_threadsafe cleaner node");
        let cleanup_state = cleaner_node.try_cleanup_dead_nodes();
        assert_eq!(cleanup_state.cleanups, 1);
        assert_eq!(cleanup_state.failed_cleanups, 0);
    }

    let _ = fs::remove_file(&blocker_file);
}

#[test]
fn long_service_directory_near_filepath_limit_creates_opens_and_reclaims() {
    let root = std::env::temp_dir().join(format!("iox2_long_it_{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("create long root");

    // Set `global.service.directory` so `<root>/<service.directory>` is 195 bytes long:
    // the 50-byte static config filename (`p_<40-hex>.service`) reaches 246 bytes (<= 255),
    // whereas the old 78-byte `.service_lock.<64-hex>` would have been 274 bytes (> 255) and
    // failed. With `.sl.<32-hex>` (36 bytes) the lock path is 232 bytes and succeeds.
    let root_len = root.to_str().unwrap().len();
    let target_rel_len = 195usize.saturating_sub(root_len + 1);
    let mut rel_service_dir = String::new();
    while rel_service_dir.len() + 11 < target_rel_len {
        if !rel_service_dir.is_empty() {
            rel_service_dir.push('/');
        }
        rel_service_dir.push_str("abcdefghij");
    }
    let remaining = target_rel_len.saturating_sub(rel_service_dir.len() + 1);
    if !rel_service_dir.is_empty() {
        rel_service_dir.push('/');
    }
    rel_service_dir.push_str(&"s".repeat(remaining));
    let services_dir = root.join(&rel_service_dir);
    assert_eq!(services_dir.to_str().unwrap().len(), 195);
    fs::create_dir_all(&services_dir).expect("create long services dir");

    let mut config = Config::default();
    config
        .global
        .set_root_path(&root.to_str().unwrap().try_into().unwrap());
    config.global.service.directory = rel_service_dir.as_str().try_into().unwrap();
    config.global.prefix = "p_".try_into().unwrap();

    let node = NodeBuilder::new()
        .config(&config)
        .create::<ipc::Service>()
        .expect("create node with long service_dir");

    let svc_name: ServiceName = "reclaim/long_dir/svc".try_into().unwrap();
    let hash = ServiceHash::new::<<ipc::Service as iceoryx2::service::Service>::ServiceNameHasher>(
        &svc_name,
        MessagingPattern::PublishSubscribe,
    );
    let static_name = format!("p_{}.service", hash.as_str());
    let lock_path = ReclaimTestEnv::direct_lock_path(&services_dir, static_name.as_bytes());
    assert!(
        lock_path.to_str().unwrap().len() < services_dir.join(&static_name).to_str().unwrap().len(),
        "lock path must be shorter than static config path"
    );

    let svc = node
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .create()
        .expect("create service in 195-byte service_dir");
    assert!(lock_path.exists());

    let opened = node
        .service_builder(&svc_name)
        .publish_subscribe::<u64>()
        .open()
        .expect("open service in 195-byte service_dir");
    drop(opened);
    drop(svc);
    assert!(
        !lock_path.exists(),
        "lock file must be unlinked on last-owner drop"
    );

    // Verify on-open orphan reclaim also works in the long directory.
    fs::write(&lock_path, b"").expect("seed orphan lock");
    assert!(
        node.service_builder(&svc_name)
            .publish_subscribe::<u64>()
            .open()
            .is_err()
    );
    assert!(
        !lock_path.exists(),
        "orphan lock in long service_dir must be reclaimed on open"
    );

    drop(node);
    let _ = fs::remove_dir_all(&root);
}
