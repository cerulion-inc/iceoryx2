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
use iceoryx2::node::{Node, NodeBuilder, NodeState};
use iceoryx2::prelude::*;
use iceoryx2_bb_concurrency::atomic::AtomicUsize;
use iceoryx2_bb_concurrency::atomic::Ordering;
use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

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
        let root = std::env::temp_dir().join(format!("iox2_empty_ctx_{label}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create temp root");
        Self {
            root,
            prefix: format!("ec_{pid}_{id}_"),
            service_name: format!("empty_ctx/{label}_{pid}_{id}"),
        }
    }

    fn build_config(root: &Path, prefix: &str) -> Config {
        let mut cfg = Config::default();
        cfg.global.set_root_path(
            &iceoryx2::prelude::Path::new(root.to_str().expect("utf8 root").as_bytes())
                .expect("valid path"),
        );
        cfg.global.prefix = FileName::new(prefix.as_bytes()).expect("valid prefix");
        cfg.global.node.cleanup_dead_nodes_on_creation = false;
        cfg.global.node.cleanup_dead_nodes_on_destruction = false;
        cfg
    }

    fn spawn_holder(&self) -> Child {
        let exe = std::env::current_exe().expect("current_exe");
        Command::new(exe)
            .arg("--exact")
            .arg("empty_context_child_entrypoint")
            .arg("--nocapture")
            .env("IOX2_EC_ROLE", "holder")
            .env("IOX2_EC_ROOT", self.root.to_str().expect("root"))
            .env("IOX2_EC_PREFIX", &self.prefix)
            .env("IOX2_EC_SVC", &self.service_name)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn holder child")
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
        out
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn wait_for_line(reader: &mut BufReader<impl std::io::Read>, needle: &str) -> bool {
    let mut line = String::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => return false,
            Ok(_) => {
                if line.contains(needle) {
                    return true;
                }
            }
            Err(_) => return false,
        }
    }
    false
}

fn truncate_context_file_to_empty_0400(ctx_path: &Path) {
    fs::set_permissions(ctx_path, Permissions::from_mode(0o600)).expect("chmod 0600");
    fs::write(ctx_path, b"").expect("truncate context file to 0 bytes");
    fs::set_permissions(ctx_path, Permissions::from_mode(0o400)).expect("chmod 0400");
    let meta = fs::metadata(ctx_path).expect("stat context file");
    assert_eq!(meta.len(), 0);
    assert_eq!(meta.permissions().mode() & 0o777, 0o400);
}

#[test]
fn empty_context_child_entrypoint() {
    let Ok(role) = std::env::var("IOX2_EC_ROLE") else {
        return;
    };
    if role != "holder" {
        return;
    }
    let root = PathBuf::from(std::env::var("IOX2_EC_ROOT").expect("root"));
    let prefix = std::env::var("IOX2_EC_PREFIX").expect("prefix");
    let svc_name = std::env::var("IOX2_EC_SVC").expect("svc");

    let cfg = TempRoot::build_config(&root, &prefix);
    let node = NodeBuilder::new()
        .config(&cfg)
        .create::<ipc::Service>()
        .expect("holder node");
    let svc = node
        .service_builder(&svc_name.as_str().try_into().expect("svc name"))
        .publish_subscribe::<u64>()
        .create()
        .expect("holder service");
    let _pub = svc.publisher_builder().create().expect("holder pub");
    println!("HOLDER_READY");
    let _ = std::io::stdout().flush();

    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}

#[test]
fn empty_0400_context_dead_node_and_topic_are_cleaned() {
    let env = TempRoot::new("dead_clean");
    let mut child = env.spawn_holder();
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    assert!(wait_for_line(&mut stdout, "HOLDER_READY"));

    let _ = child.kill();
    let _ = child.wait();

    let ctx_files = env.find_files_with_suffix("_context");
    assert_eq!(ctx_files.len(), 1, "expected 1 context file");
    truncate_context_file_to_empty_0400(&ctx_files[0]);

    assert_eq!(
        env.find_files_with_suffix(".service").len(),
        1,
        "expected topic .service before cleanup"
    );

    let cfg = TempRoot::build_config(&env.root, &env.prefix);
    let mut dead_count = 0usize;
    let mut inaccessible_count = 0usize;
    let mut alive_count = 0usize;
    Node::<ipc::Service>::list(&cfg, |state| {
        match state {
            NodeState::Dead(view) => {
                dead_count += 1;
                view.try_remove_stale_resources()
                    .expect("clean dead node with empty 0400 context file");
            }
            NodeState::Alive(_) => alive_count += 1,
            NodeState::Inaccessible(_) | NodeState::Undefined(_) => inaccessible_count += 1,
        }
        CallbackProgression::Continue
    })
    .expect("list nodes");

    assert_eq!(dead_count, 1, "empty 0400 unlocked node must be Dead");
    assert_eq!(alive_count, 0);
    assert_eq!(
        inaccessible_count, 0,
        "empty 0400 unlocked node must not be Inaccessible/Undefined"
    );
    assert!(
        env.find_files_with_suffix("_context").is_empty(),
        "node context file not removed"
    );
    assert!(
        env.find_files_with_suffix(".service").is_empty(),
        "topic .service file not removed"
    );
    assert!(
        env.find_files_with_suffix(".service_tag").is_empty(),
        "topic .service_tag file not removed"
    );
}

#[test]
fn empty_0400_context_live_process_holding_lock_is_alive_and_untouched() {
    let env = TempRoot::new("live_alive");
    let mut child = env.spawn_holder();
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    assert!(wait_for_line(&mut stdout, "HOLDER_READY"));

    let ctx_files = env.find_files_with_suffix("_context");
    assert_eq!(ctx_files.len(), 1, "expected 1 context file");
    truncate_context_file_to_empty_0400(&ctx_files[0]);

    let cfg = TempRoot::build_config(&env.root, &env.prefix);
    let mut dead_count = 0usize;
    let mut alive_count = 0usize;
    let mut other_count = 0usize;
    Node::<ipc::Service>::list(&cfg, |state| {
        match state {
            NodeState::Alive(_) => alive_count += 1,
            NodeState::Dead(_) => dead_count += 1,
            NodeState::Inaccessible(_) | NodeState::Undefined(_) => other_count += 1,
        }
        CallbackProgression::Continue
    })
    .expect("list nodes");

    let svcs_still_present = env.find_files_with_suffix(".service").len();
    let tags_still_present = env.find_files_with_suffix(".service_tag").len();

    let _ = writeln!(child.stdin.as_mut().expect("stdin"), "EXIT");
    let _ = child.wait();

    assert_eq!(alive_count, 1, "empty 0400 locked node must be Alive");
    assert_eq!(dead_count, 0);
    assert_eq!(
        other_count, 0,
        "empty 0400 locked node must not be Inaccessible/Undefined"
    );
    assert_eq!(svcs_still_present, 1, "live node's .service was deleted");
    assert_eq!(
        tags_still_present, 1,
        "live node's .service_tag was deleted"
    );
}
