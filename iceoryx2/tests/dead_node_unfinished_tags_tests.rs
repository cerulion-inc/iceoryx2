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

#![cfg(all(target_os = "linux", feature = "std"))]

use iceoryx2_bb_concurrency::atomic::AtomicUsize;
use iceoryx2_bb_concurrency::atomic::Ordering;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iceoryx2::config::Config;
use iceoryx2::node::{Node, NodeBuilder, NodeState};
use iceoryx2::prelude::{
    CallbackProgression, FileName, FilePath, Path as IoxPath, SemanticString, ServiceName, ipc,
};

const PAYLOAD_MAGIC: u64 = 0x55AA_1234_9988_7766;

const SHIM_C_SOURCE: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static atomic_int g_fired = 0;

static int ends_with(const char *s, const char *suffix) {
    if (!s || !suffix) return 0;
    size_t sl = strlen(s), sufl = strlen(suffix);
    if (sufl > sl) return 0;
    return strcmp(s + sl - sufl, suffix) == 0;
}

static int match_prefix(const char *path) {
    const char *pfx = getenv("IOX2_UT_SHIM_PREFIX");
    if (!pfx || !*pfx) return 1;
    return strstr(path, pfx) != NULL;
}

static int fd_path(int fd, char *buf, size_t len) {
    char linkp[64];
    snprintf(linkp, sizeof(linkp), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(linkp, buf, len - 1);
    if (n <= 0) return 0;
    buf[n] = '\0';
    return 1;
}

static void maybe_fire_before_final_chmod(const char *path, mode_t m) {
    if (!path || !match_prefix(path)) return;
    if ((m & 0777) != 0400 && (m & 0777) != 0444) return;
    const char *suffix = getenv("IOX2_UT_SHIM_SUFFIX");
    const char *action = getenv("IOX2_UT_SHIM_ACTION");
    if (!suffix || !action) return;
    if (!ends_with(path, suffix)) return;
    if (atomic_exchange(&g_fired, 1) != 0) return;
    fprintf(stderr, "UT_SHIM_FIRED suffix=%s action=%s pid=%d path=%s\n",
            suffix, action, (int)getpid(), path);
    fflush(stderr);
    if (strcmp(action, "kill") == 0) {
        kill(getpid(), SIGKILL);
    } else if (strcmp(action, "stop") == 0) {
        raise(SIGSTOP);
    }
}

int fchmod(int fd, mode_t m) {
    static int (*real_fn)(int, mode_t) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "fchmod");
    char path[512];
    if (fd_path(fd, path, sizeof(path))) {
        maybe_fire_before_final_chmod(path, m);
    }
    return real_fn(fd, m);
}

int chmod(const char *pathname, mode_t m) {
    static int (*real_fn)(const char *, mode_t) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "chmod");
    maybe_fire_before_final_chmod(pathname, m);
    return real_fn(pathname, m);
}
"#;

#[allow(clippy::disallowed_types)]
static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

fn create_private_temp_dir(label: &str) -> PathBuf {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..64 {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = base.join(format!("iox2_ut_{label}_{pid}_{nanos}_{id}"));
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                let _ = fs::set_permissions(&dir, Permissions::from_mode(0o700));
                return dir;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("create private temp dir {dir:?}: {e}"),
        }
    }
    panic!("failed to create unique private temp dir for {label}");
}

struct TestEnv {
    root: PathBuf,
    shim_dir: OnceLock<PathBuf>,
    prefix: String,
    service_name: String,
}

impl TestEnv {
    fn new(tag: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = create_private_temp_dir(tag);
        Self {
            root,
            shim_dir: OnceLock::new(),
            prefix: format!("ut_{pid}_{id}_"),
            service_name: format!("ut_svc_{tag}_{id}"),
        }
    }

    fn shim_so(&self) -> PathBuf {
        let dir = self.shim_dir.get_or_init(|| {
            let dir = create_private_temp_dir("shim");
            let c_path = dir.join("shim.c");
            let so_path = dir.join("shim.so");
            fs::write(&c_path, SHIM_C_SOURCE).expect("write shim.c");
            let status = Command::new("cc")
                .args([
                    "-shared",
                    "-fPIC",
                    "-O2",
                    "-o",
                    so_path.to_str().unwrap(),
                    c_path.to_str().unwrap(),
                    "-ldl",
                ])
                .status()
                .expect("invoke cc");
            assert!(status.success(), "cc failed to compile unfinished-tag shim");
            dir
        });
        dir.join("shim.so")
    }

    fn build_config(root: &Path, prefix: &str) -> Config {
        let mut cfg = Config::default();
        cfg.global
            .set_root_path(&IoxPath::new(root.to_str().unwrap().as_bytes()).expect("root path"));
        cfg.global.prefix = FileName::new(prefix.as_bytes()).expect("prefix");
        cfg.global.node.cleanup_dead_nodes_on_creation = false;
        cfg.global.node.cleanup_dead_nodes_on_destruction = false;
        cfg.global.service.cleanup_dead_nodes_on_open = false;
        cfg
    }

    fn spawn_role(
        &self,
        role: &str,
        shim_suffix: Option<&str>,
        shim_action: Option<&str>,
    ) -> Child {
        let exe = std::env::current_exe().expect("current_exe");
        let mut cmd = Command::new(exe);
        cmd.args(["--exact", "ut_child_entrypoint", "--nocapture"])
            .env("IOX2_UT_ROLE", role)
            .env("IOX2_UT_ROOT", &self.root)
            .env("IOX2_UT_PREFIX", &self.prefix)
            .env("IOX2_UT_SVC", &self.service_name)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let (Some(suf), Some(act)) = (shim_suffix, shim_action) {
            cmd.env("LD_PRELOAD", self.shim_so())
                .env("IOX2_UT_SHIM_PREFIX", &self.prefix)
                .env("IOX2_UT_SHIM_SUFFIX", suf)
                .env("IOX2_UT_SHIM_ACTION", act);
        }
        cmd.spawn().expect("spawn child role")
    }

    fn node_subdirs(&self) -> Vec<PathBuf> {
        let nodes_dir = self.root.join("nodes");
        let Ok(rd) = fs::read_dir(&nodes_dir) else {
            return Vec::new();
        };
        rd.flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect()
    }

    fn find_files_with_suffix(&self, suffix: &str) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![self.root.clone()];
        while let Some(dir) = stack.pop() {
            if let Ok(rd) = fs::read_dir(&dir) {
                for entry in rd.flatten() {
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

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
        if let Some(dir) = self.shim_dir.get() {
            let _ = fs::remove_dir_all(dir);
        }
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

fn wait_stopped(pid: u32, timeout: Duration) -> bool {
    let stat_path = format!("/proc/{pid}/stat");
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(content) = fs::read_to_string(&stat_path)
            && let Some(idx) = content.rfind(") ")
        {
            let rest = &content[idx + 2..];
            if rest.starts_with('T') {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    false
}

fn send_signal(pid: u32, sig: &str) {
    let _ = Command::new("kill").args([sig, &pid.to_string()]).status();
}

#[test]
fn ut_child_entrypoint() {
    let Ok(role) = std::env::var("IOX2_UT_ROLE") else {
        return;
    };
    let root = PathBuf::from(std::env::var("IOX2_UT_ROOT").expect("root"));
    let prefix = std::env::var("IOX2_UT_PREFIX").expect("prefix");
    let svc_name_str = std::env::var("IOX2_UT_SVC").expect("svc");
    let svc_name: ServiceName = svc_name_str.as_str().try_into().expect("svc name");
    let cfg = TestEnv::build_config(&root, &prefix);

    match role.as_str() {
        "create_node_and_pub" => {
            let node = NodeBuilder::new()
                .config(&cfg)
                .create::<ipc::Service>()
                .expect("node create");
            let svc = node
                .service_builder(&svc_name)
                .publish_subscribe::<u64>()
                .open_or_create()
                .expect("service open_or_create");
            let publisher = svc.publisher_builder().create().expect("publisher create");
            println!("PUB_READY");
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            while std::io::stdin().read_line(&mut line).unwrap_or(0) > 0 {
                if line.contains("SEND") {
                    let sample = publisher.loan_uninit().expect("loan");
                    let sample = sample.write_payload(PAYLOAD_MAGIC);
                    sample.send().expect("send");
                    println!("SENT");
                    let _ = std::io::stdout().flush();
                } else if line.contains("EXIT") {
                    break;
                }
                line.clear();
            }
        }
        "live_sub" => {
            let node = NodeBuilder::new()
                .config(&cfg)
                .create::<ipc::Service>()
                .expect("sub node");
            let svc = node
                .service_builder(&svc_name)
                .publish_subscribe::<u64>()
                .open()
                .expect("sub open");
            let sub = svc.subscriber_builder().create().expect("sub create");
            println!("SUB_READY");
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            while std::io::stdin().read_line(&mut line).unwrap_or(0) > 0 {
                if line.contains("RECV") {
                    let deadline = Instant::now() + Duration::from_secs(3);
                    let mut got = false;
                    while Instant::now() < deadline {
                        if let Ok(Some(s)) = sub.receive()
                            && *s == PAYLOAD_MAGIC
                        {
                            got = true;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    assert!(got, "subscriber did not receive PAYLOAD_MAGIC");
                    println!("RECV_OK");
                    let _ = std::io::stdout().flush();
                } else if line.contains("EXIT") {
                    break;
                }
                line.clear();
            }
        }
        "open_only" => {
            let node = NodeBuilder::new()
                .config(&cfg)
                .create::<ipc::Service>()
                .expect("open_only node");
            let _svc = node
                .service_builder(&svc_name)
                .publish_subscribe::<u64>()
                .open()
                .expect("open_only open");
            println!("OPEN_DONE");
        }
        "cleanup" => {
            let mut cleaned = 0usize;
            let mut errs = 0usize;
            Node::<ipc::Service>::list(&cfg, |state| {
                if let NodeState::Dead(view) = state {
                    match view.try_remove_stale_resources() {
                        Ok(()) => cleaned += 1,
                        Err(_) => errs += 1,
                    }
                }
                CallbackProgression::Continue
            })
            .expect("list nodes");
            println!("CLEANUP cleaned={cleaned} errs={errs}");
        }
        "cleanup_with_global_cfg" => {
            let cfg_toml = root.join("global_cfg.toml");
            fs::write(
                &cfg_toml,
                format!(
                    "[global]\nroot-path = \"{}\"\nprefix = \"{}\"\n",
                    root.to_str().unwrap(),
                    prefix
                ),
            )
            .expect("write cfg toml");
            let cfg_path = FilePath::new(cfg_toml.to_str().unwrap().as_bytes()).expect("cfg path");
            let gcfg = Config::setup_global_config_from_file(&cfg_path).expect("setup global cfg");
            let mut cleaned = 0usize;
            let mut errs = 0usize;
            Node::<ipc::Service>::list(gcfg, |state| {
                if let NodeState::Dead(view) = state {
                    match view.try_remove_stale_resources() {
                        Ok(()) => cleaned += 1,
                        Err(_) => errs += 1,
                    }
                }
                CallbackProgression::Continue
            })
            .expect("list nodes");
            println!("CLEANUP cleaned={cleaned} errs={errs}");
        }
        _ => panic!("unknown role {role}"),
    }
}

#[test]
fn test1_unfinished_port_tag_is_cleaned_and_node_folder_removed() {
    let env = TestEnv::new("unfinished_port_tag");

    let mut child = env.spawn_role("create_node_and_pub", Some(".port_tag"), Some("kill"));
    let st = child.wait().expect("wait child");
    assert!(
        !st.success(),
        "child should have been SIGKILLed before .port_tag 0400"
    );

    let port_tags = env.find_files_with_suffix(".port_tag");
    assert_eq!(port_tags.len(), 1, "expected 1 unfinished .port_tag");
    let meta = fs::metadata(&port_tags[0]).expect("stat port_tag");
    assert_eq!(
        meta.permissions().mode() & 0o777,
        0o600,
        "expected 0600 port_tag"
    );

    let cl = env.spawn_role("cleanup", None, None);
    let out = cl.wait_with_output().expect("cleanup out");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("CLEANUP cleaned=1 errs=0"),
        "expected dead node with unfinished .port_tag to be cleaned cleanly, got: {stdout}"
    );
    assert!(
        env.find_files_with_suffix(".port_tag").is_empty(),
        "unfinished .port_tag was left behind"
    );
    assert!(
        env.node_subdirs().is_empty(),
        "dead node folder was not removed: {:?}",
        env.node_subdirs()
    );
}

#[test]
fn test2a_unfinished_service_tag_new_topic_is_cleaned_and_folder_removed() {
    let env = TestEnv::new("unfinished_svc_tag_new");

    let mut child = env.spawn_role("create_node_and_pub", Some(".service_tag"), Some("kill"));
    let st = child.wait().expect("wait child");
    assert!(
        !st.success(),
        "child should have been SIGKILLed before .service_tag 0400"
    );

    let svc_tags = env.find_files_with_suffix(".service_tag");
    assert_eq!(svc_tags.len(), 1, "expected 1 unfinished .service_tag");
    assert_eq!(
        fs::metadata(&svc_tags[0]).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let cl = env.spawn_role("cleanup", None, None);
    let out = cl.wait_with_output().expect("cleanup out");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("CLEANUP cleaned=1 errs=0"),
        "expected dead node with unfinished .service_tag to be cleaned, got: {stdout}"
    );
    assert!(env.find_files_with_suffix(".service_tag").is_empty());
    assert!(env.node_subdirs().is_empty());
}

#[test]
fn test2b_unfinished_service_tag_live_topic_cleans_dead_node_and_keeps_live_topic() {
    let env = TestEnv::new("unfinished_svc_tag_live");

    // 1. Live publisher + subscriber on the topic.
    let mut pubp = env.spawn_role("create_node_and_pub", None, None);
    let mut pub_out = BufReader::new(pubp.stdout.take().unwrap());
    assert!(wait_for_line(&mut pub_out, "PUB_READY"));

    let mut subp = env.spawn_role("live_sub", None, None);
    let mut sub_out = BufReader::new(subp.stdout.take().unwrap());
    assert!(wait_for_line(&mut sub_out, "SUB_READY"));

    // 2. Third process opens the live topic and is SIGKILLed with an unfinished 0600 .service_tag.
    let mut dead = env.spawn_role("open_only", Some(".service_tag"), Some("kill"));
    let st = dead.wait().expect("wait dead");
    assert!(!st.success());
    assert_eq!(
        env.node_subdirs().len(),
        3,
        "expected 2 live + 1 dead node dir"
    );

    // 3. Cleanup removes the dead node & its folder without harming the live topic.
    let cl = env.spawn_role("cleanup", None, None);
    let out = cl.wait_with_output().expect("cleanup out");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("CLEANUP cleaned=1 errs=0"),
        "dead node with unfinished .service_tag on live topic not cleaned: {stdout}"
    );
    assert_eq!(
        env.node_subdirs().len(),
        2,
        "only the 2 live node dirs should remain"
    );
    assert_eq!(
        env.find_files_with_suffix(".service").len(),
        1,
        "live topic .service must survive"
    );

    // 4. Live topic still passes messages.
    writeln!(pubp.stdin.as_mut().unwrap(), "SEND").unwrap();
    assert!(wait_for_line(&mut pub_out, "SENT"));
    writeln!(subp.stdin.as_mut().unwrap(), "RECV").unwrap();
    assert!(wait_for_line(&mut sub_out, "RECV_OK"));

    let _ = writeln!(pubp.stdin.as_mut().unwrap(), "EXIT");
    let _ = writeln!(subp.stdin.as_mut().unwrap(), "EXIT");
    let _ = pubp.wait();
    let _ = subp.wait();
}

#[test]
fn test3a_kill_during_node_details_creation_leaves_unregistered_orphan() {
    let env = TestEnv::new("unfinished_details_pre_token");

    // NodeBuilder::create() calls create_node_details_storage() BEFORE create_token().
    let mut child = env.spawn_role("create_node_and_pub", Some(".details"), Some("kill"));
    let st = child.wait().expect("wait child");
    assert!(!st.success());

    let details_files = env.find_files_with_suffix(".details");
    assert_eq!(
        details_files.len(),
        1,
        "expected 1 unfinished .details file"
    );
    assert_eq!(
        fs::metadata(&details_files[0])
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    // Because create_token() has not run yet, there is NO .node_monitor file for Node::list to see.
    assert!(
        env.find_files_with_suffix(".node_monitor").is_empty(),
        "no monitoring token exists yet when killed during create_node_details_storage"
    );

    let cfg = TestEnv::build_config(&env.root, &env.prefix);
    let mut listed = 0usize;
    Node::<ipc::Service>::list(&cfg, |_| {
        listed += 1;
        CallbackProgression::Continue
    })
    .expect("list");
    assert_eq!(
        listed, 0,
        "unregistered node killed before create_token cannot be found by Node::list"
    );
}

#[test]
fn test3b_registered_dead_node_with_unfinished_0600_details_is_cleaned() {
    let env = TestEnv::new("unfinished_details_registered");

    let mut child = env.spawn_role("create_node_and_pub", None, None);
    let mut child_out = BufReader::new(child.stdout.take().unwrap());
    assert!(wait_for_line(&mut child_out, "PUB_READY"));
    let _ = child.kill();
    let _ = child.wait();

    // Revert the registered dead node's .details file to 0-byte 0600 (unfinished starting mode).
    let details_files = env.find_files_with_suffix(".details");
    assert_eq!(details_files.len(), 1);
    fs::set_permissions(&details_files[0], Permissions::from_mode(0o600)).unwrap();
    fs::write(&details_files[0], b"").unwrap();
    fs::set_permissions(&details_files[0], Permissions::from_mode(0o600)).unwrap();

    // DeadNodeView falls back to Config::global_config() when details are unreadable.
    let cl = env.spawn_role("cleanup_with_global_cfg", None, None);
    let out = cl.wait_with_output().expect("cleanup out");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("CLEANUP cleaned=1 errs=0"),
        "expected dead node with 0600 .details to be cleaned, got: {stdout}"
    );
    assert!(env.find_files_with_suffix(".details").is_empty());
    assert!(env.node_subdirs().is_empty());
}

fn run_test4_live_node_paused_on_unfinished_tag(suffix: &str, label: &str) {
    let env = TestEnv::new(label);

    let mut live = env.spawn_role("create_node_and_pub", Some(suffix), Some("stop"));
    let mut live_out = BufReader::new(live.stdout.take().unwrap());
    assert!(
        wait_stopped(live.id(), Duration::from_secs(10)),
        "{label}: live node did not pause before {suffix} 0400"
    );

    let tags_before = env.find_files_with_suffix(suffix);
    assert_eq!(tags_before.len(), 1, "expected 1 unfinished {suffix}");
    assert_eq!(
        fs::metadata(&tags_before[0]).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Run cleanup from another process while live node is paused with unfinished tag.
    let cl = env.spawn_role("cleanup", None, None);
    let out = cl.wait_with_output().expect("cleanup");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("CLEANUP cleaned=0 errs=0"),
        "{label}: live node was touched by cleanup: {stdout}"
    );
    assert_eq!(
        env.find_files_with_suffix(suffix).len(),
        1,
        "{label}: live node's unfinished {suffix} was deleted"
    );

    // Resume live node, confirm it finishes and passes a message.
    send_signal(live.id(), "-CONT");
    assert!(wait_for_line(&mut live_out, "PUB_READY"));

    let mut subp = env.spawn_role("live_sub", None, None);
    let mut sub_out = BufReader::new(subp.stdout.take().unwrap());
    assert!(wait_for_line(&mut sub_out, "SUB_READY"));

    writeln!(live.stdin.as_mut().unwrap(), "SEND").unwrap();
    assert!(wait_for_line(&mut live_out, "SENT"));
    writeln!(subp.stdin.as_mut().unwrap(), "RECV").unwrap();
    assert!(wait_for_line(&mut sub_out, "RECV_OK"));

    let _ = writeln!(live.stdin.as_mut().unwrap(), "EXIT");
    let _ = writeln!(subp.stdin.as_mut().unwrap(), "EXIT");
    let _ = live.wait();
    let _ = subp.wait();
}

#[test]
fn test4a_live_node_paused_on_unfinished_port_tag_is_untouched() {
    run_test4_live_node_paused_on_unfinished_tag(".port_tag", "live_paused_port_tag");
}

#[test]
fn test4b_live_node_paused_on_unfinished_service_tag_is_untouched() {
    run_test4_live_node_paused_on_unfinished_tag(".service_tag", "live_paused_svc_tag");
}

#[test]
fn test5_two_cleaners_at_once_on_same_dead_node_with_unfinished_tag() {
    let env = TestEnv::new("two_cleaners_unfinished_tag");

    // 1. Live publisher + subscriber on the topic.
    let mut pubp = env.spawn_role("create_node_and_pub", None, None);
    let mut pub_out = BufReader::new(pubp.stdout.take().unwrap());
    assert!(wait_for_line(&mut pub_out, "PUB_READY"));

    let mut subp = env.spawn_role("live_sub", None, None);
    let mut sub_out = BufReader::new(subp.stdout.take().unwrap());
    assert!(wait_for_line(&mut sub_out, "SUB_READY"));

    // 2. Dead node killed with unfinished 0600 .port_tag on the same topic.
    let mut dead = env.spawn_role("create_node_and_pub", Some(".port_tag"), Some("kill"));
    let st = dead.wait().expect("wait dead");
    assert!(!st.success());
    assert_eq!(env.node_subdirs().len(), 3);

    // 3. Spawn two cleaners concurrently.
    let c1 = env.spawn_role("cleanup", None, None);
    let c2 = env.spawn_role("cleanup", None, None);
    let o1 = c1.wait_with_output().expect("c1");
    let o2 = c2.wait_with_output().expect("c2");
    assert!(o1.status.success() && o2.status.success());

    // Dead node folder is gone; 2 live nodes and live topic remain intact.
    assert_eq!(
        env.node_subdirs().len(),
        2,
        "dead node folder should be removed by concurrent cleaners"
    );
    assert_eq!(env.find_files_with_suffix(".service").len(), 1);

    writeln!(pubp.stdin.as_mut().unwrap(), "SEND").unwrap();
    assert!(wait_for_line(&mut pub_out, "SENT"));
    writeln!(subp.stdin.as_mut().unwrap(), "RECV").unwrap();
    assert!(wait_for_line(&mut sub_out, "RECV_OK"));

    let _ = writeln!(pubp.stdin.as_mut().unwrap(), "EXIT");
    let _ = writeln!(subp.stdin.as_mut().unwrap(), "EXIT");
    let _ = pubp.wait();
    let _ = subp.wait();
}

#[test]
fn test6_unknown_file_in_dead_node_folder_is_left_alone() {
    let env = TestEnv::new("unknown_file_preserved");

    let mut dead = env.spawn_role("create_node_and_pub", Some(".port_tag"), Some("kill"));
    let st = dead.wait().expect("wait dead");
    assert!(!st.success());

    let dirs = env.node_subdirs();
    assert_eq!(dirs.len(), 1);
    let unknown_file = dirs[0].join("stray_unknown_file.txt");
    fs::write(&unknown_file, b"DO_NOT_DELETE").expect("write unknown file");

    let cl = env.spawn_role("cleanup", None, None);
    let out = cl.wait_with_output().expect("cleanup");
    let stdout = String::from_utf8_lossy(&out.stdout);

    // Unfinished .port_tag IS removed, unknown file is left alone, and folder removal fails as today.
    assert!(
        env.find_files_with_suffix(".port_tag").is_empty(),
        "unfinished .port_tag should still be removed"
    );
    assert_eq!(
        fs::read(&unknown_file).expect("unknown file must remain"),
        b"DO_NOT_DELETE"
    );
    assert!(
        stdout.contains("CLEANUP cleaned=0 errs=1"),
        "folder with unknown file should fail removal as today, got: {stdout}"
    );
}
