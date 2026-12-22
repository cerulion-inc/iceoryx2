// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// See the NOTICE file(s) distributed with this work for additional
// information regarding copyright ownership.
//
// This program and the accompanying materials are made available under the
// terms of the Apache Software License 2.0 which is available at
// https://opensource.org/licenses/MIT, or the Apache License, Version 2.0
// which is available at https://www.apache.org/licenses/LICENSE-2.0.
//
// SPDX-License-Identifier: Apache-2.0 OR MIT

#![cfg(target_os = "linux")]

use core::time::Duration;
use iceoryx2::port::listener::Listener;
use iceoryx2::prelude::*;
use iceoryx2::testing::generate_isolated_config;

/// Waits for one wake-up and returns the event ids it delivered.
fn received_ids(listener: &Listener<ipc::Service>) -> Vec<EventId> {
    let mut ids = Vec::new();
    listener
        .timed_wait(|event| ids.push(event.id), Duration::from_millis(100))
        .expect("timed_wait");
    ids
}

fn count_open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("read /proc/self/fd")
        .count()
}

#[test]
fn multi_port_process_stays_within_linear_open_file_budget() {
    let config = generate_isolated_config();
    let node = NodeBuilder::new()
        .config(&config)
        .create::<ipc::Service>()
        .expect("create node");

    let fds_before = count_open_fds();

    // Shared topic mirroring /parameter_events with 6 pubs + 6 subs + 6 notifiers + 6 listeners
    let shared_data_name = ServiceName::new("fd_budget_shared/data").unwrap();
    let shared_event_name = ServiceName::new("fd_budget_shared/event").unwrap();

    let mut pubs = Vec::new();
    let mut subs = Vec::new();
    let mut notifiers = Vec::new();
    let mut listeners = Vec::new();

    for _ in 0..6 {
        let data_svc = node
            .service_builder(&shared_data_name)
            .publish_subscribe::<u64>()
            .max_publishers(16)
            .max_subscribers(16)
            .open_or_create()
            .expect("open_or_create shared data");
        let event_svc = node
            .service_builder(&shared_event_name)
            .event()
            .max_notifiers(32)
            .max_listeners(32)
            .open_or_create()
            .expect("open_or_create shared event");

        pubs.push(data_svc.publisher_builder().create().expect("create pub"));
        subs.push(data_svc.subscriber_builder().create().expect("create sub"));
        notifiers.push(event_svc.notifier_builder().create().expect("create pub notifier"));
        listeners.push(event_svc.listener_builder().create().expect("create pub listener"));
        notifiers.push(event_svc.notifier_builder().create().expect("create sub notifier"));
        listeners.push(event_svc.listener_builder().create().expect("create sub listener"));
    }

    // 30 independent service-like topics (1 sub + 1 listener + 1 notifier each)
    let mut svc_subs = Vec::new();
    let mut svc_listeners = Vec::new();
    let mut svc_notifiers = Vec::new();
    for i in 0..30 {
        let dname = ServiceName::new(&format!("fd_budget_svc_{i}/data")).unwrap();
        let ename = ServiceName::new(&format!("fd_budget_svc_{i}/event")).unwrap();
        let dsvc = node
            .service_builder(&dname)
            .publish_subscribe::<u64>()
            .open_or_create()
            .expect("open_or_create svc data");
        let esvc = node
            .service_builder(&ename)
            .event()
            .open_or_create()
            .expect("open_or_create svc event");
        svc_subs.push(dsvc.subscriber_builder().create().expect("svc sub"));
        svc_listeners.push(esvc.listener_builder().create().expect("svc listener"));
        svc_notifiers.push(esvc.notifier_builder().create().expect("svc notifier"));
    }

    // Exercise publish/receive + event notify/wait across all ports
    pubs[0].send_copy(42).expect("send_copy");
    notifiers[0].notify_with_custom_event_id(EventId::new(7)).expect("notify");
    for sub in &subs {
        let sample = sub.receive().expect("receive").expect("expected sample");
        assert_eq!(*sample, 42);
    }
    for listener in &listeners {
        assert_eq!(received_ids(listener), vec![EventId::new(7)]);
    }

    let fds_after = count_open_fds();
    let delta = fds_after.saturating_sub(fds_before);

    // 12 shared listeners + 30 svc listeners + 1 shared unbound sender = 43 sockets.
    // Without fd reductions, this opens >500 fds (quadratic in shared listeners).
    assert!(
        delta <= 80,
        "expected <= 80 open fds for 42 listeners + 42 notifiers + 42 pub/sub ports, got {delta} (before={fds_before}, after={fds_after})"
    );

    // Verify dropping a listener does not break subsequent notifications
    drop(listeners.pop());
    notifiers[0]
        .notify_with_custom_event_id(EventId::new(9))
        .expect("notify after listener drop");
    for listener in &listeners {
        assert_eq!(received_ids(listener), vec![EventId::new(9)]);
    }

    drop((pubs, subs, notifiers, listeners, svc_subs, svc_listeners, svc_notifiers));
}
