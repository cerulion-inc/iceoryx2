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

fn main() {
    // A crate that depends on this one reads `DEP_ICEORYX2_PUBLISHER_HISTORY`
    // in its build script: it is set when the publisher builder takes a
    // history size of its own (`PortFactoryPublisher::history_size`).
    println!("cargo:publisher_history=1");
    // The same for `DEP_ICEORYX2_CONNECTED_SUBSCRIBERS`: it is set when the publisher has
    // `Publisher::number_of_connected_subscribers`.
    println!("cargo:connected_subscribers=1");
    // The same for `DEP_ICEORYX2_LIST_PUBLISH_SUBSCRIBE_PUBLISHERS`: it is set when `Service`
    // has `Service::list_publish_subscribe_publishers`.
    println!("cargo:list_publish_subscribe_publishers=1");
    // The same for `DEP_ICEORYX2_SHM_ADVICE_AT_MAPPING`: it is set when every shared
    // memory block gets `MADV_NOHUGEPAGE` and `MADV_DONTFORK` as it is mapped
    // (`iceoryx2-bb-posix`, `MemoryMappingBuilder::create_mapping`), and the outcomes of
    // the `MADV_DONTFORK` calls can be read with
    // `memory_mapping::shared_memory_dontfork_outcomes`.
    println!("cargo:shm_advice_at_mapping=1");
    println!("cargo:rerun-if-changed=build.rs");
}
