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

//! # Example
//!
//! ## Publish-Subscribe
//!
//! For a detailed documentation see the
//! [`publish_subscribe::Builder`](crate::service::builder::publish_subscribe::Builder)
//!
//! ```
//! use iceoryx2::prelude::*;
//!
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! let node = NodeBuilder::new().create::<ipc::Service>()?;
//!
//! let service = node.service_builder(&"My/Funk/ServiceName".try_into()?)
//!     // define the messaging pattern
//!     .publish_subscribe::<u64>()
//!     // various QoS
//!     .enable_safe_overflow(true)
//!     .subscriber_max_borrowed_samples(1)
//!     .history_size(2)
//!     .subscriber_max_buffer_size(3)
//!     .max_subscribers(4)
//!     .max_publishers(5)
//!     // increase the alignment of the payload to 512, interesting for SIMD operations
//!     .payload_alignment(Alignment::new(512).unwrap())
//!     // if the service already exists, open it, otherwise create it
//!     .open_or_create()?;
//!
//! # Ok(())
//! # }
//! ```
//!
//! ## Request-Response
//!
//! For a detailed documentation see the
//! [`request_response::Builder`](crate::service::builder::request_response::Builder)
//!
//! ```
//! use iceoryx2::prelude::*;
//!
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! let node = NodeBuilder::new().create::<ipc::Service>()?;
//!
//! let service = node.service_builder(&"ReqResQos".try_into()?)
//!     .request_response::<u64, u64>()
//!     // various QoS
//!     .request_payload_alignment(Alignment::new(128).unwrap())
//!     .response_payload_alignment(Alignment::new(128).unwrap())
//!     .enable_safe_overflow_for_requests(true)
//!     .enable_safe_overflow_for_responses(true)
//!     .enable_fire_and_forget_requests(true)
//!     .max_active_requests_per_client(2)
//!     .max_loaned_requests(1)
//!     .max_response_buffer_size(4)
//!     .max_servers(2)
//!     .max_clients(10)
//!     // if the service already exists, open it, otherwise create it
//!     .open_or_create()?;
//!
//! # Ok(())
//! # }
//! ```
//!
//! ## Event
//!
//! For a detailed documentation see the
//! [`event::Builder`](crate::service::builder::event::Builder)
//!
//! ```
//! use iceoryx2::prelude::*;
//!
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! let node = NodeBuilder::new().create::<ipc::Service>()?;
//!
//! let event = node.service_builder(&"MyEventName".try_into()?)
//!     // define the messaging pattern
//!     .event()
//!     // various QoS
//!     .max_notifiers(12)
//!     .max_listeners(2)
//!     .event_id_max_value(32)
//!     .notifier_created_event(EventId::new(31))
//!     .notifier_dropped_event(EventId::new(0))
//!     .notifier_dead_event(EventId::new(30))
//!     // if the service already exists, open it, otherwise create it
//!     .open_or_create()?;
//!
//! # Ok(())
//! # }
//! ```
//!
//! ## Service With Custom Configuration
//!
//! An individual [`Config`](crate::config::Config) can be attached when the
//! [`Node`](crate::node::Node) is created and it will be used for every construct created using
//! this [`Node`](crate::node::Node).
//!
//! ```
//! use iceoryx2::prelude::*;
//! use iceoryx2_bb_system_types::path::*;
//!
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! let mut custom_config = Config::default();
//! // adjust the global root path under which every file/directory is stored
//! custom_config.global.service.directory = "custom_path".try_into()?;
//!
//! let node = NodeBuilder::new()
//!     .config(&custom_config)
//!     .create::<ipc::Service>()?;
//!
//! let service = node.service_builder(&"My/Funk/ServiceName".try_into()?)
//!     .publish_subscribe::<u64>()
//!     .open_or_create()?;
//!
//! # Ok(())
//! # }
//! ```
//!
//! ## Service With Custom Service Attributes
//!
//! Every [`Service`](crate::service::Service) can be created with a set of attributes.
//!
//! ```
//! use iceoryx2::prelude::*;
//! use iceoryx2::config::Config;
//!
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! let node = NodeBuilder::new().create::<ipc::Service>()?;
//!
//! let service_creator = node.service_builder(&"My/Funk/ServiceName".try_into()?)
//!     .publish_subscribe::<u64>()
//!     .create_with_attributes(
//!         // all attributes that are defined when creating a new service are stored in the
//!         // static config of the service
//!         &AttributeSpecifier::new()
//!             .define(&"some attribute key".try_into()?, &"some attribute value".try_into()?)?
//!             .define(&"some attribute key".try_into()?, &"another attribute value for the same key".try_into()?)?
//!             .define(&"another key".try_into()?, &"another value".try_into()?)?
//!     )?;
//!
//! let service_open = node.service_builder(&"My/Funk/ServiceName".try_into()?)
//!     .publish_subscribe::<u64>()
//!     .open_with_attributes(
//!         // All attributes that are defined when opening a new service interpreted as
//!         // requirements.
//!         // If a attribute key as either a different value or is not set at all, the service
//!         // cannot be opened. If not specific attributes are required one can skip them completely.
//!         &AttributeVerifier::new()
//!             .require(&"another key".try_into()?, &"another value".try_into()?)?
//!             .require_key(&"some attribute key".try_into()?)?
//!     )?;
//!
//! # Ok(())
//! # }
//! ```
//!
//! ## Blackboard
//!
//! For a detailed documentation see the
//! [`blackboard::Creator`](crate::service::builder::blackboard::Creator)
//!
//! ```
//! use iceoryx2::prelude::*;
//! use iceoryx2_bb_container::string::*;
//!
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! let node = NodeBuilder::new().create::<ipc::Service>()?;
//!
//! type KeyType = u64;
//! let service = node.service_builder(&"My/Funk/ServiceName".try_into()?)
//!     // define the messaging pattern
//!     .blackboard_creator::<KeyType>()
//!     // QoS
//!     .max_readers(4)
//!     .max_nodes(5)
//!     // add key-value pairs
//!     .add::<i32>(0, -9)
//!     .add::<bool>(5, true)
//!     .add::<StaticString<8>>(17, "Nalalala".try_into().unwrap())
//!     .add_with_default::<u32>(2)
//!     // create the service
//!     .create()?;
//!
//! # Ok(())
//! # }
//! ```

pub(crate) mod stale_resource_cleanup;

/// The builder to create or open [`Service`]s
pub mod builder;

/// The dynamic configuration of a [`Service`]
pub mod dynamic_config;

/// Defines the sample headers for various
/// [`MessagingPattern`]s
pub mod header;

/// The messaging patterns with their custom
/// [`StaticConfig`]
pub mod messaging_pattern;

/// After the [`Service`] is created the user owns this factory to create the endpoints of the
/// [`MessagingPattern`], also known as ports.
pub mod port_factory;

/// Represents the name of a [`Service`]
pub mod service_name;

/// Represents the unique hash of a [`Service`]
pub mod service_hash;

/// Represents the static configuration of a [`Service`]. These are the settings that never change
/// during the runtime of a service, like:
///
///  * name
///  * data type
///  * QoS provided when the service was created
pub mod static_config;

/// Represents static features of a service that can be set when a [`Service`] is created.
pub mod attribute;

/// A configuration when communicating within a single process or single address space.
pub mod local;

/// A threadsafe configuration when communicating within a single process or single address space.
/// All [`Service`] ports implement [`Send`] and [`Sync`], the payload constructs will implement
/// [`Send`] but at the cost of an additional internal mutex.
pub mod local_threadsafe;

/// A configuration when communicating between different processes using posix mechanisms.
pub mod ipc;

/// A threadsafe configuration when communicating between different processes using posix mechanisms.
/// All [`Service`] ports implement [`Send`] and [`Sync`], the payload constructs will implement
/// [`Send`] but at the cost of an additional internal mutex.
pub mod ipc_threadsafe;

/// Contains marker types to enable additional API features.
pub mod marker;

pub(crate) mod config_scheme;
pub(crate) mod naming_scheme;
pub(crate) mod service_lock;

#[doc(hidden)]
#[cfg(all(unix, feature = "std"))]
pub fn __internal_service_lock_path(
    config: &crate::config::Config,
    service_hash: &service_hash::ServiceHash,
) -> Option<std::path::PathBuf> {
    service_lock::service_lock_path(config, service_hash)
}

#[doc(hidden)]
pub mod resource;

use core::fmt::Debug;
use core::ptr::NonNull;
use core::time::Duration;

use alloc::format;
use alloc::string::String as CoreString;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use iceoryx2_bb_elementary::package_version::PackageVersion;
use iceoryx2_bb_elementary_traits::testing::abandonable::Abandonable;
use iceoryx2_bb_elementary_traits::zero_copy_send::ZeroCopySend;
use iceoryx2_bb_lock_free::mpmc::counting_bit_set::RelocatableCountingBitSet;
use iceoryx2_bb_posix::file::AccessMode;

use crate::config;
use crate::service::config_scheme::dynamic_config_storage_config;
use crate::service::dynamic_config::DynamicConfig;
use crate::service::naming_scheme::dynamic_config_name;
use crate::service::naming_scheme::static_config_name;
use crate::service::resource::ServiceResource;
use crate::service::static_config::*;
use crate::{
    identifiers::{UniqueNodeId, UniquePortId, UniqueServiceId},
    node::{NodeBuilder, NodeListFailure, NodeState, SharedNode},
    port::{listener::remove_connection_of_listener, notifier::Notifier},
    prelude::EventId,
    service::stale_resource_cleanup::{
        remove_port_tag, remove_receiver_port_from_all_connections,
        remove_sender_and_receiver_connections_and_data_segment,
        remove_sender_connection_and_data_segment, remove_service_tag,
        remove_static_service_config,
    },
    unique_id_generator::*,
};
use builder::event::EventOpenError;
use dynamic_config::PortCleanupAction;
use iceoryx2_bb_elementary::CallbackProgression;
use iceoryx2_cal::arc_sync_policy::ArcSyncPolicy;
use iceoryx2_cal::bag::BagFamily;
use iceoryx2_cal::dynamic_storage::{
    DynamicStorage, DynamicStorageBuilder, DynamicStorageOpenError,
};
use iceoryx2_cal::event::Event;
use iceoryx2_cal::hash::*;
use iceoryx2_cal::monitoring::Monitoring;
use iceoryx2_cal::named_concept::NamedConceptListError;
use iceoryx2_cal::named_concept::*;
use iceoryx2_cal::reactor::Reactor;
use iceoryx2_cal::resizable_shared_memory::ResizableSharedMemoryForPoolAllocator;
use iceoryx2_cal::serialize::Serialize;
use iceoryx2_cal::shared_memory::{SharedMemory, SharedMemoryForPoolAllocator};
use iceoryx2_cal::shm_allocator::bump_allocator::BumpAllocator;
use iceoryx2_cal::static_storage::*;
use iceoryx2_cal::zero_copy_connection::ZeroCopyConnection;
use iceoryx2_log::error;
use iceoryx2_log::{debug, fail, trace, warn};
use port_factory::{PortFactory, notifier::NotifierConfig};
use service_hash::ServiceHash;

use self::dynamic_config::DeregisterNodeState;
use self::messaging_pattern::MessagingPattern;
use self::service_name::ServiceName;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Error that can be reported when removing a [`Node`](crate::node::Node).
pub enum ServiceRemoveNodeError {
    /// An interrupt signal was received.
    Interrupt,
    /// The iceoryx2 version that created the [`Node`](crate::node::Node) does
    /// not match this iceoryx2 version.
    VersionMismatch,
    /// Errors that indicate either an implementation issue or a wrongly configured system.
    InternalError,
    /// The process does not have the permissions to remove the service after last node was removed
    InsufficientPermissions,
}

impl core::fmt::Display for ServiceRemoveNodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ServiceRemoveNodeError::{self:?}")
    }
}

impl core::error::Error for ServiceRemoveNodeError {}

impl From<ServiceRemoveError> for ServiceRemoveNodeError {
    fn from(value: ServiceRemoveError) -> Self {
        match value {
            ServiceRemoveError::Interrupt => ServiceRemoveNodeError::Interrupt,
            ServiceRemoveError::InsufficientPermissions => {
                ServiceRemoveNodeError::InsufficientPermissions
            }
            ServiceRemoveError::VersionMismatch => ServiceRemoveNodeError::VersionMismatch,
            ServiceRemoveError::InternalError => ServiceRemoveNodeError::InternalError,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Error that can be reported when removing a [`Node`](crate::node::Node).
pub enum ServiceRemoveError {
    /// An interrupt signal was received
    Interrupt,
    /// The iceoryx2 version that created the [`Node`](crate::node::Node) does
    /// not match this iceoryx2 version.
    VersionMismatch,
    /// Errors that indicate either an implementation issue or a wrongly configured system.
    InternalError,
    /// The process does not have the permissions to remove the service
    InsufficientPermissions,
}

impl core::fmt::Display for ServiceRemoveError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ServiceRemoveError::{self:?}")
    }
}

impl core::error::Error for ServiceRemoveError {}

/// Failure that can be reported when the [`ServiceDetails`] are acquired with [`Service::details()`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceDetailsError {
    /// An interrupt signal was raised.
    Interrupt,
    /// The process does not have the permissions to acquire the service details
    InsufficientPermissions,
    /// The underlying static [`Service`] information could not be opened.
    FailedToOpenStaticServiceInfo,
    /// The underlying static [`Service`] information could not be read.
    FailedToReadStaticServiceInfo,
    /// The underlying static [`Service`] information could not be deserialized. Can be caused by
    /// version mismatch or a corrupted file.
    FailedToDeserializeStaticServiceInfo,
    /// Required [`Service`] resources are not available or corrupted.
    ServiceInInconsistentState,
    /// The [`Service`] was created with a different iceoryx2 version.
    VersionMismatch,
    /// Errors that indicate either an implementation issue or a wrongly configured system.
    InternalError,
    /// The [`NodeState`] could not be acquired.
    FailedToAcquireNodeState,
}

impl core::fmt::Display for ServiceDetailsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ServiceDetailsError::{self:?}")
    }
}

impl core::error::Error for ServiceDetailsError {}

/// Failure that can be reported by [`Service::list()`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceListError {
    /// The process has insufficient permissions to list all [`Service`]s.
    InsufficientPermissions,
    /// Errors that indicate either an implementation issue or a wrongly configured system.
    InternalError,
}

impl core::fmt::Display for ServiceListError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ServiceListError::{self:?}")
    }
}

impl core::error::Error for ServiceListError {}

/// Represents all the [`Service`] information that one can acquire with [`Service::list()`]
/// when the [`Service`] is accessible by the current process.
#[derive(Debug, Clone)]
pub struct ServiceDynamicDetails<S: Service> {
    /// A list of all [`Node`](crate::node::Node)s that are registered at the [`Service`]
    pub nodes: Vec<NodeState<S>>,
}

/// Represents all the [`Service`] information that one can acquire with [`Service::list()`].
#[derive(Debug)]
pub struct ServiceDetails<S: Service> {
    /// The static configuration of the [`Service`] that never changes during the [`Service`]
    /// lifetime.
    pub static_details: StaticConfig,
    /// The dynamic configuration of the [`Service`] that can conaints runtime information.
    pub dynamic_details: Option<ServiceDynamicDetails<S>>,
}

#[derive(Debug)]
pub(crate) struct ServiceTagDropGuard<S: Service> {
    shared_node: Option<SharedNode<S>>,
    service_hash: ServiceHash,
}

impl<S: Service> ServiceTagDropGuard<S> {
    fn new(service_hash: ServiceHash) -> Self {
        Self {
            shared_node: None,
            service_hash,
        }
    }

    fn arm(&mut self, shared_node: SharedNode<S>) {
        self.shared_node = Some(shared_node);
    }
}

impl<S: Service> Drop for ServiceTagDropGuard<S> {
    fn drop(&mut self) {
        let Some(shared_node) = self.shared_node.as_ref() else {
            return;
        };
        let origin = "ServiceState::drop()";
        let node_id = *shared_node.id();
        let config = shared_node.config();
        shared_node
            .registered_services()
            .remove_tag_if_unregistered(&self.service_hash, || {
                if let Err(e) = remove_service_tag::<S>(&node_id, &self.service_hash, config) {
                    debug!(from origin, "The service tag could not be removed from the node {:?} ({:?}).",
                            &node_id, e);
                }
            });
    }
}

/// Represents the [`Service`]s state.
#[derive(Debug)]
pub struct ServiceState<S: Service, R: ServiceResource> {
    pub(crate) dynamic_storage: S::DynamicStorage<DynamicConfig<S::Bag>>,
    pub(crate) additional_resource: R,
    // IMPORTANT: Drop order is dynamic_storage -> additional_resource -> static_storage (.service)
    // -> service_lock (.service_lock) -> service_tag_guard (.service_tag) -> shared_node (node).
    // Holding service_lock until after static_storage drops keeps the lock until .service is gone.
    pub(crate) static_storage: S::StaticStorage,
    service_lock: Option<crate::service::service_lock::ServiceLockGuard>,
    service_tag_guard: ServiceTagDropGuard<S>,
    pub(crate) static_config: StaticConfig,
    pub(crate) shared_node: SharedNode<S>,
}

impl<S: Service, R: ServiceResource> Abandonable for ServiceState<S, R> {
    unsafe fn abandon_in_place(mut this: NonNull<Self>) {
        let this = unsafe { this.as_mut() };

        unsafe {
            S::DynamicStorage::abandon_in_place(NonNull::from_mut(&mut this.dynamic_storage))
        };
        unsafe { R::abandon_in_place(NonNull::from_mut(&mut this.additional_resource)) };
        unsafe { SharedNode::<S>::abandon_in_place(NonNull::from_mut(&mut this.shared_node)) };
        unsafe { S::StaticStorage::abandon_in_place(NonNull::from_mut(&mut this.static_storage)) };
    }
}

#[derive(Debug)]
pub(crate) struct SharedServiceState<S: Service, R: ServiceResource> {
    state: Arc<ServiceState<S, R>>,
}

impl<S: Service, R: ServiceResource> Clone for SharedServiceState<S, R> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
        }
    }
}

impl<S: Service, R: ServiceResource> Abandonable for SharedServiceState<S, R> {
    unsafe fn abandon_in_place(mut this: NonNull<Self>) {
        let this = unsafe { this.as_mut() };
        if let Some(state) = Arc::get_mut(&mut this.state) {
            unsafe { ServiceState::abandon_in_place(NonNull::from_mut(state)) };
        } else {
            unsafe { core::ptr::drop_in_place(&mut this.state) };
        }
    }
}

impl<S: Service, R: ServiceResource> SharedServiceState<S, R> {
    pub(crate) fn static_config(&self) -> &StaticConfig {
        &self.state.static_config
    }

    pub(crate) fn dynamic_storage(&self) -> &S::DynamicStorage<DynamicConfig<S::Bag>> {
        &self.state.dynamic_storage
    }

    pub(crate) fn shared_node(&self) -> &SharedNode<S> {
        &self.state.shared_node
    }

    pub(crate) fn additional_resource(&self) -> &R {
        &self.state.additional_resource
    }
}

impl<S: Service, R: ServiceResource> ServiceState<S, R> {
    pub(crate) fn new(
        static_config: StaticConfig,
        shared_node: SharedNode<S>,
        dynamic_storage: S::DynamicStorage<DynamicConfig<S::Bag>>,
        static_storage: S::StaticStorage,
        additional_resource: R,
    ) -> Self {
        let service_tag_guard = ServiceTagDropGuard::new(*static_config.service_hash());
        let new_self = Self {
            dynamic_storage,
            additional_resource,
            static_storage,
            service_lock: None,
            service_tag_guard,
            static_config,
            shared_node,
        };
        trace!(from "Service::open()", "open service: {} ({:?})",
            new_self.static_config.name(), new_self.static_config.service_hash());
        new_self
    }
}

impl<S: Service, R: ServiceResource> Drop for ServiceState<S, R> {
    fn drop(&mut self) {
        let origin = "ServiceState::drop()";
        let hash = self.static_config.service_hash();
        let mut removed_last_local_ref = false;
        let mut no_more_owners = false;
        self.shared_node.registered_services().remove(hash, |handle| {
            removed_last_local_ref = true;
            match self.dynamic_storage.get().deregister_node_id(handle) {
                Ok(DeregisterNodeState::HasOwners) => {
                    trace!(from origin, "close service: {} ({:?})",
                            self.static_config.name(), hash);
                }
                Ok(DeregisterNodeState::NoMoreOwners) => {
                    no_more_owners = true;
                    trace!(from origin, "close and remove service: {} ({:?})",
                            self.static_config.name(), hash);
                }
                Err(e) => {
                    error!(from origin,
                        "Unable to deregister node {} from service. This could indicate a corrupted system! [{e:?}]", self.shared_node.id())
                }
            }
        });

        let mut arm_tag_removal = removed_last_local_ref;
        if no_more_owners {
            self.dynamic_storage.acquire_ownership();
            self.additional_resource.acquire_ownership();
            let config = self.shared_node.config();
            match crate::service::service_lock::ServiceLockGuard::try_lock_with_timeout::<S>(
                config,
                hash,
                config.global.creation_timeout,
            ) {
                Ok(mut guard) => {
                    match read_static_service_config::<S>(config, hash) {
                        Ok(Some(ref current))
                            if current.unique_service_id()
                                == self.static_config.unique_service_id() =>
                        {
                            self.static_storage.acquire_ownership();
                            guard.arm_unlink_if_no_service();
                        }
                        Ok(_) => {}
                        Err(read_err) => {
                            self.shared_node
                                .registered_services()
                                .mark_deferred_cleanup(hash);
                            arm_tag_removal = false;
                            warn!(from origin,
                                "Unable to verify static service config ownership while closing service {} ({:?}) [{:?}]. Preserving service tag for deferred or dead-node cleanup.",
                                self.static_config.name(), hash, read_err);
                        }
                    }
                    self.service_lock = Some(guard);
                }
                Err(e) => {
                    let should_defer = match read_static_service_config::<S>(config, hash) {
                        Ok(Some(ref current)) => {
                            current.unique_service_id() == self.static_config.unique_service_id()
                        }
                        Ok(None) => false,
                        Err(_) => true,
                    };
                    if should_defer {
                        self.shared_node
                            .registered_services()
                            .mark_deferred_cleanup(hash);
                        arm_tag_removal = false;
                    }
                    warn!(from origin,
                        "Unable to acquire service lock while closing service {} ({:?}) [{:?}]. Leaving static service config untouched to avoid removing another live creator's service file.",
                        self.static_config.name(), hash, e);
                }
            }
        }

        // Tag removal runs via service_tag_guard after dynamic_storage, additional_resource,
        // and static_storage have been dropped and unlinked. If our own .service file could
        // not be removed due to lock contention, keep the tag so node shutdown or dead-node
        // cleanup can still reclaim it.
        if arm_tag_removal {
            self.service_tag_guard.arm(self.shared_node.clone());
        }
    }
}

#[doc(hidden)]
pub mod internal {
    use crate::{
        port::port_name::PortName, service::resource::RemoveStaleResourcesError,
        service::resource::remove_stale_service_resources,
        service::stale_resource_cleanup::ServiceRemoveTagError,
    };

    use super::*;
    fn send_dead_node_signal<S: Service>(service_hash: &ServiceHash, config: &config::Config) {
        let origin = "send_dead_node_signal()";

        let service_details = match __internal_details::<S>(config, service_hash) {
            Ok(Some(service_details)) => service_details,
            Ok(None) => return,
            Err(e) => {
                warn!(from origin,
                    "Unable to acquire service details to emit dead node signal to waiting listeners for the service id {:?} due to ({:?})",
                    service_hash, e);
                return;
            }
        };

        let service_name = service_details.static_details.name();

        let mut config = config.clone();
        config.global.node.cleanup_dead_nodes_on_creation = false;
        config.global.node.cleanup_dead_nodes_on_destruction = false;
        config.global.service.cleanup_dead_nodes_on_open = false;

        let node = match NodeBuilder::new().config(&config).create::<S>() {
            Ok(node) => node,
            Err(e) => {
                warn!(from origin,
                                "Unable to create node to emit dead node signal to waiting listeners on the service {} due to ({:?}).",
                                service_name, e);
                return;
            }
        };

        let service = match node.service_builder(service_name).event().open() {
            Ok(service) => service,
            Err(EventOpenError::DoesNotExist) => return,
            Err(e) => {
                warn!(from origin,
                                "Unable to open event service to emit dead node signal to waiting listeners on the service {} due to ({:?}).",
                                service_name, e);
                return;
            }
        };

        if service.dynamic_config().number_of_listeners() == 0 {
            return;
        }

        let event_id = match service.static_config().notifier_dead_event.as_option_ref() {
            Some(event_id) => *event_id,
            None => return,
        };

        let notifier = match Notifier::new_without_auto_event_emission(
            service.service,
            NotifierConfig {
                default_event_id: EventId::new(0),
                port_name: PortName::new_empty(),
            },
        ) {
            Ok(notifier) => notifier,
            Err(e) => {
                warn!(from origin,
                                "Unable to create notifier to send dead node signal to waiting listeners on the service {} due to ({:?})",
                                service_name, e);
                return;
            }
        };

        if let Err(e) = notifier.notify_with_custom_event_id(EventId::new(event_id)) {
            warn!(from origin,
                            "Unable to send dead node signal to waiting listeners on service {} due to ({:?})",
                            service_name, e);
        }

        trace!(from origin, "Send dead node signal on service {}.", service_name);
    }

    pub(crate) fn try_acquire_force_remove_lock<S: Service>(
        origin: &str,
        msg: &str,
        service_hash: &ServiceHash,
        config: &config::Config,
    ) -> Result<Option<crate::service::service_lock::ServiceLockGuard>, ServiceRemoveError> {
        if S::__internal_uses_filesystem_service_lock()
            && crate::service::service_lock::static_service_file_is_absent(config, service_hash)
        {
            return Ok(None);
        }
        let mut service_lock =
            match crate::service::service_lock::ServiceLockGuard::try_lock_with_timeout::<S>(
                config,
                service_hash,
                config.global.creation_timeout,
            ) {
                Ok(guard) => guard,
                Err(crate::service::service_lock::ServiceLockError::InsufficientPermissions) => {
                    fail!(from origin, with ServiceRemoveError::InsufficientPermissions,
                        "{msg} since the service lock could not be acquired due to insufficient permissions.");
                }
                Err(crate::service::service_lock::ServiceLockError::Busy)
                | Err(crate::service::service_lock::ServiceLockError::InternalError) => {
                    fail!(from origin, with ServiceRemoveError::InternalError,
                        "{msg} since the service lock could not be acquired.");
                }
            };
        service_lock.arm_unlink_if_no_service();
        Ok(Some(service_lock))
    }

    pub trait ServiceInternal<S: Service> {
        #[doc(hidden)]
        fn __internal_uses_filesystem_service_lock() -> bool {
            true
        }

        /// # Safety
        ///
        /// * No other process shall using the service currently.
        ///
        #[doc(hidden)]
        unsafe fn __internal_force_remove_service(
            service_name: &ServiceName,
            config: &config::Config,
            messaging_pattern: MessagingPattern,
        ) -> Result<bool, ServiceRemoveError> {
            let origin = "Service::remove()";
            let msg = format!("Unable to remove all resources of the service \"{service_name}\"");
            let service_hash =
                ServiceHash::new::<S::ServiceNameHasher>(service_name, messaging_pattern);
            let Some(service_lock) =
                try_acquire_force_remove_lock::<S>(origin, &msg, &service_hash, config)?
            else {
                return Ok(false);
            };

            let result = match read_static_service_config::<S>(config, &service_hash) {
                Ok(Some(static_config)) => {
                    unsafe { S::__internal_remove_service(&static_config, config)? };

                    Ok(true)
                }
                Ok(None) => Ok(false),
                Err(e) => {
                    warn!(from origin, "{msg} since the static config could not be read. [{e:?}]");

                    match unsafe { remove_static_service_config::<S>(config, &service_hash) } {
                        Ok(v) => Ok(v),
                        Err(NamedConceptRemoveError::InsufficientPermissions) => {
                            fail!(from origin, with ServiceRemoveError::InsufficientPermissions,
                                "{msg} due to insufficient permissions.");
                        }
                        Err(NamedConceptRemoveError::Interrupt) => {
                            fail!(from origin, with ServiceRemoveError::Interrupt,
                                "{msg} since an interrupt signal was received.");
                        }
                        Err(NamedConceptRemoveError::InternalError) => {
                            fail!(from origin, with ServiceRemoveError::InternalError,
                                "{msg} due to an internal error.");
                        }
                    }
                }
            };
            drop(service_lock);
            result
        }

        /// # Safety
        ///
        /// * No other process shall using the service currently.
        ///
        #[doc(hidden)]
        unsafe fn __internal_remove_service(
            service_config: &StaticConfig,
            config: &config::Config,
        ) -> Result<(), ServiceRemoveError> {
            let origin = "Service::remove()";
            let msg = "Unable to remove all service resources";
            let unique_service_id = service_config.unique_service_id();
            let service_hash = service_config.service_hash();

            match unsafe { remove_stale_service_resources::<S>(config, service_config) } {
                Ok(()) => (),
                Err(RemoveStaleResourcesError::InterruptedBySignal) => {
                    fail!(from origin, with ServiceRemoveError::Interrupt,
                       "{msg} since the service resources could not be removed since the operation was interrupted by a signal.");
                }
                Err(RemoveStaleResourcesError::InsufficientPermissions) => {
                    fail!(from origin, with ServiceRemoveError::InsufficientPermissions,
                        "{msg} since the service resources could not be removed due to insufficient permissions.");
                }
                Err(RemoveStaleResourcesError::InternalFailure) => {
                    fail!(from origin, with ServiceRemoveError::InternalError,
                        "{msg} since the service resources could not be removed due to an internal failure.");
                }
            }

            let segment_name = dynamic_config_name(unique_service_id);
            match unsafe {
                <S::DynamicStorage<DynamicConfig<S::Bag>> as NamedConceptMgmt>::remove_cfg(
                    &segment_name,
                    &dynamic_config_storage_config::<S>(config),
                )
            } {
                Ok(_) => (),
                Err(NamedConceptRemoveError::InsufficientPermissions) => {
                    fail!(from origin, with ServiceRemoveError::InsufficientPermissions,
                        "{msg} for {service_hash} since the dynamic config could not be removed due to insufficient permissions.");
                }
                Err(NamedConceptRemoveError::Interrupt) => {
                    fail!(from origin, with ServiceRemoveError::Interrupt,
                        "{msg} for {service_hash} since an interrupt signal was received.");
                }
                Err(NamedConceptRemoveError::InternalError) => {
                    fail!(from origin, with ServiceRemoveError::InsufficientPermissions,
                        "{msg} for {service_hash} since the dynamic config could not be removed due to an internal error.");
                }
            }

            match unsafe {
                // IMPORTANT: The static service config must be removed last.
                remove_static_service_config::<S>(config, service_hash)
            } {
                Ok(_) => {
                    trace!(from origin, "Remove unused service.");
                }
                Err(NamedConceptRemoveError::InsufficientPermissions) => {
                    fail!(from origin, with ServiceRemoveError::InsufficientPermissions,
                        "{msg} for {service_hash} due to insufficient permissions.");
                }
                Err(NamedConceptRemoveError::InternalError) => {
                    fail!(from origin, with ServiceRemoveError::InternalError,
                        "{msg} for {service_hash} due to an internal error.");
                }
                Err(NamedConceptRemoveError::Interrupt) => {
                    fail!(from origin, with ServiceRemoveError::Interrupt,
                        "{msg} for {service_hash} since an interrupt signal was received.");
                }
            }

            Ok(())
        }

        #[doc(hidden)]
        fn __internal_remove_node_from_service(
            node_id: &UniqueNodeId,
            service_hash: &ServiceHash,
            config: &config::Config,
        ) -> Result<bool, ServiceRemoveNodeError> {
            let origin =
                format!("Service::remove_node_from_service({node_id:?}, {service_hash:?})");
            let msg = "Unable to remove node from service";

            let mut service_lock = match crate::service::service_lock::ServiceLockGuard::try_lock::<S>(
                config,
                service_hash,
            ) {
                Ok(guard) => guard,
                Err(crate::service::service_lock::ServiceLockError::Busy) => {
                    return Ok(false);
                }
                Err(crate::service::service_lock::ServiceLockError::InsufficientPermissions) => {
                    fail!(from origin, with ServiceRemoveNodeError::InsufficientPermissions,
                            "{msg} since the service tag could not be removed due to insufficient permissions.");
                }
                Err(crate::service::service_lock::ServiceLockError::InternalError) => {
                    fail!(from origin, with ServiceRemoveNodeError::InternalError,
                            "{msg} since the service tag could not be removed due to an internal error.");
                }
            };
            service_lock.arm_unlink_if_no_service();

            let remove_service_tag = || match remove_service_tag::<S>(node_id, service_hash, config)
            {
                Ok(()) | Err(ServiceRemoveTagError::AlreadyRemoved) => Ok(true),
                Err(ServiceRemoveTagError::InsufficientPermissions) => {
                    fail!(from origin, with ServiceRemoveNodeError::InsufficientPermissions,
                        "{msg} since the service tag could not be removed due to insufficient permissions.");
                }
                Err(ServiceRemoveTagError::Interrupt) => {
                    fail!(from origin, with ServiceRemoveNodeError::Interrupt,
                        "{msg} since the service tag could not be removed since an interrupt signal was raised.");
                }
                Err(ServiceRemoveTagError::InternalError) => {
                    fail!(from origin, with ServiceRemoveNodeError::InternalError,
                        "{msg} since the service tag could not be removed due to an internal error.");
                }
            };

            let static_config = match read_static_service_config_state::<S>(config, service_hash) {
                Ok(StaticServiceConfigState::Present(config)) => config,
                Ok(StaticServiceConfigState::Missing) => {
                    warn!(from origin, "Trying to remove node {} from non-existing service {}",
                        node_id, service_hash);
                    return remove_service_tag();
                }
                Ok(StaticServiceConfigState::Unfinished) => {
                    #[cfg(all(unix, feature = "std"))]
                    {
                        if !S::__internal_uses_filesystem_service_lock() {
                            warn!(from origin,
                                "Skipping removal of unfinished local service {service_hash} for dead node {node_id}.");
                            return Ok(false);
                        }
                        let static_storage_config =
                            config_scheme::static_config_storage_config::<S>(config);
                        let name = static_config_name(service_hash);
                        let Some(initial_id) =
                            unfinished_static_service_identity::<S>(&static_storage_config, &name)
                        else {
                            return match read_static_service_config_state::<S>(config, service_hash)
                            {
                                Ok(StaticServiceConfigState::Missing) => remove_service_tag(),
                                Ok(
                                    StaticServiceConfigState::Present(_)
                                    | StaticServiceConfigState::Unfinished,
                                ) => Ok(false),
                                Err(e) => {
                                    fail!(from origin, with ServiceRemoveNodeError::InternalError,
                                        "{msg} since the static service config could not be read. [{e:?}]");
                                }
                            };
                        };
                        if has_possible_live_creator_tag::<S>(config, node_id, service_hash, None) {
                            return Ok(false);
                        }
                        match read_static_service_config_state::<S>(config, service_hash) {
                            Ok(StaticServiceConfigState::Missing) => return remove_service_tag(),
                            Ok(StaticServiceConfigState::Present(_)) => return Ok(false),
                            Ok(StaticServiceConfigState::Unfinished) => {}
                            Err(e) => {
                                fail!(from origin, with ServiceRemoveNodeError::InternalError,
                                    "{msg} since the static service config could not be read. [{e:?}]");
                            }
                        }
                        if unfinished_static_service_identity::<S>(&static_storage_config, &name)
                            != Some(initial_id)
                        {
                            return Ok(false);
                        }
                        // The function that deletes the file is marked `unsafe` because nobody may be
                        // using the topic. We call it only while holding the topic's lock, after
                        // checking that no live node has a tag for it, so nobody can be creating or
                        // using it.
                        let remove_res = unsafe {
                            <S::StaticStorage as NamedConceptMgmt>::remove_cfg(
                                &name,
                                &static_storage_config,
                            )
                        };
                        match remove_res {
                            Ok(_) => return remove_service_tag(),
                            Err(NamedConceptRemoveError::InsufficientPermissions) => {
                                fail!(from origin, with ServiceRemoveNodeError::InsufficientPermissions,
                                    "{msg} since the unfinished static service config could not be removed due to insufficient permissions.");
                            }
                            Err(e) => {
                                fail!(from origin, with ServiceRemoveNodeError::InternalError,
                                    "{msg} since the unfinished static service config could not be removed. [{e:?}]");
                            }
                        }
                    }
                    #[cfg(not(all(unix, feature = "std")))]
                    {
                        // Without the per-service lock an unfinished static service file cannot be
                        // removed safely. Leave it untouched and only remove the service tag.
                        warn!(from origin, "Trying to remove node {} from non-existing service {}",
                            node_id, service_hash);
                        return remove_service_tag();
                    }
                }
                Err(e) => {
                    fail!(from origin, with ServiceRemoveNodeError::InternalError,
                        "{msg} since the static service config could not be read. [{e:?}]");
                }
            };

            let dynamic_config = match open_dynamic_config::<S>(
                config,
                static_config.unique_service_id(),
            ) {
                Ok(Some(c)) => c,
                Ok(None) => {
                    let current_static = match read_static_service_config::<S>(config, service_hash)
                    {
                        Ok(Some(c)) => c,
                        Ok(None) => return remove_service_tag(),
                        Err(e) => {
                            fail!(from origin, with ServiceRemoveNodeError::InternalError,
                                "{msg} since the static service config could not be read. [{e:?}]");
                        }
                    };
                    if current_static.unique_service_id() != static_config.unique_service_id() {
                        return remove_service_tag();
                    }
                    if has_possible_live_creator_tag::<S>(
                        config,
                        node_id,
                        service_hash,
                        Some(current_static.unique_service_id()),
                    ) {
                        return Ok(false);
                    }
                    let latest_static = match read_static_service_config::<S>(config, service_hash)
                    {
                        Ok(Some(c)) => c,
                        Ok(None) => return remove_service_tag(),
                        Err(e) => {
                            fail!(from origin, with ServiceRemoveNodeError::InternalError,
                                "{msg} since the static service config could not be read. [{e:?}]");
                        }
                    };
                    if latest_static.unique_service_id() != static_config.unique_service_id() {
                        return remove_service_tag();
                    }
                    match open_dynamic_config::<S>(config, latest_static.unique_service_id()) {
                        Ok(Some(_)) => return Ok(false),
                        Ok(None) => {}
                        Err(ServiceDetailsError::VersionMismatch) => {
                            fail!(from origin, with ServiceRemoveNodeError::VersionMismatch,
                                "{} since the service version does not match.", msg);
                        }
                        Err(e) => {
                            fail!(from origin, with ServiceRemoveNodeError::InternalError,
                                "{} due to an internal failure ({:?}).", msg, e);
                        }
                    }
                    warn!(from origin,
                        "Found corrupted service {service_hash}. Trying to remove it completely");
                    match unsafe { Self::__internal_remove_service(&static_config, config) } {
                        Ok(()) => {
                            return remove_service_tag();
                        }
                        Err(e) => {
                            fail!(from origin, with e.into(),
                                    "{msg} since the corrupted service could not be removed. [{e:?}]");
                        }
                    }
                }
                Err(ServiceDetailsError::VersionMismatch) => {
                    fail!(from origin, with ServiceRemoveNodeError::VersionMismatch,
                        "{} since the service version does not match.", msg);
                }
                Err(e) => {
                    fail!(from origin, with ServiceRemoveNodeError::InternalError,
                        "{} due to an internal failure ({:?}).", msg, e);
                }
            };

            let mut number_of_dead_node_notifications = 0;
            let cleanup_port_resources = |port_id| {
                match port_id {
                    UniquePortId::Publisher(ref id) => {
                        if remove_sender_connection_and_data_segment::<S>(
                            id.value(),
                            config,
                            &origin,
                            "publisher",
                        )
                        .is_err()
                        {
                            return PortCleanupAction::SkipPort;
                        }
                    }
                    UniquePortId::Subscriber(ref id) => {
                        if let Err(e) = unsafe {
                            remove_receiver_port_from_all_connections::<S>(id.value(), config)
                        } {
                            debug!(from origin, "Failed to remove the subscriber ({:?}) from all of its connections ({:?}).", id, e);
                            return PortCleanupAction::SkipPort;
                        }
                    }
                    UniquePortId::Notifier(_) => {
                        number_of_dead_node_notifications += 1;
                    }
                    UniquePortId::Listener(ref id) => {
                        if let Err(e) = unsafe { remove_connection_of_listener::<S>(id, config) } {
                            debug!(from origin, "Failed to remove the listeners ({:?}) connection ({:?}).", id, e);
                            return PortCleanupAction::SkipPort;
                        }
                    }
                    UniquePortId::Client(ref id) => {
                        if remove_sender_and_receiver_connections_and_data_segment::<S>(
                            id.value(),
                            config,
                            &origin,
                            "client",
                        )
                        .is_err()
                        {
                            return PortCleanupAction::SkipPort;
                        }
                    }
                    UniquePortId::Server(ref id) => {
                        if remove_sender_and_receiver_connections_and_data_segment::<S>(
                            id.value(),
                            config,
                            &origin,
                            "server",
                        )
                        .is_err()
                        {
                            return PortCleanupAction::SkipPort;
                        }
                    }
                    UniquePortId::Reader(ref _id) => {}
                    UniquePortId::Writer(ref _id) => {}
                };

                if let Err(e) = remove_port_tag::<S>(node_id, port_id.value(), config) {
                    debug!(from origin,  "Failed to remove the port tag for port {:?}. [{e:?}]", port_id);
                    return PortCleanupAction::SkipPort;
                }
                trace!(from origin, "Remove port {:?} from service.", port_id);
                PortCleanupAction::RemovePort
            };

            let remove_service = match unsafe {
                dynamic_config
                    .get()
                    .remove_dead_node_id(node_id, cleanup_port_resources)
            } {
                DeregisterNodeState::HasOwners => false,
                DeregisterNodeState::NoMoreOwners => true,
            };

            if remove_service {
                let same_service = confirm_same_service_for_removal(
                    read_static_service_config::<S>(config, service_hash),
                    static_config.unique_service_id(),
                    &origin,
                    msg,
                )?;
                if same_service {
                    unsafe { Self::__internal_remove_service(&static_config, config)? };
                }
                drop(service_lock);
            } else {
                drop(service_lock);
                if number_of_dead_node_notifications != 0 {
                    send_dead_node_signal::<S>(service_hash, config);
                }
            }

            remove_service_tag()
        }
    }
}

fn node_could_be_service_creator<S: Service>(
    candidate: &UniqueNodeId,
    service_id: UniqueServiceId,
) -> bool {
    use crate::unique_id_generator::{UniqueIdGenerator, UniqueIdGeneratorDetailsError};

    let pid_matches = match (
        S::UniqueId::pid(candidate.0),
        S::UniqueId::pid(service_id.0),
    ) {
        (Ok(node_pid), Ok(svc_pid)) => node_pid == svc_pid,
        (Err(UniqueIdGeneratorDetailsError::NotImplemented), _)
        | (_, Err(UniqueIdGeneratorDetailsError::NotImplemented)) => true,
    };
    if !pid_matches {
        return false;
    }

    match (
        S::UniqueId::creation_time(candidate.0),
        S::UniqueId::creation_time(service_id.0),
    ) {
        (Ok(node_time), Ok(svc_time)) => node_time.as_duration() <= svc_time.as_duration(),
        (Err(UniqueIdGeneratorDetailsError::NotImplemented), _)
        | (_, Err(UniqueIdGeneratorDetailsError::NotImplemented)) => true,
    }
}

fn service_tag_config_for_node<S: Service>(
    config: &config::Config,
    node_id: &UniqueNodeId,
) -> Option<<S::StaticStorage as NamedConceptMgmt>::Configuration> {
    let mut node_dir = config.global.node_dir();
    node_dir
        .add_path_entry(&node_id.as_file_name().into())
        .ok()?;

    Some(
        <<S::StaticStorage as NamedConceptMgmt>::Configuration>::default()
            .prefix(&config.global.prefix)
            .suffix(&config.global.node.service_tag_suffix)
            .path_hint(&node_dir),
    )
}

#[cfg(all(unix, feature = "std"))]
fn unfinished_static_service_identity<S: Service>(
    static_storage_config: &<S::StaticStorage as NamedConceptMgmt>::Configuration,
    name: &FileName,
) -> Option<(u64, u64)> {
    use iceoryx2_bb_container::semantic_string::SemanticString;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let path = static_storage_config.path_for(name);
    let meta = std::fs::symlink_metadata(OsStr::from_bytes(path.as_bytes())).ok()?;
    if meta.file_type().is_file() && (meta.permissions().mode() & 0o777) == 0o600 {
        Some((meta.dev(), meta.ino()))
    } else {
        None
    }
}

fn has_possible_live_creator_tag<S: Service>(
    config: &config::Config,
    excluded_node_id: &UniqueNodeId,
    service_hash: &ServiceHash,
    service_id: Option<UniqueServiceId>,
) -> bool {
    use core::time::Duration;
    use iceoryx2_bb_posix::clock::{Time, nanosleep};
    use iceoryx2_cal::monitoring::{MonitoringBuilder, MonitoringMonitor, State};

    let tag_file_name = static_config_name(service_hash);
    let mut candidates: Vec<UniqueNodeId> = Vec::new();
    let mut indeterminate = false;

    let list_res = crate::node::Node::<S>::list(config, |node_state| {
        let candidate_id = *node_state.node_id();
        if candidate_id == *excluded_node_id {
            return CallbackProgression::Continue;
        }
        if let Some(service_id) = service_id
            && !node_could_be_service_creator::<S>(&candidate_id, service_id)
        {
            return CallbackProgression::Continue;
        }

        match node_state {
            NodeState::Dead(_) => return CallbackProgression::Continue,
            NodeState::Inaccessible(_) | NodeState::Undefined(_) => {
                indeterminate = true;
                return CallbackProgression::Stop;
            }
            NodeState::Alive(_) => {}
        }

        let Some(tag_cfg) = service_tag_config_for_node::<S>(config, &candidate_id) else {
            indeterminate = true;
            return CallbackProgression::Stop;
        };

        match <S::StaticStorage as NamedConceptMgmt>::does_exist_cfg(&tag_file_name, &tag_cfg) {
            Ok(true) | Err(_) => {
                candidates.push(candidate_id);
                CallbackProgression::Continue
            }
            Ok(false) => CallbackProgression::Continue,
        }
    });

    if indeterminate || list_res.is_err() {
        return true;
    }

    if candidates.is_empty() {
        return false;
    }

    let max_wait = config.global.creation_timeout / 4;
    let Ok(start) = Time::now() else {
        return true;
    };
    let monitoring_config = crate::service::config_scheme::node_monitoring_config::<S>(config);

    // A creator keeps its tag from before .service exists until the topic is finished,
    // so a node whose tag is missing even once after .service was read can't be the creator.
    while !candidates.is_empty() {
        match start.elapsed() {
            Ok(elapsed) if elapsed >= max_wait => break,
            Err(_) => break,
            Ok(_) => {}
        }

        let _ = nanosleep(Duration::from_millis(1));

        candidates.retain(|candidate_id| {
            if let Some(tag_cfg) = service_tag_config_for_node::<S>(config, candidate_id)
                && matches!(
                    <S::StaticStorage as NamedConceptMgmt>::does_exist_cfg(
                        &tag_file_name,
                        &tag_cfg
                    ),
                    Ok(false)
                )
            {
                return false;
            }

            if let Ok(monitor) =
                <S::Monitoring as Monitoring>::Builder::new(&candidate_id.as_file_name())
                    .config(&monitoring_config)
                    .monitor()
                && matches!(monitor.state(), Ok(State::Dead) | Ok(State::DoesNotExist))
            {
                return false;
            }

            true
        });
    }

    !candidates.is_empty()
}

/// Represents a service. Used to create or open new services with the
/// [`crate::node::Node::service_builder()`].
/// Contains the building blocks a [`Service`] requires to create the underlying resources and
/// establish communication.
#[allow(private_bounds)]
pub trait Service: Debug + Sized + internal::ServiceInternal<Self> + Clone + Send + Sync {
    /// Every service name will be hashed, to allow arbitrary [`ServiceName`]s with as less
    /// restrictions as possible. The hash of the [`ServiceName`] is the [`Service`]s uuid.
    type ServiceNameHasher: Hash;

    /// Defines the construct that is used to store the [`StaticConfig`] of the [`Service`]
    type StaticStorage: StaticStorage;

    /// Sets the serializer that is used to serialize the [`StaticConfig`] into the [`StaticStorage`]
    type ConfigSerializer: Serialize;

    /// Defines the construct used to store the data that can be changed at runtime but
    /// persist after a process crashed.
    type PersistentDynamicStorage<T: Debug + Send + Sync + ZeroCopySend + 'static>: DynamicStorage<
        T,
    >;

    /// Defines the construct containing unordered data at fixed positions use to track resource ownership
    type Bag: BagFamily;

    /// Defines the construct used to store the [`Service`]s dynamic configuration. This
    /// contains for instance all endpoints and other dynamic details.
    type DynamicStorage<T: Debug + Send + Sync + ZeroCopySend + 'static>: DynamicStorage<T>;

    /// The memory used to store the payload.
    type SharedMemory: SharedMemoryForPoolAllocator;

    /// The dynamic memory used to store dynamic payload
    type ResizableSharedMemory: ResizableSharedMemoryForPoolAllocator<Self::SharedMemory>;

    /// The connection used to exchange pointers to the payload
    type Connection: ZeroCopyConnection;

    /// The mechanism used to signal events between endpoints.
    type Event: Event<RelocatableCountingBitSet>;

    /// Monitoring mechanism to detect dead processes.
    type Monitoring: Monitoring;

    /// Event multiplexing mechanisms to wait on multiple events.
    type Reactor: Reactor;

    /// Defines the thread-safety policy of the service. If it is defined as
    /// [`MutexProtected`](iceoryx2_cal::arc_sync_policy::mutex_protected::MutexProtected), the
    /// [`Service`]s ports are threadsafe and the payload can be moved into threads. If it is set
    /// to [`SingleThreaded`](iceoryx2_cal::arc_sync_policy::single_threaded::SingleThreaded),
    /// the [`Service`]s ports and payload cannot be shared ([`Sync`]) between threads or moved
    /// ([`Send`]) into other threads.
    type ArcThreadSafetyPolicy<T: Send + Debug + Abandonable>: ArcSyncPolicy<T>;

    /// Defines the construct used to store the management data of the blackboard service.
    type BlackboardMgmt<T: Send + Sync + Debug + ZeroCopySend + 'static>: DynamicStorage<T>;

    /// Defines the construct used to store the payload data of the blackboard service.
    type BlackboardPayload: SharedMemory<BumpAllocator>;

    /// Mechanism to generate IDs that are unique, at least within a single process.
    type UniqueId: UniqueIdGenerator;

    /// Checks if a service under a given [`config::Config`] does exist
    ///
    /// # Example
    ///
    /// ```
    /// use iceoryx2::prelude::*;
    /// use iceoryx2::config::Config;
    ///
    /// # fn main() -> Result<(), Box<dyn core::error::Error>> {
    /// let name = ServiceName::new("Some/Name")?;
    /// let does_name_exist =
    ///     ipc::Service::does_exist(
    ///                 &name,
    ///                 Config::global_config(),
    ///                 MessagingPattern::Event)?;
    /// # Ok(())
    /// # }
    /// ```
    fn does_exist(
        service_name: &ServiceName,
        config: &config::Config,
        messaging_pattern: MessagingPattern,
    ) -> Result<bool, ServiceDetailsError> {
        Ok(Self::details(service_name, config, messaging_pattern)?.is_some())
    }

    /// Acquires the [`ServiceDetails`] of a [`Service`].
    ///
    /// # Example
    ///
    /// ```
    /// use iceoryx2::prelude::*;
    /// use iceoryx2::config::Config;
    ///
    /// # fn main() -> Result<(), Box<dyn core::error::Error>> {
    /// let name = ServiceName::new("Some/Name")?;
    /// let details =
    ///     ipc::Service::details(
    ///                 &name,
    ///                 Config::global_config(),
    ///                 MessagingPattern::Event)?;
    ///
    /// if let Some(details) = details {
    ///     println!("Service details: {:?}", details);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    fn details(
        service_name: &ServiceName,
        config: &config::Config,
        messaging_pattern: MessagingPattern,
    ) -> Result<Option<ServiceDetails<Self>>, ServiceDetailsError> {
        let service_hash =
            ServiceHash::new::<Self::ServiceNameHasher>(service_name, messaging_pattern);
        __internal_details::<Self>(config, &service_hash)
    }

    /// Iterates over all [`PublisherDetails`](dynamic_config::publish_subscribe::PublisherDetails)
    /// registered on a publish-subscribe [`Service`] without opening the service or registering a
    /// node.
    ///
    /// Returns `Ok(true)` if the service and its dynamic configuration existed and were inspected,
    /// `Ok(false)` if the service does not exist (or its dynamic configuration is not yet finalized
    /// or has already been removed), or `Err(ServiceDetailsError)` if reading the static or dynamic
    /// configuration failed.
    ///
    /// Because this does not open the service, it does not consume a `max_nodes` slot and works
    /// even when the service is at its node limit. The callback is invoked directly against the
    /// dynamic configuration without allocating per publisher; return
    /// [`CallbackProgression::Stop`] to end iteration early.
    ///
    /// Note: this reports every entry currently in the service's publisher bag, including
    /// publishers owned by nodes that have died and not yet been cleaned up. Callers that need
    /// live-only filtering should combine this with node liveness (for example via
    /// [`Service::details`]).
    ///
    /// # Example
    ///
    /// ```
    /// use iceoryx2::prelude::*;
    /// use iceoryx2::config::Config;
    ///
    /// # fn main() -> Result<(), Box<dyn core::error::Error>> {
    /// let name = ServiceName::new("Some/PubSub/Name")?;
    /// let existed = ipc::Service::list_publish_subscribe_publishers(
    ///     &name,
    ///     Config::global_config(),
    ///     |details| {
    ///         println!("publisher {:?} owned by {:?}", details.publisher_id, details.node_id);
    ///         CallbackProgression::Continue
    ///     },
    /// )?;
    /// let _ = existed;
    /// # Ok(())
    /// # }
    /// ```
    fn list_publish_subscribe_publishers<
        F: FnMut(&dynamic_config::publish_subscribe::PublisherDetails) -> CallbackProgression,
    >(
        service_name: &ServiceName,
        config: &config::Config,
        mut callback: F,
    ) -> Result<bool, ServiceDetailsError> {
        let service_hash = ServiceHash::new::<Self::ServiceNameHasher>(
            service_name,
            MessagingPattern::PublishSubscribe,
        );
        let Some(service_config) = read_static_service_config::<Self>(config, &service_hash)?
        else {
            return Ok(false);
        };
        let Some(dynamic_config) =
            open_dynamic_config::<Self>(config, service_config.unique_service_id())?
        else {
            return Ok(false);
        };
        let Some(ps_config) = dynamic_config.get().try_publish_subscribe() else {
            return Err(ServiceDetailsError::ServiceInInconsistentState);
        };
        ps_config.list_publishers(&mut callback);
        Ok(true)
    }

    /// Returns a list of all services created under a given [`config::Config`].
    ///
    /// # Example
    ///
    /// ```
    /// use iceoryx2::prelude::*;
    /// use iceoryx2::config::Config;
    ///
    /// # fn main() -> Result<(), Box<dyn core::error::Error>> {
    /// ipc::Service::list(Config::global_config(), |service| {
    ///     println!("\n{:#?}", &service);
    ///     CallbackProgression::Continue
    /// })?;
    /// # Ok(())
    /// # }
    /// ```
    fn list<F: FnMut(ServiceDetails<Self>) -> CallbackProgression>(
        config: &config::Config,
        mut callback: F,
    ) -> Result<(), ServiceListError> {
        let msg = "Unable to list all services";
        let origin = "Service::list_from_config()";
        let static_storage_config = config_scheme::static_config_storage_config::<Self>(config);

        let service_uuids = fail!(from origin,
                when <Self::StaticStorage as NamedConceptMgmt>::list_cfg(&static_storage_config),
                map NamedConceptListError::InsufficientPermissions => ServiceListError::InsufficientPermissions,
                unmatched ServiceListError::InternalError,
                "{} due to a failure while collecting all active services for config: {:?}", msg, config);

        for uuid in &service_uuids {
            let hash = match ServiceHash::from_bytes(uuid) {
                Ok(hash) => hash,
                Err(e) => {
                    warn!(from origin,
                        "{msg} since there static configs of service where the name ({uuid}) violates the naming rule. [{e:?}]");
                    continue;
                }
            };
            if let Ok(Some(service_details)) = __internal_details::<Self>(config, &hash)
                && callback(service_details) == CallbackProgression::Stop
            {
                break;
            }
        }

        Ok(())
    }
}

#[doc(hidden)]
pub fn __internal_details<S: Service>(
    config: &config::Config,
    service_hash: &ServiceHash,
) -> Result<Option<ServiceDetails<S>>, ServiceDetailsError> {
    let msg = "Unable to acquire service details";
    let origin = "Service::details()";
    let service_config = match read_static_service_config::<S>(config, service_hash) {
        Ok(Some(c)) => c,
        Ok(None) => return Ok(None),
        Err(e) => {
            fail!(from origin, with e,
                "{msg} since the static service config could not be read. [{e:?}]");
        }
    };

    let dynamic_config = open_dynamic_config::<S>(config, service_config.unique_service_id())?;
    let dynamic_details = if let Some(d) = dynamic_config {
        let mut nodes = vec![];
        d.get().list_node_ids(|node_id| {
            match NodeState::new(node_id, config) {
                Ok(Some(state)) => nodes.push(state),
                Ok(None)
                | Err(NodeListFailure::InsufficientPermissions)
                | Err(NodeListFailure::Interrupt) => (),
                Err(NodeListFailure::InternalError) => {
                    debug!(from origin, "Unable to acquire NodeState for service \"{:?}\"", service_hash);
                }
            };
            CallbackProgression::Continue
        });
        Some(ServiceDynamicDetails { nodes })
    } else {
        None
    };

    Ok(Some(ServiceDetails {
        static_details: service_config,
        dynamic_details,
    }))
}

#[allow(clippy::large_enum_variant)]
enum StaticServiceConfigState {
    Present(StaticConfig),
    Missing,
    Unfinished,
}

fn read_static_service_config<S: Service>(
    config: &config::Config,
    service_hash: &ServiceHash,
) -> Result<Option<StaticConfig>, ServiceDetailsError> {
    match read_static_service_config_state::<S>(config, service_hash)? {
        StaticServiceConfigState::Present(config) => Ok(Some(config)),
        StaticServiceConfigState::Missing | StaticServiceConfigState::Unfinished => Ok(None),
    }
}

fn read_static_service_config_state<S: Service>(
    config: &config::Config,
    service_hash: &ServiceHash,
) -> Result<StaticServiceConfigState, ServiceDetailsError> {
    let msg = "Unable to acquire service details";
    let origin = "Service::details()";
    let static_storage_config = config_scheme::static_config_storage_config::<S>(config);
    let name = static_config_name(service_hash);
    let reader = match <<S::StaticStorage as StaticStorage>::Builder as NamedConceptBuilder<
        S::StaticStorage,
    >>::new(&name)
    .config(&static_storage_config.clone())
    .has_ownership(false)
    .open(Duration::ZERO)
    {
        Ok(reader) => reader,
        Err(StaticStorageOpenError::DoesNotExist) => return Ok(StaticServiceConfigState::Missing),
        Err(StaticStorageOpenError::InitializationNotYetFinalized) => {
            return Ok(StaticServiceConfigState::Unfinished);
        }
        Err(StaticStorageOpenError::Interrupt) => {
            fail!(from origin,
                  with ServiceDetailsError::Interrupt,
                  "{} since an interrupt signal was raised while opening the static service info \"{}\" for reading.",
                  msg, name);
        }
        Err(StaticStorageOpenError::InsufficientPermissions) => {
            fail!(from origin,
                with ServiceDetailsError::InsufficientPermissions,
                "{} since the process does not have the permission to acquire the service details.", msg);
        }
        Err(e) => {
            fail!(from origin,
                  with ServiceDetailsError::FailedToOpenStaticServiceInfo,
                  "{} due to a failure while opening the static service info \"{}\" for reading ({:?})",
                  msg, name, e);
        }
    };

    let mut content = CoreString::from_utf8(vec![b' '; reader.len() as usize]).unwrap();
    match reader.read(unsafe { content.as_mut_vec().as_mut_slice() }) {
        Ok(_) => (),
        Err(StaticStorageReadError::Interrupt) => {
            fail!(from origin, with ServiceDetailsError::Interrupt,
                    "{} since an interrupt signal was raised while reading the static service info \"{}\".",
                    msg, name);
        }
        Err(e) => {
            fail!(from origin, with ServiceDetailsError::FailedToReadStaticServiceInfo,
                    "{} since the static service info \"{}\" could not be read ({:?}).",
                    msg, name, e );
        }
    }

    let service_config =
        match S::ConfigSerializer::deserialize::<StaticConfig>(unsafe { content.as_mut_vec() }) {
            Ok(service_config) => service_config,
            Err(e) => {
                fail!(from origin, with ServiceDetailsError::FailedToDeserializeStaticServiceInfo,
                    "{} since the static service info \"{}\" could not be deserialized ({:?}).",
                       msg, name, e );
            }
        };

    if service_hash != service_config.service_hash() {
        fail!(from origin, with ServiceDetailsError::ServiceInInconsistentState,
                "{} since the service {:?} has an inconsistent hash of {} according to config {:?}",
                msg, service_config, service_hash, config);
    }

    if service_config.iceoryx2_version() != PackageVersion::get() {
        fail!(from origin, with ServiceDetailsError::VersionMismatch,
            "{} since the service was created with iceoryx2 version {} but this process expects iceoryx2 version {}.", msg, service_config.iceoryx2_version(), PackageVersion::get());
    }

    Ok(StaticServiceConfigState::Present(service_config))
}

type DynamicConfigStorage<S> = <S as Service>::DynamicStorage<DynamicConfig<<S as Service>::Bag>>;
fn open_dynamic_config<S: Service>(
    config: &config::Config,
    service_id: UniqueServiceId,
) -> Result<Option<DynamicConfigStorage<S>>, ServiceDetailsError> {
    let origin = format!(
        "Service::open_dynamic_details<{}>({:?})",
        core::any::type_name::<S>(),
        service_id
    );
    let msg = "Unable to open the services dynamic config";
    let segment_name = dynamic_config_name(service_id);
    match
            <<DynamicConfigStorage<S> as DynamicStorage<
                    DynamicConfig<S::Bag>,
                >>::Builder<'_> as NamedConceptBuilder<
                    DynamicConfigStorage<S>,
                >>::new(&segment_name)
                    .config(&dynamic_config_storage_config::<S>(config))
                .has_ownership(false)
                .open(AccessMode::ReadWrite) {
            Ok(storage) => Ok(Some(storage)),
            Err(DynamicStorageOpenError::DoesNotExist) | Err(DynamicStorageOpenError::InitializationNotYetFinalized) => Ok(None),
            Err(DynamicStorageOpenError::VersionMismatch) => {
                fail!(from origin, with ServiceDetailsError::VersionMismatch,
                    "{} since there is a version mismatch. Please use the same iceoryx2 version for the whole system.", msg);
            }
            Err(DynamicStorageOpenError::InternalError) => {
                fail!(from origin, with ServiceDetailsError::InternalError,
                    "{} due to an internal failure while opening the services dynamic config.", msg);
            }
    }
}

fn confirm_same_service_for_removal(
    recheck: Result<Option<StaticConfig>, ServiceDetailsError>,
    expected_service_id: UniqueServiceId,
    origin: &str,
    msg: &str,
) -> Result<bool, ServiceRemoveNodeError> {
    match recheck {
        Ok(Some(ref current)) => Ok(current.unique_service_id() == expected_service_id),
        Ok(None) => Ok(false),
        Err(ServiceDetailsError::Interrupt) => {
            fail!(from origin, with ServiceRemoveNodeError::Interrupt,
                "{msg} since an interrupt signal was raised while rechecking the static service config.");
        }
        Err(ServiceDetailsError::InsufficientPermissions) => {
            fail!(from origin, with ServiceRemoveNodeError::InsufficientPermissions,
                "{msg} due to insufficient permissions while rechecking the static service config.");
        }
        Err(ServiceDetailsError::VersionMismatch) => {
            fail!(from origin, with ServiceRemoveNodeError::VersionMismatch,
                "{msg} since the static service config version does not match.");
        }
        Err(e) => {
            fail!(from origin, with ServiceRemoveNodeError::InternalError,
                "{msg} since the static service config could not be rechecked. [{e:?}]");
        }
    }
}

#[cfg(test)]
mod ownership_recheck_tests {
    use super::{
        ServiceDetailsError, ServiceRemoveNodeError, StaticConfig, UniqueServiceId,
        confirm_same_service_for_removal,
    };
    use crate::config::Config;
    use crate::service::ipc;
    use crate::service::service_name::ServiceName;

    #[test]
    fn ownership_recheck_propagates_read_errors_and_skips_missing_or_different_service() {
        let name = ServiceName::new("recheck/ownership/test").unwrap();
        let cfg = Config::default();
        let mut s1 = StaticConfig::new_publish_subscribe::<ipc::Service>(&name, &cfg);
        s1.unique_service_id =
            UniqueServiceId::from_publish_subscribe_service::<ipc::Service>(&name, &cfg).unwrap();
        let mut s2 = StaticConfig::new_publish_subscribe::<ipc::Service>(&name, &cfg);
        s2.unique_service_id =
            UniqueServiceId::from_publish_subscribe_service::<ipc::Service>(&name, &cfg).unwrap();

        assert_eq!(
            confirm_same_service_for_removal(
                Ok(Some(s1.clone())),
                s1.unique_service_id(),
                "test",
                "msg"
            ),
            Ok(true)
        );
        assert_eq!(
            confirm_same_service_for_removal(Ok(Some(s2)), s1.unique_service_id(), "test", "msg"),
            Ok(false)
        );
        assert_eq!(
            confirm_same_service_for_removal(Ok(None), s1.unique_service_id(), "test", "msg"),
            Ok(false)
        );
        assert_eq!(
            confirm_same_service_for_removal(
                Err(ServiceDetailsError::FailedToReadStaticServiceInfo),
                s1.unique_service_id(),
                "test",
                "msg"
            ),
            Err(ServiceRemoveNodeError::InternalError)
        );
        assert_eq!(
            confirm_same_service_for_removal(
                Err(ServiceDetailsError::InsufficientPermissions),
                s1.unique_service_id(),
                "test",
                "msg"
            ),
            Err(ServiceRemoveNodeError::InsufficientPermissions)
        );
        assert_eq!(
            confirm_same_service_for_removal(
                Err(ServiceDetailsError::VersionMismatch),
                s1.unique_service_id(),
                "test",
                "msg"
            ),
            Err(ServiceRemoveNodeError::VersionMismatch)
        );
        assert_eq!(
            confirm_same_service_for_removal(
                Err(ServiceDetailsError::Interrupt),
                s1.unique_service_id(),
                "test",
                "msg"
            ),
            Err(ServiceRemoveNodeError::Interrupt)
        );
    }

    #[cfg(all(unix, feature = "std"))]
    #[test]
    fn force_remove_absent_service_is_read_only_noop() {
        use super::{MessagingPattern, Service, ServiceHash, internal};
        use std::fs::Permissions;
        use std::os::unix::fs::PermissionsExt;

        let pid = std::process::id();
        let name = ServiceName::new("force_remove/absent/noop").unwrap();
        let hash = ServiceHash::new::<<ipc::Service as Service>::ServiceNameHasher>(
            &name,
            MessagingPattern::PublishSubscribe,
        );

        // Case 1: non-existent root_path -> returns Ok(None) (Ok(false)) and creates nothing.
        let missing_root = std::env::temp_dir().join(format!("iox2_force_rm_missing_{pid}"));
        let _ = std::fs::remove_dir_all(&missing_root);
        let mut cfg_missing = Config::default();
        cfg_missing
            .global
            .set_root_path(&missing_root.to_str().unwrap().try_into().unwrap());
        cfg_missing.global.prefix = format!("frm_{pid}_").as_str().try_into().unwrap();

        let lock = internal::try_acquire_force_remove_lock::<ipc::Service>(
            "test",
            "msg",
            &hash,
            &cfg_missing,
        )
        .expect("absent service in missing root must succeed");
        assert!(lock.is_none());
        assert!(
            !missing_root.exists(),
            "force remove on absent service must not create missing root directory"
        );

        // Case 2: existing read-only services dir (0o500) -> returns Ok(None) and creates no files.
        let ro_root = std::env::temp_dir().join(format!("iox2_force_rm_ro_{pid}"));
        let _ = std::fs::remove_dir_all(&ro_root);
        let ro_services = ro_root.join("services");
        std::fs::create_dir_all(&ro_services).expect("create ro services");
        std::fs::set_permissions(&ro_services, Permissions::from_mode(0o500)).expect("chmod 0500");

        let mut cfg_ro = Config::default();
        cfg_ro
            .global
            .set_root_path(&ro_root.to_str().unwrap().try_into().unwrap());
        cfg_ro.global.prefix = format!("frr_{pid}_").as_str().try_into().unwrap();

        let lock_ro =
            internal::try_acquire_force_remove_lock::<ipc::Service>("test", "msg", &hash, &cfg_ro)
                .expect("absent service in read-only services dir must succeed");
        assert!(lock_ro.is_none());
        assert_eq!(
            std::fs::read_dir(&ro_services)
                .expect("read ro_services")
                .count(),
            0,
            "force remove on absent service must not create any lock files or directories"
        );

        let _ = std::fs::set_permissions(&ro_services, Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&ro_root);
    }
}
