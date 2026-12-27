//! A safe surface over the library: handles that free themselves, calls that
//! return `Result`, and one place where blocking becomes async.
//!
//! libvirt's API is synchronous to the bone — `virDomainCreate` returns when
//! the guest has started — so every call here runs on the blocking pool with
//! [`Connection::run`] and nothing holds the runtime's worker threads.
//!
//! The handles ([`Domain`], [`Snapshot`], [`Pool`], [`Volume`], [`Network`])
//! exist so that an early return cannot leak one: libvirt reference counts
//! every object it hands out, and a driver that forgets a `vir*Free` leaks a
//! file descriptor per call until the daemon refuses to answer.

use std::ffi::c_int;
use std::sync::Arc;

use super::sys::{self, Library};
use crate::hypervisor::error::{HypervisorError, Result};

/// An open connection to a libvirt daemon.
pub struct Connection {
    library: Arc<Library>,
    pointer: sys::ConnectPtr,
}

// The pointer is libvirt's, and libvirt documents a connection as usable from
// several threads at once. Nothing else in this module makes it shareable.
unsafe impl Send for Connection {}
unsafe impl Sync for Connection {}

impl Drop for Connection {
    fn drop(&mut self) {
        unsafe { (self.library.connect_close)(self.pointer) };
    }
}

impl Connection {
    /// Opens a connection to a daemon.
    ///
    /// `uri` is libvirt's own: `qemu:///system` for the host's own daemon,
    /// `qemu+ssh://root@node/system` for one across the network, `test:///
    /// default` for the dummy driver its own test suite uses.
    pub fn open(library: Arc<Library>, uri: &str) -> Result<Self> {
        let address = sys::cstring(uri)?;
        let pointer = unsafe { (library.connect_open)(address.as_ptr()) };
        if pointer.is_null() {
            return Err(match library.last_error(&format!("open {uri}")) {
                // A refused connection is almost always one of two things,
                // and both are the operator's to fix rather than a fault of
                // the node: the daemon is not running, or the user the agent
                // runs as is not in the group that may talk to it.
                HypervisorError::Api { message, .. } => HypervisorError::Transport(format!(
                    "unable to reach libvirt at {uri}: {message}. Check that libvirtd (or virtqemud) is running and \
                     that this agent's user may use its socket."
                )),
                other => other,
            });
        }
        Ok(Self { library, pointer })
    }

    pub fn library(&self) -> &Arc<Library> {
        &self.library
    }

    pub fn as_ptr(&self) -> sys::ConnectPtr {
        self.pointer
    }

    /// Turns what libvirt said about the last failure into an error.
    pub fn failure(&self, what: &str) -> HypervisorError {
        self.library.last_error(what)
    }

    /// Checks the return of a call that answers with a number.
    ///
    /// Everything in libvirt that can fail answers with a negative number or
    /// a null pointer, so this and [`Connection::owned`] are the only two
    /// shapes a call has.
    pub fn ok(&self, status: c_int, what: &str) -> Result<()> {
        if status < 0 { Err(self.failure(what)) } else { Ok(()) }
    }

    /// Checks a call that answers with a pointer the caller now owns.
    pub fn owned<T>(&self, pointer: *mut T, what: &str) -> Result<*mut T> {
        if pointer.is_null() { Err(self.failure(what)) } else { Ok(pointer) }
    }

    /// Runs a blocking libvirt call off the runtime's worker threads.
    ///
    /// Every call in this driver goes through here. `virDomainCreate` returns
    /// when the guest has started and `virStoragePoolRefresh` when the pool
    /// has been walked; either would hold a worker for seconds.
    pub async fn run<T, F>(self: &Arc<Self>, what: &'static str, work: F) -> Result<T>
    where
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let connection = Arc::clone(self);
        tokio::task::spawn_blocking(move || work(&connection))
            .await
            .map_err(|e| HypervisorError::Transport(format!("the call to {what} did not finish: {e}")))?
    }
}

/// Builds the handle types, which differ only in which `vir*Free` they call.
macro_rules! handle {
    ($name:ident, $pointer:ty, $free:ident, $what:literal) => {
        #[doc = concat!("An open handle on ", $what, ", freed when it is dropped.")]
        pub struct $name {
            library: Arc<Library>,
            pointer: $pointer,
        }

        // Same reasoning as `Connection`: the handle is libvirt's, reference
        // counted by libvirt, and used from one thread at a time here.
        unsafe impl Send for $name {}
        unsafe impl Sync for $name {}

        impl $name {
            /// Takes ownership of a pointer libvirt returned.
            ///
            /// # Safety
            ///
            /// `pointer` must be a live handle of this type that the caller
            /// owns a reference to, and must not be freed anywhere else.
            pub unsafe fn new(library: Arc<Library>, pointer: $pointer) -> Self {
                Self { library, pointer }
            }

            /// Not every handle is passed back to libvirt: a network is
            /// read and let go, and that is a use of it too.
            #[allow(dead_code)]
            pub fn as_ptr(&self) -> $pointer {
                self.pointer
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                unsafe { (self.library.$free)(self.pointer) };
            }
        }
    };
}

handle!(Domain, sys::DomainPtr, domain_free, "a domain");
handle!(Snapshot, sys::SnapshotPtr, domain_snapshot_free, "a snapshot of a domain");
handle!(Pool, sys::StoragePoolPtr, storage_pool_free, "a storage pool");
handle!(Volume, sys::StorageVolPtr, storage_vol_free, "a volume of a storage pool");
handle!(Network, sys::NetworkPtr, network_free, "a network");

impl Domain {
    /// The domain's name, which is the identifier libvirt addresses it by.
    pub fn name(&self) -> String {
        unsafe { sys::borrowed((self.library.domain_get_name)(self.pointer)) }
    }

    /// The domain's definition, as XML.
    pub fn xml(&self, flags: std::ffi::c_uint) -> Result<String> {
        let raw = unsafe { (self.library.domain_get_xml_desc)(self.pointer, flags) };
        unsafe { self.library.take_string(raw) }
            .ok_or_else(|| self.library.last_error("read the configuration of a machine"))
    }

    /// Its state, and what libvirt counts of it.
    pub fn info(&self) -> Result<sys::DomainInfo> {
        let mut info = sys::DomainInfo::default();
        if unsafe { (self.library.domain_get_info)(self.pointer, &mut info) } < 0 {
            return Err(self.library.last_error("read the state of a machine"));
        }
        Ok(info)
    }

    /// Whether the domain survives a restart of the daemon.
    ///
    /// A transient domain exists only as long as it runs: it has no
    /// definition to write a specification back to, so the driver refuses to
    /// take one over rather than losing it at the next reboot.
    pub fn persistent(&self) -> bool {
        (unsafe { (self.library.domain_is_persistent)(self.pointer) }) == 1
    }

    pub fn autostart(&self) -> bool {
        let mut on: c_int = 0;
        unsafe { (self.library.domain_get_autostart)(self.pointer, &mut on) };
        on == 1
    }
}

impl Pool {
    pub fn name(&self) -> String {
        unsafe { sys::borrowed((self.library.storage_pool_get_name)(self.pointer)) }
    }

    pub fn info(&self) -> Result<sys::StoragePoolInfo> {
        let mut info = sys::StoragePoolInfo::default();
        if unsafe { (self.library.storage_pool_get_info)(self.pointer, &mut info) } < 0 {
            return Err(self.library.last_error("read the state of a storage pool"));
        }
        Ok(info)
    }

    pub fn xml(&self) -> Result<String> {
        let raw = unsafe { (self.library.storage_pool_get_xml_desc)(self.pointer, 0) };
        unsafe { self.library.take_string(raw) }
            .ok_or_else(|| self.library.last_error("read the definition of a storage pool"))
    }
}

impl Volume {
    /// Where the volume is, which is what a domain's disk points at.
    pub fn path(&self) -> Result<String> {
        let raw = unsafe { (self.library.storage_vol_get_path)(self.pointer) };
        unsafe { self.library.take_string(raw) }.ok_or_else(|| self.library.last_error("read the path of a volume"))
    }

    pub fn info(&self) -> Result<sys::StorageVolInfo> {
        let mut info = sys::StorageVolInfo::default();
        if unsafe { (self.library.storage_vol_get_info)(self.pointer, &mut info) } < 0 {
            return Err(self.library.last_error("read the size of a volume"));
        }
        Ok(info)
    }
}

impl Network {
    pub fn name(&self) -> String {
        unsafe { sys::borrowed((self.library.network_get_name)(self.pointer)) }
    }

    pub fn xml(&self) -> Result<String> {
        let raw = unsafe { (self.library.network_get_xml_desc)(self.pointer, 0) };
        unsafe { self.library.take_string(raw) }
            .ok_or_else(|| self.library.last_error("read the definition of a network"))
    }
}

impl Snapshot {
    pub fn name(&self) -> String {
        unsafe { sys::borrowed((self.library.domain_snapshot_get_name)(self.pointer)) }
    }

    pub fn xml(&self) -> Result<String> {
        let raw = unsafe { (self.library.domain_snapshot_get_xml_desc)(self.pointer, 0) };
        unsafe { self.library.take_string(raw) }
            .ok_or_else(|| self.library.last_error("read the definition of a snapshot"))
    }
}

/// The calls that answer with an array of handles, which all free the array
/// itself but not what is in it.
macro_rules! listing {
    ($name:ident, $call:ident, $pointer:ty, $handle:ident, $owner:ty, $what:literal) => {
        #[doc = concat!("Every ", $what, ", as handles this agent now owns.")]
        pub fn $name(connection: &Connection, owner: $owner) -> Result<Vec<$handle>> {
            let library = Arc::clone(connection.library());
            let mut raw: *mut $pointer = std::ptr::null_mut();
            let count = unsafe { (library.$call)(owner, &mut raw, sys::LIST_DOMAINS_ALL) };
            if count < 0 {
                return Err(connection.failure(concat!("list ", $what)));
            }
            let pointers = unsafe { library.take_array(raw, count as usize) };
            Ok(pointers.into_iter().map(|p| unsafe { $handle::new(Arc::clone(&library), p) }).collect())
        }
    };
}

listing!(domains, connect_list_all_domains, sys::DomainPtr, Domain, sys::ConnectPtr, "domain");
listing!(pools, connect_list_all_storage_pools, sys::StoragePoolPtr, Pool, sys::ConnectPtr, "storage pool");
listing!(networks, connect_list_all_networks, sys::NetworkPtr, Network, sys::ConnectPtr, "network");
listing!(volumes, storage_pool_list_all_volumes, sys::StorageVolPtr, Volume, sys::StoragePoolPtr, "volume");
listing!(snapshots, domain_list_all_snapshots, sys::SnapshotPtr, Snapshot, sys::DomainPtr, "snapshot");
