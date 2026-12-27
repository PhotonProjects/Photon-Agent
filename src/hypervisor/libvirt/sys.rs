//! The part of libvirt's C API this driver uses, opened at run time.
//!
//! # Why `dlopen` rather than linking
//!
//! Linking against `libvirt` would put its headers in the way of every build
//! of the agent and its shared object in the way of every start of it: a
//! binary linked against `libvirt.so.0` does not run on a host that has no
//! libvirt, which is every host that runs one of the other drivers. The
//! library is opened by name instead, once, the first time a connection is
//! made, and a host without it gets a sentence saying so rather than a loader
//! error before `main`.
//!
//! # Why the API and not the daemon's protocol
//!
//! libvirt's wire protocol is a private XDR dialect that changes between
//! versions and is explicitly not a public interface; the C API is the public
//! one and is kept binary compatible forever. Speaking the protocol would be
//! more code to write and more code to keep right.
//!
//! # Safety
//!
//! Every function here is `unsafe` at the boundary and safe above it. The
//! rules libvirt sets, and that the wrappers in this file keep:
//!
//! - every pointer it returns that is not `NULL` is owned by the caller and
//!   freed with the matching `vir*Free`, or with `free(3)` for the strings
//!   and arrays it allocates;
//! - a `virConnectPtr` may be used from several threads at once, which is why
//!   [`Library`] is `Sync`;
//! - a call that fails returns `NULL` or a negative number and leaves the
//!   reason in a thread-local that `virGetLastErrorMessage` reads.
//!
//! The calls block. Everything above runs them on a blocking thread.

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_ulong, c_void};

use libloading::{Library as Shared, Symbol};

use crate::hypervisor::error::{HypervisorError, Result};

/// The names libvirt is installed under, in the order they are tried.
///
/// The versioned name first, because that is the one a distribution ships; the
/// bare one is the development symlink, present only where the headers are.
const CANDIDATES: [&str; 3] = ["libvirt.so.0", "libvirt.so", "libvirt.0.dylib"];

pub type ConnectPtr = *mut c_void;
pub type DomainPtr = *mut c_void;
pub type SnapshotPtr = *mut c_void;
pub type StoragePoolPtr = *mut c_void;
pub type StorageVolPtr = *mut c_void;
pub type NetworkPtr = *mut c_void;

/// `virDomainState`, as libvirt numbers it.
pub const DOMAIN_RUNNING: c_int = 1;
pub const DOMAIN_BLOCKED: c_int = 2;
pub const DOMAIN_PAUSED: c_int = 3;
pub const DOMAIN_SHUTDOWN: c_int = 4;
pub const DOMAIN_SHUTOFF: c_int = 5;
pub const DOMAIN_CRASHED: c_int = 6;
pub const DOMAIN_PMSUSPENDED: c_int = 7;

/// `virConnectListAllDomains` flags. Zero asks for all of them.
pub const LIST_DOMAINS_ALL: c_uint = 0;

/// `virDomainXMLFlags::VIR_DOMAIN_XML_INACTIVE`: the configuration as it was
/// defined rather than as it is running, which is the one that can be fed back
/// to `virDomainDefineXML`.
pub const XML_INACTIVE: c_uint = 2;
/// `VIR_DOMAIN_XML_SECURE`: includes the passwords of the graphics devices,
/// which is how a console ticket is read.
pub const XML_SECURE: c_uint = 1;

/// `virDomainUndefineFlags`.
pub const UNDEFINE_MANAGED_SAVE: c_uint = 1;
pub const UNDEFINE_SNAPSHOTS_METADATA: c_uint = 2;
pub const UNDEFINE_NVRAM: c_uint = 4;
pub const UNDEFINE_CHECKPOINTS_METADATA: c_uint = 16;

/// `virDomainSnapshotCreateFlags::VIR_DOMAIN_SNAPSHOT_CREATE_DISK_ONLY`.
pub const SNAPSHOT_DISK_ONLY: c_uint = 16;

/// `virDomainInterfaceAddressesSource`.
pub const ADDRESSES_FROM_LEASE: c_uint = 0;
pub const ADDRESSES_FROM_AGENT: c_uint = 1;

/// `virNodeInfo`, laid out exactly as the header declares it.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct NodeInfo {
    pub model: [c_char; 32],
    /// Memory in kibibytes.
    pub memory: c_ulong,
    pub cpus: c_uint,
    pub mhz: c_uint,
    pub nodes: c_uint,
    pub sockets: c_uint,
    pub cores: c_uint,
    pub threads: c_uint,
}

/// `virDomainInfo`.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct DomainInfo {
    pub state: u8,
    /// Memory the guest may use, in kibibytes.
    pub max_memory: c_ulong,
    /// Memory it is using, in kibibytes.
    pub memory: c_ulong,
    pub processors: c_uint,
    /// Processor time it has used, in nanoseconds since it started.
    pub cpu_time: u64,
}

/// `virStoragePoolInfo`.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct StoragePoolInfo {
    pub state: c_int,
    pub capacity: u64,
    pub allocation: u64,
    pub available: u64,
}

/// `virStorageVolInfo`.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct StorageVolInfo {
    pub kind: c_int,
    pub capacity: u64,
    pub allocation: u64,
}

/// `virDomainBlockStats`, counted since the guest started.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct BlockStats {
    pub read_requests: i64,
    pub read_bytes: i64,
    pub write_requests: i64,
    pub write_bytes: i64,
    pub errors: i64,
}

/// `virDomainInterfaceStats`, counted since the guest started.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct InterfaceStats {
    pub rx_bytes: i64,
    pub rx_packets: i64,
    pub rx_errors: i64,
    pub rx_dropped: i64,
    pub tx_bytes: i64,
    pub tx_packets: i64,
    pub tx_errors: i64,
    pub tx_dropped: i64,
}

/// `virDomainInterface`, which `virDomainInterfaceAddresses` allocates.
#[repr(C)]
pub struct Interface {
    pub name: *mut c_char,
    pub hwaddr: *mut c_char,
    pub naddrs: c_uint,
    pub addrs: *mut InterfaceAddress,
}

/// `virDomainIPAddress`.
#[repr(C)]
pub struct InterfaceAddress {
    pub kind: c_int,
    pub addr: *mut c_char,
    pub prefix: c_uint,
}

/// Every symbol the driver calls, resolved once.
///
/// Held as raw function pointers rather than `Symbol`s so that nothing here
/// borrows the library: the library outlives the process, and a borrow would
/// make this struct impossible to store in a driver.
pub struct Library {
    /// Kept so the library is never unloaded while a pointer into it exists.
    _shared: Shared,

    pub connect_open: unsafe extern "C" fn(*const c_char) -> ConnectPtr,
    pub connect_close: unsafe extern "C" fn(ConnectPtr) -> c_int,
    pub connect_get_version: unsafe extern "C" fn(ConnectPtr, *mut c_ulong) -> c_int,
    pub connect_get_type: unsafe extern "C" fn(ConnectPtr) -> *const c_char,
    pub node_get_info: unsafe extern "C" fn(ConnectPtr, *mut NodeInfo) -> c_int,
    pub node_get_free_memory: unsafe extern "C" fn(ConnectPtr) -> u64,

    pub connect_list_all_domains: unsafe extern "C" fn(ConnectPtr, *mut *mut DomainPtr, c_uint) -> c_int,
    pub domain_lookup_by_name: unsafe extern "C" fn(ConnectPtr, *const c_char) -> DomainPtr,
    pub domain_free: unsafe extern "C" fn(DomainPtr) -> c_int,
    pub domain_get_name: unsafe extern "C" fn(DomainPtr) -> *const c_char,
    pub domain_get_xml_desc: unsafe extern "C" fn(DomainPtr, c_uint) -> *mut c_char,
    pub domain_get_info: unsafe extern "C" fn(DomainPtr, *mut DomainInfo) -> c_int,
    pub domain_is_persistent: unsafe extern "C" fn(DomainPtr) -> c_int,

    pub domain_define_xml: unsafe extern "C" fn(ConnectPtr, *const c_char) -> DomainPtr,
    pub domain_undefine_flags: unsafe extern "C" fn(DomainPtr, c_uint) -> c_int,
    pub domain_create: unsafe extern "C" fn(DomainPtr) -> c_int,
    pub domain_shutdown: unsafe extern "C" fn(DomainPtr) -> c_int,
    pub domain_destroy: unsafe extern "C" fn(DomainPtr) -> c_int,
    pub domain_reboot: unsafe extern "C" fn(DomainPtr, c_uint) -> c_int,
    pub domain_reset: unsafe extern "C" fn(DomainPtr, c_uint) -> c_int,
    pub domain_suspend: unsafe extern "C" fn(DomainPtr) -> c_int,
    pub domain_managed_save: unsafe extern "C" fn(DomainPtr, c_uint) -> c_int,
    pub domain_resume: unsafe extern "C" fn(DomainPtr) -> c_int,
    pub domain_set_autostart: unsafe extern "C" fn(DomainPtr, c_int) -> c_int,
    pub domain_get_autostart: unsafe extern "C" fn(DomainPtr, *mut c_int) -> c_int,
    pub domain_migrate_to_uri: unsafe extern "C" fn(DomainPtr, *const c_char, c_ulong, *const c_char, c_ulong) -> c_int,

    pub domain_snapshot_create_xml: unsafe extern "C" fn(DomainPtr, *const c_char, c_uint) -> SnapshotPtr,
    pub domain_list_all_snapshots: unsafe extern "C" fn(DomainPtr, *mut *mut SnapshotPtr, c_uint) -> c_int,
    pub domain_snapshot_lookup_by_name: unsafe extern "C" fn(DomainPtr, *const c_char, c_uint) -> SnapshotPtr,
    pub domain_snapshot_get_name: unsafe extern "C" fn(SnapshotPtr) -> *const c_char,
    pub domain_snapshot_get_xml_desc: unsafe extern "C" fn(SnapshotPtr, c_uint) -> *mut c_char,
    pub domain_snapshot_delete: unsafe extern "C" fn(SnapshotPtr, c_uint) -> c_int,
    pub domain_snapshot_free: unsafe extern "C" fn(SnapshotPtr) -> c_int,
    pub domain_revert_to_snapshot: unsafe extern "C" fn(SnapshotPtr, c_uint) -> c_int,

    pub connect_list_all_storage_pools: unsafe extern "C" fn(ConnectPtr, *mut *mut StoragePoolPtr, c_uint) -> c_int,
    pub storage_pool_lookup_by_name: unsafe extern "C" fn(ConnectPtr, *const c_char) -> StoragePoolPtr,
    pub storage_pool_get_name: unsafe extern "C" fn(StoragePoolPtr) -> *const c_char,
    pub storage_pool_get_info: unsafe extern "C" fn(StoragePoolPtr, *mut StoragePoolInfo) -> c_int,
    pub storage_pool_get_xml_desc: unsafe extern "C" fn(StoragePoolPtr, c_uint) -> *mut c_char,
    pub storage_pool_refresh: unsafe extern "C" fn(StoragePoolPtr, c_uint) -> c_int,
    pub storage_pool_list_all_volumes: unsafe extern "C" fn(StoragePoolPtr, *mut *mut StorageVolPtr, c_uint) -> c_int,
    pub storage_pool_free: unsafe extern "C" fn(StoragePoolPtr) -> c_int,
    pub storage_vol_create_xml: unsafe extern "C" fn(StoragePoolPtr, *const c_char, c_uint) -> StorageVolPtr,
    pub storage_vol_create_xml_from:
        unsafe extern "C" fn(StoragePoolPtr, *const c_char, StorageVolPtr, c_uint) -> StorageVolPtr,
    pub storage_vol_lookup_by_path: unsafe extern "C" fn(ConnectPtr, *const c_char) -> StorageVolPtr,
    pub storage_vol_get_path: unsafe extern "C" fn(StorageVolPtr) -> *mut c_char,
    pub storage_vol_get_info: unsafe extern "C" fn(StorageVolPtr, *mut StorageVolInfo) -> c_int,
    pub storage_vol_resize: unsafe extern "C" fn(StorageVolPtr, u64, c_uint) -> c_int,
    pub storage_vol_delete: unsafe extern "C" fn(StorageVolPtr, c_uint) -> c_int,
    pub storage_vol_free: unsafe extern "C" fn(StorageVolPtr) -> c_int,

    pub connect_list_all_networks: unsafe extern "C" fn(ConnectPtr, *mut *mut NetworkPtr, c_uint) -> c_int,
    pub network_get_name: unsafe extern "C" fn(NetworkPtr) -> *const c_char,
    pub network_get_xml_desc: unsafe extern "C" fn(NetworkPtr, c_uint) -> *mut c_char,
    pub network_free: unsafe extern "C" fn(NetworkPtr) -> c_int,

    pub domain_block_stats: unsafe extern "C" fn(DomainPtr, *const c_char, *mut BlockStats, usize) -> c_int,
    pub domain_interface_stats: unsafe extern "C" fn(DomainPtr, *const c_char, *mut InterfaceStats, usize) -> c_int,
    pub connect_get_cpu_model_names:
        unsafe extern "C" fn(ConnectPtr, *const c_char, *mut *mut *mut c_char, c_uint) -> c_int,

    pub domain_interface_addresses: unsafe extern "C" fn(DomainPtr, *mut *mut *mut Interface, c_uint, c_uint) -> c_int,
    pub domain_interface_free: unsafe extern "C" fn(*mut Interface),

    pub get_last_error_message: unsafe extern "C" fn() -> *const c_char,
    pub free: unsafe extern "C" fn(*mut c_void),
}

/// Resolves one symbol, naming it in the failure.
///
/// A libvirt old enough to be missing one of these is a libvirt this driver
/// cannot drive, and saying which symbol is missing is the difference between
/// an operator upgrading it and an operator filing a bug.
unsafe fn symbol<T: Copy>(shared: &Shared, name: &[u8]) -> anyhow::Result<T> {
    let found: Symbol<T> = unsafe { shared.get(name) }.map_err(|e| {
        anyhow::anyhow!("this libvirt has no {}: {e}", String::from_utf8_lossy(&name[..name.len() - 1]))
    })?;
    // Copied out of the borrow: the pointer stays valid for as long as the
    // library is loaded, and the library is kept in the struct this builds.
    Ok(*found)
}

impl Library {
    /// Opens the host's libvirt.
    pub fn open() -> anyhow::Result<Self> {
        let mut failures = Vec::new();
        for name in CANDIDATES {
            match unsafe { Shared::new(name) } {
                Ok(shared) => return unsafe { Self::bind(shared) },
                Err(e) => failures.push(format!("{name}: {e}")),
            }
        }
        anyhow::bail!(
            "unable to open the host's libvirt library — install libvirt (the `libvirt0` or `libvirt-libs` package) \
             on this node, or build the agent with a different driver. Tried {}",
            failures.join("; ")
        )
    }

    /// Resolves every symbol the driver uses.
    ///
    /// # Safety
    ///
    /// `shared` must be a libvirt library: every signature below is declared
    /// here and checked by nothing.
    unsafe fn bind(shared: Shared) -> anyhow::Result<Self> {
        unsafe {
            Ok(Self {
                connect_open: symbol(&shared, b"virConnectOpen\0")?,
                connect_close: symbol(&shared, b"virConnectClose\0")?,
                connect_get_version: symbol(&shared, b"virConnectGetVersion\0")?,
                connect_get_type: symbol(&shared, b"virConnectGetType\0")?,
                node_get_info: symbol(&shared, b"virNodeGetInfo\0")?,
                node_get_free_memory: symbol(&shared, b"virNodeGetFreeMemory\0")?,

                connect_list_all_domains: symbol(&shared, b"virConnectListAllDomains\0")?,
                domain_lookup_by_name: symbol(&shared, b"virDomainLookupByName\0")?,
                domain_free: symbol(&shared, b"virDomainFree\0")?,
                domain_get_name: symbol(&shared, b"virDomainGetName\0")?,
                domain_get_xml_desc: symbol(&shared, b"virDomainGetXMLDesc\0")?,
                domain_get_info: symbol(&shared, b"virDomainGetInfo\0")?,
                domain_is_persistent: symbol(&shared, b"virDomainIsPersistent\0")?,

                domain_define_xml: symbol(&shared, b"virDomainDefineXML\0")?,
                domain_undefine_flags: symbol(&shared, b"virDomainUndefineFlags\0")?,
                domain_create: symbol(&shared, b"virDomainCreate\0")?,
                domain_shutdown: symbol(&shared, b"virDomainShutdown\0")?,
                domain_destroy: symbol(&shared, b"virDomainDestroy\0")?,
                domain_reboot: symbol(&shared, b"virDomainReboot\0")?,
                domain_reset: symbol(&shared, b"virDomainReset\0")?,
                domain_suspend: symbol(&shared, b"virDomainSuspend\0")?,
                domain_managed_save: symbol(&shared, b"virDomainManagedSave\0")?,
                domain_resume: symbol(&shared, b"virDomainResume\0")?,
                domain_set_autostart: symbol(&shared, b"virDomainSetAutostart\0")?,
                domain_get_autostart: symbol(&shared, b"virDomainGetAutostart\0")?,
                domain_migrate_to_uri: symbol(&shared, b"virDomainMigrateToURI\0")?,

                domain_snapshot_create_xml: symbol(&shared, b"virDomainSnapshotCreateXML\0")?,
                domain_list_all_snapshots: symbol(&shared, b"virDomainListAllSnapshots\0")?,
                domain_snapshot_lookup_by_name: symbol(&shared, b"virDomainSnapshotLookupByName\0")?,
                domain_snapshot_get_name: symbol(&shared, b"virDomainSnapshotGetName\0")?,
                domain_snapshot_get_xml_desc: symbol(&shared, b"virDomainSnapshotGetXMLDesc\0")?,
                domain_snapshot_delete: symbol(&shared, b"virDomainSnapshotDelete\0")?,
                domain_snapshot_free: symbol(&shared, b"virDomainSnapshotFree\0")?,
                domain_revert_to_snapshot: symbol(&shared, b"virDomainRevertToSnapshot\0")?,

                connect_list_all_storage_pools: symbol(&shared, b"virConnectListAllStoragePools\0")?,
                storage_pool_lookup_by_name: symbol(&shared, b"virStoragePoolLookupByName\0")?,
                storage_pool_get_name: symbol(&shared, b"virStoragePoolGetName\0")?,
                storage_pool_get_info: symbol(&shared, b"virStoragePoolGetInfo\0")?,
                storage_pool_get_xml_desc: symbol(&shared, b"virStoragePoolGetXMLDesc\0")?,
                storage_pool_refresh: symbol(&shared, b"virStoragePoolRefresh\0")?,
                storage_pool_list_all_volumes: symbol(&shared, b"virStoragePoolListAllVolumes\0")?,
                storage_pool_free: symbol(&shared, b"virStoragePoolFree\0")?,
                storage_vol_create_xml: symbol(&shared, b"virStorageVolCreateXML\0")?,
                storage_vol_create_xml_from: symbol(&shared, b"virStorageVolCreateXMLFrom\0")?,
                storage_vol_lookup_by_path: symbol(&shared, b"virStorageVolLookupByPath\0")?,
                storage_vol_get_path: symbol(&shared, b"virStorageVolGetPath\0")?,
                storage_vol_get_info: symbol(&shared, b"virStorageVolGetInfo\0")?,
                storage_vol_resize: symbol(&shared, b"virStorageVolResize\0")?,
                storage_vol_delete: symbol(&shared, b"virStorageVolDelete\0")?,
                storage_vol_free: symbol(&shared, b"virStorageVolFree\0")?,

                connect_list_all_networks: symbol(&shared, b"virConnectListAllNetworks\0")?,
                network_get_name: symbol(&shared, b"virNetworkGetName\0")?,
                network_get_xml_desc: symbol(&shared, b"virNetworkGetXMLDesc\0")?,
                network_free: symbol(&shared, b"virNetworkFree\0")?,

                domain_block_stats: symbol(&shared, b"virDomainBlockStats\0")?,
                domain_interface_stats: symbol(&shared, b"virDomainInterfaceStats\0")?,
                connect_get_cpu_model_names: symbol(&shared, b"virConnectGetCPUModelNames\0")?,

                domain_interface_addresses: symbol(&shared, b"virDomainInterfaceAddresses\0")?,
                domain_interface_free: symbol(&shared, b"virDomainInterfaceFree\0")?,

                get_last_error_message: symbol(&shared, b"virGetLastErrorMessage\0")?,
                // libvirt allocates with the C allocator and documents that
                // its strings are freed with `free`. The symbol comes out of
                // libvirt's own link map, which is libc's.
                free: symbol(&shared, b"free\0")?,

                _shared: shared,
            })
        }
    }

    /// What libvirt said about the last call that failed, classified.
    ///
    /// Its messages are the only thing it offers: `virGetLastError` has a
    /// numeric code too, but the codes conflate cases this agent has to tell
    /// apart — `VIR_ERR_OPERATION_INVALID` covers both a guest that is
    /// already running and a guest that cannot be migrated — and the sentence
    /// does not.
    pub fn last_error(&self, what: &str) -> HypervisorError {
        let message = unsafe {
            let raw = (self.get_last_error_message)();
            if raw.is_null() { String::new() } else { CStr::from_ptr(raw).to_string_lossy().into_owned() }
        };
        let message = if message.is_empty() { format!("libvirt refused to {what}") } else { message };
        HypervisorError::classify(&message).unwrap_or(HypervisorError::Api { status: 500, message })
    }

    /// Takes ownership of a string libvirt allocated.
    ///
    /// # Safety
    ///
    /// `raw` must be `NULL` or a string libvirt allocated for the caller to
    /// free; it is not used again afterwards.
    pub unsafe fn take_string(&self, raw: *mut c_char) -> Option<String> {
        if raw.is_null() {
            return None;
        }
        let owned = unsafe { CStr::from_ptr(raw) }.to_string_lossy().into_owned();
        unsafe { (self.free)(raw.cast()) };
        Some(owned)
    }

    /// Takes ownership of an array libvirt allocated, without freeing what the
    /// entries point at.
    ///
    /// # Safety
    ///
    /// `raw` must be `NULL` or an array of `count` entries that libvirt
    /// allocated for the caller to free.
    pub unsafe fn take_array<T: Copy>(&self, raw: *mut T, count: usize) -> Vec<T> {
        if raw.is_null() || count == 0 {
            if !raw.is_null() {
                unsafe { (self.free)(raw.cast()) };
            }
            return Vec::new();
        }
        let taken = unsafe { std::slice::from_raw_parts(raw, count) }.to_vec();
        unsafe { (self.free)(raw.cast()) };
        taken
    }
}

/// Reads a string libvirt owns and does not hand over.
///
/// # Safety
///
/// `raw` must be `NULL` or a string that stays valid for the length of this
/// call — the name of an object whose handle the caller still holds.
pub unsafe fn borrowed(raw: *const c_char) -> String {
    if raw.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(raw) }.to_string_lossy().into_owned()
}

/// A Rust string as a C one, refusing the interior nul that would truncate it.
pub fn cstring(value: &str) -> Result<CString> {
    CString::new(value).map_err(|_| HypervisorError::Invalid(format!("{value:?} cannot be passed to libvirt")))
}

// A connection pointer is shared between threads deliberately: libvirt
// documents `virConnectPtr` as safe to use from several at once, which is
// what lets the driver run its blocking calls on the thread pool rather than
// serialising every call behind one.
unsafe impl Send for Library {}
unsafe impl Sync for Library {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_with_a_nul_in_it_is_refused_rather_than_cut_short() {
        assert!(cstring("ordinary-name").is_ok());
        let sneaky = cstring("ordinary\0--and-then-something-else");
        assert!(sneaky.is_err(), "a nul would hide everything after it from libvirt");
    }

    #[test]
    fn a_null_string_reads_as_nothing() {
        assert_eq!(unsafe { borrowed(std::ptr::null()) }, "");
    }
}
