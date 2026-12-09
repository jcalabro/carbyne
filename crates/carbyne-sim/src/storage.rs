#![forbid(unsafe_code)]

use carbyne_alloc::{Align, AllocError, Arena};
use carbyne_collections::SlotKey;
use carbyne_io::{
    DirCap, FILE_STAT_WIRE_BYTES, FileKind, FileStat, OpDescriptor, RawIoHandle, STAT_PATH_OFFSET,
};
use carbyne_path::{
    FallocateMode, FileMode, OpenFlags, OpenHow, RenameFlags, ResolveFlags, UnlinkFlags,
};
use carbyne_sys::{ErrorKind, OsError};

#[inline]
const fn sim_err(kind: ErrorKind) -> OsError {
    OsError::from_sim(kind)
}

use super::fault::{FaultController, FaultKind, fnv_mix_bytes, fnv_mix_u64};

pub const SECTOR_BYTES: usize = 512;

#[cfg(feature = "workloads")]
const _: () = assert!(SECTOR_BYTES == carbyne_storage::SECTOR_BYTES);

pub const MAX_SECTORS_PER_FILE: usize = 256; // 128 KiB per virtual file (configurable pool total)
pub const MAX_DENTRIES_PER_DIR: usize = 32;
pub const MAX_NAME_BYTES: usize = 60;
pub const MAX_SYMLINK_BYTES: usize = 120;

const NONE_SECTOR: u32 = u32::MAX;
const NONE_INODE: u32 = u32::MAX;

/// Capacity limits for [`SimStorage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimStorageConfig {
    pub num_nodes: u16,
    pub max_inodes_per_node: u16,
    pub max_open_handles: u16,
    pub sector_pool_cap: u32,
    pub max_sectors_per_node: u32,
}

impl Default for SimStorageConfig {
    #[inline]
    fn default() -> Self {
        Self {
            num_nodes: 3,
            max_inodes_per_node: 32,
            max_open_handles: 128,
            sector_pool_cap: 2048, // 1 MiB of 512B COW sectors
            max_sectors_per_node: 1024,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InodeKind {
    Free,
    Regular,
    Directory,
    Symlink,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Dentry {
    used: bool,
    name_len: u8,
    name: [u8; MAX_NAME_BYTES],
    inode_idx: u32,
}

impl Dentry {
    const EMPTY: Self = Self {
        used: false,
        name_len: 0,
        name: [0; MAX_NAME_BYTES],
        inode_idx: NONE_INODE,
    };

    #[inline]
    fn name_bytes(&self) -> &[u8] {
        self.name.get(..(self.name_len as usize)).unwrap_or(&[])
    }
}

#[derive(Clone, Copy)]
#[allow(clippy::struct_field_names)]
struct Inode {
    node_id: u16,
    kind: InodeKind,
    mode: u32,
    parent_inode: u32,
    durable_nlink: u16,
    volatile_nlink: u16,
    durable_len: u64,
    volatile_len: u64,
    durable_sectors: [u32; MAX_SECTORS_PER_FILE],
    volatile_sectors: [u32; MAX_SECTORS_PER_FILE],
    durable_dentries: [Dentry; MAX_DENTRIES_PER_DIR],
    volatile_dentries: [Dentry; MAX_DENTRIES_PER_DIR],
    symlink_len: u8,
    symlink_target: [u8; MAX_SYMLINK_BYTES],
}

impl Inode {
    const fn empty() -> Self {
        Self {
            node_id: 0,
            kind: InodeKind::Free,
            mode: 0,
            parent_inode: NONE_INODE,
            durable_nlink: 0,
            volatile_nlink: 0,
            durable_len: 0,
            volatile_len: 0,
            durable_sectors: [NONE_SECTOR; MAX_SECTORS_PER_FILE],
            volatile_sectors: [NONE_SECTOR; MAX_SECTORS_PER_FILE],
            durable_dentries: [Dentry::EMPTY; MAX_DENTRIES_PER_DIR],
            volatile_dentries: [Dentry::EMPTY; MAX_DENTRIES_PER_DIR],
            symlink_len: 0,
            symlink_target: [0; MAX_SYMLINK_BYTES],
        }
    }
}

#[derive(Clone, Copy)]
struct SectorSlot {
    refcount: u16,
    next_free: u32,
}

#[derive(Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
struct OpenHandleSlot {
    in_use: bool,
    generation: u16,
    node_id: u16,
    inode_idx: u32,
    readable: bool,
    writable: bool,
    append: bool,
    direct: bool,
    is_dir: bool,
    cursor: u64,
}

impl OpenHandleSlot {
    const EMPTY: Self = Self {
        in_use: false,
        generation: 0,
        node_id: 0,
        inode_idx: NONE_INODE,
        readable: false,
        writable: false,
        append: false,
        direct: false,
        is_dir: false,
        cursor: 0,
    };
}

/// Scheduled disk completion returned by [`SimStorage::submit_op`].
#[derive(Debug, Clone, Copy)]
pub struct StorageCompletionPlan {
    pub latency_ns: u64,
    pub result: Result<u32, OsError>,
}

/// `TigerBeetle` VOPR-grade hostile filesystem & `NVMe` block simulator (`carbyne::sim::SimStorage`).
///
/// Tracks separate *durable platter sectors & dentries* vs *volatile page/controller write caches*
/// per virtual node, modeling unsynced directory dentry loss (`M1`), `512 B` torn sector crashes (`M2`),
/// phantom/misdirected writes (`M3`), short buffered I/O (`M5`), out-of-order `NVMe` persistence (`M7`),
/// silent read bitrot, `EIO`, `ENOSPC`, `O_DIRECT` alignment, and `RESOLVE_BENEATH` confinement.
pub struct SimStorage<'a> {
    cfg: SimStorageConfig,
    inodes: &'a mut [Inode],
    root_inodes: &'a mut [u32],
    node_sectors_used: &'a mut [u32],
    node_sector_quota: &'a mut [u32],
    sectors: &'a mut [SectorSlot],
    sector_bytes: &'a mut [[u8; SECTOR_BYTES]],
    free_sector_head: u32,
    handles: &'a mut [OpenHandleSlot],
}

impl core::fmt::Debug for SimStorage<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SimStorage")
            .field("cfg", &self.cfg)
            .finish()
    }
}

impl<'a> SimStorage<'a> {
    #[allow(clippy::cast_possible_truncation)]
    pub fn new_in(arena: &mut Arena<'a>, cfg: SimStorageConfig) -> Result<Self, AllocError> {
        let nodes = (cfg.num_nodes.max(1)) as usize;
        let inodes_per_node = (cfg.max_inodes_per_node.max(2)) as usize;
        let total_inodes = nodes
            .checked_mul(inodes_per_node)
            .ok_or(AllocError::LayoutOverflow)?;
        let handle_cap = (cfg.max_open_handles.max(8)) as usize;
        let sector_cap = (cfg.sector_pool_cap.max(16)) as usize;

        let inodes_bytes = total_inodes
            .checked_mul(size_of::<Inode>())
            .ok_or(AllocError::LayoutOverflow)?;
        let u32_nodes_bytes = nodes
            .checked_mul(size_of::<u32>())
            .ok_or(AllocError::LayoutOverflow)?;
        let sec_meta_bytes = sector_cap
            .checked_mul(size_of::<SectorSlot>())
            .ok_or(AllocError::LayoutOverflow)?;
        let sec_data_bytes = sector_cap
            .checked_mul(size_of::<[u8; SECTOR_BYTES]>())
            .ok_or(AllocError::LayoutOverflow)?;
        let handle_bytes = handle_cap
            .checked_mul(size_of::<OpenHandleSlot>())
            .ok_or(AllocError::LayoutOverflow)?;

        arena.ensure_chunks_fit(&[
            (inodes_bytes, Align::of::<Inode>()),
            (u32_nodes_bytes, Align::of::<u32>()),
            (u32_nodes_bytes, Align::of::<u32>()),
            (u32_nodes_bytes, Align::of::<u32>()),
            (sec_meta_bytes, Align::of::<SectorSlot>()),
            (sec_data_bytes, Align::of::<[u8; SECTOR_BYTES]>()),
            (handle_bytes, Align::of::<OpenHandleSlot>()),
        ])?;

        let default_quota = cfg.max_sectors_per_node.max(1);
        let inodes = arena.alloc_copied(total_inodes, Inode::empty())?;
        let root_inodes = arena.alloc_zeroed::<u32>(nodes)?;
        let node_sectors_used = arena.alloc_zeroed::<u32>(nodes)?;
        let node_sector_quota = arena.alloc_copied(nodes, default_quota)?;

        let sectors = arena.alloc_with(sector_cap, |i| SectorSlot {
            refcount: 0,
            next_free: if i + 1 < sector_cap {
                (i + 1) as u32
            } else {
                NONE_SECTOR
            },
        })?;

        let sector_bytes = arena.alloc_zeroed::<[u8; SECTOR_BYTES]>(sector_cap)?;
        let handles = arena.alloc_copied(handle_cap, OpenHandleSlot::EMPTY)?;

        let storage = Self {
            cfg: SimStorageConfig {
                num_nodes: nodes as u16,
                max_inodes_per_node: inodes_per_node as u16,
                max_open_handles: handle_cap as u16,
                sector_pool_cap: sector_cap as u32,
                max_sectors_per_node: default_quota,
            },
            inodes,
            root_inodes,
            node_sectors_used,
            node_sector_quota,
            sectors,
            sector_bytes,
            free_sector_head: 0,
            handles,
        };

        for n in 0..nodes {
            let root_idx = (n * inodes_per_node) as u32;
            if let Some(ino) = storage.inodes.get_mut(root_idx as usize) {
                ino.node_id = n as u16;
                ino.kind = InodeKind::Directory;
                ino.mode = FileMode::STANDARD_DIR.bits();
                ino.parent_inode = root_idx;
                ino.durable_nlink = 2;
                ino.volatile_nlink = 2;
            }

            if let Some(r_slot) = storage.root_inodes.get_mut(n) {
                *r_slot = root_idx;
            }
        }

        Ok(storage)
    }

    /// Opens a fresh capability [`DirCap`] pointing to `node_id`'s virtual root directory.
    pub fn open_root_dir(&mut self, node_id: u16) -> Result<DirCap, OsError> {
        let root_idx = self
            .root_inodes
            .get(node_id as usize)
            .copied()
            .ok_or(sim_err(ErrorKind::NotFound))?;
        let packed = self.alloc_handle(node_id, root_idx, true, false, false, false, true)?;
        Ok(DirCap::from_raw(RawIoHandle::unpack_virtual_u32(packed)))
    }

    /// Adjusts `node_id`'s maximum sector quota (e.g., to deterministically trigger `sim_err(ErrorKind::NoSpace)`).
    pub fn set_node_sector_quota(&mut self, node_id: u16, max_sectors: u32) {
        if let Some(q) = self.node_sector_quota.get_mut(node_id as usize) {
            *q = max_sectors;
        }
    }

    /// Creates a durable + volatile symbolic link inside `dir` on `node_id` (for confinement tests).
    #[allow(clippy::cast_possible_truncation)]
    pub fn create_symlink(
        &mut self,
        node_id: u16,
        dir: &DirCap,
        name: &[u8],
        target: &[u8],
    ) -> Result<(), OsError> {
        if name.is_empty() || name.contains(&b'/') || name == b"." || name == b".." {
            return Err(sim_err(ErrorKind::InvalidInput));
        }

        if name.len() > MAX_NAME_BYTES || target.len() > MAX_SYMLINK_BYTES {
            return Err(sim_err(ErrorKind::NameTooLong));
        }

        let dir_h = self.lookup_handle(node_id, dir.raw_handle())?;
        if !dir_h.is_dir {
            return Err(sim_err(ErrorKind::NotADirectory));
        }

        let dir_ino = dir_h.inode_idx;
        if self.find_volatile_dentry(dir_ino, name).is_some() {
            return Err(sim_err(ErrorKind::AlreadyExists));
        }

        let sym_ino = self.alloc_inode(node_id)?;
        if let Some(ino) = self.inodes.get_mut(sym_ino as usize) {
            ino.kind = InodeKind::Symlink;
            ino.mode = 0o777;
            ino.parent_inode = dir_ino;
            ino.durable_nlink = 1;
            ino.volatile_nlink = 1;
            ino.durable_len = target.len() as u64;
            ino.volatile_len = target.len() as u64;
            ino.symlink_len = target.len() as u8;
            if let Some(dst) = ino.symlink_target.get_mut(..target.len()) {
                dst.copy_from_slice(target);
            }
        }

        self.insert_volatile_dentry(dir_ino, name, sym_ino)?;
        if let Some(d_ino) = self.inodes.get_mut(dir_ino as usize) {
            for de in &mut d_ino.durable_dentries {
                if !de.used {
                    de.used = true;
                    de.name_len = name.len() as u8;
                    de.name.fill(0);
                    if let Some(dst) = de.name.get_mut(..name.len()) {
                        dst.copy_from_slice(name);
                    }

                    de.inode_idx = sym_ino;
                    break;
                }
            }
        }

        Ok(())
    }

    /// Executes a storage `OpDescriptor` against `node_id`'s virtual disk, mutating `dma_buf` on reads/statx.
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub fn execute_op(
        &mut self,
        node_id: u16,
        at_ns: u64,
        op: &OpDescriptor,
        dma_addr: usize,
        dma_in: &[u8],
        dma_out: &mut [u8],
        faults: &mut FaultController<'_>,
        _op_key: SlotKey,
    ) -> StorageCompletionPlan {
        let base_lat = faults.profile().disk_base_latency_ns;
        let jitter_max = faults.profile().disk_jitter_max_ns;
        let jitter = if jitter_max > 0 {
            faults.rng_mut().range_u64(jitter_max).unwrap_or(0)
        } else {
            0
        };

        let latency_ns = base_lat.saturating_add(jitter).max(1);

        let result = match *op {
            OpDescriptor::ReadAt {
                handle,
                offset,
                len,
                direct,
            } => self.exec_read_at(
                node_id, at_ns, handle, offset, len, direct, dma_addr, dma_out, faults,
            ),
            OpDescriptor::WriteAt {
                handle,
                offset,
                len,
                direct,
            } => self.exec_write_at(
                node_id, at_ns, handle, offset, len, direct, dma_addr, dma_in, faults,
            ),
            OpDescriptor::Fsync { handle, datasync } => {
                self.exec_fsync(node_id, at_ns, handle, datasync, faults)
            }
            OpDescriptor::Fallocate {
                handle,
                mode,
                offset,
                len,
            } => self.exec_fallocate(node_id, handle, mode, offset, len),
            OpDescriptor::Ftruncate { handle, len } => self.exec_ftruncate(node_id, handle, len),
            OpDescriptor::OpenAt2 {
                dir,
                how,
                path_len,
                direct_io,
                ..
            } => self.exec_open_at2(node_id, dir, how, path_len, direct_io, dma_in),
            OpDescriptor::StatAt {
                dir,
                path_offset,
                path_len,
            } => self.exec_stat_at(node_id, dir, path_offset, path_len, dma_in, dma_out),
            OpDescriptor::Fstat { handle } => self.exec_fstat(node_id, handle, dma_out),
            OpDescriptor::UnlinkAt {
                dir,
                path_len,
                flags,
            } => self.exec_unlink_at(node_id, dir, path_len, flags, dma_in),
            OpDescriptor::RenameAt {
                old_dir,
                new_dir,
                old_len,
                new_offset,
                new_len,
                flags,
            } => self.exec_rename_at(
                node_id, old_dir, new_dir, old_len, new_offset, new_len, flags, dma_in,
            ),
            OpDescriptor::MkdirAt {
                dir,
                path_len,
                mode,
            } => self.exec_mkdir_at(node_id, dir, path_len, mode, dma_in),
            OpDescriptor::Close { handle } => self.exec_close(node_id, handle),
            _ => Err(sim_err(ErrorKind::InvalidInput)),
        };

        StorageCompletionPlan { latency_ns, result }
    }

    /// Simulates a sudden power outage on `node_id`:
    /// - Closes all open virtual file descriptors on `node_id`.
    /// - Reverts all un-`fsync`ed directory dentries (`M1`).
    /// - Applies `512 B` torn-sector partial persistence (`M2`) or drops un-`fsync`ed dirty sectors (`M7`).
    #[allow(clippy::too_many_lines)]
    pub fn crash_node(
        &mut self,
        node_id: u16,
        at: carbyne_time::Instant,
        faults: &mut FaultController<'_>,
    ) {
        let at_ns = at.as_nanos();
        for h in self.handles.iter_mut() {
            if h.in_use && h.node_id == node_id {
                h.in_use = false;
            }
        }

        let per_node = self.cfg.max_inodes_per_node as usize;
        let start = (node_id as usize) * per_node;
        let end = start + per_node;

        // Step 1: Revert all un-fsynced directory dentries to durable platter state (`M1`).
        for idx in start..end {
            if let Some(ino) = self.inodes.get_mut(idx)
                && ino.kind == InodeKind::Directory
            {
                ino.volatile_dentries = ino.durable_dentries;
            }
        }

        // Step 2: Reconcile regular files — torn sectors (`M2`) vs power-loss rollbacks (`M7`).
        let torn_ppm = faults.profile().storage_torn_write_ppm;
        for idx in start..end {
            let mut sectors_to_release = [NONE_SECTOR; MAX_SECTORS_PER_FILE];
            let mut rel_len = 0usize;
            let mut sectors_to_share = [NONE_SECTOR; MAX_SECTORS_PER_FILE];
            let mut share_len = 0usize;

            let is_reg = self
                .inodes
                .get(idx)
                .is_some_and(|ino| ino.kind == InodeKind::Regular);
            if !is_reg {
                continue;
            }

            // Collect all dirty sector indices on this file.
            let mut dirty_indices = [0u8; MAX_SECTORS_PER_FILE];
            let mut dirty_count = 0usize;
            if let Some(ino) = self.inodes.get(idx) {
                for s in 0..MAX_SECTORS_PER_FILE {
                    let ds = ino.durable_sectors.get(s).copied().unwrap_or(NONE_SECTOR);
                    let vs = ino.volatile_sectors.get(s).copied().unwrap_or(NONE_SECTOR);
                    if ds != vs {
                        if let Some(slot) = dirty_indices.get_mut(dirty_count) {
                            #[allow(clippy::cast_possible_truncation)]
                            {
                                *slot = s as u8;
                            }
                        }

                        dirty_count += 1;
                    }
                }
            }

            let tear_this_file = dirty_count >= 2
                && faults.decide_ppm(
                    FaultKind::StorageTornWrite,
                    torn_ppm,
                    at_ns,
                    node_id,
                    idx as u64,
                );

            let mut persist_mask = [false; MAX_SECTORS_PER_FILE];
            if tear_this_file {
                // Persist a seeded arbitrary proper subset (`1 .. dirty_count`) of dirty 512B sectors
                // using an isolated `aux_rng` so suppressing `StorageTornWrite` never shifts `faults.rng`!
                let mut aux = faults.aux_rng(idx as u64);
                let span = (dirty_count - 1) as u64;
                #[allow(clippy::cast_possible_truncation)]
                let persist_budget = 1 + (aux.range_u64(span).unwrap_or(0) as usize);

                if let Some(sub) = dirty_indices.get_mut(..dirty_count) {
                    aux.shuffle(sub);
                    for &sec_u8 in sub.iter().take(persist_budget) {
                        if let Some(m) = persist_mask.get_mut(sec_u8 as usize) {
                            *m = true;
                        }
                    }
                }
            }

            if let Some(ino) = self.inodes.get_mut(idx) {
                let mut max_persisted_end = ino.durable_len;

                for s in 0..MAX_SECTORS_PER_FILE {
                    let ds = ino.durable_sectors.get(s).copied().unwrap_or(NONE_SECTOR);
                    let vs = ino.volatile_sectors.get(s).copied().unwrap_or(NONE_SECTOR);
                    if ds == vs {
                        continue;
                    }

                    if persist_mask.get(s).copied().unwrap_or(false) {
                        // Torn sector survives onto platter (`durable[s] = vs`, `volatile[s] = vs`)!
                        if ds != NONE_SECTOR
                            && let Some(slot) = sectors_to_release.get_mut(rel_len)
                        {
                            *slot = ds;
                            rel_len += 1;
                        }

                        if vs != NONE_SECTOR
                            && let Some(slot) = sectors_to_share.get_mut(share_len)
                        {
                            *slot = vs;
                            share_len += 1;
                        }

                        if let Some(d_slot) = ino.durable_sectors.get_mut(s) {
                            *d_slot = vs;
                        }

                        if vs != NONE_SECTOR {
                            let sec_end = ((s + 1) * SECTOR_BYTES) as u64;
                            let capped = sec_end.min(ino.volatile_len);
                            if capped > max_persisted_end {
                                max_persisted_end = capped;
                            }
                        }
                    } else {
                        // Volatile sector lost in power cut (`durable[s] = ds`, `volatile[s] = ds`)!
                        if vs != NONE_SECTOR
                            && let Some(slot) = sectors_to_release.get_mut(rel_len)
                        {
                            *slot = vs;
                            rel_len += 1;
                        }

                        if ds != NONE_SECTOR
                            && let Some(slot) = sectors_to_share.get_mut(share_len)
                        {
                            *slot = ds;
                            share_len += 1;
                        }

                        if let Some(v_slot) = ino.volatile_sectors.get_mut(s) {
                            *v_slot = ds;
                        }
                    }
                }

                ino.durable_len = max_persisted_end;
                ino.volatile_len = ino.durable_len;
            }

            for &sec_id in sectors_to_share.iter().take(share_len) {
                self.share_sector(sec_id);
            }

            for &sec_id in sectors_to_release.iter().take(rel_len) {
                self.release_sector(node_id, sec_id);
            }
        }

        // Step 3: Recompute exact reachable durable `nlink` from `node_id`'s root directory tree
        // and reclaim all unreachable/orphan inodes (including unsynced cross-dir renames & subtrees).
        for idx in start..end {
            if let Some(ino) = self.inodes.get_mut(idx)
                && ino.kind != InodeKind::Free
            {
                ino.volatile_nlink = if idx == start { 2 } else { 0 };
                ino.durable_nlink = 0; // Used as "directory scanned" flag (`1` once scanned)
            }
        }

        loop {
            let mut progressed = false;
            for idx in start..end {
                let d_snap = self.inodes.get(idx).and_then(|ino| {
                    if ino.kind == InodeKind::Directory
                        && ino.volatile_nlink > 0
                        && ino.durable_nlink == 0
                    {
                        Some(ino.durable_dentries)
                    } else {
                        None
                    }
                });

                let Some(dentries) = d_snap else {
                    continue;
                };

                if let Some(dir_ino) = self.inodes.get_mut(idx) {
                    dir_ino.durable_nlink = 1;
                }

                progressed = true;
                for de in &dentries {
                    if de.used
                        && let Some(child) = self.inodes.get_mut(de.inode_idx as usize)
                        && child.kind != InodeKind::Free
                    {
                        child.volatile_nlink = child.volatile_nlink.saturating_add(1);
                    }
                }
            }

            if !progressed {
                break;
            }
        }

        for idx in start..end {
            let is_orphan = if let Some(ino) = self.inodes.get_mut(idx) {
                if ino.kind == InodeKind::Free {
                    false
                } else {
                    ino.durable_nlink = ino.volatile_nlink;
                    ino.durable_nlink == 0
                }
            } else {
                false
            };

            if is_orphan {
                #[allow(clippy::cast_possible_truncation)]
                self.free_inode_completely(node_id, idx as u32);
            }
        }

        debug_assert!(self.verify_sector_refcounts());
    }

    /// Computes a canonical architecture-independent 64-bit FNV-1a digest of all durable platter state.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn durable_digest(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for (idx, ino) in self.inodes.iter().enumerate() {
            if ino.kind == InodeKind::Free || ino.durable_nlink == 0 {
                continue;
            }

            h = fnv_mix_u64(h, idx as u64);
            h = fnv_mix_u64(h, u64::from(ino.node_id));
            h = fnv_mix_u64(h, u64::from(ino.kind as u8));
            h = fnv_mix_u64(h, ino.durable_len);

            match ino.kind {
                InodeKind::Regular => {
                    let sec_cnt = (ino.durable_len as usize)
                        .div_ceil(SECTOR_BYTES)
                        .min(MAX_SECTORS_PER_FILE);
                    for s in 0..sec_cnt {
                        let sid = ino.durable_sectors.get(s).copied().unwrap_or(NONE_SECTOR);
                        if sid == NONE_SECTOR {
                            h = fnv_mix_u64(h, 0);
                        } else if let Some(sec_b) = self.sector_bytes.get(sid as usize) {
                            h = fnv_mix_bytes(h, sec_b);
                        }
                    }
                }
                InodeKind::Directory => {
                    for de in &ino.durable_dentries {
                        if de.used {
                            h = fnv_mix_bytes(h, de.name_bytes());
                            h = fnv_mix_u64(h, u64::from(de.inode_idx));
                        }
                    }
                }
                InodeKind::Symlink => {
                    let t = ino
                        .symlink_target
                        .get(..(ino.symlink_len as usize))
                        .unwrap_or(&[]);
                    h = fnv_mix_bytes(h, t);
                }
                InodeKind::Free => {}
            }
        }

        h
    }

    #[allow(clippy::too_many_arguments, clippy::cast_possible_truncation)]
    fn exec_read_at(
        &mut self,
        node_id: u16,
        at_ns: u64,
        handle: RawIoHandle,
        offset: u64,
        len: u32,
        direct: bool,
        dma_addr: usize,
        dma_out: &mut [u8],
        faults: &mut FaultController<'_>,
    ) -> Result<u32, OsError> {
        let h_idx = self.lookup_handle_index(node_id, handle)?;
        let h = self
            .handles
            .get(h_idx)
            .copied()
            .ok_or(sim_err(ErrorKind::BadHandle))?;
        if h.is_dir {
            return Err(sim_err(ErrorKind::IsADirectory));
        }

        if !h.readable {
            return Err(sim_err(ErrorKind::BadHandle));
        }

        let eff_offset = if offset == u64::MAX { h.cursor } else { offset };
        if direct || h.direct {
            Self::check_direct_align(eff_offset, len, dma_addr)?;
        }

        let eio_ppm = faults.profile().storage_eio_ppm;
        if faults.decide_ppm(
            FaultKind::StorageIoError,
            eio_ppm,
            at_ns,
            node_id,
            eff_offset,
        ) {
            return Err(sim_err(ErrorKind::Io));
        }

        let max_req = (len as usize).min(dma_out.len());
        if max_req == 0 {
            return Ok(0);
        }

        let file_len = self
            .inodes
            .get(h.inode_idx as usize)
            .map_or(0, |ino| ino.volatile_len);
        if eff_offset >= file_len {
            return Ok(0);
        }

        let avail = (file_len - eff_offset).min(max_req as u64) as usize;
        let short_ppm = faults.profile().storage_short_io_ppm;
        let xfer = if !(direct || h.direct)
            && avail > 1
            && faults.decide_ppm(
                FaultKind::StorageShortTransfer,
                short_ppm,
                at_ns,
                node_id,
                avail as u64,
            ) {
            let mut aux = faults.aux_rng(eff_offset);
            1 + (aux.range_u64((avail - 1) as u64).unwrap_or(0) as usize)
        } else {
            avail
        };

        let mut copied = 0usize;
        while copied < xfer {
            let pos = (eff_offset as usize) + copied;
            let sec_idx = pos / SECTOR_BYTES;
            let sec_off = pos % SECTOR_BYTES;
            let chunk = (SECTOR_BYTES - sec_off).min(xfer - copied);
            let sid = self
                .inodes
                .get(h.inode_idx as usize)
                .and_then(|ino| ino.volatile_sectors.get(sec_idx).copied())
                .unwrap_or(NONE_SECTOR);

            if let Some(dst) = dma_out.get_mut(copied..(copied + chunk)) {
                if sid == NONE_SECTOR {
                    dst.fill(0);
                } else if let Some(sec_b) = self.sector_bytes.get(sid as usize)
                    && let Some(src) = sec_b.get(sec_off..(sec_off + chunk))
                {
                    dst.copy_from_slice(src);
                } else {
                    dst.fill(0);
                }
            }

            copied += chunk;
        }

        // Optional silent bitrot injection on read (`M2`/`M3` checksum verification).
        let bitrot_ppm = faults.profile().storage_bitrot_ppm;
        if xfer > 0
            && faults.decide_ppm(
                FaultKind::StorageBitrot,
                bitrot_ppm,
                at_ns,
                node_id,
                eff_offset,
            )
        {
            let mut aux = faults.aux_rng(eff_offset ^ 0xB172_0700);
            let byte_pos = aux.range_u64(xfer as u64).unwrap_or(0) as usize;
            let bit = 1u8 << (aux.range_u64(8).unwrap_or(0) as u8);
            if let Some(b) = dma_out.get_mut(byte_pos) {
                *b ^= bit;
            }
        }

        if offset == u64::MAX
            && let Some(hm) = self.handles.get_mut(h_idx)
        {
            hm.cursor = eff_offset.saturating_add(xfer as u64);
        }

        Ok(xfer as u32)
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cast_possible_truncation
    )]
    fn exec_write_at(
        &mut self,
        node_id: u16,
        at_ns: u64,
        handle: RawIoHandle,
        offset: u64,
        len: u32,
        direct: bool,
        dma_addr: usize,
        dma_in: &[u8],
        faults: &mut FaultController<'_>,
    ) -> Result<u32, OsError> {
        let h_idx = self.lookup_handle_index(node_id, handle)?;
        let h = self
            .handles
            .get(h_idx)
            .copied()
            .ok_or(sim_err(ErrorKind::BadHandle))?;
        if h.is_dir {
            return Err(sim_err(ErrorKind::IsADirectory));
        }

        if !h.writable {
            return Err(sim_err(ErrorKind::BadHandle));
        }

        let cur_vlen = self
            .inodes
            .get(h.inode_idx as usize)
            .map_or(0, |ino| ino.volatile_len);
        let eff_offset = if h.append {
            cur_vlen
        } else if offset == u64::MAX {
            h.cursor
        } else {
            offset
        };

        if direct || h.direct {
            Self::check_direct_align(eff_offset, len, dma_addr)?;
        }

        let eio_ppm = faults.profile().storage_eio_ppm;
        if faults.decide_ppm(
            FaultKind::StorageIoError,
            eio_ppm,
            at_ns,
            node_id,
            eff_offset,
        ) {
            return Err(sim_err(ErrorKind::Io));
        }

        let enospc_ppm = faults.profile().storage_enospc_ppm;
        if faults.decide_ppm(
            FaultKind::StorageNoSpace,
            enospc_ppm,
            at_ns,
            node_id,
            eff_offset,
        ) {
            return Err(sim_err(ErrorKind::NoSpace));
        }

        let req = (len as usize).min(dma_in.len());
        if req == 0 {
            return Ok(0);
        }

        let short_ppm = faults.profile().storage_short_io_ppm;
        let xfer = if !(direct || h.direct)
            && req > 1
            && faults.decide_ppm(
                FaultKind::StorageShortTransfer,
                short_ppm,
                at_ns,
                node_id,
                req as u64,
            ) {
            let mut aux = faults.aux_rng(eff_offset ^ 0x5402_7000);
            1 + (aux.range_u64((req - 1) as u64).unwrap_or(0) as usize)
        } else {
            req
        };

        let max_file_bytes = (MAX_SECTORS_PER_FILE * SECTOR_BYTES) as u64;
        if eff_offset >= max_file_bytes {
            return Err(sim_err(ErrorKind::FileTooLarge));
        }

        let xfer = xfer.min((max_file_bytes - eff_offset) as usize);
        let end_byte = eff_offset + (xfer as u64);

        // Phantom write (`M3a`): controller acknowledges write while dropping payload!
        let phantom_ppm = faults.profile().storage_phantom_ppm;
        if faults.decide_ppm(
            FaultKind::StoragePhantomWrite,
            phantom_ppm,
            at_ns,
            node_id,
            eff_offset,
        ) {
            if (offset == u64::MAX || h.append)
                && let Some(hm) = self.handles.get_mut(h_idx)
            {
                hm.cursor = end_byte;
            }

            return Ok(xfer as u32);
        }

        // Misdirected write (`M3b`): firmware lands sectors at an adjacent 4 KiB LBA!
        let misdir_ppm = faults.profile().storage_misdirected_ppm;
        let actual_offset = if xfer >= SECTOR_BYTES
            && faults.decide_ppm(
                FaultKind::StorageMisdirectedWrite,
                misdir_ppm,
                at_ns,
                node_id,
                eff_offset,
            ) {
            let flipped = eff_offset ^ 4096;
            if flipped.saturating_add(xfer as u64) <= (MAX_SECTORS_PER_FILE * SECTOR_BYTES) as u64 {
                flipped
            } else {
                0
            }
        } else {
            eff_offset
        };

        let mut written = 0usize;
        let first_sec = (actual_offset as usize) / SECTOR_BYTES;
        let mut last_sec = first_sec;

        while written < xfer {
            let pos = (actual_offset as usize) + written;
            let sec_idx = pos / SECTOR_BYTES;
            let sec_off = pos % SECTOR_BYTES;
            let chunk = (SECTOR_BYTES - sec_off).min(xfer - written);

            let sid = match self.ensure_writable_volatile_sector(node_id, h.inode_idx, sec_idx) {
                Ok(id) => id,
                Err(err) => {
                    if written > 0 {
                        break;
                    }

                    return Err(err);
                }
            };

            last_sec = sec_idx;
            if let Some(sec_b) = self.sector_bytes.get_mut(sid as usize)
                && let Some(dst) = sec_b.get_mut(sec_off..(sec_off + chunk))
                && let Some(src) = dma_in.get(written..(written + chunk))
            {
                dst.copy_from_slice(src);
            }

            written += chunk;
        }

        let actual_end = actual_offset + (written as u64);
        let reported_end = eff_offset + (written as u64);

        if let Some(ino) = self.inodes.get_mut(h.inode_idx as usize)
            && actual_end > ino.volatile_len
        {
            ino.volatile_len = actual_end;
        }

        // Out-of-order NVMe persistence (`M7`): persist THIS write's sectors immediately to platter
        // even though earlier un-fsynced writes remain only in volatile cache!
        let ooo_ppm = faults.profile().storage_ooo_persist_ppm;
        if written > 0
            && faults.decide_ppm(
                FaultKind::StorageOutOfOrderPersist,
                ooo_ppm,
                at_ns,
                node_id,
                actual_offset,
            )
        {
            for sec_idx in first_sec..=last_sec {
                self.promote_single_sector_durable(node_id, h.inode_idx, sec_idx);
            }

            if let Some(ino) = self.inodes.get_mut(h.inode_idx as usize)
                && actual_end > ino.durable_len
            {
                ino.durable_len = actual_end;
            }
        }

        if offset == u64::MAX
            && let Some(hm) = self.handles.get_mut(h_idx)
        {
            hm.cursor = reported_end;
        }

        Ok(written as u32)
    }

    fn exec_fsync(
        &mut self,
        node_id: u16,
        at_ns: u64,
        handle: RawIoHandle,
        _datasync: bool,
        faults: &mut FaultController<'_>,
    ) -> Result<u32, OsError> {
        let h = self.lookup_handle(node_id, handle)?;
        let eio_ppm = faults.profile().storage_eio_ppm;
        if faults.decide_ppm(
            FaultKind::StorageIoError,
            eio_ppm,
            at_ns,
            node_id,
            u64::from(h.inode_idx),
        ) {
            return Err(sim_err(ErrorKind::Io));
        }

        let ino_idx = h.inode_idx;
        let kind = self
            .inodes
            .get(ino_idx as usize)
            .map_or(InodeKind::Free, |ino| ino.kind);
        match kind {
            InodeKind::Directory => {
                // Syncing parent `DirFd` promotes all volatile directory entries & child `durable_nlink`s!
                let mut synced_children = [NONE_INODE; MAX_DENTRIES_PER_DIR];
                let mut child_cnt = 0usize;
                let mut unlinked_candidates = [NONE_INODE; MAX_DENTRIES_PER_DIR];
                let mut unlinked_cnt = 0usize;

                if let Some(dir_ino) = self.inodes.get_mut(ino_idx as usize) {
                    for old_de in &dir_ino.durable_dentries {
                        if old_de.used
                            && let Some(slot) = unlinked_candidates.get_mut(unlinked_cnt)
                        {
                            *slot = old_de.inode_idx;
                            unlinked_cnt += 1;
                        }
                    }

                    dir_ino.durable_dentries = dir_ino.volatile_dentries;
                    for de in &dir_ino.durable_dentries {
                        if de.used
                            && let Some(slot) = synced_children.get_mut(child_cnt)
                        {
                            *slot = de.inode_idx;
                            child_cnt += 1;
                        }
                    }
                }

                for &c_idx in synced_children.iter().take(child_cnt) {
                    if let Some(c_ino) = self.inodes.get_mut(c_idx as usize) {
                        c_ino.durable_nlink = c_ino.volatile_nlink.max(1);
                    }
                }

                for &u_idx in unlinked_candidates.iter().take(unlinked_cnt) {
                    let should_free = if let Some(u_ino) = self.inodes.get_mut(u_idx as usize) {
                        u_ino.durable_nlink = u_ino.volatile_nlink;
                        u_ino.durable_nlink == 0 && !self.any_open_handle_to(node_id, u_idx)
                    } else {
                        false
                    };

                    if should_free {
                        self.free_inode_completely(node_id, u_idx);
                    }
                }

                Ok(0)
            }
            InodeKind::Regular => {
                for sec_idx in 0..MAX_SECTORS_PER_FILE {
                    self.promote_single_sector_durable(node_id, ino_idx, sec_idx);
                }

                if let Some(ino) = self.inodes.get_mut(ino_idx as usize) {
                    ino.durable_len = ino.volatile_len;
                }

                Ok(0)
            }
            _ => Err(sim_err(ErrorKind::InvalidInput)),
        }
    }

    fn exec_fallocate(
        &mut self,
        node_id: u16,
        handle: RawIoHandle,
        mode: FallocateMode,
        offset: u64,
        len: u64,
    ) -> Result<u32, OsError> {
        let h = self.lookup_handle(node_id, handle)?;
        if h.is_dir || !h.writable {
            return Err(sim_err(ErrorKind::BadHandle));
        }

        if len == 0 {
            return Err(sim_err(ErrorKind::InvalidInput));
        }

        let known_mask = FallocateMode::KEEP_SIZE.bits() | FallocateMode::PUNCH_HOLE.bits();
        if (mode.bits() & !known_mask) != 0 {
            return Err(sim_err(ErrorKind::Unsupported));
        }

        if mode.contains(FallocateMode::PUNCH_HOLE) && !mode.contains(FallocateMode::KEEP_SIZE) {
            return Err(sim_err(ErrorKind::InvalidInput));
        }

        let end = offset
            .checked_add(len)
            .ok_or_else(|| sim_err(ErrorKind::FileTooLarge))?;
        if end > (MAX_SECTORS_PER_FILE * SECTOR_BYTES) as u64 {
            return Err(sim_err(ErrorKind::NoSpace));
        }

        #[allow(clippy::cast_possible_truncation)]
        if mode.contains(FallocateMode::PUNCH_HOLE) {
            let cur_len = self
                .inodes
                .get(h.inode_idx as usize)
                .map_or(0, |ino| ino.volatile_len);
            let punch_end = end.min(cur_len) as usize;
            let mut pos = (offset as usize).min(punch_end);

            while pos < punch_end {
                let s = pos / SECTOR_BYTES;
                let off_in = pos % SECTOR_BYTES;
                let take = (SECTOR_BYTES - off_in).min(punch_end - pos);
                let has_sec = self
                    .inodes
                    .get(h.inode_idx as usize)
                    .and_then(|ino| ino.volatile_sectors.get(s).copied())
                    .unwrap_or(NONE_SECTOR)
                    != NONE_SECTOR;

                if has_sec {
                    if off_in == 0 && take == SECTOR_BYTES {
                        let old_vs = self
                            .inodes
                            .get_mut(h.inode_idx as usize)
                            .and_then(|ino| {
                                let slot = ino.volatile_sectors.get_mut(s)?;
                                let prev = *slot;
                                *slot = NONE_SECTOR;
                                Some(prev)
                            })
                            .unwrap_or(NONE_SECTOR);
                        if old_vs != NONE_SECTOR {
                            self.release_sector(node_id, old_vs);
                        }
                    } else {
                        let sid = self.ensure_writable_volatile_sector(node_id, h.inode_idx, s)?;
                        if let Some(sec_b) = self.sector_bytes.get_mut(sid as usize)
                            && let Some(dst) = sec_b.get_mut(off_in..(off_in + take))
                        {
                            dst.fill(0);
                        }
                    }
                }

                pos += take;
            }

            return Ok(0);
        }

        #[allow(clippy::cast_possible_truncation)]
        let first_sec = (offset as usize) / SECTOR_BYTES;
        #[allow(clippy::cast_possible_truncation)]
        let end_sec = (end as usize).div_ceil(SECTOR_BYTES);
        for s in first_sec..end_sec {
            let _ = self.ensure_writable_volatile_sector(node_id, h.inode_idx, s)?;
        }

        if !mode.contains(FallocateMode::KEEP_SIZE)
            && let Some(ino) = self.inodes.get_mut(h.inode_idx as usize)
            && end > ino.volatile_len
        {
            ino.volatile_len = end;
        }

        Ok(0)
    }

    #[allow(clippy::cast_possible_truncation)]
    fn exec_ftruncate(
        &mut self,
        node_id: u16,
        handle: RawIoHandle,
        len: u64,
    ) -> Result<u32, OsError> {
        let h = self.lookup_handle(node_id, handle)?;
        if h.is_dir || !h.writable {
            return Err(sim_err(ErrorKind::InvalidInput));
        }

        if len > (MAX_SECTORS_PER_FILE * SECTOR_BYTES) as u64 {
            return Err(sim_err(ErrorKind::FileTooLarge));
        }

        let new_sec_cnt = (len as usize).div_ceil(SECTOR_BYTES);
        let tail_off = (len as usize) % SECTOR_BYTES;
        if tail_off != 0 && new_sec_cnt > 0 {
            let last_sec = new_sec_cnt - 1;
            let has_existing = self
                .inodes
                .get(h.inode_idx as usize)
                .and_then(|ino| ino.volatile_sectors.get(last_sec).copied())
                .unwrap_or(NONE_SECTOR)
                != NONE_SECTOR;
            if has_existing {
                let sid = self.ensure_writable_volatile_sector(node_id, h.inode_idx, last_sec)?;
                if let Some(sec_b) = self.sector_bytes.get_mut(sid as usize)
                    && let Some(tail) = sec_b.get_mut(tail_off..)
                {
                    tail.fill(0);
                }
            }
        }

        for s in new_sec_cnt..MAX_SECTORS_PER_FILE {
            let old_vs = self
                .inodes
                .get_mut(h.inode_idx as usize)
                .and_then(|ino| {
                    let v = ino.volatile_sectors.get_mut(s)?;
                    let prev = *v;
                    *v = NONE_SECTOR;
                    Some(prev)
                })
                .unwrap_or(NONE_SECTOR);
            if old_vs != NONE_SECTOR {
                self.release_sector(node_id, old_vs);
            }
        }

        if let Some(ino) = self.inodes.get_mut(h.inode_idx as usize) {
            ino.volatile_len = len;
        }

        Ok(0)
    }

    #[allow(clippy::too_many_lines)]
    fn exec_open_at2(
        &mut self,
        node_id: u16,
        dir: RawIoHandle,
        how: OpenHow,
        path_len: u16,
        direct_io: bool,
        dma_in: &[u8],
    ) -> Result<u32, OsError> {
        let dir_h = self.lookup_handle(node_id, dir)?;
        if !dir_h.is_dir {
            return Err(sim_err(ErrorKind::NotADirectory));
        }

        let path = extract_c_path(dma_in, 0, path_len)?;
        let flags = how.open_flags();
        if !flags.access_mode_valid() {
            return Err(sim_err(ErrorKind::InvalidInput));
        }

        let resolve = how.resolve_flags();
        let nofollow_leaf = flags.contains(OpenFlags::NOFOLLOW);
        let trailing_slash = path.last() == Some(&b'/');

        if path.is_empty() || path == b"." || path == b"./" {
            if flags.contains(OpenFlags::CREAT) || !flags.is_read_only() {
                return Err(sim_err(ErrorKind::IsADirectory));
            }

            return self.alloc_handle(node_id, dir_h.inode_idx, true, false, false, false, true);
        }

        let (parent_ino, leaf_name) =
            self.resolve_parent_confined(dir_h.inode_idx, path, resolve)?;
        let existing = self.find_volatile_dentry(parent_ino, leaf_name);
        if existing.is_some() && flags.contains(OpenFlags::CREAT) && flags.contains(OpenFlags::EXCL)
        {
            return Err(sim_err(ErrorKind::AlreadyExists));
        }

        let target_ino = if let Some(found_ino) = existing {
            if flags.contains(OpenFlags::CREAT) && flags.contains(OpenFlags::DIRECTORY) {
                return Err(sim_err(ErrorKind::InvalidInput));
            }

            self.follow_leaf_if_needed(
                dir_h.inode_idx,
                parent_ino,
                found_ino,
                resolve,
                nofollow_leaf && !trailing_slash,
            )?
        } else {
            if !flags.contains(OpenFlags::CREAT) {
                return Err(sim_err(ErrorKind::NotFound));
            }

            if flags.contains(OpenFlags::DIRECTORY) {
                return Err(sim_err(ErrorKind::InvalidInput));
            }

            if trailing_slash {
                return Err(sim_err(ErrorKind::IsADirectory));
            }

            let new_ino = self.alloc_inode(node_id)?;
            if let Some(ino) = self.inodes.get_mut(new_ino as usize) {
                ino.kind = InodeKind::Regular;
                ino.mode = how.file_mode().bits() & 0o7777;

                ino.parent_inode = parent_ino;
                ino.durable_nlink = 0; // Unsynced until parent DirFd is fsynced (`M1`)!
                ino.volatile_nlink = 1;
            }

            if let Err(e) = self.insert_volatile_dentry(parent_ino, leaf_name, new_ino) {
                self.free_inode_completely(node_id, new_ino);
                return Err(e);
            }

            new_ino
        };

        let kind = self
            .inodes
            .get(target_ino as usize)
            .map_or(InodeKind::Free, |i| i.kind);
        let is_dir = kind == InodeKind::Directory;
        if (flags.contains(OpenFlags::DIRECTORY) || trailing_slash) && !is_dir {
            return Err(sim_err(ErrorKind::NotADirectory));
        }

        if is_dir && (!flags.is_read_only() || flags.contains(OpenFlags::TRUNC)) {
            return Err(sim_err(ErrorKind::IsADirectory));
        }

        let readable = flags.is_read_only() || flags.is_read_write();
        let writable = flags.is_write_only() || flags.is_read_write();
        let append = flags.contains(OpenFlags::APPEND);
        let is_direct = direct_io || flags.contains(OpenFlags::DIRECT);

        if flags.contains(OpenFlags::TRUNC) && !is_dir {
            let can_trunc = writable
                || self
                    .inodes
                    .get(target_ino as usize)
                    .is_some_and(|i| (i.mode & 0o200) != 0);
            if !can_trunc {
                return Err(sim_err(ErrorKind::PermissionDenied));
            }

            for s in 0..MAX_SECTORS_PER_FILE {
                let old_vs = self
                    .inodes
                    .get_mut(target_ino as usize)
                    .and_then(|ino| {
                        let slot = ino.volatile_sectors.get_mut(s)?;
                        let p = *slot;
                        *slot = NONE_SECTOR;
                        Some(p)
                    })
                    .unwrap_or(NONE_SECTOR);
                if old_vs != NONE_SECTOR {
                    self.release_sector(node_id, old_vs);
                }
            }

            if let Some(ino) = self.inodes.get_mut(target_ino as usize) {
                ino.volatile_len = 0;
            }
        }

        self.alloc_handle(
            node_id, target_ino, readable, writable, append, is_direct, is_dir,
        )
    }

    fn build_file_stat(&self, target_ino: u32) -> Result<FileStat, OsError> {
        let ino = self
            .inodes
            .get(target_ino as usize)
            .ok_or_else(|| sim_err(ErrorKind::NotFound))?;
        let kind = match ino.kind {
            InodeKind::Regular => FileKind::Regular,
            InodeKind::Directory => FileKind::Directory,
            InodeKind::Symlink => FileKind::Symlink,
            InodeKind::Free => FileKind::Unknown,
        };
        Ok(FileStat {
            size: ino.volatile_len,
            blocks: ino.volatile_len.div_ceil(SECTOR_BYTES as u64),
            blksize: 4096,
            mode: ino.mode,
            nlink: u32::from(ino.volatile_nlink),
            uid: 0,
            gid: 0,
            ino: u64::from(target_ino),
            dev: 1,
            kind,
            mtime_sec: 0,
            mtime_nsec: 0,
            atime_sec: 0,
            atime_nsec: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
        })
    }

    #[allow(clippy::cast_possible_truncation)]
    fn exec_stat_at(
        &self,
        node_id: u16,
        dir: RawIoHandle,
        path_offset: u16,
        path_len: u16,
        dma_in: &[u8],
        dma_out: &mut [u8],
    ) -> Result<u32, OsError> {
        if dma_out.len() < STAT_PATH_OFFSET {
            return Err(sim_err(ErrorKind::InvalidInput));
        }

        let dir_h = self.lookup_handle(node_id, dir)?;
        if !dir_h.is_dir {
            return Err(sim_err(ErrorKind::NotADirectory));
        }

        let stat = {
            let path_src: &[u8] = if dma_in.len() > path_offset as usize {
                dma_in
            } else {
                &*dma_out
            };

            let path = extract_c_path(path_src, path_offset as usize, path_len)?;
            if path.is_empty() {
                return Err(sim_err(ErrorKind::NotFound));
            }

            let target_ino = if path == b"." || path == b"./" {
                dir_h.inode_idx
            } else {
                let trailing_slash = path.last() == Some(&b'/');
                let (p_ino, leaf) =
                    self.resolve_parent_confined(dir_h.inode_idx, path, ResolveFlags::BENEATH)?;
                let raw_ino = self
                    .find_volatile_dentry(p_ino, leaf)
                    .ok_or_else(|| sim_err(ErrorKind::NotFound))?;
                if trailing_slash {
                    let resolved = self.follow_leaf_if_needed(
                        dir_h.inode_idx,
                        p_ino,
                        raw_ino,
                        ResolveFlags::BENEATH,
                        false,
                    )?;
                    if self
                        .inodes
                        .get(resolved as usize)
                        .is_none_or(|i| i.kind != InodeKind::Directory)
                    {
                        return Err(sim_err(ErrorKind::NotADirectory));
                    }

                    resolved
                } else {
                    raw_ino
                }
            };

            self.build_file_stat(target_ino)?
        };

        write_file_stat_bytes(&stat, dma_out);
        Ok(0)
    }

    fn exec_fstat(
        &self,
        node_id: u16,
        handle: RawIoHandle,
        dma_out: &mut [u8],
    ) -> Result<u32, OsError> {
        if dma_out.len() < FILE_STAT_WIRE_BYTES {
            return Err(sim_err(ErrorKind::InvalidInput));
        }

        let h = self.lookup_handle(node_id, handle)?;
        let stat = self.build_file_stat(h.inode_idx)?;
        write_file_stat_bytes(&stat, dma_out);
        Ok(0)
    }

    fn exec_unlink_at(
        &mut self,
        node_id: u16,
        dir: RawIoHandle,
        path_len: u16,
        flags: UnlinkFlags,
        dma_in: &[u8],
    ) -> Result<u32, OsError> {
        let dir_h = self.lookup_handle(node_id, dir)?;
        if !dir_h.is_dir {
            return Err(sim_err(ErrorKind::NotADirectory));
        }

        let path = extract_c_path(dma_in, 0, path_len)?;
        let trailing_slash = path.last() == Some(&b'/');
        let (p_ino, leaf) =
            self.resolve_parent_confined(dir_h.inode_idx, path, ResolveFlags::BENEATH)?;
        let target_ino = self
            .find_volatile_dentry(p_ino, leaf)
            .ok_or_else(|| sim_err(ErrorKind::NotFound))?;
        let kind = self
            .inodes
            .get(target_ino as usize)
            .map_or(InodeKind::Free, |i| i.kind);

        if trailing_slash && kind != InodeKind::Directory {
            return Err(sim_err(ErrorKind::NotADirectory));
        }

        if flags.contains(UnlinkFlags::REMOVEDIR) {
            if kind != InodeKind::Directory {
                return Err(sim_err(ErrorKind::NotADirectory));
            }

            if !self.is_volatile_dir_empty(target_ino) {
                return Err(sim_err(ErrorKind::DirectoryNotEmpty));
            }
        } else if kind == InodeKind::Directory {
            return Err(sim_err(ErrorKind::IsADirectory));
        }

        self.remove_volatile_dentry(p_ino, leaf)?;
        let reclaim_now = if let Some(t_ino) = self.inodes.get_mut(target_ino as usize) {
            t_ino.volatile_nlink = t_ino.volatile_nlink.saturating_sub(1);
            t_ino.volatile_nlink == 0
                && t_ino.durable_nlink == 0
                && !self.any_open_handle_to(node_id, target_ino)
        } else {
            false
        };

        if reclaim_now {
            self.free_inode_completely(node_id, target_ino);
        }

        Ok(0)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn exec_rename_at(
        &mut self,
        node_id: u16,
        old_dir: RawIoHandle,
        new_dir: RawIoHandle,
        old_len: u16,
        new_offset: u16,
        new_len: u16,
        flags: RenameFlags,
        dma_in: &[u8],
    ) -> Result<u32, OsError> {
        let known_mask = RenameFlags::NOREPLACE.bits() | RenameFlags::EXCHANGE.bits();
        if (flags.bits() & !known_mask) != 0
            || (flags.contains(RenameFlags::NOREPLACE) && flags.contains(RenameFlags::EXCHANGE))
        {
            return Err(sim_err(ErrorKind::InvalidInput));
        }

        let od_h = self.lookup_handle(node_id, old_dir)?;
        let nd_h = self.lookup_handle(node_id, new_dir)?;
        if !od_h.is_dir || !nd_h.is_dir {
            return Err(sim_err(ErrorKind::NotADirectory));
        }

        let old_path = extract_c_path(dma_in, 0, old_len)?;
        let new_path = extract_c_path(dma_in, new_offset as usize, new_len)?;
        let old_trailing = old_path.last() == Some(&b'/');
        let new_trailing = new_path.last() == Some(&b'/');
        let (old_parent, old_leaf) =
            self.resolve_parent_confined(od_h.inode_idx, old_path, ResolveFlags::BENEATH)?;
        let (new_parent, new_leaf) =
            self.resolve_parent_confined(nd_h.inode_idx, new_path, ResolveFlags::BENEATH)?;

        let src_ino = self
            .find_volatile_dentry(old_parent, old_leaf)
            .ok_or_else(|| sim_err(ErrorKind::NotFound))?;
        let src_is_dir = self
            .inodes
            .get(src_ino as usize)
            .is_some_and(|i| i.kind == InodeKind::Directory);
        if old_trailing && !src_is_dir {
            return Err(sim_err(ErrorKind::NotADirectory));
        }

        if flags.contains(RenameFlags::EXCHANGE) {
            let dst_ino = self
                .find_volatile_dentry(new_parent, new_leaf)
                .ok_or_else(|| sim_err(ErrorKind::NotFound))?;
            let dst_is_dir = self
                .inodes
                .get(dst_ino as usize)
                .is_some_and(|i| i.kind == InodeKind::Directory);
            if new_trailing && !dst_is_dir {
                return Err(sim_err(ErrorKind::NotADirectory));
            }

            if (src_is_dir && self.is_descendant_or_self(new_parent, src_ino))
                || (dst_is_dir && self.is_descendant_or_self(old_parent, dst_ino))
            {
                return Err(sim_err(ErrorKind::InvalidInput));
            }

            if old_parent == new_parent && old_leaf == new_leaf {
                return Ok(0);
            }

            self.replace_volatile_dentry_target(old_parent, old_leaf, dst_ino)?;
            self.replace_volatile_dentry_target(new_parent, new_leaf, src_ino)?;
            if let Some(s_ino) = self.inodes.get_mut(src_ino as usize) {
                s_ino.parent_inode = new_parent;
            }

            if let Some(d_ino) = self.inodes.get_mut(dst_ino as usize) {
                d_ino.parent_inode = old_parent;
            }

            return Ok(0);
        }

        if src_is_dir && self.is_descendant_or_self(new_parent, src_ino) {
            return Err(sim_err(ErrorKind::InvalidInput));
        }

        if old_parent == new_parent && old_leaf == new_leaf {
            return Ok(0);
        }

        if let Some(dst_ino) = self.find_volatile_dentry(new_parent, new_leaf) {
            if flags.contains(RenameFlags::NOREPLACE) {
                return Err(sim_err(ErrorKind::AlreadyExists));
            }

            // POSIX/Linux: renaming one hardlink over another link to the same inode is a no-op!
            if dst_ino == src_ino {
                return Ok(0);
            }

            let dst_is_dir = self
                .inodes
                .get(dst_ino as usize)
                .is_some_and(|i| i.kind == InodeKind::Directory);
            if new_trailing && !dst_is_dir {
                return Err(sim_err(ErrorKind::NotADirectory));
            }

            if !src_is_dir && dst_is_dir {
                return Err(sim_err(ErrorKind::IsADirectory));
            }

            if src_is_dir && !dst_is_dir {
                return Err(sim_err(ErrorKind::NotADirectory));
            }

            if src_is_dir && dst_is_dir && !self.is_volatile_dir_empty(dst_ino) {
                return Err(sim_err(ErrorKind::DirectoryNotEmpty));
            }

            // Atomically retarget existing destination dentry in-place before removing `old_leaf`.
            self.replace_volatile_dentry_target(new_parent, new_leaf, src_ino)?;
            let _ = self.remove_volatile_dentry(old_parent, old_leaf);
            if let Some(s_ino) = self.inodes.get_mut(src_ino as usize) {
                s_ino.parent_inode = new_parent;
            }

            let reclaim_dst = if let Some(d_ino) = self.inodes.get_mut(dst_ino as usize) {
                if dst_is_dir {
                    d_ino.volatile_nlink = 0;
                } else {
                    d_ino.volatile_nlink = d_ino.volatile_nlink.saturating_sub(1);
                }

                d_ino.volatile_nlink == 0
                    && d_ino.durable_nlink == 0
                    && !self.any_open_handle_to(node_id, dst_ino)
            } else {
                false
            };

            if reclaim_dst {
                self.free_inode_completely(node_id, dst_ino);
            }

            return Ok(0);
        }

        if new_trailing && !src_is_dir {
            return Err(sim_err(ErrorKind::NotADirectory));
        }

        self.insert_volatile_dentry(new_parent, new_leaf, src_ino)?;
        let _ = self.remove_volatile_dentry(old_parent, old_leaf);
        if let Some(s_ino) = self.inodes.get_mut(src_ino as usize) {
            s_ino.parent_inode = new_parent;
        }

        Ok(0)
    }

    fn exec_mkdir_at(
        &mut self,
        node_id: u16,
        dir: RawIoHandle,
        path_len: u16,
        mode: FileMode,
        dma_in: &[u8],
    ) -> Result<u32, OsError> {
        let dir_h = self.lookup_handle(node_id, dir)?;
        if !dir_h.is_dir {
            return Err(sim_err(ErrorKind::NotADirectory));
        }

        let path = extract_c_path(dma_in, 0, path_len)?;
        let (p_ino, leaf) =
            self.resolve_parent_confined(dir_h.inode_idx, path, ResolveFlags::BENEATH)?;
        if self.find_volatile_dentry(p_ino, leaf).is_some() {
            return Err(sim_err(ErrorKind::AlreadyExists));
        }

        let new_dir_ino = self.alloc_inode(node_id)?;
        if let Some(ino) = self.inodes.get_mut(new_dir_ino as usize) {
            ino.kind = InodeKind::Directory;
            ino.mode = mode.bits();
            ino.parent_inode = p_ino;
            ino.durable_nlink = 0;
            ino.volatile_nlink = 2;
        }

        if let Err(e) = self.insert_volatile_dentry(p_ino, leaf, new_dir_ino) {
            self.free_inode_completely(node_id, new_dir_ino);
            return Err(e);
        }

        Ok(0)
    }

    fn exec_close(&mut self, node_id: u16, handle: RawIoHandle) -> Result<u32, OsError> {
        let h_idx = self.lookup_handle_index(node_id, handle)?;
        let ino_idx = if let Some(slot) = self.handles.get_mut(h_idx) {
            slot.in_use = false;
            slot.inode_idx
        } else {
            return Err(sim_err(ErrorKind::BadHandle));
        };

        let reclaim = self.inodes.get(ino_idx as usize).is_some_and(|ino| {
            ino.kind != InodeKind::Free
                && ino.volatile_nlink == 0
                && ino.durable_nlink == 0
                && !self.any_open_handle_to(node_id, ino_idx)
        });

        if reclaim {
            self.free_inode_completely(node_id, ino_idx);
        }

        Ok(0)
    }

    fn resolve_parent_confined<'p>(
        &self,
        base_dir_ino: u32,
        path: &'p [u8],
        resolve: ResolveFlags,
    ) -> Result<(u32, &'p [u8]), OsError> {
        self.resolve_from_base_confined(base_dir_ino, base_dir_ino, path, resolve, 0)
    }

    fn follow_leaf_if_needed(
        &self,
        root_confinement_ino: u32,
        mut parent_ino: u32,
        mut cur_ino: u32,
        resolve: ResolveFlags,
        nofollow_leaf: bool,
    ) -> Result<u32, OsError> {
        const MAX_SYMLINK_HOPS: u8 = 8;
        let mut hops = 0u8;
        loop {
            let kind = self
                .inodes
                .get(cur_ino as usize)
                .map_or(InodeKind::Free, |i| i.kind);
            if kind != InodeKind::Symlink {
                return Ok(cur_ino);
            }

            if resolve.contains(ResolveFlags::NO_SYMLINKS) || (hops == 0 && nofollow_leaf) {
                return Err(sim_err(ErrorKind::TooManySymlinks));
            }

            hops = hops.saturating_add(1);
            if hops > MAX_SYMLINK_HOPS {
                return Err(sim_err(ErrorKind::TooManySymlinks));
            }

            let (sym_buf, sym_len) = self.read_symlink_bytes(cur_ino);
            let sym_slice = sym_buf.get(..sym_len).unwrap_or(&[]);
            let (next_parent, next_leaf) = self.resolve_from_base_confined(
                root_confinement_ino,
                parent_ino,
                sym_slice,
                resolve,
                hops,
            )?;

            cur_ino = self
                .find_volatile_dentry(next_parent, next_leaf)
                .ok_or(sim_err(ErrorKind::NotFound))?;
            parent_ino = next_parent;
        }
    }

    fn is_descendant_or_self(&self, mut candidate_ino: u32, ancestor_ino: u32) -> bool {
        for _ in 0..64 {
            if candidate_ino == ancestor_ino {
                return true;
            }

            let Some(ino) = self.inodes.get(candidate_ino as usize) else {
                return false;
            };

            if ino.parent_inode == candidate_ino || ino.parent_inode == NONE_INODE {
                return false;
            }

            candidate_ino = ino.parent_inode;
        }

        false
    }

    fn replace_volatile_dentry_target(
        &mut self,
        dir_ino: u32,
        name: &[u8],
        new_child_ino: u32,
    ) -> Result<(), OsError> {
        let ino = self
            .inodes
            .get_mut(dir_ino as usize)
            .ok_or(sim_err(ErrorKind::NotFound))?;
        for de in &mut ino.volatile_dentries {
            if de.used && de.name_bytes() == name {
                de.inode_idx = new_child_ino;
                return Ok(());
            }
        }

        Err(sim_err(ErrorKind::NotFound))
    }

    #[allow(clippy::too_many_lines)]
    fn resolve_from_base_confined<'p>(
        &self,
        root_confinement_ino: u32,
        start_dir_ino: u32,
        path: &'p [u8],
        resolve: ResolveFlags,
        mut symlink_hops: u8,
    ) -> Result<(u32, &'p [u8]), OsError> {
        const MAX_SYMLINK_HOPS: u8 = 8;
        let beneath = resolve.contains(ResolveFlags::BENEATH);
        if path.is_empty() {
            return Err(sim_err(ErrorKind::NotFound));
        }

        if path.first() == Some(&b'/') {
            return Err(sim_err(ErrorKind::NotCapable));
        }

        let trimmed = strip_slashes(path);
        if trimmed.is_empty() {
            return Err(sim_err(ErrorKind::InvalidInput));
        }

        let mut cur_dir = start_dir_ino;
        let mut depth = 0i32;
        if cur_dir != root_confinement_ino {
            let mut probe = cur_dir;
            for _ in 0..64 {
                if probe == root_confinement_ino {
                    break;
                }

                let Some(p_ino) = self.inodes.get(probe as usize).map(|i| i.parent_inode) else {
                    break;
                };

                if p_ino == probe || p_ino == NONE_INODE {
                    break;
                }

                depth += 1;
                probe = p_ino;
            }
        }

        let mut rest = trimmed;
        loop {
            let (comp, after) =
                rest.iter()
                    .position(|&b| b == b'/')
                    .map_or((rest, None), |slash| {
                        let c = rest.get(..slash).unwrap_or(&[]);
                        let tail = strip_leading_slashes(rest.get((slash + 1)..).unwrap_or(&[]));
                        (c, Some(tail))
                    });

            let Some(next_rest) = after else {
                if comp.is_empty() || comp == b"." || comp == b".." {
                    if comp == b".." && beneath && depth <= 0 {
                        return Err(sim_err(ErrorKind::NotCapable));
                    }

                    return Err(sim_err(ErrorKind::InvalidInput));
                }

                if comp.len() > MAX_NAME_BYTES {
                    return Err(sim_err(ErrorKind::NameTooLong));
                }

                return Ok((cur_dir, comp));
            };

            if next_rest.is_empty() {
                if comp.is_empty() || comp == b"." || comp == b".." {
                    if comp == b".." && beneath && depth <= 0 {
                        return Err(sim_err(ErrorKind::NotCapable));
                    }

                    return Err(sim_err(ErrorKind::InvalidInput));
                }

                if comp.len() > MAX_NAME_BYTES {
                    return Err(sim_err(ErrorKind::NameTooLong));
                }

                return Ok((cur_dir, comp));
            }

            if comp.is_empty() || comp == b"." {
                rest = next_rest;
                continue;
            }

            if comp == b".." {
                if beneath && depth <= 0 {
                    return Err(sim_err(ErrorKind::NotCapable));
                }

                depth -= 1;
                cur_dir = self
                    .inodes
                    .get(cur_dir as usize)
                    .map_or(cur_dir, |i| i.parent_inode);
                rest = next_rest;
                continue;
            }

            let mut child_ino = self
                .find_volatile_dentry(cur_dir, comp)
                .ok_or(sim_err(ErrorKind::NotFound))?;
            loop {
                let kind = self
                    .inodes
                    .get(child_ino as usize)
                    .map_or(InodeKind::Free, |i| i.kind);
                if kind != InodeKind::Symlink {
                    break;
                }

                if resolve.contains(ResolveFlags::NO_SYMLINKS) {
                    return Err(sim_err(ErrorKind::TooManySymlinks));
                }

                symlink_hops = symlink_hops.saturating_add(1);
                if symlink_hops > MAX_SYMLINK_HOPS {
                    return Err(sim_err(ErrorKind::TooManySymlinks));
                }

                let (target_buf, target_len) = self.read_symlink_bytes(child_ino);
                let target = target_buf.get(..target_len).unwrap_or(&[]);
                let (sym_parent, sym_leaf) = self.resolve_from_base_confined(
                    root_confinement_ino,
                    cur_dir,
                    target,
                    resolve,
                    symlink_hops,
                )?;

                child_ino = self
                    .find_volatile_dentry(sym_parent, sym_leaf)
                    .ok_or(sim_err(ErrorKind::NotFound))?;
                cur_dir = sym_parent;
            }

            let kind = self
                .inodes
                .get(child_ino as usize)
                .map_or(InodeKind::Free, |i| i.kind);
            if kind == InodeKind::Directory {
                cur_dir = child_ino;
                // Recompute confinement depth from `root_confinement_ino`.
                depth = 0;
                let mut probe = cur_dir;

                for _ in 0..64 {
                    if probe == root_confinement_ino {
                        break;
                    }

                    let Some(p_ino) = self.inodes.get(probe as usize).map(|i| i.parent_inode)
                    else {
                        break;
                    };

                    if p_ino == probe || p_ino == NONE_INODE {
                        break;
                    }

                    depth += 1;
                    probe = p_ino;
                }
            } else {
                return Err(sim_err(ErrorKind::NotADirectory));
            }

            rest = next_rest;
        }
    }

    fn read_symlink_bytes(&self, ino_idx: u32) -> ([u8; MAX_SYMLINK_BYTES], usize) {
        self.inodes
            .get(ino_idx as usize)
            .map_or(([0; MAX_SYMLINK_BYTES], 0), |i| {
                (i.symlink_target, i.symlink_len as usize)
            })
    }

    const fn check_direct_align(offset: u64, len: u32, buf_addr: usize) -> Result<(), OsError> {
        let mask = Align::SECTOR_512.as_usize() - 1;
        if (offset & (mask as u64)) != 0 || ((len as usize) & mask) != 0 || (buf_addr & mask) != 0 {
            return Err(sim_err(ErrorKind::InvalidInput));
        }

        Ok(())
    }

    #[allow(clippy::similar_names)]
    fn ensure_writable_volatile_sector(
        &mut self,
        node_id: u16,
        inode_idx: u32,
        sec_idx: usize,
    ) -> Result<u32, OsError> {
        let (cur_vs, cur_ds) = self
            .inodes
            .get(inode_idx as usize)
            .and_then(|ino| {
                Some((
                    ino.volatile_sectors.get(sec_idx).copied()?,
                    ino.durable_sectors.get(sec_idx).copied()?,
                ))
            })
            .ok_or(sim_err(ErrorKind::InvalidInput))?;

        if cur_vs != NONE_SECTOR && cur_vs != cur_ds {
            let rc = self.sectors.get(cur_vs as usize).map_or(0, |s| s.refcount);
            if rc == 1 {
                return Ok(cur_vs);
            }
        }

        let new_sid = self.alloc_sector(node_id)?;
        if cur_vs != NONE_SECTOR {
            let src_bytes = self
                .sector_bytes
                .get(cur_vs as usize)
                .copied()
                .unwrap_or([0; SECTOR_BYTES]);
            if let Some(dst_sec) = self.sector_bytes.get_mut(new_sid as usize) {
                *dst_sec = src_bytes;
            }

            self.release_sector(node_id, cur_vs);
        }

        if let Some(ino) = self.inodes.get_mut(inode_idx as usize)
            && let Some(vs_slot) = ino.volatile_sectors.get_mut(sec_idx)
        {
            *vs_slot = new_sid;
        }

        Ok(new_sid)
    }

    fn promote_single_sector_durable(&mut self, node_id: u16, inode_idx: u32, sec_idx: usize) {
        let Some((vs, ds)) = self.inodes.get(inode_idx as usize).and_then(|ino| {
            Some((
                ino.volatile_sectors.get(sec_idx).copied()?,
                ino.durable_sectors.get(sec_idx).copied()?,
            ))
        }) else {
            return;
        };

        if vs == ds {
            return;
        }

        if vs != NONE_SECTOR
            && let Some(sec) = self.sectors.get_mut(vs as usize)
        {
            sec.refcount = sec.refcount.saturating_add(1);
        }

        if ds != NONE_SECTOR {
            self.release_sector(node_id, ds);
        }

        if let Some(ino) = self.inodes.get_mut(inode_idx as usize)
            && let Some(d_slot) = ino.durable_sectors.get_mut(sec_idx)
        {
            *d_slot = vs;
        }
    }

    fn share_sector(&mut self, sid: u32) {
        if sid != NONE_SECTOR
            && let Some(sec) = self.sectors.get_mut(sid as usize)
        {
            if sec.refcount == 0 {
                let _ = carbyne_sys::write_stderr_all(
                    b"carbyne::sim::storage share_sector on free slot\n",
                );

                carbyne_sys::exit(139);
            }

            sec.refcount = sec.refcount.saturating_add(1);
        }
    }

    fn alloc_sector(&mut self, node_id: u16) -> Result<u32, OsError> {
        let used = self
            .node_sectors_used
            .get(node_id as usize)
            .copied()
            .unwrap_or(0);
        let quota = self
            .node_sector_quota
            .get(node_id as usize)
            .copied()
            .unwrap_or(self.cfg.max_sectors_per_node);
        if used >= quota || self.free_sector_head == NONE_SECTOR {
            return Err(sim_err(ErrorKind::NoSpace));
        }

        let sid = self.free_sector_head;
        let next = self
            .sectors
            .get_mut(sid as usize)
            .map_or(NONE_SECTOR, |sec| {
                let n = sec.next_free;
                sec.next_free = NONE_SECTOR;
                sec.refcount = 1;
                n
            });

        if let Some(sec_b) = self.sector_bytes.get_mut(sid as usize) {
            sec_b.fill(0);
        }

        self.free_sector_head = next;
        if let Some(u_slot) = self.node_sectors_used.get_mut(node_id as usize) {
            *u_slot = used.saturating_add(1);
        }

        Ok(sid)
    }

    fn release_sector(&mut self, node_id: u16, sid: u32) {
        if sid == NONE_SECTOR {
            return;
        }

        let freed = if let Some(sec) = self.sectors.get_mut(sid as usize) {
            if sec.refcount == 0 {
                let _ =
                    carbyne_sys::write_stderr_all(b"carbyne::sim::storage double-free of sector\n");
                carbyne_sys::exit(139);
            } else if sec.refcount > 1 {
                sec.refcount -= 1;
                false
            } else {
                sec.refcount = 0;
                sec.next_free = self.free_sector_head;
                true
            }
        } else {
            false
        };

        if freed {
            self.free_sector_head = sid;
            if let Some(u_slot) = self.node_sectors_used.get_mut(node_id as usize) {
                *u_slot = u_slot.saturating_sub(1);
            }
        }
    }

    /// Verifies in a single `O(inodes + sectors)` pass that every sector's `refcount` equals the
    /// exact sum of references across all live inodes' `durable_sectors` and `volatile_sectors` (`C1`).
    #[must_use]
    pub fn verify_sector_refcounts(&self) -> bool {
        const CHUNK: usize = 512;
        let total = self.sectors.len();
        let mut base = 0usize;

        while base < total {
            let end = (base + CHUNK).min(total);
            let mut counts = [0u16; CHUNK];
            for ino in self.inodes.iter() {
                if ino.kind == InodeKind::Free {
                    continue;
                }

                for &ds in &ino.durable_sectors {
                    let idx = ds as usize;
                    if idx >= base
                        && idx < end
                        && let Some(c) = counts.get_mut(idx - base)
                    {
                        *c = c.saturating_add(1);
                    }
                }

                for &vs in &ino.volatile_sectors {
                    let idx = vs as usize;
                    if idx >= base
                        && idx < end
                        && let Some(c) = counts.get_mut(idx - base)
                    {
                        *c = c.saturating_add(1);
                    }
                }
            }

            for sid in base..end {
                let actual = self.sectors.get(sid).map_or(0, |s| s.refcount);
                let expected = counts.get(sid - base).copied().unwrap_or(0);
                if actual != expected {
                    return false;
                }
            }

            base = end;
        }

        true
    }

    #[allow(clippy::cast_possible_truncation)]
    fn alloc_inode(&mut self, node_id: u16) -> Result<u32, OsError> {
        let per_node = self.cfg.max_inodes_per_node as usize;
        let start = (node_id as usize) * per_node;
        let end = start + per_node;

        for idx in (start + 1)..end {
            if self
                .inodes
                .get(idx)
                .is_some_and(|ino| ino.kind == InodeKind::Free)
            {
                if let Some(ino) = self.inodes.get_mut(idx) {
                    *ino = Inode::empty();
                    ino.node_id = node_id;
                }

                return Ok(idx as u32);
            }
        }

        Err(sim_err(ErrorKind::NoSpace))
    }

    fn free_inode_completely(&mut self, node_id: u16, ino_idx: u32) {
        let mut to_rel = [NONE_SECTOR; MAX_SECTORS_PER_FILE * 2];
        let mut cnt = 0usize;
        if let Some(ino) = self.inodes.get_mut(ino_idx as usize) {
            for &ds in &ino.durable_sectors {
                if ds != NONE_SECTOR
                    && let Some(s) = to_rel.get_mut(cnt)
                {
                    *s = ds;
                    cnt += 1;
                }
            }

            for &vs in &ino.volatile_sectors {
                if vs != NONE_SECTOR
                    && let Some(s) = to_rel.get_mut(cnt)
                {
                    *s = vs;
                    cnt += 1;
                }
            }

            *ino = Inode::empty();
        }

        for &sid in to_rel.iter().take(cnt) {
            self.release_sector(node_id, sid);
        }
    }

    fn find_volatile_dentry(&self, dir_ino: u32, name: &[u8]) -> Option<u32> {
        let ino = self.inodes.get(dir_ino as usize)?;
        for de in &ino.volatile_dentries {
            if de.used && de.name_bytes() == name {
                return Some(de.inode_idx);
            }
        }

        None
    }

    #[allow(clippy::cast_possible_truncation)]
    fn insert_volatile_dentry(
        &mut self,
        dir_ino: u32,
        name: &[u8],
        child_ino: u32,
    ) -> Result<(), OsError> {
        if name.len() > MAX_NAME_BYTES {
            return Err(sim_err(ErrorKind::NameTooLong));
        }

        let ino = self
            .inodes
            .get_mut(dir_ino as usize)
            .ok_or(sim_err(ErrorKind::NotFound))?;
        for de in &mut ino.volatile_dentries {
            if !de.used {
                de.used = true;
                de.name_len = name.len() as u8;
                de.name.fill(0);
                if let Some(dst) = de.name.get_mut(..name.len()) {
                    dst.copy_from_slice(name);
                }

                de.inode_idx = child_ino;
                return Ok(());
            }
        }

        Err(sim_err(ErrorKind::NoSpace))
    }

    fn remove_volatile_dentry(&mut self, dir_ino: u32, name: &[u8]) -> Result<(), OsError> {
        let ino = self
            .inodes
            .get_mut(dir_ino as usize)
            .ok_or(sim_err(ErrorKind::NotFound))?;
        for de in &mut ino.volatile_dentries {
            if de.used && de.name_bytes() == name {
                *de = Dentry::EMPTY;
                return Ok(());
            }
        }

        Err(sim_err(ErrorKind::NotFound))
    }

    fn is_volatile_dir_empty(&self, dir_ino: u32) -> bool {
        self.inodes
            .get(dir_ino as usize)
            .is_none_or(|ino| ino.volatile_dentries.iter().all(|de| !de.used))
    }

    fn any_open_handle_to(&self, node_id: u16, inode_idx: u32) -> bool {
        self.handles
            .iter()
            .any(|h| h.in_use && h.node_id == node_id && h.inode_idx == inode_idx)
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::fn_params_excessive_bools,
        clippy::cast_possible_truncation
    )]
    fn alloc_handle(
        &mut self,
        node_id: u16,
        inode_idx: u32,
        readable: bool,
        writable: bool,
        append: bool,
        direct: bool,
        is_dir: bool,
    ) -> Result<u32, OsError> {
        for (idx, h) in self.handles.iter_mut().enumerate() {
            if !h.in_use {
                let next_gen = if h.generation >= RawIoHandle::MAX_VIRTUAL_GENERATION {
                    1
                } else {
                    h.generation.wrapping_add(1).max(1)
                };

                *h = OpenHandleSlot {
                    in_use: true,
                    generation: next_gen,
                    node_id,
                    inode_idx,
                    readable,
                    writable,
                    append,
                    direct,
                    is_dir,
                    cursor: 0,
                };

                return Ok(RawIoHandle::pack_virtual_u32(idx as u16, next_gen));
            }
        }

        Err(sim_err(ErrorKind::TooManyOpenFiles))
    }

    fn lookup_handle(&self, node_id: u16, raw: RawIoHandle) -> Result<OpenHandleSlot, OsError> {
        let idx = self.lookup_handle_index(node_id, raw)?;
        self.handles
            .get(idx)
            .copied()
            .ok_or(sim_err(ErrorKind::BadHandle))
    }

    fn lookup_handle_index(&self, node_id: u16, raw: RawIoHandle) -> Result<usize, OsError> {
        let RawIoHandle::Virtual { id, generation } = raw else {
            return Err(sim_err(ErrorKind::BadHandle));
        };

        let idx = id as usize;
        let slot = self.handles.get(idx).ok_or(sim_err(ErrorKind::BadHandle))?;
        if !slot.in_use || slot.node_id != node_id || u32::from(slot.generation) != generation {
            return Err(sim_err(ErrorKind::BadHandle));
        }

        Ok(idx)
    }
}

fn extract_c_path(buf: &[u8], offset: usize, path_len: u16) -> Result<&[u8], OsError> {
    let end = offset
        .checked_add(path_len as usize)
        .ok_or(sim_err(ErrorKind::InvalidInput))?;
    let nul_byte = buf
        .get(end)
        .copied()
        .ok_or(sim_err(ErrorKind::InvalidInput))?;
    if nul_byte != 0 {
        return Err(sim_err(ErrorKind::InvalidInput));
    }

    let slice = buf
        .get(offset..end)
        .ok_or(sim_err(ErrorKind::InvalidInput))?;
    if slice.contains(&0) {
        return Err(sim_err(ErrorKind::InvalidInput));
    }

    Ok(slice)
}

const fn strip_leading_slashes(mut s: &[u8]) -> &[u8] {
    while let Some((&b'/', rest)) = s.split_first() {
        s = rest;
    }

    s
}

const fn strip_slashes(mut s: &[u8]) -> &[u8] {
    s = strip_leading_slashes(s);
    while let Some((&b'/', head)) = s.split_last() {
        s = head;
    }

    s
}

/// Serializes `FileStat` into the portable wire format inside `buf[0..FILE_STAT_WIRE_BYTES]`.
pub(crate) fn write_file_stat_bytes(stat: &FileStat, buf: &mut [u8]) {
    let mut wire = [0u8; FILE_STAT_WIRE_BYTES];
    let _ = stat.encode_wire(&mut wire);
    if let Some(dst) = buf.get_mut(..FILE_STAT_WIRE_BYTES) {
        dst.copy_from_slice(&wire);
    }
}
