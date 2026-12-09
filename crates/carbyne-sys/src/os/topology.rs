use crate::imp::active;
pub use crate::topology::{
    CoreClass, CoreInfo, HASH_RING_SLOTS, MAX_SHARDS, SINGLE_SHARD_TOPOLOGY, TopologyConfig,
    TopologyMap,
};

/// Discovers the host CPU topology (P/E core classes, CCX/NUMA domains, and capacity weights).
#[must_use]
#[inline]
pub fn discover(config: TopologyConfig) -> TopologyMap {
    active::discover_topology(config)
}
