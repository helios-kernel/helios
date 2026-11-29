//! `DeviceTreeNuma` over flattened devicetrees assembled from the DTSpec
//! layout (section 5) inside the test, so no binary fixture is committed.

use fdt::Fdt;
use helios_firmware::{
    DeviceTreeNuma, FirmwareNumaError, ProcessorIdentities, RiscvHartMap, RiscvHartMapError,
    SbiHartMaskBatch,
};
use helios_hal::cpu::ProcessorId;
use helios_hal::numa::{MAX_NODES, MemoryAffinity, NodeDistance, NodeId, NumaTopology, SingleNode};

const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_END: u32 = 9;

struct Node {
    name: String,
    props: Vec<(String, Vec<u8>)>,
    children: Vec<Node>,
}

fn node(name: &str) -> Node {
    Node {
        name: name.to_owned(),
        props: Vec::new(),
        children: Vec::new(),
    }
}

impl Node {
    fn prop(mut self, name: &str, value: Vec<u8>) -> Self {
        self.props.push((name.to_owned(), value));
        self
    }

    fn cells(self, name: &str, cells: &[u32]) -> Self {
        let bytes = cells.iter().flat_map(|cell| cell.to_be_bytes()).collect();
        self.prop(name, bytes)
    }

    fn string(self, name: &str, value: &str) -> Self {
        let mut bytes = value.as_bytes().to_vec();
        bytes.push(0);
        self.prop(name, bytes)
    }

    fn child(mut self, child: Node) -> Self {
        self.children.push(child);
        self
    }
}

fn pad4(bytes: &mut Vec<u8>) {
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
}

fn push_u32(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend_from_slice(&value.to_be_bytes());
}

fn emit(node: &Node, structure: &mut Vec<u8>, strings: &mut Vec<u8>) {
    push_u32(structure, FDT_BEGIN_NODE);
    structure.extend_from_slice(node.name.as_bytes());
    structure.push(0);
    pad4(structure);
    for (name, value) in &node.props {
        // Strings are deduplicated by whole-name match.
        let needle = [name.as_bytes(), &[0]].concat();
        let offset = strings
            .windows(needle.len())
            .position(|window| window == needle)
            .filter(|&at| at == 0 || strings[at - 1] == 0)
            .unwrap_or_else(|| {
                let at = strings.len();
                strings.extend_from_slice(&needle);
                at
            });
        push_u32(structure, FDT_PROP);
        push_u32(structure, value.len() as u32);
        push_u32(structure, offset as u32);
        structure.extend_from_slice(value);
        pad4(structure);
    }
    for child in &node.children {
        emit(child, structure, strings);
    }
    push_u32(structure, FDT_END_NODE);
}

/// Header, one empty memory reservation block, structure block, strings.
fn blob(root: &Node) -> Vec<u8> {
    const HEADER: u32 = 40;
    const RESERVATIONS: u32 = 16;
    let mut structure = Vec::new();
    let mut strings = Vec::new();
    emit(root, &mut structure, &mut strings);
    push_u32(&mut structure, FDT_END);
    let off_struct = HEADER + RESERVATIONS;
    let off_strings = off_struct + structure.len() as u32;
    let total = off_strings + strings.len() as u32;
    let mut out = Vec::new();
    for word in [
        0xd00d_feed,
        total,
        off_struct,
        off_strings,
        HEADER,
        17,
        16,
        0,
        strings.len() as u32,
        structure.len() as u32,
    ] {
        push_u32(&mut out, word);
    }
    out.extend_from_slice(&[0; RESERVATIONS as usize]);
    out.extend_from_slice(&structure);
    out.extend_from_slice(&strings);
    out
}

struct Ids(Vec<u64>);

impl ProcessorIdentities for Ids {
    fn processor_count(&self) -> usize {
        self.0.len()
    }

    fn hardware_id(&self, processor: ProcessorId) -> u64 {
        self.0[usize::from(processor.id())]
    }
}

fn cpu(reg: u32, numa_node: Option<u32>) -> Node {
    let cpu = node(&format!("cpu@{reg:x}"))
        .string("device_type", "cpu")
        .cells("reg", &[reg]);
    match numa_node {
        Some(id) => cpu.cells("numa-node-id", &[id]),
        None => cpu,
    }
}

fn cpus(list: Vec<Node>) -> Node {
    let mut cpus = node("cpus")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[0]);
    for entry in list {
        cpus = cpus.child(entry);
    }
    cpus
}

/// A 1/1-cell memory node.
fn memory32(base: u32, size: u32, id: Option<u32>) -> Node {
    let memory = node(&format!("memory@{base:x}"))
        .string("device_type", "memory")
        .cells("reg", &[base, size]);
    match id {
        Some(id) => memory.cells("numa-node-id", &[id]),
        None => memory,
    }
}

fn distance_map(triplets: &[[u32; 3]]) -> Node {
    node("distance-map")
        .string("compatible", "numa-distance-map-v1")
        .cells("distance-matrix", &triplets.concat())
}

fn root(cells: u32, children: Vec<Node>) -> Node {
    let mut root = node("")
        .cells("#address-cells", &[cells])
        .cells("#size-cells", &[cells]);
    for child in children {
        root = root.child(child);
    }
    root
}

fn memory_of(numa: &impl NumaTopology) -> Vec<MemoryAffinity> {
    numa.memory_affinity().collect()
}

fn two_node_tree() -> Node {
    root(
        1,
        vec![
            cpus(vec![cpu(0, Some(0)), cpu(1, Some(1))]),
            memory32(0x4000_0000, 0x1000_0000, Some(0)),
            memory32(0x8000_0000, 0x2000_0000, Some(1)),
            distance_map(&[[0, 0, 10], [0, 1, 20], [1, 0, 20], [1, 1, 10]]),
        ],
    )
}

#[test]
fn two_nodes_with_two_processors_and_memory_on_each() {
    let bytes = blob(&two_node_tree());
    let fdt = Fdt::new(&bytes).unwrap();
    let numa = DeviceTreeNuma::new(&fdt, Ids(vec![0, 1])).unwrap();
    assert_eq!(numa.node_count(), 2);
    assert_eq!(numa.processor_count(), 2);
    assert_eq!(numa.processor_node(ProcessorId::new(0)), NodeId::new(0));
    assert_eq!(numa.processor_node(ProcessorId::new(1)), NodeId::new(1));
    assert_eq!(
        numa.distance(NodeId::new(0), NodeId::new(0)),
        NodeDistance::LOCAL
    );
    assert_eq!(numa.distance(NodeId::new(0), NodeId::new(1)).get(), 20);
    assert_eq!(numa.distance(NodeId::new(1), NodeId::new(0)).get(), 20);
    assert_eq!(
        memory_of(&numa),
        vec![
            MemoryAffinity {
                physical: 0x4000_0000..0x5000_0000,
                node: NodeId::new(0)
            },
            MemoryAffinity {
                physical: 0x8000_0000..0xa000_0000,
                node: NodeId::new(1)
            },
        ]
    );
}

#[test]
fn processor_order_is_the_backends_not_the_trees() {
    let bytes = blob(&two_node_tree());
    let fdt = Fdt::new(&bytes).unwrap();
    let numa = DeviceTreeNuma::new(&fdt, Ids(vec![1, 0])).unwrap();
    assert_eq!(numa.processor_node(ProcessorId::new(0)), NodeId::new(1));
    assert_eq!(numa.processor_node(ProcessorId::new(1)), NodeId::new(0));
}

#[test]
fn sparse_node_ids_map_to_dense_ones_ascending() {
    let tree = root(
        1,
        vec![
            cpus(vec![cpu(0, Some(40)), cpu(1, Some(7))]),
            memory32(0x4000_0000, 0x1000_0000, Some(40)),
            distance_map(&[[7, 40, 30]]),
        ],
    );
    let bytes = blob(&tree);
    let fdt = Fdt::new(&bytes).unwrap();
    let numa = DeviceTreeNuma::new(&fdt, Ids(vec![0, 1])).unwrap();
    assert_eq!(numa.node_count(), 2);
    assert_eq!(numa.processor_node(ProcessorId::new(0)), NodeId::new(1));
    assert_eq!(numa.processor_node(ProcessorId::new(1)), NodeId::new(0));
    assert_eq!(memory_of(&numa)[0].node, NodeId::new(1));
    assert_eq!(numa.distance(NodeId::new(0), NodeId::new(1)).get(), 30);
}

#[test]
fn three_nodes_with_a_matrix_given_in_one_direction_only() {
    // Row 0 reads 10, 30, 20 once both directions are written.
    let tree = root(
        1,
        vec![
            cpus(vec![cpu(0, Some(0)), cpu(1, Some(1)), cpu(2, Some(2))]),
            memory32(0x4000_0000, 0x1000_0000, Some(0)),
            distance_map(&[
                [0, 0, 10],
                [0, 1, 30],
                [0, 2, 20],
                [1, 1, 10],
                [1, 2, 25],
                [2, 2, 10],
            ]),
        ],
    );
    let bytes = blob(&tree);
    let fdt = Fdt::new(&bytes).unwrap();
    let numa = DeviceTreeNuma::new(&fdt, Ids(vec![0, 1, 2])).unwrap();
    assert_eq!(numa.node_count(), 3);
    let d = |a, b| numa.distance(NodeId::new(a), NodeId::new(b)).get();
    assert_eq!([d(0, 0), d(0, 1), d(0, 2)], [10, 30, 20]);
    assert_eq!([d(1, 0), d(1, 1), d(1, 2)], [30, 10, 25]);
    assert_eq!([d(2, 0), d(2, 1), d(2, 2)], [20, 25, 10]);
}

#[test]
fn a_missing_pair_or_map_is_the_uniform_remote_distance() {
    let tree = root(
        1,
        vec![
            cpus(vec![cpu(0, Some(0)), cpu(1, Some(1))]),
            memory32(0x4000_0000, 0x1000_0000, Some(0)),
        ],
    );
    let bytes = blob(&tree);
    let fdt = Fdt::new(&bytes).unwrap();
    let numa = DeviceTreeNuma::new(&fdt, Ids(vec![0, 1])).unwrap();
    assert_eq!(
        numa.distance(NodeId::new(0), NodeId::new(1)),
        NodeDistance::UNIFORM_REMOTE
    );
    assert_eq!(
        numa.distance(NodeId::new(1), NodeId::new(1)),
        NodeDistance::LOCAL
    );
}

#[test]
fn no_numa_properties_is_one_node() {
    let tree = root(
        1,
        vec![
            cpus(vec![cpu(0, None), cpu(1, None), cpu(2, None)]),
            memory32(0x4000_0000, 0x1000_0000, None),
        ],
    );
    let bytes = blob(&tree);
    let fdt = Fdt::new(&bytes).unwrap();
    let numa = DeviceTreeNuma::new(&fdt, Ids(vec![0, 1, 2])).unwrap();
    assert_eq!(numa.node_count(), 1);
    assert_eq!(numa.processor_count(), 3);
    for processor in 0..3 {
        assert_eq!(
            numa.processor_node(ProcessorId::new(processor)),
            NodeId::FIRST
        );
    }
    assert_eq!(
        numa.distance(NodeId::FIRST, NodeId::FIRST),
        NodeDistance::LOCAL
    );
    assert_eq!(
        memory_of(&numa),
        vec![MemoryAffinity {
            physical: 0..u64::MAX,
            node: NodeId::FIRST
        }]
    );
}

#[test]
fn a_tree_without_numa_properties_answers_exactly_as_single_node() {
    let tree = root(
        1,
        vec![
            cpus(vec![cpu(0, None), cpu(1, None)]),
            memory32(0x4000_0000, 0x1000_0000, None),
            memory32(0x8000_0000, 0x1000_0000, None),
        ],
    );
    let bytes = blob(&tree);
    let fdt = Fdt::new(&bytes).unwrap();
    let numa = DeviceTreeNuma::new(&fdt, Ids(vec![0, 1])).unwrap();
    let single = SingleNode::new(2);
    assert_eq!(numa.node_count(), single.node_count());
    assert_eq!(numa.processor_count(), single.processor_count());
    for processor in 0..2 {
        let processor = ProcessorId::new(processor);
        assert_eq!(
            numa.processor_node(processor),
            single.processor_node(processor)
        );
    }
    assert_eq!(
        numa.distance(NodeId::FIRST, NodeId::FIRST),
        single.distance(NodeId::FIRST, NodeId::FIRST)
    );
    assert_eq!(memory_of(&numa), memory_of(&single));
}

/// The shape QEMU's `virt` board emits under `-numa`: two address cells
/// for an MPIDR `reg`, a `cpu-map` beside the cpu nodes, and a backend
/// that lists the bootstrap processor first.
#[test]
fn mpidr_keyed_cpus_beside_a_cpu_map_map_in_the_backends_order() {
    let mpidr_cpu = |mpidr: u32, id: u32| {
        node(&format!("cpu@{mpidr:x}"))
            .string("device_type", "cpu")
            .cells("reg", &[0, mpidr])
            .cells("numa-node-id", &[id])
    };
    let cpu_map = node("cpu-map").child(node("socket0").child(node("cluster0")));
    let cpus = node("cpus")
        .cells("#address-cells", &[2])
        .cells("#size-cells", &[0])
        .child(mpidr_cpu(0x0, 0))
        .child(mpidr_cpu(0x1, 0))
        .child(mpidr_cpu(0x100, 1))
        .child(mpidr_cpu(0x101, 1))
        .child(cpu_map);
    let tree = root(
        1,
        vec![
            cpus,
            memory32(0x4000_0000, 0x4000_0000, Some(0)),
            memory32(0x8000_0000, 0x4000_0000, Some(1)),
            distance_map(&[[0, 1, 20]]),
        ],
    );
    let bytes = blob(&tree);
    let fdt = Fdt::new(&bytes).unwrap();
    let numa = DeviceTreeNuma::new(&fdt, Ids(vec![0x100, 0x0, 0x1, 0x101])).unwrap();
    assert_eq!(numa.node_count(), 2);
    let nodes: Vec<_> = (0..4)
        .map(|processor| numa.processor_node(ProcessorId::new(processor)).index())
        .collect();
    assert_eq!(nodes, vec![1, 0, 0, 1]);
    assert_eq!(numa.distance(NodeId::new(1), NodeId::new(0)).get(), 20);
}

fn refusal(tree: Node, ids: Vec<u64>) -> FirmwareNumaError {
    let bytes = blob(&tree);
    let fdt = Fdt::new(&bytes).unwrap();
    match DeviceTreeNuma::new(&fdt, Ids(ids)) {
        Ok(_) => panic!("the description should have been refused"),
        Err(error) => error,
    }
}

fn with_map(triplets: &[[u32; 3]]) -> Node {
    root(
        1,
        vec![
            cpus(vec![cpu(0, Some(0)), cpu(1, Some(1))]),
            memory32(0x4000_0000, 0x1000_0000, Some(0)),
            distance_map(triplets),
        ],
    )
}

#[test]
fn a_diagonal_other_than_ten_is_refused() {
    assert_eq!(
        refusal(with_map(&[[1, 1, 11]]), vec![0, 1]),
        FirmwareNumaError::DistanceDiagonal {
            node_id: 1,
            distance: 11
        }
    );
}

#[test]
fn an_off_diagonal_at_or_below_ten_is_refused() {
    assert_eq!(
        refusal(with_map(&[[0, 1, 10]]), vec![0, 1]),
        FirmwareNumaError::DistanceNotRemote {
            from: 0,
            to: 1,
            distance: 10
        }
    );
}

#[test]
fn a_node_id_outside_the_node_list_is_refused() {
    assert_eq!(
        refusal(with_map(&[[0, 5, 20]]), vec![0, 1]),
        FirmwareNumaError::DistanceUnknownNode { node_id: 5 }
    );
}

#[test]
fn contradicting_entries_for_one_pair_are_refused() {
    assert_eq!(
        refusal(with_map(&[[0, 1, 20], [1, 0, 30]]), vec![0, 1]),
        FirmwareNumaError::DistanceConflict {
            from: 1,
            to: 0,
            first: 20,
            second: 30
        }
    );
}

#[test]
fn more_distinct_node_ids_than_the_cap_is_refused() {
    let list = (0..=MAX_NODES as u32)
        .map(|id| cpu(id, Some(id)))
        .collect::<Vec<_>>();
    let tree = root(1, vec![cpus(list), memory32(0x4000_0000, 0x1000, Some(0))]);
    assert_eq!(
        refusal(tree, vec![0]),
        FirmwareNumaError::TooManyNodes {
            id: MAX_NODES as u32,
            limit: MAX_NODES
        }
    );
}

#[test]
fn the_cap_itself_is_accepted() {
    let list = (0..MAX_NODES as u32)
        .map(|id| cpu(id, Some(id)))
        .collect::<Vec<_>>();
    let tree = root(1, vec![cpus(list), memory32(0x4000_0000, 0x1000, Some(0))]);
    let bytes = blob(&tree);
    let fdt = Fdt::new(&bytes).unwrap();
    let numa = DeviceTreeNuma::new(&fdt, Ids(vec![0])).unwrap();
    assert_eq!(numa.node_count(), MAX_NODES);
}

#[test]
fn a_cpu_without_a_node_id_among_ones_that_have_it_is_refused() {
    let tree = root(
        1,
        vec![
            cpus(vec![cpu(0, Some(0)), cpu(1, None)]),
            memory32(0x4000_0000, 0x1000_0000, Some(0)),
        ],
    );
    match refusal(tree, vec![0, 1]) {
        FirmwareNumaError::CpuWithoutNode { node } => assert_eq!(node.as_str(), "cpu@1"),
        other => panic!("unexpected refusal: {other}"),
    }
}

#[test]
fn a_memory_node_without_a_node_id_among_ones_that_have_it_is_refused() {
    let tree = root(
        1,
        vec![
            cpus(vec![cpu(0, Some(0))]),
            memory32(0x4000_0000, 0x1000_0000, None),
        ],
    );
    match refusal(tree, vec![0]) {
        FirmwareNumaError::MemoryWithoutNode { node } => {
            assert_eq!(node.as_str(), "memory@40000000")
        }
        other => panic!("unexpected refusal: {other}"),
    }
}

/// The tree Limine hands over on QEMU's `virt` board booted with two
/// NUMA nodes: the firmware's, with every `/memory` node deleted
/// (`common/protos/limine.c`), so the cpu nodes keep their
/// `numa-node-id` and the distance map survives while nothing places
/// memory anywhere.
#[test]
fn node_ids_on_cpus_with_no_memory_node_are_refused() {
    let mpidr_cpu = |mpidr: u32, id: u32| {
        node(&format!("cpu@{mpidr:x}"))
            .string("device_type", "cpu")
            .cells("reg", &[0, mpidr])
            .cells("numa-node-id", &[id])
    };
    let cpus = node("cpus")
        .cells("#address-cells", &[2])
        .cells("#size-cells", &[0])
        .child(mpidr_cpu(0x0, 0))
        .child(mpidr_cpu(0x1, 0))
        .child(mpidr_cpu(0x2, 1))
        .child(mpidr_cpu(0x3, 1));
    let tree = root(
        2,
        vec![
            cpus,
            distance_map(&[[0, 0, 10], [0, 1, 20], [1, 0, 20], [1, 1, 10]]),
        ],
    );
    assert_eq!(
        refusal(tree, vec![0x0, 0x1, 0x2, 0x3]),
        FirmwareNumaError::NumaWithoutMemory { nodes: 2 }
    );
}

/// The same stripped tree on a one-node boot carries no NUMA property at
/// all, and is the one node it describes.
#[test]
fn no_node_ids_and_no_memory_node_is_one_node() {
    let tree = root(2, vec![cpus(vec![cpu(0, None), cpu(1, None)])]);
    let bytes = blob(&tree);
    let fdt = Fdt::new(&bytes).unwrap();
    let numa = DeviceTreeNuma::new(&fdt, Ids(vec![0, 1])).unwrap();
    let single = SingleNode::new(2);
    assert_eq!(numa.node_count(), 1);
    assert_eq!(memory_of(&numa), memory_of(&single));
}

#[test]
fn a_hardware_id_with_no_cpu_node_is_refused() {
    assert_eq!(
        refusal(two_node_tree(), vec![0, 9]),
        FirmwareNumaError::ProcessorWithoutCpuNode {
            processor: 1,
            hardware_id: 9
        }
    );
}

#[test]
fn a_memory_node_with_several_ranges_yields_each() {
    let memory = node("memory@40000000")
        .string("device_type", "memory")
        .cells(
            "reg",
            &[
                0x4000_0000,
                0x1000_0000,
                0x8000_0000,
                0x1000_0000,
                0xc000_0000,
                0x4000,
            ],
        )
        .cells("numa-node-id", &[0]);
    let tree = root(1, vec![cpus(vec![cpu(0, Some(0))]), memory]);
    let bytes = blob(&tree);
    let fdt = Fdt::new(&bytes).unwrap();
    let numa = DeviceTreeNuma::new(&fdt, Ids(vec![0])).unwrap();
    let ranges: Vec<_> = memory_of(&numa).into_iter().map(|m| m.physical).collect();
    assert_eq!(
        ranges,
        vec![
            0x4000_0000..0x5000_0000,
            0x8000_0000..0x9000_0000,
            0xc000_0000..0xc000_4000
        ]
    );
}

#[test]
fn a_ragged_reg_is_refused() {
    let memory = node("memory@40000000")
        .string("device_type", "memory")
        .cells("reg", &[0x4000_0000, 0x1000_0000, 0x8000_0000])
        .cells("numa-node-id", &[0]);
    let tree = root(1, vec![cpus(vec![cpu(0, Some(0))]), memory]);
    match refusal(tree, vec![0]) {
        FirmwareNumaError::RegMalformed { node } => assert_eq!(node.as_str(), "memory@40000000"),
        other => panic!("unexpected refusal: {other}"),
    }
}

#[test]
fn a_range_past_the_address_space_is_refused() {
    let memory = node("memory@ffffffffffff0000")
        .string("device_type", "memory")
        .cells("reg", &[u32::MAX, 0xffff_0000, 0, 0x2_0000])
        .cells("numa-node-id", &[0]);
    let tree = root(2, vec![memory, cpus(vec![cpu(0, Some(0))])]);
    match refusal(tree, vec![0]) {
        FirmwareNumaError::MemoryRangeOverflow { node, base, size } => {
            assert_eq!(node.as_str(), "memory@ffffffffffff0000");
            assert_eq!((base, size), (0xffff_ffff_ffff_0000, 0x2_0000));
        }
        other => panic!("unexpected refusal: {other}"),
    }
}

#[test]
fn two_address_and_size_cells_carry_ranges_above_4_gib() {
    let memory = |base_hi: u32, size_hi: u32, id: u32| {
        node(&format!("memory@{base_hi:x}00000000"))
            .string("device_type", "memory")
            .cells("reg", &[base_hi, 0, size_hi, 0x4000_0000])
            .cells("numa-node-id", &[id])
    };
    let tree = root(
        2,
        vec![
            memory(0x1, 0x1, 0),
            memory(0x3, 0x2, 1),
            cpus(vec![cpu(0, Some(0)), cpu(1, Some(1))]),
            distance_map(&[[0, 1, 40]]),
        ],
    );
    let bytes = blob(&tree);
    let fdt = Fdt::new(&bytes).unwrap();
    let numa = DeviceTreeNuma::new(&fdt, Ids(vec![0, 1])).unwrap();
    assert_eq!(
        memory_of(&numa),
        vec![
            MemoryAffinity {
                physical: 0x1_0000_0000..0x2_4000_0000,
                node: NodeId::new(0)
            },
            MemoryAffinity {
                physical: 0x3_0000_0000..0x5_4000_0000,
                node: NodeId::new(1)
            },
        ]
    );
    assert_eq!(numa.distance(NodeId::new(1), NodeId::new(0)).get(), 40);
}

#[test]
fn a_backend_with_no_processors_is_refused() {
    assert_eq!(
        refusal(two_node_tree(), Vec::new()),
        FirmwareNumaError::NoProcessors
    );
}

fn riscv_cpu(hart_id: u32, status: Option<&str>, numa_node: Option<u32>) -> Node {
    let mut entry = node(&format!("cpu@{hart_id:x}"))
        .string("device_type", "cpu")
        .cells("reg", &[hart_id]);
    if let Some(status) = status {
        entry = entry.string("status", status);
    }
    if let Some(id) = numa_node {
        entry = entry.cells("numa-node-id", &[id]);
    }
    entry
}

#[test]
fn riscv_hart_map_maps_non_contiguous_harts_and_skips_disabled_nodes() {
    // Hart 0 is a disabled monitor core; usable S-mode harts are 1, 2, 5, 8.
    let tree = root(
        1,
        vec![
            memory32(0x8000_0000, 0x4000_0000, Some(0)),
            memory32(0xc000_0000, 0x4000_0000, Some(1)),
            cpus(vec![
                riscv_cpu(0, Some("disabled"), Some(0)),
                riscv_cpu(1, Some("okay"), Some(0)),
                riscv_cpu(2, None, Some(0)),
                riscv_cpu(4, Some("reserved"), Some(1)),
                riscv_cpu(5, Some("okay"), Some(1)),
                riscv_cpu(8, Some("okay"), Some(1)),
            ]),
        ],
    );
    let bytes = blob(&tree);
    let fdt = Fdt::new(&bytes).unwrap();
    let map = RiscvHartMap::from_fdt(&fdt).expect("valid sparse hart map");

    assert_eq!(map.len(), 4);
    assert_eq!(map.processor_count(), 4);
    assert_eq!(map.hart_id(ProcessorId::new(0)), Some(1));
    assert_eq!(map.hart_id(ProcessorId::new(1)), Some(2));
    assert_eq!(map.hart_id(ProcessorId::new(2)), Some(5));
    assert_eq!(map.hart_id(ProcessorId::new(3)), Some(8));
    assert_eq!(map.hart_id(ProcessorId::new(4)), None);

    assert_eq!(map.processor_for_hart(0), None);
    assert_eq!(map.processor_for_hart(1), Some(ProcessorId::new(0)));
    assert_eq!(map.processor_for_hart(2), Some(ProcessorId::new(1)));
    assert_eq!(map.processor_for_hart(4), None);
    assert_eq!(map.processor_for_hart(5), Some(ProcessorId::new(2)));
    assert_eq!(map.processor_for_hart(8), Some(ProcessorId::new(3)));

    assert_eq!(map.bootstrap_processor(5), Ok(ProcessorId::new(2)));
    assert_eq!(
        map.bootstrap_processor(0),
        Err(RiscvHartMapError::BootstrapHartMissing { hart_id: 0 })
    );

    // `RiscvHartMap` feeds `DeviceTreeNuma` with each dense processor's physical hart ID.
    let numa = DeviceTreeNuma::new(&fdt, &map).expect("NUMA resolves through hart map");
    let nodes: Vec<usize> = (0..numa.processor_count())
        .map(|index| numa.processor_node(ProcessorId::new(index as u16)).index())
        .collect();
    assert_eq!(
        nodes,
        vec![0, 0, 1, 1],
        "harts 1,2 on node 0 and harts 5,8 on node 1"
    );
}

#[test]
fn riscv_hart_map_rejects_duplicates_and_empty_usable_sets() {
    let dup_tree = root(
        1,
        vec![cpus(vec![
            riscv_cpu(2, Some("okay"), None),
            riscv_cpu(2, None, None),
        ])],
    );
    let bytes = blob(&dup_tree);
    let fdt = Fdt::new(&bytes).unwrap();
    assert_eq!(
        RiscvHartMap::from_fdt(&fdt),
        Err(RiscvHartMapError::DuplicateHartId { hart_id: 2 })
    );

    let disabled_tree = root(
        1,
        vec![cpus(vec![
            riscv_cpu(0, Some("disabled"), None),
            riscv_cpu(1, Some("fail"), None),
        ])],
    );
    let bytes = blob(&disabled_tree);
    let fdt = Fdt::new(&bytes).unwrap();
    assert_eq!(
        RiscvHartMap::from_fdt(&fdt),
        Err(RiscvHartMapError::NoUsableHarts)
    );
}

#[test]
fn riscv_hart_map_packs_sbi_hart_masks_across_sparse_and_multi_window_harts() {
    // Shifted single window (harts 1..=4), excluding logical processor 0 (hart 1).
    let shifted = RiscvHartMap::from_hart_ids([1, 2, 3, 4]).unwrap();
    let batches: Vec<_> = shifted.sbi_hart_mask_batches(0b1110).collect();
    assert_eq!(
        batches,
        vec![SbiHartMaskBatch {
            base: 2,
            mask: 0b111,
        }]
    );

    // Sparse and unsorted harts spanning more than one 64-bit SBI HartMask window.
    let sparse = RiscvHartMap::from_hart_ids([10, 2, 100, 3, 165]).unwrap();
    let batches: Vec<_> = sparse.sbi_hart_mask_batches(0b1_1111).collect();
    assert_eq!(
        batches,
        vec![
            SbiHartMaskBatch {
                base: 2,
                mask: (1 << 0) | (1 << 1) | (1 << 8),
            },
            SbiHartMaskBatch {
                base: 100,
                mask: 1 << 0,
            },
            SbiHartMaskBatch {
                base: 165,
                mask: 1 << 0,
            },
        ]
    );

    // Empty mask or bits above `len()` emit no SBI batches.
    assert!(sparse.sbi_hart_mask_batches(0).next().is_none());
    assert!(sparse.sbi_hart_mask_batches(1 << 10).next().is_none());
}
