//! Tap tree (MAST) construction
//!
//! Implements Merkle Abstract Syntax Trees for Taproot script paths.

use crate::error::TaprootError;
use crate::tagged_hash::{TapLeafHash, TapNodeHash};

/// Leaf version for Tapscript
pub const TAPSCRIPT_LEAF_VERSION: u8 = 0xc0;

/// Leaf version
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct LeafVersion(pub u8);

impl LeafVersion {
    /// Tapscript version (0xc0)
    pub const TAPSCRIPT: Self = Self(TAPSCRIPT_LEAF_VERSION);

    /// Create a new leaf version
    pub fn new(version: u8) -> Result<Self, TaprootError> {
        // Valid leaf versions have the lowest bit unset
        if version & 0x01 != 0 {
            return Err(TaprootError::InvalidLeafVersion(version));
        }
        Ok(Self(version))
    }

    /// Get the version byte
    pub fn to_u8(self) -> u8 {
        self.0
    }
}

impl Default for LeafVersion {
    fn default() -> Self {
        Self::TAPSCRIPT
    }
}

/// A leaf in the tap tree
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TapLeaf {
    /// Leaf version
    pub version: LeafVersion,
    /// The script
    pub script: Vec<u8>,
}

impl TapLeaf {
    /// Create a new Tapscript leaf
    pub fn new(script: Vec<u8>) -> Self {
        Self {
            version: LeafVersion::TAPSCRIPT,
            script,
        }
    }

    /// Create a leaf with custom version
    pub fn with_version(version: LeafVersion, script: Vec<u8>) -> Self {
        Self { version, script }
    }

    /// Compute the leaf hash
    pub fn hash(&self) -> TapLeafHash {
        TapLeafHash::from_script(self.version.0, &self.script)
    }
}

/// A node in the tap tree
#[derive(Clone, Debug)]
pub enum TapNode {
    /// A leaf script
    Leaf(TapLeaf),
    /// A branch with two children
    Branch(Box<TapNode>, Box<TapNode>),
}

impl TapNode {
    /// Compute the hash of this node
    pub fn hash(&self) -> TapNodeHash {
        match self {
            TapNode::Leaf(leaf) => TapNodeHash::from_leaf(leaf.hash()),
            TapNode::Branch(left, right) => TapNodeHash::from_children(&left.hash(), &right.hash()),
        }
    }

    /// Check if this is a leaf
    pub fn is_leaf(&self) -> bool {
        matches!(self, TapNode::Leaf(_))
    }

    /// Get the leaf if this is a leaf node
    pub fn as_leaf(&self) -> Option<&TapLeaf> {
        match self {
            TapNode::Leaf(leaf) => Some(leaf),
            TapNode::Branch(_, _) => None,
        }
    }
}

/// Complete tap tree
#[derive(Clone, Debug)]
pub struct TapTree {
    root: TapNode,
}

impl TapTree {
    /// Create a tap tree from a root node
    pub fn from_node(root: TapNode) -> Self {
        Self { root }
    }

    /// Create a tap tree with a single leaf
    pub fn single_leaf(script: Vec<u8>) -> Self {
        Self {
            root: TapNode::Leaf(TapLeaf::new(script)),
        }
    }

    /// Get the merkle root hash
    pub fn root_hash(&self) -> TapNodeHash {
        self.root.hash()
    }

    /// Get the root node
    pub fn root(&self) -> &TapNode {
        &self.root
    }

    /// Find the merkle path to a leaf
    pub fn merkle_path(&self, target_leaf: &TapLeaf) -> Option<Vec<TapNodeHash>> {
        let target_hash = target_leaf.hash();
        self.find_path(&self.root, &TapNodeHash::from_leaf(target_hash))
    }

    fn find_path(&self, node: &TapNode, target: &TapNodeHash) -> Option<Vec<TapNodeHash>> {
        match node {
            TapNode::Leaf(leaf) => {
                if TapNodeHash::from_leaf(leaf.hash()) == *target {
                    Some(Vec::new())
                } else {
                    None
                }
            }
            TapNode::Branch(left, right) => {
                // Try left branch
                if let Some(mut path) = self.find_path(left, target) {
                    path.push(right.hash());
                    return Some(path);
                }
                // Try right branch
                if let Some(mut path) = self.find_path(right, target) {
                    path.push(left.hash());
                    return Some(path);
                }
                None
            }
        }
    }

    /// Get all leaves in the tree
    pub fn leaves(&self) -> Vec<&TapLeaf> {
        let mut leaves = Vec::new();
        self.collect_leaves(&self.root, &mut leaves);
        leaves
    }

    fn collect_leaves<'a>(&'a self, node: &'a TapNode, leaves: &mut Vec<&'a TapLeaf>) {
        match node {
            TapNode::Leaf(leaf) => leaves.push(leaf),
            TapNode::Branch(left, right) => {
                self.collect_leaves(left, leaves);
                self.collect_leaves(right, leaves);
            }
        }
    }
}

/// Builder for constructing tap trees
#[derive(Default)]
pub struct TapTreeBuilder {
    leaves: Vec<(TapLeaf, u8)>, // (leaf, depth)
}

impl TapTreeBuilder {
    /// Create a new builder
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a leaf at a specific depth
    pub fn add_leaf(mut self, depth: u8, script: Vec<u8>) -> Self {
        self.leaves.push((TapLeaf::new(script), depth));
        self
    }

    /// Add a leaf with custom version at a specific depth
    pub fn add_leaf_with_version(
        mut self,
        depth: u8,
        version: LeafVersion,
        script: Vec<u8>,
    ) -> Self {
        self.leaves
            .push((TapLeaf::with_version(version, script), depth));
        self
    }

    /// Build the tap tree
    pub fn build(self) -> Result<TapTree, TaprootError> {
        if self.leaves.is_empty() {
            return Err(TaprootError::EmptyTree);
        }

        for (_, depth) in &self.leaves {
            if *depth > 128 {
                return Err(TaprootError::TreeError(format!(
                    "Leaf depth {} exceeds BIP341 maximum 128",
                    depth
                )));
            }
        }

        if self.leaves.len() == 1 {
            let Some((leaf, depth)) = self.leaves.into_iter().next() else {
                return Err(TaprootError::EmptyTree);
            };
            if depth != 0 {
                return Err(TaprootError::TreeError(format!(
                    "Single leaf must have depth 0, got {}",
                    depth
                )));
            }
            return Ok(TapTree::from_node(TapNode::Leaf(leaf)));
        }

        // First try BIP341 DFS stack reduction preserving insertion order
        if let Some(tree) = Self::reduce_dfs_stack(&self.leaves)? {
            return Ok(tree);
        }

        // Fallback: sort by descending depth for out-of-order leaf insertion
        let mut nodes: Vec<(TapNode, u8)> = self
            .leaves
            .into_iter()
            .map(|(leaf, depth)| (TapNode::Leaf(leaf), depth))
            .collect();
        nodes.sort_by_key(|(_, depth)| std::cmp::Reverse(*depth));

        while nodes.len() > 1 {
            let max_depth = nodes.iter().map(|(_, d)| *d).max().unwrap_or(0);
            if max_depth == 0 {
                return Err(TaprootError::TreeError(
                    "Invalid tap tree: multiple nodes at depth 0".into(),
                ));
            }

            let mut made_progress = false;
            let mut i = 0;
            while i + 1 < nodes.len() {
                if nodes[i].1 == max_depth && nodes[i + 1].1 == max_depth {
                    let (right, _) = nodes.remove(i + 1);
                    let (left, depth) = nodes.remove(i);
                    let branch = TapNode::Branch(Box::new(left), Box::new(right));
                    nodes.insert(i, (branch, depth - 1));
                    made_progress = true;
                } else {
                    i += 1;
                }
            }

            if !made_progress {
                return Err(TaprootError::TreeError(
                    "Could not build valid tap tree from leaf depths".into(),
                ));
            }
            nodes.sort_by_key(|(_, depth)| std::cmp::Reverse(*depth));
        }

        let mut iter = nodes.into_iter();
        match (iter.next(), iter.next()) {
            (Some((root, 0)), None) => Ok(TapTree::from_node(root)),
            _ => Err(TaprootError::TreeError(
                "Could not build balanced tree".into(),
            )),
        }
    }

    fn reduce_dfs_stack(leaves: &[(TapLeaf, u8)]) -> Result<Option<TapTree>, TaprootError> {
        let mut stack: Vec<(TapNode, u8)> = Vec::with_capacity(leaves.len());
        for (leaf, depth) in leaves {
            stack.push((TapNode::Leaf(leaf.clone()), *depth));
            while let [.., (_, d_left), (_, d_right)] = stack.as_slice() {
                if d_left != d_right {
                    break;
                }
                let Some((right, d)) = stack.pop() else {
                    break;
                };
                let Some((left, _)) = stack.pop() else {
                    return Err(TaprootError::TreeError(
                        "Invalid tap tree: malformed stack".into(),
                    ));
                };
                if d == 0 {
                    return Err(TaprootError::TreeError(
                        "Invalid tap tree: multiple nodes at depth 0".into(),
                    ));
                }
                stack.push((TapNode::Branch(Box::new(left), Box::new(right)), d - 1));
            }
        }
        let mut iter = stack.into_iter();
        match (iter.next(), iter.next()) {
            (Some((root, 0)), None) => Ok(Some(TapTree::from_node(root))),
            _ => Ok(None),
        }
    }
}

/// Create a simple 2-leaf tree
pub fn two_leaf_tree(script1: Vec<u8>, script2: Vec<u8>) -> TapTree {
    let left = TapNode::Leaf(TapLeaf::new(script1));
    let right = TapNode::Leaf(TapLeaf::new(script2));
    TapTree::from_node(TapNode::Branch(Box::new(left), Box::new(right)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_leaf_hash() {
        let leaf = TapLeaf::new(vec![0x51]); // OP_1
        let hash = leaf.hash();

        // Hash should be deterministic
        let hash2 = leaf.hash();
        assert_eq!(hash, hash2);
    }

    #[test]
    fn test_single_leaf_tree() {
        let tree = TapTree::single_leaf(vec![0x51]);
        let leaves = tree.leaves();
        assert_eq!(leaves.len(), 1);
    }

    #[test]
    fn test_two_leaf_tree() {
        let tree = two_leaf_tree(vec![0x51], vec![0x52]);
        let leaves = tree.leaves();
        assert_eq!(leaves.len(), 2);
    }

    #[test]
    fn test_merkle_path() {
        let script1 = vec![0x51];
        let script2 = vec![0x52];
        let tree = two_leaf_tree(script1.clone(), script2.clone());

        let leaf1 = TapLeaf::new(script1);
        let path = tree.merkle_path(&leaf1).unwrap();

        // Path should have one element (the sibling hash)
        assert_eq!(path.len(), 1);
    }

    #[test]
    fn test_builder_single_leaf() {
        let tree = TapTreeBuilder::new()
            .add_leaf(0, vec![0x51])
            .build()
            .unwrap();

        assert_eq!(tree.leaves().len(), 1);
    }

    #[test]
    fn test_builder_two_leaves() {
        let tree = TapTreeBuilder::new()
            .add_leaf(1, vec![0x51])
            .add_leaf(1, vec![0x52])
            .build()
            .unwrap();

        assert_eq!(tree.leaves().len(), 2);
    }

    #[test]
    fn test_leaf_version() {
        assert!(LeafVersion::new(0xc0).is_ok());
        assert!(LeafVersion::new(0xc2).is_ok());
        assert!(LeafVersion::new(0xc1).is_err()); // Odd version invalid
    }

    #[test]
    fn test_branch_hash_deterministic() {
        let tree1 = two_leaf_tree(vec![0x51], vec![0x52]);
        let tree2 = two_leaf_tree(vec![0x51], vec![0x52]);

        assert_eq!(tree1.root_hash(), tree2.root_hash());
    }

    #[test]
    fn test_builder_invalid_trees_return_errors() {
        // Empty tree
        assert!(TapTreeBuilder::new().build().is_err());
        // Single leaf with non-zero depth
        assert!(TapTreeBuilder::new()
            .add_leaf(1, vec![0x51])
            .build()
            .is_err());
        // Depth > 128
        assert!(TapTreeBuilder::new()
            .add_leaf(129, vec![0x51])
            .build()
            .is_err());
        // Multiple leaves at depth 0
        assert!(TapTreeBuilder::new()
            .add_leaf(0, vec![0x51])
            .add_leaf(0, vec![0x52])
            .build()
            .is_err());
        // Unbalanced depths (cannot form full binary tree)
        assert!(TapTreeBuilder::new()
            .add_leaf(1, vec![0x51])
            .add_leaf(2, vec![0x52])
            .build()
            .is_err());
    }
}
