// Package merkle implements a SHA-256 binary Merkle tree.
//
// Leaves are hashed individually, then paired upward until a single root is
// produced. An odd number of nodes at any level promotes the last node
// unchanged (no duplication), which keeps proofs compact and deterministic.
//
// The tree supports append-only accumulation: new leaves extend the tree, and
// the root plus an inclusion proof can be exported for WORM anchoring.
package merkle

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"sort"
)

const (
	// HashSize is the size of a SHA-256 digest in bytes.
	HashSize = sha256.Size
)

var (
	// ErrEmptyTree is returned when a root or proof is requested from a tree
	// with no leaves.
	ErrEmptyTree = errors.New("merkle: tree is empty")
	// ErrLeafIndexOutOfRange is returned when a proof is requested for an
	// index outside the tree's leaf count.
	ErrLeafIndexOutOfRange = errors.New("merkle: leaf index out of range")
)

// Hash is a SHA-256 digest.
type Hash [HashSize]byte

// Leaf hashes raw data into a tree leaf.
func Leaf(data []byte) Hash {
	return sha256.Sum256(data)
}

// Node hashes two child hashes into a parent node.
func Node(left, right Hash) Hash {
	h := sha256.New()
	_, _ = h.Write(left[:])
	_, _ = h.Write(right[:])
	var sum Hash
	copy(sum[:], h.Sum(nil))
	return sum
}

// Tree is a Merkle tree built from a set of leaves.
type Tree struct {
	leaves []Hash
	levels [][]Hash // levels[0] is the leaf level
	root   Hash
}

// New builds a Merkle tree from the supplied leaves. Leaves must be pre-hashed
// (e.g. via Leaf(data)).
func New(leaves []Hash) (*Tree, error) {
	if len(leaves) == 0 {
		return nil, ErrEmptyTree
	}

	t := &Tree{
		leaves: append([]Hash(nil), leaves...),
		levels: [][]Hash{append([]Hash(nil), leaves...)},
	}

	level := leaves
	for len(level) > 1 {
		// Duplicate the last node when odd, so every parent has two children.
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
			// Update the stored level to reflect duplication.
			t.levels[len(t.levels)-1] = append([]Hash(nil), level...)
		}
		var next []Hash
		for i := 0; i < len(level); i += 2 {
			next = append(next, Node(level[i], level[i+1]))
		}
		t.levels = append(t.levels, next)
		level = next
	}
	t.root = level[0]
	return t, nil
}

// Root returns the Merkle root hash.
func (t *Tree) Root() Hash {
	return t.root
}

// LeafCount returns the number of leaves in the tree.
func (t *Tree) LeafCount() int {
	return len(t.leaves)
}

// Proof returns an inclusion proof for the leaf at index. The proof consists of
// the sibling hashes at each level, from leaf to root.
func (t *Tree) Proof(index int) ([]Hash, error) {
	if index < 0 || index >= len(t.leaves) {
		return nil, ErrLeafIndexOutOfRange
	}

	var proof []Hash
	idx := index
	for _, level := range t.levels[:len(t.levels)-1] {
		if idx%2 == 0 {
			// Left child: sibling is on the right.
			proof = append(proof, level[idx+1])
		} else {
			// Right child: sibling is on the left.
			proof = append(proof, level[idx-1])
		}
		idx /= 2
	}
	return proof, nil
}

// Verify checks that leaf, at the given index, is included in the tree rooted
// at root, using the supplied proof.
func Verify(root Hash, leaf Hash, index int, proof []Hash) bool {
	if index < 0 {
		return false
	}

	computed := leaf
	idx := index
	for _, sibling := range proof {
		if idx%2 == 0 {
			computed = Node(computed, sibling)
		} else {
			computed = Node(sibling, computed)
		}
		idx /= 2
	}
	return computed == root
}

// SortedLeaves returns the leaves sorted by hash. Useful when the insertion
// order of leaves does not matter and a canonical tree shape is desired.
func SortedLeaves(leaves []Hash) []Hash {
	sorted := append([]Hash(nil), leaves...)
	sort.Slice(sorted, func(i, j int) bool {
		return bytes.Compare(sorted[i][:], sorted[j][:]) < 0
	})
	return sorted
}
