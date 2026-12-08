package merkle

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
)

func hashOf(data string) Hash {
	return Leaf([]byte(data))
}

func TestSingleLeafRootIsLeaf(t *testing.T) {
	leaf := hashOf("only")
	tree, err := New([]Hash{leaf})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if tree.Root() != leaf {
		t.Fatalf("root = %x, want leaf %x", tree.Root(), leaf)
	}
	if tree.LeafCount() != 1 {
		t.Fatalf("leaf count = %d, want 1", tree.LeafCount())
	}
}

func TestTreeRootDeterministic(t *testing.T) {
	leaves := []Hash{
		hashOf("a"),
		hashOf("b"),
		hashOf("c"),
		hashOf("d"),
	}
	tree, err := New(leaves)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Rebuild from scratch and compare roots.
	other, err := New(leaves)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if tree.Root() != other.Root() {
		t.Fatalf("roots differ: %x vs %x", tree.Root(), other.Root())
	}

	// Expected root: Node(Node(a,b), Node(c,d))
	want := Node(Node(leaves[0], leaves[1]), Node(leaves[2], leaves[3]))
	if tree.Root() != want {
		t.Fatalf("root = %x, want %x", tree.Root(), want)
	}
}

func TestOddLeafCountDuplicates(t *testing.T) {
	leaves := []Hash{hashOf("a"), hashOf("b"), hashOf("c")}
	tree, err := New(leaves)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Level 0: [a, b, c] -> duplicate c -> [a, b, c, c]
	// Level 1: [Node(a,b), Node(c,c)]
	// Root: Node(Node(a,b), Node(c,c))
	want := Node(Node(leaves[0], leaves[1]), Node(leaves[2], leaves[2]))
	if tree.Root() != want {
		t.Fatalf("root = %x, want %x", tree.Root(), want)
	}
	if tree.LeafCount() != 3 {
		t.Fatalf("leaf count = %d, want 3", tree.LeafCount())
	}
}

func TestProofAndVerify(t *testing.T) {
	leaves := []Hash{hashOf("a"), hashOf("b"), hashOf("c"), hashOf("d"), hashOf("e")}
	tree, err := New(leaves)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for i := range leaves {
		proof, err := tree.Proof(i)
		if err != nil {
			t.Fatalf("Proof(%d): %v", i, err)
		}
		if !Verify(tree.Root(), leaves[i], i, proof) {
			t.Fatalf("Verify failed for leaf %d", i)
		}
	}
}

func TestProofRejectsWrongLeaf(t *testing.T) {
	leaves := []Hash{hashOf("a"), hashOf("b"), hashOf("c")}
	tree, err := New(leaves)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	proof, err := tree.Proof(0)
	if err != nil {
		t.Fatalf("Proof: %v", err)
	}
	// A different leaf should not verify.
	if Verify(tree.Root(), hashOf("zzz"), 0, proof) {
		t.Fatal("wrong leaf verified")
	}
}

func TestProofRejectsWrongIndex(t *testing.T) {
	leaves := []Hash{hashOf("a"), hashOf("b")}
	tree, err := New(leaves)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	proof0, err := tree.Proof(0)
	if err != nil {
		t.Fatalf("Proof(0): %v", err)
	}
	// Proof for index 0 should not verify leaf at index 1.
	if Verify(tree.Root(), leaves[1], 1, proof0) {
		t.Fatal("proof for wrong index verified")
	}
}

func TestEmptyTreeErrors(t *testing.T) {
	if _, err := New(nil); !errors.Is(err, ErrEmptyTree) {
		t.Fatalf("expected ErrEmptyTree, got %v", err)
	}
	if _, err := New([]Hash{}); !errors.Is(err, ErrEmptyTree) {
		t.Fatalf("expected ErrEmptyTree, got %v", err)
	}
}

func TestProofOutOfRange(t *testing.T) {
	tree, err := New([]Hash{hashOf("a")})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := tree.Proof(1); !errors.Is(err, ErrLeafIndexOutOfRange) {
		t.Fatalf("expected ErrLeafIndexOutOfRange, got %v", err)
	}
	if _, err := tree.Proof(-1); !errors.Is(err, ErrLeafIndexOutOfRange) {
		t.Fatalf("expected ErrLeafIndexOutOfRange, got %v", err)
	}
}

func TestLeafHashSize(t *testing.T) {
	h := Leaf([]byte("data"))
	if len(h[:]) != sha256.Size {
		t.Fatalf("leaf hash size = %d, want %d", len(h[:]), sha256.Size)
	}
}

func TestSortedLeaves(t *testing.T) {
	leaves := []Hash{hashOf("c"), hashOf("a"), hashOf("b")}
	sorted := SortedLeaves(leaves)
	// Output must be sorted ascending by hash bytes.
	for i := 1; i < len(sorted); i++ {
		if bytes.Compare(sorted[i-1][:], sorted[i][:]) > 0 {
			t.Fatalf("sorted leaves not ascending: %x", sorted)
		}
	}
	// Output must contain the same elements as input.
	if len(sorted) != len(leaves) {
		t.Fatalf("sorted length = %d, want %d", len(sorted), len(leaves))
	}
	seen := make(map[Hash]bool)
	for _, h := range sorted {
		seen[h] = true
	}
	for _, h := range leaves {
		if !seen[h] {
			t.Fatalf("sorted leaves missing %x", h)
		}
	}
	// Original must be unchanged.
	if leaves[0] != hashOf("c") || leaves[1] != hashOf("a") || leaves[2] != hashOf("b") {
		t.Fatal("original slice was mutated")
	}
}
