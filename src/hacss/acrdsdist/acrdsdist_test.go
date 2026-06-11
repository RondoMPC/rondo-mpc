package acrdsdist

import (
	"reflect"
	"testing"
)

func TestDecideCommonSetThresholdCandidates(t *testing.T) {
	cs, err := decideCommonSet(map[int][]int{
		0: {0, 1, 2},
		1: {0, 1, 2, 3},
		2: {0, 1, 2},
	}, 4, 1)
	if err != nil {
		t.Fatalf("decideCommonSet failed: %v", err)
	}

	want := []int{0, 1, 2}
	if !reflect.DeepEqual(cs, want) {
		t.Fatalf("CS mismatch: got %v, want %v", cs, want)
	}
}

func TestDecideCommonSetUnionFallback(t *testing.T) {
	cs, err := decideCommonSet(map[int][]int{
		0: {0, 1, 2},
		1: {1, 2, 3},
		2: {0, 2, 3},
	}, 4, 1)
	if err != nil {
		t.Fatalf("decideCommonSet fallback failed: %v", err)
	}

	want := []int{0, 1, 2}
	if !reflect.DeepEqual(cs, want) {
		t.Fatalf("CS mismatch: got %v, want %v", cs, want)
	}
}
