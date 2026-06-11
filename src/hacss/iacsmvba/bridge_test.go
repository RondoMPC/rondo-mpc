package iacsmvba

import (
	"reflect"
	"testing"
)

func TestSetVectorRoundTrip(t *testing.T) {
	input := []int{3, 1, 1, -1, 9, 0}
	bits := setToBitVector(input, 4)
	if !reflect.DeepEqual(bits, []int{1, 1, 0, 1}) {
		t.Fatalf("setToBitVector = %v", bits)
	}

	set := bitVectorToSet(bits, 4)
	if !reflect.DeepEqual(set, []int{0, 1, 3}) {
		t.Fatalf("bitVectorToSet = %v", set)
	}
}

func TestMVBAInstanceIDsAreStable(t *testing.T) {
	epochA := mvbaEpochFor(1000, 0)
	epochB := mvbaEpochFor(1000, 1)
	if epochA == epochB {
		t.Fatalf("different ACRDS epochs mapped to same MVBA epoch")
	}

	ids := wrbcIDsForInstance(1000, 4)
	if !reflect.DeepEqual(ids, []int{904000, 904001, 904002, 904003}) {
		t.Fatalf("wrbcIDsForInstance = %v", ids)
	}
}

func TestValidateBitVector(t *testing.T) {
	nNodes = 4
	input := []int{1, 0, 1, 1}
	if err := validateBitVector(input); err != nil {
		t.Fatalf("validateBitVector failed: %v", err)
	}
	if err := validateBitVector([]int{1, 2, 0, 1}); err == nil {
		t.Fatalf("validateBitVector accepted a non-bit value")
	}
}
