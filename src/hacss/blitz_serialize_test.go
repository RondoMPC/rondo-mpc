package hacss

import "testing"

func TestBlitzWithSerializeRuns(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Blitz__with_Serialize panicked: %v", r)
		}
	}()

	Blitz__with_Serialize()
}
