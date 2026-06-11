package hacss

import (
	"fmt"

	"go.dedis.ch/kyber/v3"
)

// ARDSLocalOutput is the ACRDS/ARDS-style local output consumed by TRIO.
//
// Fig. 4, Lines 20-21 trim the padded Vandermonde outputs into:
//   - TShares: ordinary degree-t random sharings;
//   - DoubleTShares: degree-t side of random double sharings;
//   - Double2TShares: degree-2t side of the same random double sharings.
type ARDSLocalOutput struct {
	TShares        []kyber.Scalar
	DoubleTShares  []kyber.Scalar
	Double2TShares []kyber.Scalar
}

// BlitzLocalOutput is the stable ACRDS-facing view of the latest Blitz output.
//
// The latest Blitz protocol stores all local slot shares in Blitz_LocalOutput:
//   - slots [0, Blitz_N) are regular degree-t slots;
//   - slots [Blitz_N, Blitz_N+Blitz_B) are high-threshold degree-2t zero slots.
//
// For Fig. 4 ACRDS, InitBlitz is called with:
//
//	Blitz_N = eN + eB, Blitz_B = eB.
//
// Therefore TShares[0:eN] are ordinary source slots and
// TShares[eN:eN+eB] are the degree-t side of double source slots.
// TwoTShares[k] implements Fig. 4 Line 09:
//
//	[s_k]_{2t} = [s_{eN+k}]_t + [0_k]_{2t}.
//
// The OneShare field is retained only so older TRIO/ACRDS helper code keeps a
// stable struct shape; the latest Blitz no longer generates a share of 1.
type BlitzLocalOutput struct {
	DealerID     int
	Completed    bool
	TShares      []kyber.Scalar
	Zero2TShares []kyber.Scalar
	OneShare     kyber.Scalar
	TwoTShares   []kyber.Scalar
	Raw          Blitz_LocalOutput
}

// CollectBlitzOutputsForCS adapts completed latest-Blitz local outputs into
// the ACRDS view expected by Fig. 4 Lines 06-10.
//
// The caller passes dealer ids in CS/order. The function returns false until
// every requested dealer has completed local Blitz sharing.
func CollectBlitzOutputsForCS(cs []int) ([]BlitzLocalOutput, bool) {
	G := CRS_blitz_2t.Group
	if G == nil {
		G = CRS_blitz_bt.G
	}
	if G == nil {
		return nil, false
	}

	regularSlots := Blitz_N
	zeroSlots := Blitz_B
	if regularSlots < zeroSlots {
		return nil, false
	}

	out := make([]BlitzLocalOutput, 0, len(cs))
	for _, dealer := range cs {
		raw, ok := blitzLocalOutput.Get(dealer)
		if !ok {
			return nil, false
		}
		if len(raw.ScalarShares) < regularSlots+zeroSlots {
			return nil, false
		}

		tShares := make([]kyber.Scalar, regularSlots)
		for k := 0; k < regularSlots; k++ {
			if raw.ScalarShares[k] == nil || raw.ScalarShares[k].V == nil {
				return nil, false
			}
			tShares[k] = cloneBlitzAdapterScalar(G, raw.ScalarShares[k].V)
		}

		zero2T := make([]kyber.Scalar, zeroSlots)
		twoT := make([]kyber.Scalar, zeroSlots)
		doubleOffset := regularSlots - zeroSlots
		for k := 0; k < zeroSlots; k++ {
			rawZero := raw.ScalarShares[regularSlots+k]
			if rawZero == nil || rawZero.V == nil {
				return nil, false
			}

			// Fig. 4 Line 09:
			//   [s_k]_{2t} = [s_{eN+k}]_t + [0_k]_{2t}.
			//
			// The degree-t side lives in the last eB regular Blitz slots, and
			// the high-threshold zero share is provided directly by latest Blitz.
			zero2T[k] = cloneBlitzAdapterScalar(G, rawZero.V)
			twoT[k] = G.Scalar().Add(tShares[doubleOffset+k], zero2T[k])
		}

		out = append(out, BlitzLocalOutput{
			DealerID:     dealer,
			Completed:    true,
			TShares:      tShares,
			Zero2TShares: zero2T,
			TwoTShares:   twoT,
			Raw:          raw,
		})
	}

	return out, true
}

func cloneBlitzAdapterScalar(G kyber.Group, value kyber.Scalar) kyber.Scalar {
	if value == nil {
		return nil
	}
	if G == nil {
		panic(fmt.Sprintf("cannot clone scalar %v with nil group", value))
	}
	return G.Scalar().Set(value)
}

// Rondo_Blitz_ReconstructMsg preserves the old Rondo entry point after the
// latest Blitz port. A nil target set asks the new reconstruction code to use
// its backward-compatible "all slots" behavior.
func Rondo_Blitz_ReconstructMsg(instance int) {
	Start_BLITZReconstruct(instance, nil)
}
