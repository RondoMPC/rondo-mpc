package hacss

import (
	"hacss/src/message"
	"hacss/src/utils"
	"log"
)

// HandleBlitz_ReconstructMsg preserves the old client-facing reconstruct hook.
// The latest Blitz implementation exposes Start_BLITZReconstruct(instance, I),
// where I is the target slot set. The old test client encodes the instance in
// OP and a single slot index in B, matching Breeze's reconstruct request shape.
func HandleBlitz_ReconstructMsg(inputMsg []byte) {
	rawMessage := message.DeserializeMessageWithSignature(inputMsg)
	m := message.DeserializeClient_Reover_Request(rawMessage.Msg)
	instanceID := utils.BytesToInt(m.OP)

	targetSlots := []int{m.B}
	if m.B < 0 {
		targetSlots = nil
	}

	log.Printf("[Blitz][Compat] Handling reconstruct request: instance=%d targetSlots=%v", instanceID, targetSlots)
	Start_BLITZReconstruct(instanceID, targetSlots)
}
