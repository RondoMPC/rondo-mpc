/*
Transaction types for client requests
*/

package client

import (
	pb "hacss/src/proto/communication"
)

/*
Get message type by integer. This maps to the defined types in communication.proto
*/
var TypeOfTx = map[int]pb.MessageType{
	0: pb.MessageType_WRITE,
	1: pb.MessageType_WRITE_BATCH,
	2: pb.MessageType_TEST_HACSS,
	3: pb.MessageType_RECONSTRUCT,
	4: pb.MessageType_TEST_BREEZE,
	5: pb.MessageType_RECONSTRUCT_BREEZE,
	6: pb.MessageType_TEST_BLITZ,
	7: pb.MessageType_TEST_BLITZ,
}

var TypeTx = map[string]pb.MessageType{
	"write": pb.MessageType_WRITE,
}
var TypeTx_int = map[string]int{
	"write": 0,
}
