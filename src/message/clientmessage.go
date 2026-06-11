package message

import (
	"encoding/json"
	pb "hacss/src/proto/communication"
)

type ClientRequest struct {
	Type pb.MessageType
	ID   int64
	OP   []byte // Message payload. Opt for contract.
	TS   int64  // Timestamp
}

func (r *ClientRequest) Serialize() ([]byte, error) {
	jsons, err := json.Marshal(r)
	if err != nil {
		return []byte(""), err
	}
	return jsons, nil
}

func DeserializeClientRequest(input []byte) ClientRequest {
	var clientRequest = new(ClientRequest)
	json.Unmarshal(input, &clientRequest)
	return *clientRequest
}

type Client_Reover_Request struct {
	Type pb.MessageType
	ID   int64
	OP   []byte // Message payload. Opt for contract.
	B    int
	TS   int64 // Timestamp
}

func (r *Client_Reover_Request) Serialize() ([]byte, error) {
	jsons, err := json.Marshal(r)
	if err != nil {
		return []byte(""), err
	}
	return jsons, nil
}

func DeserializeClient_Reover_Request(input []byte) Client_Reover_Request {
	var clientRequest = new(Client_Reover_Request)
	json.Unmarshal(input, &clientRequest)
	return *clientRequest
}
