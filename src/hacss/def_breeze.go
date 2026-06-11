package hacss

import (
	"bytes"
	"encoding/json"
	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/share"
	"hacss/src/cryptolib"
	"log"
)

type Witness_Breeze struct {
	PolyCommit   kyber.Point
	MerkleBranch [][]byte
	MerkleIndex  []int64
}

type Witness_Breeze_Bytes struct {
	PolyCommit   []byte
	MerkleBranch [][]byte
	MerkleIndex  []int64
}

// The merkle tree branch, bi of the proof
type MerkleBranch struct {
	Branch    [][]byte // Nodes
	Idxresult []int64  // Indices
}

// Proof
type IProofUnit struct {
	a_only  kyber.Scalar // Only coefficient
	a_tilde kyber.Scalar // Final entry
	L       kyber.Point
	R       kyber.Point
	z       []byte       // Merkle root
	b_i     MerkleBranch // Merkle branch
}

type PhiElement struct {
	IProof []IProofUnit
	D_hat  kyber.Point
	V_D_i  kyber.Scalar
}

type Phi_Element_Bytes struct {
	IProof [][]byte
	D_hat  []byte
	V_D_i  []byte
}

type IProofUnit_Bytes struct {
	A_only  []byte // Only coefficient
	A_tilde []byte // Final entry
	L       []byte
	R       []byte
	Z       []byte // Merkle root
	B_i     []byte // Merkle branch
}

// Define the Data Structure of Send Info
type Breeze_SetSend struct {
	C         []byte //merkle root
	R_hat     []kyber.Point
	R_Witness []Witness_Breeze
	Y_k       []kyber.Scalar
	Phi_k     PhiElement
}

// Define Set_BreezeSendBytes use in send phase for payload in Breeze
type Set_BreezeSendBytes struct {
	C         []byte //merkle root
	R_hat     [][]byte
	R_Witness [][]byte
	Y_k       [][]byte
	Phi_k     []byte
}

// Define the Data Structure of Breeze_Reply
type Breeze_Reply struct {
	C      []byte      //merkle root
	Sign   []byte      //Signature for C
	Public kyber.Point //Public Key from i-th Node
}

// Define the Data Structure of Breeze_Reply_Bytes
type Breeze_Reply_Bytes struct {
	C      []byte //merkle root
	Sign   []byte //Signature for C
	Public []byte //Public Key from i-th Node
}

// Define the Data Structure of Breeze_Comfirm
type Breeze_Comfirm struct {
	C      []byte        //merkle root
	Sign   [][]byte      //Received All the Signatures for C
	Public []kyber.Point //Received All the Public Keys from Other Nodes
}

// Define the Data Structure of Breeze_Comfirm_Bytes
type Breeze_Comfirm_Bytes struct {
	C      []byte   //merkle root
	Sign   [][]byte //Received All the Signatures for C
	Public [][]byte //Received All the Public Keys from Other Nodes
}

// Define the Data Structure of Reconstruct-share message
type Breeze_Recover_share struct {
	C         []byte //merkle root
	R_hat     []kyber.Point
	R_Witness []Witness_Breeze
	Y_k       []kyber.Scalar
	Phi_k     PhiElement
	idx       int
	R_k       *share.PriShare
}

// Define the Data Structure of Reconstruct-share message
type Breeze_Recover_share_type struct {
	C         []byte //merkle root
	R_hat     [][]byte
	R_Witness [][]byte
	Y_k       [][]byte
	Phi_k     []byte
	Idx       int
	R_k       []byte
}

func (r *Breeze_Recover_share) Serialize_Breeze_Recover() ([]byte, error) {
	var err error
	var R_hat_tmp []byte
	R_hat_Serialized := make([][]byte, 0)
	for i := 0; i < len(r.R_hat); i++ {
		if r.R_hat[i] != nil {
			R_hat_tmp, err = cryptolib.SerilizePoint(r.R_hat[i])
			if err != nil {
				return nil, err
			}
		}
		R_hat_Serialized = append(R_hat_Serialized, R_hat_tmp)
	}
	var R_Witness_tmp []byte
	R_Witness_Serialized := make([][]byte, 0)
	for i := 0; i < len(r.R_Witness); i++ {
		R_Witness_tmp, _ = r.R_Witness[i].Serialize_R_Witness()
		R_Witness_Serialized = append(R_Witness_Serialized, R_Witness_tmp)
	}
	var Y_k_temp []byte
	Y_k_Serialized := make([][]byte, 0)
	for i := 0; i < len(r.Y_k); i++ {
		Y_k_temp, _ = cryptolib.SerializeScalar(r.Y_k[i])
		Y_k_Serialized = append(Y_k_Serialized, Y_k_temp)
	}
	var Phi_Element_Serialized []byte
	Phi_Element_Serialized, _ = r.Phi_k.Serialize_PhiElement()
	share_byte, _ := cryptolib.SerilizePriShare(r.R_k)
	set_breeze_recover := &Breeze_Recover_share_type{
		C:         r.C,
		R_hat:     R_hat_Serialized,
		R_Witness: R_Witness_Serialized,
		Y_k:       Y_k_Serialized,
		Phi_k:     Phi_Element_Serialized,
		Idx:       r.idx,
		R_k:       share_byte,
	}
	json_setbreezereovery, err := json.Marshal(set_breeze_recover)

	if err != nil {
		return []byte(""), err
	}
	return json_setbreezereovery, nil
}

func Deserialize_Breeze_Recover(Breeze_Recover_byte []byte) Breeze_Recover_share {
	var RecoverBytes = new(Breeze_Recover_share_type)
	var setSend = new(Breeze_Recover_share)
	err := json.Unmarshal(Breeze_Recover_byte, &RecoverBytes)
	if err == nil {
		deserilized_R_hat := make([]kyber.Point, len(RecoverBytes.R_hat))
		for i := 0; i < len(RecoverBytes.R_hat); i++ {
			deserilized_R_hat_tmp, _ := cryptolib.DeserializePoint(CRS_breeze.Group.Point(), RecoverBytes.R_hat[i])
			deserilized_R_hat[i] = deserilized_R_hat_tmp.Clone()
		}
		deserilized_R_witness := make([]Witness_Breeze, len(RecoverBytes.R_Witness))
		for i := 0; i < len(RecoverBytes.R_Witness); i++ {
			deserilized_R_witness_tmp := Deserilize_R_Witness(RecoverBytes.R_Witness[i])
			deserilized_R_witness[i] = deserilized_R_witness_tmp
		}
		deserilized_Y_K := make([]kyber.Scalar, len(RecoverBytes.Y_k))
		for i := 0; i < len(RecoverBytes.Y_k); i++ {
			deserilized_Y_K_tmp, _ := cryptolib.DeserializeScalar(CRS_breeze.Group.Scalar(), RecoverBytes.Y_k[i])
			deserilized_Y_K[i] = deserilized_Y_K_tmp
		}
		var deserilized_phi_k PhiElement
		deserilized_phi_k = Deserialize_PhiElement(RecoverBytes.Phi_k)
		Idx := RecoverBytes.Idx
		Share_R_k := cryptolib.DeserializePriShare(CRS_breeze.Group.Scalar(), RecoverBytes.R_k)
		setSend = &Breeze_Recover_share{
			C:         RecoverBytes.C,
			R_hat:     deserilized_R_hat,
			R_Witness: deserilized_R_witness,
			Y_k:       deserilized_Y_K,
			Phi_k:     deserilized_phi_k,
			idx:       Idx,
			R_k:       Share_R_k,
		}
		return *setSend
	}
	return *setSend
}

func (r *IProofUnit) Serialize_IProofUnit() ([]byte, error) {
	var err error
	var a_only []byte
	if r.a_only != nil {
		a_only, err = cryptolib.SerializeScalar(r.a_only)
		if err != nil {
			log.Println("error", err)
			return []byte(""), err
		}
	} else {
		a_only = []byte("0")
	}
	var a_tilde []byte
	if r.a_tilde != nil {
		a_tilde, err = cryptolib.SerializeScalar(r.a_tilde)
		if err != nil {
			log.Println("error", err)
			return []byte(""), err
		}
	} else {
		a_tilde = []byte("1")
	}
	var L []byte
	if r.L != nil {
		L, _ = cryptolib.SerilizePoint(r.L)
		if err != nil {
			log.Println("error", err)
			return []byte(""), err
		}
	} else {
		L = []byte("2")
	}
	var R []byte
	if r.R != nil {
		R, _ = cryptolib.SerilizePoint(r.R)
		if err != nil {
			log.Println("error", err)
			return []byte(""), err
		}
	} else {
		R = []byte("3")
	}
	json_b_I, err := json.Marshal(r.b_i)
	if err != nil {
		return []byte(""), err
	}
	IProofUnit_Serialize := &IProofUnit_Bytes{
		A_only:  a_only,
		A_tilde: a_tilde,
		L:       L,
		R:       R,
		Z:       r.z,
		B_i:     json_b_I,
	}
	IProofUnit_json, err := json.Marshal(IProofUnit_Serialize)
	if err != nil {
		return []byte(""), err
	}
	//fmt.Println("Deserialize_IProofUnit Here is: ", Deserialize_IProofUnit(IProofUnit_json))
	return IProofUnit_json, nil
}

func Deserialize_IProofUnit(IProofUnit_byte []byte) IProofUnit {
	var IProofUnit_serialized = new(IProofUnit_Bytes)
	var IProof = new(IProofUnit)
	var a_only kyber.Scalar
	var a_tilde kyber.Scalar
	var L kyber.Point
	var R kyber.Point
	var b_i_tmp = new(MerkleBranch)
	var b_i MerkleBranch

	err := json.Unmarshal(IProofUnit_byte, &IProofUnit_serialized)
	if err == nil {
		confirm_a_only := []byte("0")
		if bytes.Equal(IProofUnit_serialized.A_only, confirm_a_only) {
			a_only = CRS_breeze.Group.Scalar().Zero()
		} else {
			a_only, _ = cryptolib.DeserializeScalar(CRS_breeze.Group.Scalar(), IProofUnit_serialized.A_only)
		}

		confirm_a_tilde := []byte("1")
		if bytes.Equal(IProofUnit_serialized.A_tilde, confirm_a_tilde) {
			a_tilde = CRS_breeze.Group.Scalar().Zero()
		} else {
			a_tilde, _ = cryptolib.DeserializeScalar(CRS_breeze.Group.Scalar(), IProofUnit_serialized.A_tilde)
		}

		confirm_L_point := []byte("2")
		if bytes.Equal(IProofUnit_serialized.L, confirm_L_point) {
			L = CRS_breeze.Group.Point().Null()
		} else {
			L, _ = cryptolib.DeserializePoint(CRS_breeze.Group.Point(), IProofUnit_serialized.L)
		}

		confirm_R_point := []byte("3")
		if bytes.Equal(IProofUnit_serialized.R, confirm_R_point) {
			R = CRS_breeze.Group.Point().Null()
		} else {
			R, _ = cryptolib.DeserializePoint(CRS_breeze.Group.Point(), IProofUnit_serialized.R)
		}
		err = json.Unmarshal(IProofUnit_serialized.B_i, b_i_tmp)
		b_i = MerkleBranch{
			Branch:    b_i_tmp.Branch,
			Idxresult: b_i_tmp.Idxresult,
		}
		IProof = &IProofUnit{
			a_only:  a_only,
			a_tilde: a_tilde,
			L:       L,
			R:       R,
			z:       IProofUnit_serialized.Z,
			b_i:     b_i,
		}
		return *IProof
	}
	return *IProof
}

func (r *PhiElement) Serialize_PhiElement() ([]byte, error) {
	var Proof_Serialize [][]byte
	for i := 0; i < len(r.IProof); i++ {
		//fmt.Println("PhiElement", r.IProof[i])
		Proof_Serialize_tmp, _ := r.IProof[i].Serialize_IProofUnit()
		//fmt.Println("Serialize_PhiElement", Proof_Serialize_tmp)
		Proof_Serialize = append(Proof_Serialize, Proof_Serialize_tmp)
	}
	serilize_D_hat, _ := cryptolib.SerilizePoint(r.D_hat)
	serilize_V_D_i, _ := cryptolib.SerializeScalar(r.V_D_i)
	PhiElement_Serialize := &Phi_Element_Bytes{
		IProof: Proof_Serialize,
		D_hat:  serilize_D_hat,
		V_D_i:  serilize_V_D_i,
	}
	json_PhiElement, err := json.Marshal(PhiElement_Serialize)
	if err != nil {
		return []byte(""), err
	}
	return json_PhiElement, nil
}

func Deserialize_PhiElement(Phi_input []byte) PhiElement {
	var serilized_phi_k = new(Phi_Element_Bytes)
	var Phi_k = new(PhiElement)
	var deserilized_iproofunit []IProofUnit
	err := json.Unmarshal(Phi_input, &serilized_phi_k)
	if err == nil {
		deserialize_D_hat, _ := cryptolib.DeserializePoint(CRS_breeze.Group.Point(), serilized_phi_k.D_hat)
		deserialize_V_D_i, _ := cryptolib.DeserializeScalar(CRS_breeze.Group.Scalar(), serilized_phi_k.V_D_i)
		for i := 0; i < len(serilized_phi_k.IProof); i++ {
			//fmt.Println("Serialized PhiElement", serilized_phi_k.IProof[i])
			deserilized_iproofunit_tmp := Deserialize_IProofUnit(serilized_phi_k.IProof[i])
			//fmt.Println("DeSerialized PhiElement", deserilized_iproofunit_tmp)
			deserilized_iproofunit = append(deserilized_iproofunit, deserilized_iproofunit_tmp)
		}
		Phi_k = &PhiElement{
			IProof: deserilized_iproofunit,
			D_hat:  deserialize_D_hat,
			V_D_i:  deserialize_V_D_i,
		}
		return *Phi_k
	}
	return *Phi_k
}

func (r *Witness_Breeze) Serialize_R_Witness() ([]byte, error) {
	serilize_polycommit, _ := cryptolib.SerilizePoint(r.PolyCommit)
	witness := &Witness_Breeze_Bytes{
		PolyCommit:   serilize_polycommit,
		MerkleBranch: r.MerkleBranch,
		MerkleIndex:  r.MerkleIndex,
	}
	json_witness, err := json.Marshal(witness)

	if err != nil {
		return []byte(""), err
	}
	return json_witness, nil
}

func Deserilize_R_Witness(witnessBytesInput []byte) Witness_Breeze {
	var Witness_BreezeBytes = new(Witness_Breeze_Bytes)
	var Breeze_Witness = new(Witness_Breeze)
	err := json.Unmarshal(witnessBytesInput, &Witness_BreezeBytes)
	if err == nil {
		var PolyCommit_deserilize kyber.Point
		PolyCommit_deserilize, _ = cryptolib.DeserializePoint(CRS_breeze.Group.Point(), Witness_BreezeBytes.PolyCommit)
		Breeze_Witness = &Witness_Breeze{
			PolyCommit:   PolyCommit_deserilize,
			MerkleBranch: Witness_BreezeBytes.MerkleBranch,
			MerkleIndex:  Witness_BreezeBytes.MerkleIndex,
		}
		return *Breeze_Witness
	}

	return *Breeze_Witness
}

func (r *Breeze_SetSend) Serialize_Breeze_SetSend() ([]byte, error) {
	var err error
	var R_hat_tmp []byte
	R_hat_Serialized := make([][]byte, 0)
	for i := 0; i < len(r.R_hat); i++ {
		if r.R_hat[i] != nil {
			R_hat_tmp, err = cryptolib.SerilizePoint(r.R_hat[i])
			if err != nil {
				return nil, err
			}
		}
		R_hat_Serialized = append(R_hat_Serialized, R_hat_tmp)
	}
	var R_Witness_tmp []byte
	R_Witness_Serialized := make([][]byte, 0)
	for i := 0; i < len(r.R_Witness); i++ {
		R_Witness_tmp, _ = r.R_Witness[i].Serialize_R_Witness()
		R_Witness_Serialized = append(R_Witness_Serialized, R_Witness_tmp)
	}
	var Y_k_temp []byte
	Y_k_Serialized := make([][]byte, 0)
	for i := 0; i < len(r.Y_k); i++ {
		Y_k_temp, _ = cryptolib.SerializeScalar(r.Y_k[i])
		Y_k_Serialized = append(Y_k_Serialized, Y_k_temp)
	}
	var Phi_Element_Serialized []byte
	Phi_Element_Serialized, _ = r.Phi_k.Serialize_PhiElement()
	set_breeze_send := &Set_BreezeSendBytes{
		C:         r.C,
		R_hat:     R_hat_Serialized,
		R_Witness: R_Witness_Serialized,
		Y_k:       Y_k_Serialized,
		Phi_k:     Phi_Element_Serialized,
	}
	json_setbreezesend, err := json.Marshal(set_breeze_send)

	if err != nil {
		return []byte(""), err
	}
	return json_setbreezesend, nil
}

func Deserialize_Breeze_SetSend(Set_BreezeSendBytesinput []byte) Breeze_SetSend {
	var setSendBytes = new(Set_BreezeSendBytes)
	var setSend = new(Breeze_SetSend)
	err := json.Unmarshal(Set_BreezeSendBytesinput, &setSendBytes)
	if err == nil {
		deserilized_R_hat := make([]kyber.Point, len(setSendBytes.R_hat))
		for i := 0; i < len(setSendBytes.R_hat); i++ {
			deserilized_R_hat_tmp, _ := cryptolib.DeserializePoint(CRS_breeze.Group.Point(), setSendBytes.R_hat[i])
			deserilized_R_hat[i] = deserilized_R_hat_tmp.Clone()
		}
		deserilized_R_witness := make([]Witness_Breeze, len(setSendBytes.R_Witness))
		for i := 0; i < len(setSendBytes.R_Witness); i++ {
			deserilized_R_witness_tmp := Deserilize_R_Witness(setSendBytes.R_Witness[i])
			deserilized_R_witness[i] = deserilized_R_witness_tmp
		}
		deserilized_Y_K := make([]kyber.Scalar, len(setSendBytes.Y_k))
		for i := 0; i < len(setSendBytes.Y_k); i++ {
			deserilized_Y_K_tmp, _ := cryptolib.DeserializeScalar(CRS_breeze.Group.Scalar(), setSendBytes.Y_k[i])
			deserilized_Y_K[i] = deserilized_Y_K_tmp
		}
		var deserilized_phi_k PhiElement
		deserilized_phi_k = Deserialize_PhiElement(setSendBytes.Phi_k)
		setSend = &Breeze_SetSend{
			C:         setSendBytes.C,
			R_hat:     deserilized_R_hat,
			R_Witness: deserilized_R_witness,
			Y_k:       deserilized_Y_K,
			Phi_k:     deserilized_phi_k,
		}
		return *setSend
	}
	return *setSend
}

func (r *Breeze_Reply) Serialize_Breeze_Reply() ([]byte, error) {
	var err error
	var Public_byte []byte
	Public_byte, err = cryptolib.SerilizePoint(r.Public)
	set_breeze_reply := &Breeze_Reply_Bytes{
		C:      r.C,
		Sign:   r.Sign,
		Public: Public_byte,
	}
	json_setbreezereply, err := json.Marshal(set_breeze_reply)
	if err != nil {
		return []byte(""), err
	}
	return json_setbreezereply, nil
}

func Deserialize_Breeze_Reply(ReplyBytesinput []byte) Breeze_Reply {
	var ReplyBytes = new(Breeze_Reply_Bytes)
	var Public kyber.Point
	var Reply_Info = new(Breeze_Reply)
	err := json.Unmarshal(ReplyBytesinput, &ReplyBytes)
	if err == nil {
		Public, _ = cryptolib.DeserializePoint(CRS_breeze.Group.Point(), ReplyBytes.Public)
		Reply_Info = &Breeze_Reply{
			C:      ReplyBytes.C,
			Sign:   ReplyBytes.Sign,
			Public: Public,
		}
		return *Reply_Info
	}
	return *Reply_Info
}

func (r *Breeze_Comfirm) Serialize_Breeze_Comfirm() ([]byte, error) {
	var err error
	var Public_byte [][]byte
	var Public_tmp []byte
	for i := 0; i < len(r.Public); i++ {
		if r.Public[i] == nil {
			Public_tmp = []byte("nil")
		} else {
			Public_tmp, _ = cryptolib.SerilizePoint(r.Public[i])
		}
		Public_byte = append(Public_byte, Public_tmp)
	}
	set_breeze_confirm := &Breeze_Comfirm_Bytes{
		C:      r.C,
		Sign:   r.Sign,
		Public: Public_byte,
	}
	json_setbreezeconfirm, err := json.Marshal(set_breeze_confirm)
	if err != nil {
		return []byte(""), err
	}
	return json_setbreezeconfirm, nil
}

func Deserialize_Breeze_Confirm(ConfirmBytesinput []byte) Breeze_Comfirm {
	var ConfirmBytes = new(Breeze_Comfirm_Bytes)
	var Public []kyber.Point
	var Confirm_Info = new(Breeze_Comfirm)
	var Public_tmp kyber.Point
	var nil_byte = []byte("nil")
	err := json.Unmarshal(ConfirmBytesinput, &ConfirmBytes)
	if err == nil {
		for i := 0; i < len(ConfirmBytes.Public); i++ {
			if bytes.Equal(nil_byte, ConfirmBytes.Public[i]) {
				Public_tmp = nil
			} else {
				Public_tmp, _ = cryptolib.DeserializePoint(CRS_breeze.Group.Point(), ConfirmBytes.Public[i])
			}
			Public = append(Public, Public_tmp)
		}
		Confirm_Info = &Breeze_Comfirm{
			C:      ConfirmBytes.C,
			Sign:   ConfirmBytes.Sign,
			Public: Public,
		}
		return *Confirm_Info
	}
	return *Confirm_Info
}
