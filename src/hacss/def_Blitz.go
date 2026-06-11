package hacss

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"go.dedis.ch/kyber/v3"
	"hacss/src/cryptolib"
	"io"
	"log"
)

var blitzSetSendBinaryMagic = []byte{'B', 'S', 'S', '1'}
var blitzSetEchoBinaryMagic = []byte{'B', 'S', 'E', '1'}

type EncodedPolyBytes struct {
	CoeffEnc [][]byte
}

type Blitz_SetSendBytes struct {
	C         []byte
	Branches  [][][]byte
	Idxresult [][]int64

	F_hat [][]byte
	S_hat [][]byte
	EncF  []EncodedPolyBytes

	Y_S_j   [][]byte
	Phi_S_j []byte

	EchoForward []Blitz_EchoForwardBytes
}

type Blitz_EchoForwardBytes struct {
	S_hat_new [][]byte `json:",omitempty"`
	Y_new     [][]byte
	Phi_new   []byte
}

type Blitz_SetEchoBytes struct {
	C         []byte
	Branches  [][][]byte
	Idxresult [][]int64

	F_hat     [][]byte
	S_hat_new [][]byte
	EncF      []EncodedPolyBytes

	Y_new   [][]byte
	Phi_new []byte
}

type Blitz_SetReadyBytes struct {
	C []byte
}

type Blitz_ReconstructShareBytes struct {
	TargetSlots []int
	C           []byte
	Branches    [][][]byte
	Idxresult   [][]int64

	F_hat [][]byte
	S_hat [][]byte
	EncF  []EncodedPolyBytes

	Y_S_j   [][]byte
	Phi_S_j []byte
}

// BlitzSetSendSerializationCommon contains the byte representation of fields
// shared by every receiver-specific SEND message from one dealer invocation.
// Reusing it avoids serializing the same curve points n times.
type BlitzSetSendSerializationCommon struct {
	FHat            [][]byte
	SHat            [][]byte
	EncF            []EncodedPolyBytes
	EchoForwardSHat [][][]byte
}

type BlitzSetEchoSerializationCommon struct {
	FHat    [][]byte
	EncF    []EncodedPolyBytes
	SHatNew [][][]byte
}

func PrepareBlitzSetSendSerializationCommon(
	fHat []kyber.Point,
	sHat []kyber.Point,
	encF []EncodedPoly,
	echoForwardSHat [][]kyber.Point,
) (BlitzSetSendSerializationCommon, error) {
	fHatBytes, err := SerializePointSlice(fHat)
	if err != nil {
		return BlitzSetSendSerializationCommon{}, err
	}
	sHatBytes, err := SerializePointSlice(sHat)
	if err != nil {
		return BlitzSetSendSerializationCommon{}, err
	}
	encFBytes, err := SerializeEncodedPolySlice(encF)
	if err != nil {
		return BlitzSetSendSerializationCommon{}, err
	}

	echoForwardSHatBytes := make([][][]byte, len(echoForwardSHat))
	for i := range echoForwardSHat {
		echoForwardSHatBytes[i], err = SerializePointSlice(echoForwardSHat[i])
		if err != nil {
			return BlitzSetSendSerializationCommon{}, err
		}
	}

	return BlitzSetSendSerializationCommon{
		FHat:            fHatBytes,
		SHat:            sHatBytes,
		EncF:            encFBytes,
		EchoForwardSHat: echoForwardSHatBytes,
	}, nil
}

func PrepareBlitzSetEchoSerializationCommon(
	fHat []kyber.Point,
	encF []EncodedPoly,
	sHatNewByTarget [][]kyber.Point,
) (BlitzSetEchoSerializationCommon, error) {
	fHatBytes, err := SerializePointSlice(fHat)
	if err != nil {
		return BlitzSetEchoSerializationCommon{}, err
	}
	encFBytes, err := SerializeEncodedPolySlice(encF)
	if err != nil {
		return BlitzSetEchoSerializationCommon{}, err
	}

	sHatNewBytes := make([][][]byte, len(sHatNewByTarget))
	for i := range sHatNewByTarget {
		sHatNewBytes[i], err = SerializePointSlice(sHatNewByTarget[i])
		if err != nil {
			return BlitzSetEchoSerializationCommon{}, err
		}
	}

	return BlitzSetEchoSerializationCommon{
		FHat:    fHatBytes,
		EncF:    encFBytes,
		SHatNew: sHatNewBytes,
	}, nil
}

func SerializeBlitzEchoForwardSlice(forwards []Blitz_EchoForward) ([]Blitz_EchoForwardBytes, error) {
	sHatBytes := make([][][]byte, len(forwards))
	var err error
	for i := range forwards {
		sHatBytes[i], err = SerializePointSlice(forwards[i].S_hat_new)
		if err != nil {
			return nil, err
		}
	}
	return serializeBlitzEchoForwardSliceWithSHat(forwards, sHatBytes)
}

func serializeBlitzEchoForwardSliceWithSHat(
	forwards []Blitz_EchoForward,
	sHatBytes [][][]byte,
) ([]Blitz_EchoForwardBytes, error) {
	if len(forwards) != len(sHatBytes) {
		return nil, fmt.Errorf("echo-forward common S_hat length mismatch: forwards=%d common=%d", len(forwards), len(sHatBytes))
	}

	res := make([]Blitz_EchoForwardBytes, len(forwards))
	for i := 0; i < len(forwards); i++ {
		yBytes, err := SerializeScalarSlice(forwards[i].Y_new)
		if err != nil {
			return nil, err
		}
		phiBytes, err := forwards[i].Phi_new.Serialize_PhiElement()
		if err != nil {
			return nil, err
		}
		res[i] = Blitz_EchoForwardBytes{
			S_hat_new: sHatBytes[i],
			Y_new:     yBytes,
			Phi_new:   phiBytes,
		}
	}
	return res, nil
}

func DeserializeBlitzEchoForwardSlice(group kyber.Group, data []Blitz_EchoForwardBytes) ([]Blitz_EchoForward, error) {
	res := make([]Blitz_EchoForward, len(data))
	for i := 0; i < len(data); i++ {
		var sHat []kyber.Point
		var err error
		if len(data[i].S_hat_new) > 0 {
			sHat, err = DeserializePointSlice(group, data[i].S_hat_new)
			if err != nil {
				return nil, err
			}
		}
		yNew, err := DeserializeScalarSlice(group, data[i].Y_new)
		if err != nil {
			return nil, err
		}
		phiNew := Deserialize_PhiElement_WithGroup(group, data[i].Phi_new)
		res[i] = Blitz_EchoForward{
			S_hat_new: sHat,
			Y_new:     yNew,
			Phi_new:   phiNew,
		}
	}
	return res, nil
}

func SerializePointSlice(points []kyber.Point) ([][]byte, error) {
	res := make([][]byte, len(points))

	for i := 0; i < len(points); i++ {
		if points[i] == nil {
			res[i] = []byte("nil")
			continue
		}

		tmp, err := cryptolib.SerilizePoint(points[i])
		if err != nil {
			return nil, err
		}
		res[i] = tmp
	}

	return res, nil
}

func DeserializePointSlice(group kyber.Group, data [][]byte) ([]kyber.Point, error) {
	res := make([]kyber.Point, len(data))

	for i := 0; i < len(data); i++ {
		if string(data[i]) == "nil" {
			res[i] = nil
			continue
		}

		tmp, err := cryptolib.DeserializePoint(group.Point(), data[i])
		if err != nil {
			return nil, err
		}
		res[i] = tmp
	}

	return res, nil
}

func SerializeScalarSlice(scalars []kyber.Scalar) ([][]byte, error) {
	res := make([][]byte, len(scalars))

	for i := 0; i < len(scalars); i++ {
		tmp, err := cryptolib.SerializeScalar(scalars[i])
		if err != nil {
			return nil, err
		}
		res[i] = tmp
	}

	return res, nil
}

func DeserializeScalarSlice(group kyber.Group, data [][]byte) ([]kyber.Scalar, error) {
	res := make([]kyber.Scalar, len(data))

	for i := 0; i < len(data); i++ {
		tmp, err := cryptolib.DeserializeScalar(group.Scalar(), data[i])
		if err != nil {
			return nil, err
		}
		res[i] = tmp
	}

	return res, nil
}

func SerializeEncodedPolySlice(encF []EncodedPoly) ([]EncodedPolyBytes, error) {
	res := make([]EncodedPolyBytes, len(encF))

	for i := 0; i < len(encF); i++ {
		coeffBytes, err := SerializePointSlice(encF[i].CoeffEnc)
		if err != nil {
			return nil, err
		}

		res[i] = EncodedPolyBytes{
			CoeffEnc: coeffBytes,
		}
	}

	return res, nil
}

func DeserializeEncodedPolySlice(group kyber.Group, data []EncodedPolyBytes) ([]EncodedPoly, error) {
	res := make([]EncodedPoly, len(data))

	for i := 0; i < len(data); i++ {
		coeffPoints, err := DeserializePointSlice(group, data[i].CoeffEnc)
		if err != nil {
			return nil, err
		}

		res[i] = EncodedPoly{
			CoeffEnc: coeffPoints,
		}
	}

	return res, nil
}

func (r *Blitz_SetSend) Serialize_Blitz_SetSend() ([]byte, error) {
	echoForwardSHat := make([][]kyber.Point, len(r.EchoForward))
	for i := range r.EchoForward {
		echoForwardSHat[i] = r.EchoForward[i].S_hat_new
	}
	common, err := PrepareBlitzSetSendSerializationCommon(r.F_hat, r.S_hat, r.EncF, echoForwardSHat)
	if err != nil {
		return nil, err
	}
	return r.Serialize_Blitz_SetSendWithCommon(common)
}

func (r *Blitz_SetSend) Serialize_Blitz_SetSendWithCommon(common BlitzSetSendSerializationCommon) ([]byte, error) {
	return r.serializeBlitzSetSendWithCommonSHat(common, common.EchoForwardSHat)
}

func (r *Blitz_SetSend) Serialize_Blitz_SetSendCompactForwardSHat(common BlitzSetSendSerializationCommon) ([]byte, error) {
	return r.serializeBlitzSetSendWithCommonSHat(common, make([][][]byte, len(r.EchoForward)))
}

func (r *Blitz_SetSend) serializeBlitzSetSendWithCommonSHat(common BlitzSetSendSerializationCommon, echoForwardSHat [][][]byte) ([]byte, error) {
	ySBytes, err := SerializeScalarSlice(r.Y_S_j)
	if err != nil {
		return nil, err
	}

	phiSBytes, err := r.Phi_S_j.Serialize_PhiElement()
	if err != nil {
		return nil, err
	}

	echoForwardBytes, err := serializeBlitzEchoForwardSliceWithSHat(r.EchoForward, echoForwardSHat)
	if err != nil {
		return nil, err
	}

	msg := &Blitz_SetSendBytes{
		C:         r.C,
		Branches:  r.branches,
		Idxresult: r.idxresult,

		F_hat: common.FHat,
		S_hat: common.SHat,
		EncF:  common.EncF,

		Y_S_j:   ySBytes,
		Phi_S_j: phiSBytes,

		EchoForward: echoForwardBytes,
	}

	return encodeBlitzSetSendBytesBinary(msg)
}

func Deserialize_Blitz_SetSend(
	group kyber.Group,
	input []byte,
) (Blitz_SetSend, error) {
	var msgBytes Blitz_SetSendBytes

	if bytes.HasPrefix(input, blitzSetSendBinaryMagic) {
		decoded, err := decodeBlitzSetSendBytesBinary(input)
		if err != nil {
			return Blitz_SetSend{}, err
		}
		msgBytes = decoded
	} else {
		if err := json.Unmarshal(input, &msgBytes); err != nil {
			return Blitz_SetSend{}, err
		}
	}

	fHat, err := DeserializePointSlice(group, msgBytes.F_hat)
	if err != nil {
		return Blitz_SetSend{}, err
	}

	sHat, err := DeserializePointSlice(group, msgBytes.S_hat)
	if err != nil {
		return Blitz_SetSend{}, err
	}

	encF, err := DeserializeEncodedPolySlice(group, msgBytes.EncF)
	if err != nil {
		return Blitz_SetSend{}, err
	}

	yS, err := DeserializeScalarSlice(group, msgBytes.Y_S_j)
	if err != nil {
		return Blitz_SetSend{}, err
	}

	phiS := Deserialize_PhiElement_WithGroup(group, msgBytes.Phi_S_j)

	echoForward, err := DeserializeBlitzEchoForwardSlice(group, msgBytes.EchoForward)
	if err != nil {
		return Blitz_SetSend{}, err
	}
	if len(echoForward) > 0 && len(sHat) >= len(echoForward) && len(sHat)%len(echoForward) == 0 {
		L := len(sHat) / len(echoForward)
		for target := range echoForward {
			if len(echoForward[target].S_hat_new) == 0 {
				echoForward[target].S_hat_new = ExtractSHatForParty(sHat, target, L)
			}
		}
	}
	return Blitz_SetSend{
		C:         msgBytes.C,
		branches:  msgBytes.Branches,
		idxresult: msgBytes.Idxresult,

		F_hat: fHat,
		S_hat: sHat,
		EncF:  encF,

		Y_S_j:   yS,
		Phi_S_j: phiS,

		EchoForward: echoForward,
	}, nil
}

func writeUint32(buf *bytes.Buffer, v int) error {
	return binary.Write(buf, binary.LittleEndian, uint32(v))
}

func readUint32(r *bytes.Reader) (int, error) {
	var v uint32
	if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
		return 0, err
	}
	return int(v), nil
}

func writeBytes(buf *bytes.Buffer, b []byte) error {
	if err := writeUint32(buf, len(b)); err != nil {
		return err
	}
	_, err := buf.Write(b)
	return err
}

func readBytes(r *bytes.Reader) ([]byte, error) {
	n, err := readUint32(r)
	if err != nil {
		return nil, err
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}

func writeBytes2D(buf *bytes.Buffer, data [][]byte) error {
	if err := writeUint32(buf, len(data)); err != nil {
		return err
	}
	for _, item := range data {
		if err := writeBytes(buf, item); err != nil {
			return err
		}
	}
	return nil
}

func readBytes2D(r *bytes.Reader) ([][]byte, error) {
	n, err := readUint32(r)
	if err != nil {
		return nil, err
	}
	res := make([][]byte, n)
	for i := 0; i < n; i++ {
		res[i], err = readBytes(r)
		if err != nil {
			return nil, err
		}
	}
	return res, nil
}

func writeBytes3D(buf *bytes.Buffer, data [][][]byte) error {
	if err := writeUint32(buf, len(data)); err != nil {
		return err
	}
	for _, item := range data {
		if err := writeBytes2D(buf, item); err != nil {
			return err
		}
	}
	return nil
}

func readBytes3D(r *bytes.Reader) ([][][]byte, error) {
	n, err := readUint32(r)
	if err != nil {
		return nil, err
	}
	res := make([][][]byte, n)
	for i := 0; i < n; i++ {
		res[i], err = readBytes2D(r)
		if err != nil {
			return nil, err
		}
	}
	return res, nil
}

func writeInt64s(buf *bytes.Buffer, data []int64) error {
	if err := writeUint32(buf, len(data)); err != nil {
		return err
	}
	for _, v := range data {
		if err := binary.Write(buf, binary.LittleEndian, v); err != nil {
			return err
		}
	}
	return nil
}

func readInt64s(r *bytes.Reader) ([]int64, error) {
	n, err := readUint32(r)
	if err != nil {
		return nil, err
	}
	res := make([]int64, n)
	for i := 0; i < n; i++ {
		if err := binary.Read(r, binary.LittleEndian, &res[i]); err != nil {
			return nil, err
		}
	}
	return res, nil
}

func writeInt64s2D(buf *bytes.Buffer, data [][]int64) error {
	if err := writeUint32(buf, len(data)); err != nil {
		return err
	}
	for _, item := range data {
		if err := writeInt64s(buf, item); err != nil {
			return err
		}
	}
	return nil
}

func readInt64s2D(r *bytes.Reader) ([][]int64, error) {
	n, err := readUint32(r)
	if err != nil {
		return nil, err
	}
	res := make([][]int64, n)
	for i := 0; i < n; i++ {
		res[i], err = readInt64s(r)
		if err != nil {
			return nil, err
		}
	}
	return res, nil
}

func writeEncodedPolyBytes(buf *bytes.Buffer, data []EncodedPolyBytes) error {
	if err := writeUint32(buf, len(data)); err != nil {
		return err
	}
	for _, poly := range data {
		if err := writeBytes2D(buf, poly.CoeffEnc); err != nil {
			return err
		}
	}
	return nil
}

func readEncodedPolyBytes(r *bytes.Reader) ([]EncodedPolyBytes, error) {
	n, err := readUint32(r)
	if err != nil {
		return nil, err
	}
	res := make([]EncodedPolyBytes, n)
	for i := 0; i < n; i++ {
		res[i].CoeffEnc, err = readBytes2D(r)
		if err != nil {
			return nil, err
		}
	}
	return res, nil
}

func writeEchoForwardBytes(buf *bytes.Buffer, data []Blitz_EchoForwardBytes) error {
	if err := writeUint32(buf, len(data)); err != nil {
		return err
	}
	for _, item := range data {
		if err := writeBytes2D(buf, item.S_hat_new); err != nil {
			return err
		}
		if err := writeBytes2D(buf, item.Y_new); err != nil {
			return err
		}
		if err := writeBytes(buf, item.Phi_new); err != nil {
			return err
		}
	}
	return nil
}

func readEchoForwardBytes(r *bytes.Reader) ([]Blitz_EchoForwardBytes, error) {
	n, err := readUint32(r)
	if err != nil {
		return nil, err
	}
	res := make([]Blitz_EchoForwardBytes, n)
	for i := 0; i < n; i++ {
		res[i].S_hat_new, err = readBytes2D(r)
		if err != nil {
			return nil, err
		}
		res[i].Y_new, err = readBytes2D(r)
		if err != nil {
			return nil, err
		}
		res[i].Phi_new, err = readBytes(r)
		if err != nil {
			return nil, err
		}
	}
	return res, nil
}

func encodeBlitzSetSendBytesBinary(msg *Blitz_SetSendBytes) ([]byte, error) {
	buf := bytes.NewBuffer(make([]byte, 0, 64*1024))
	buf.Write(blitzSetSendBinaryMagic)
	if err := writeBytes(buf, msg.C); err != nil {
		return nil, err
	}
	if err := writeBytes3D(buf, msg.Branches); err != nil {
		return nil, err
	}
	if err := writeInt64s2D(buf, msg.Idxresult); err != nil {
		return nil, err
	}
	if err := writeBytes2D(buf, msg.F_hat); err != nil {
		return nil, err
	}
	if err := writeBytes2D(buf, msg.S_hat); err != nil {
		return nil, err
	}
	if err := writeEncodedPolyBytes(buf, msg.EncF); err != nil {
		return nil, err
	}
	if err := writeBytes2D(buf, msg.Y_S_j); err != nil {
		return nil, err
	}
	if err := writeBytes(buf, msg.Phi_S_j); err != nil {
		return nil, err
	}
	if err := writeEchoForwardBytes(buf, msg.EchoForward); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodeBlitzSetSendBytesBinary(input []byte) (Blitz_SetSendBytes, error) {
	r := bytes.NewReader(input[len(blitzSetSendBinaryMagic):])
	var msg Blitz_SetSendBytes
	var err error
	if msg.C, err = readBytes(r); err != nil {
		return msg, err
	}
	if msg.Branches, err = readBytes3D(r); err != nil {
		return msg, err
	}
	if msg.Idxresult, err = readInt64s2D(r); err != nil {
		return msg, err
	}
	if msg.F_hat, err = readBytes2D(r); err != nil {
		return msg, err
	}
	if msg.S_hat, err = readBytes2D(r); err != nil {
		return msg, err
	}
	if msg.EncF, err = readEncodedPolyBytes(r); err != nil {
		return msg, err
	}
	if msg.Y_S_j, err = readBytes2D(r); err != nil {
		return msg, err
	}
	if msg.Phi_S_j, err = readBytes(r); err != nil {
		return msg, err
	}
	if msg.EchoForward, err = readEchoForwardBytes(r); err != nil {
		return msg, err
	}
	return msg, nil
}

func encodeBlitzSetEchoBytesBinary(msg *Blitz_SetEchoBytes) ([]byte, error) {
	buf := bytes.NewBuffer(make([]byte, 0, 32*1024))
	buf.Write(blitzSetEchoBinaryMagic)
	if err := writeBytes(buf, msg.C); err != nil {
		return nil, err
	}
	if err := writeBytes3D(buf, msg.Branches); err != nil {
		return nil, err
	}
	if err := writeInt64s2D(buf, msg.Idxresult); err != nil {
		return nil, err
	}
	if err := writeBytes2D(buf, msg.F_hat); err != nil {
		return nil, err
	}
	if err := writeBytes2D(buf, msg.S_hat_new); err != nil {
		return nil, err
	}
	if err := writeEncodedPolyBytes(buf, msg.EncF); err != nil {
		return nil, err
	}
	if err := writeBytes2D(buf, msg.Y_new); err != nil {
		return nil, err
	}
	if err := writeBytes(buf, msg.Phi_new); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodeBlitzSetEchoBytesBinary(input []byte) (Blitz_SetEchoBytes, error) {
	r := bytes.NewReader(input[len(blitzSetEchoBinaryMagic):])
	var msg Blitz_SetEchoBytes
	var err error
	if msg.C, err = readBytes(r); err != nil {
		return msg, err
	}
	if msg.Branches, err = readBytes3D(r); err != nil {
		return msg, err
	}
	if msg.Idxresult, err = readInt64s2D(r); err != nil {
		return msg, err
	}
	if msg.F_hat, err = readBytes2D(r); err != nil {
		return msg, err
	}
	if msg.S_hat_new, err = readBytes2D(r); err != nil {
		return msg, err
	}
	if msg.EncF, err = readEncodedPolyBytes(r); err != nil {
		return msg, err
	}
	if msg.Y_new, err = readBytes2D(r); err != nil {
		return msg, err
	}
	if msg.Phi_new, err = readBytes(r); err != nil {
		return msg, err
	}
	return msg, nil
}

// Deserialize_PhiElement_WithGroup deserializes PhiElement with an explicit group.
// This is used by the new Blitz implementation because it uses bn256.G1()
// instead of the old global CRS_blitz.Group.
func Deserialize_PhiElement_WithGroup(group kyber.Group, Phi_input []byte) PhiElement {
	var serializedPhi = new(Phi_Element_Bytes)
	var phi PhiElement
	var deserializedIProof []IProofUnit

	err := json.Unmarshal(Phi_input, &serializedPhi)
	if err != nil {
		log.Printf("[Blitz][Deserialize] failed to unmarshal PhiElement: %v", err)
		return phi
	}

	deserialize_D_hat, err := cryptolib.DeserializePoint(group.Point(), serializedPhi.D_hat)
	if err != nil {
		log.Printf("[Blitz][Deserialize] failed to deserialize PhiElement.D_hat: %v", err)
		return phi
	}

	deserialize_V_D_i, err := cryptolib.DeserializeScalar(group.Scalar(), serializedPhi.V_D_i)
	if err != nil {
		log.Printf("[Blitz][Deserialize] failed to deserialize PhiElement.V_D_i: %v", err)
		return phi
	}

	for i := 0; i < len(serializedPhi.IProof); i++ {
		ip := Deserialize_IProofUnit_WithGroup(group, serializedPhi.IProof[i])
		deserializedIProof = append(deserializedIProof, ip)
	}

	phi = PhiElement{
		IProof: deserializedIProof,
		D_hat:  deserialize_D_hat,
		V_D_i:  deserialize_V_D_i,
	}

	return phi
}

// Deserialize_IProofUnit_WithGroup deserializes IProofUnit with an explicit group.
// It keeps the same sentinel values as the old Deserialize_IProofUnit_Blitz:
//
//	A_only  == "0" => zero scalar
//	A_tilde == "1" => zero scalar
//	L       == "2" => null point
//	R       == "3" => null point
func Deserialize_IProofUnit_WithGroup(group kyber.Group, IProofUnit_byte []byte) IProofUnit {
	var serialized = new(IProofUnit_Bytes)
	var ip IProofUnit

	err := json.Unmarshal(IProofUnit_byte, &serialized)
	if err != nil {
		log.Printf("[Blitz][Deserialize] failed to unmarshal IProofUnit: %v", err)
		return ip
	}

	var aOnly kyber.Scalar
	var aTilde kyber.Scalar
	var LPoint kyber.Point
	var RPoint kyber.Point

	if bytes.Equal(serialized.A_only, []byte("0")) {
		aOnly = group.Scalar().Zero()
	} else {
		tmp, err := cryptolib.DeserializeScalar(group.Scalar(), serialized.A_only)
		if err != nil {
			log.Printf("[Blitz][Deserialize] failed to deserialize IProofUnit.a_only: %v", err)
			return ip
		}
		aOnly = tmp
	}

	if bytes.Equal(serialized.A_tilde, []byte("1")) {
		aTilde = group.Scalar().Zero()
	} else {
		tmp, err := cryptolib.DeserializeScalar(group.Scalar(), serialized.A_tilde)
		if err != nil {
			log.Printf("[Blitz][Deserialize] failed to deserialize IProofUnit.a_tilde: %v", err)
			return ip
		}
		aTilde = tmp
	}

	if bytes.Equal(serialized.L, []byte("2")) {
		LPoint = group.Point().Null()
	} else {
		tmp, err := cryptolib.DeserializePoint(group.Point(), serialized.L)
		if err != nil {
			log.Printf("[Blitz][Deserialize] failed to deserialize IProofUnit.L: %v", err)
			return ip
		}
		LPoint = tmp
	}

	if bytes.Equal(serialized.R, []byte("3")) {
		RPoint = group.Point().Null()
	} else {
		tmp, err := cryptolib.DeserializePoint(group.Point(), serialized.R)
		if err != nil {
			log.Printf("[Blitz][Deserialize] failed to deserialize IProofUnit.R: %v", err)
			return ip
		}
		RPoint = tmp
	}

	var bTmp MerkleBranch
	err = json.Unmarshal(serialized.B_i, &bTmp)
	if err != nil {
		log.Printf("[Blitz][Deserialize] failed to unmarshal IProofUnit.b_i: %v", err)
		return ip
	}

	ip = IProofUnit{
		a_only:  aOnly,
		a_tilde: aTilde,
		L:       LPoint,
		R:       RPoint,
		z:       serialized.Z,
		b_i: MerkleBranch{
			Branch:    bTmp.Branch,
			Idxresult: bTmp.Idxresult,
		},
	}

	return ip
}

func (r *Blitz_SetReady) Serialize_Blitz_SetReady() ([]byte, error) {
	msg := &Blitz_SetReadyBytes{
		C: r.C,
	}

	return json.Marshal(msg)
}

func Deserialize_Blitz_SetReady(input []byte) (Blitz_SetReady, error) {
	var msgBytes Blitz_SetReadyBytes

	if err := json.Unmarshal(input, &msgBytes); err != nil {
		return Blitz_SetReady{}, err
	}

	return Blitz_SetReady{
		C: msgBytes.C,
	}, nil
}

func (r *Blitz_SetEcho) Serialize_Blitz_SetEcho() ([]byte, error) {
	fHatBytes, err := SerializePointSlice(r.F_hat)
	if err != nil {
		return nil, err
	}
	sHatNewBytes, err := SerializePointSlice(r.S_hat_new)
	if err != nil {
		return nil, err
	}
	encFBytes, err := SerializeEncodedPolySlice(r.EncF)
	if err != nil {
		return nil, err
	}
	yNewBytes, err := SerializeScalarSlice(r.Y_new)
	if err != nil {
		return nil, err
	}

	phiNewBytes, err := r.Phi_new.Serialize_PhiElement()
	if err != nil {
		return nil, err
	}

	msg := &Blitz_SetEchoBytes{
		C:         r.C,
		Branches:  r.branches,
		Idxresult: r.idxresult,

		F_hat:     fHatBytes,
		S_hat_new: sHatNewBytes,
		EncF:      encFBytes,

		Y_new:   yNewBytes,
		Phi_new: phiNewBytes,
	}

	return json.Marshal(msg)
}

func (r *Blitz_SetEcho) Serialize_Blitz_SetEchoWithCommon(common BlitzSetEchoSerializationCommon, target int) ([]byte, error) {
	if target < 0 || target >= len(common.SHatNew) {
		return nil, fmt.Errorf("echo common target out of range: target=%d common=%d", target, len(common.SHatNew))
	}

	yNewBytes, err := SerializeScalarSlice(r.Y_new)
	if err != nil {
		return nil, err
	}

	phiNewBytes, err := r.Phi_new.Serialize_PhiElement()
	if err != nil {
		return nil, err
	}

	msg := &Blitz_SetEchoBytes{
		C:         r.C,
		Branches:  r.branches,
		Idxresult: r.idxresult,

		F_hat:     common.FHat,
		S_hat_new: common.SHatNew[target],
		EncF:      common.EncF,

		Y_new:   yNewBytes,
		Phi_new: phiNewBytes,
	}

	return encodeBlitzSetEchoBytesBinary(msg)
}

func Deserialize_Blitz_SetEcho(
	group kyber.Group,
	input []byte,
) (Blitz_SetEcho, error) {
	var msgBytes Blitz_SetEchoBytes

	if bytes.HasPrefix(input, blitzSetEchoBinaryMagic) {
		decoded, err := decodeBlitzSetEchoBytesBinary(input)
		if err != nil {
			return Blitz_SetEcho{}, err
		}
		msgBytes = decoded
	} else {
		if err := json.Unmarshal(input, &msgBytes); err != nil {
			return Blitz_SetEcho{}, err
		}
	}

	fHat, err := DeserializePointSlice(group, msgBytes.F_hat)
	if err != nil {
		return Blitz_SetEcho{}, err
	}

	sHatNew, err := DeserializePointSlice(group, msgBytes.S_hat_new)
	if err != nil {
		return Blitz_SetEcho{}, err
	}

	encF, err := DeserializeEncodedPolySlice(group, msgBytes.EncF)
	if err != nil {
		return Blitz_SetEcho{}, err
	}

	yNew, err := DeserializeScalarSlice(group, msgBytes.Y_new)
	if err != nil {
		return Blitz_SetEcho{}, err
	}

	phiNew := Deserialize_PhiElement_WithGroup(group, msgBytes.Phi_new)

	return Blitz_SetEcho{
		C:         msgBytes.C,
		branches:  msgBytes.Branches,
		idxresult: msgBytes.Idxresult,

		F_hat:     fHat,
		S_hat_new: sHatNew,
		EncF:      encF,

		Y_new:   yNew,
		Phi_new: phiNew,
	}, nil
}

func (r *Blitz_ReconstructShare) Serialize_Blitz_ReconstructShare() ([]byte, error) {
	fHatBytes, err := SerializePointSlice(r.F_hat)
	if err != nil {
		return nil, err
	}

	sHatBytes, err := SerializePointSlice(r.S_hat)
	if err != nil {
		return nil, err
	}

	encFBytes, err := SerializeEncodedPolySlice(r.EncF)
	if err != nil {
		return nil, err
	}

	ySBytes, err := SerializeScalarSlice(r.Y_S_j)
	if err != nil {
		return nil, err
	}

	phiSBytes, err := r.Phi_S_j.Serialize_PhiElement()
	if err != nil {
		return nil, err
	}

	msg := &Blitz_ReconstructShareBytes{
		TargetSlots: r.TargetSlots,
		C:           r.C,
		Branches:    r.branches,
		Idxresult:   r.idxresult,

		F_hat: fHatBytes,
		S_hat: sHatBytes,
		EncF:  encFBytes,

		Y_S_j:   ySBytes,
		Phi_S_j: phiSBytes,
	}

	return json.Marshal(msg)
}

func Deserialize_Blitz_ReconstructShare(
	group kyber.Group,
	input []byte,
) (Blitz_ReconstructShare, error) {
	var msgBytes Blitz_ReconstructShareBytes

	if err := json.Unmarshal(input, &msgBytes); err != nil {
		return Blitz_ReconstructShare{}, err
	}

	fHat, err := DeserializePointSlice(group, msgBytes.F_hat)
	if err != nil {
		return Blitz_ReconstructShare{}, err
	}

	sHat, err := DeserializePointSlice(group, msgBytes.S_hat)
	if err != nil {
		return Blitz_ReconstructShare{}, err
	}

	encF, err := DeserializeEncodedPolySlice(group, msgBytes.EncF)
	if err != nil {
		return Blitz_ReconstructShare{}, err
	}

	yS, err := DeserializeScalarSlice(group, msgBytes.Y_S_j)
	if err != nil {
		return Blitz_ReconstructShare{}, err
	}

	phiS := Deserialize_PhiElement_WithGroup(group, msgBytes.Phi_S_j)

	return Blitz_ReconstructShare{
		TargetSlots: msgBytes.TargetSlots,
		C:           msgBytes.C,
		branches:    msgBytes.Branches,
		idxresult:   msgBytes.Idxresult,

		F_hat: fHat,
		S_hat: sHat,
		EncF:  encF,

		Y_S_j:   yS,
		Phi_S_j: phiS,
	}, nil
}
