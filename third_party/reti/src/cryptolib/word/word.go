package word

func U16toByte_16(a uint16) (b []byte) {
	b = make([]byte, 2)
	b[0] = byte(a >> 8)
	b[1] = byte(a)
	return
}
func U32toByte_32(a uint32) (b []byte) {
	b = make([]byte, 4)
	b[0] = byte(a >> 24)
	b[1] = byte(a >> 16)
	b[2] = byte(a >> 8)
	b[3] = byte(a)
	return
}
func BytetoU32_32(a []byte) (b uint32) {
	b = uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])<<0
	return
}
