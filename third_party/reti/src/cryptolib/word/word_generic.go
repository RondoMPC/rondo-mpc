//go:build !amd64

package word

func U64toByte_64(a uint64) (b []byte) {
	b = make([]byte, 8)
	b[0] = byte(a >> 56)
	b[1] = byte(a >> 48)
	b[2] = byte(a >> 40)
	b[3] = byte(a >> 32)
	b[4] = byte(a >> 24)
	b[5] = byte(a >> 16)
	b[6] = byte(a >> 8)
	b[7] = byte(a)
	return
}

func BytetoU64_64(a []byte) (b uint64) {
	b = uint64(a[0])<<56 | uint64(a[1])<<48 | uint64(a[2])<<40 | uint64(a[3])<<32 |
		uint64(a[4])<<24 | uint64(a[5])<<16 | uint64(a[6])<<8 | uint64(a[7])
	return
}

func U64toByte_256(a [4]uint64) (b []byte) {
	b = make([]byte, 32)
	for i := 0; i < 4; i++ {
		v := a[3-i]
		base := i * 8
		b[base+0] = byte(v >> 56)
		b[base+1] = byte(v >> 48)
		b[base+2] = byte(v >> 40)
		b[base+3] = byte(v >> 32)
		b[base+4] = byte(v >> 24)
		b[base+5] = byte(v >> 16)
		b[base+6] = byte(v >> 8)
		b[base+7] = byte(v)
	}
	return
}

func BytetoU64_256(x []byte) (y [4]uint64) {
	for i := 0; i < 4; i++ {
		base := i * 8
		y[3-i] = uint64(x[base+0])<<56 | uint64(x[base+1])<<48 | uint64(x[base+2])<<40 | uint64(x[base+3])<<32 |
			uint64(x[base+4])<<24 | uint64(x[base+5])<<16 | uint64(x[base+6])<<8 | uint64(x[base+7])
	}
	return
}

// b is explored with big-endian, a is little-endian for u32
func U32toByte_256(a [8]uint32) (b []byte) {
	b = make([]byte, 32)
	for i := 0; i < 8; i++ {
		v := a[7-i]
		base := i * 4
		b[base+0] = byte(v >> 24)
		b[base+1] = byte(v >> 16)
		b[base+2] = byte(v >> 8)
		b[base+3] = byte(v)
	}
	return
}

func BytetoU32_256(a []byte) (b [8]uint32) {
	for i := 0; i < 8; i++ {
		base := i * 4
		b[7-i] = uint32(a[base+0])<<24 | uint32(a[base+1])<<16 | uint32(a[base+2])<<8 | uint32(a[base+3])
	}
	return
}

func U64toU32_256(a [4]uint64) (b [8]uint32) {
	for i := 0; i < 4; i++ {
		v := a[i]
		b[7-(i*2)] = uint32(v)
		b[6-(i*2)] = uint32(v >> 32)
	}
	return
}

func U32toU64_256(a [8]uint32) (b [4]uint64) {
	for i := 0; i < 4; i++ {
		hi := uint64(a[i*2])
		lo := uint64(a[i*2+1])
		b[3-i] = lo | (hi << 32)
	}
	return
}

func U32toByte_128(a [4]uint32) (b []byte) {
	b = make([]byte, 16)
	for i := 0; i < 4; i++ {
		v := a[3-i]
		base := i * 4
		b[base+0] = byte(v >> 24)
		b[base+1] = byte(v >> 16)
		b[base+2] = byte(v >> 8)
		b[base+3] = byte(v)
	}
	return
}

func BytetoU32_128(a []byte) (b [4]uint32) {
	for i := 0; i < 4; i++ {
		base := i * 4
		b[3-i] = uint32(a[base+0])<<24 | uint32(a[base+1])<<16 | uint32(a[base+2])<<8 | uint32(a[base+3])
	}
	return
}

func BytetoU32_512(x []byte) (y [16]uint32) {
	for i := 0; i < 16; i++ {
		base := i * 4
		y[15-i] = uint32(x[base+0])<<24 | uint32(x[base+1])<<16 | uint32(x[base+2])<<8 | uint32(x[base+3])
	}
	return
}
