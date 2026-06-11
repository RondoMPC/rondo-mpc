package message

type TypeOfMessage int

const (
	ABA_ALL TypeOfMessage = iota + 1
	ABA_BVAL
	ABA_AUX
	ABA_CONF
	ABA_FINAL
	HACSS_ALL
	HACSS_SEND
	HACSS_ECHO
	HACSS_READY
	HACSS_RECONSTRUCT
	HotStuff_Msg
	Rondo_Msg
	BREEZE_ALL
	BREEZE_SHARE
	BREEZE_REPLY
	BREEZE_CONFIRM
	BREEZE_RECONSTRUCT
	BLITZ_ALL         TypeOfMessage = 100
	BLITZ_SEND        TypeOfMessage = 101
	BLITZ_ECHO        TypeOfMessage = 102
	BLITZ_READY       TypeOfMessage = 103
	BLITZ_RECONSTRUCT TypeOfMessage = 104

	ACRDS_ZERO2T     = 201
	ACRDS_MVBA_INPUT = 202

	TRIO_OPEN = 301
)

type ProtocolType int

const (
	RBC      ProtocolType = 1
	ABA      ProtocolType = 2
	ECRBC    ProtocolType = 3
	CBC      ProtocolType = 4
	EVCBC    ProtocolType = 5
	MVBA     ProtocolType = 6
	HACSS    ProtocolType = 7
	HotStuff ProtocolType = 8
	Rondo    ProtocolType = 9
	BREEZE   ProtocolType = 10
	BLITZ    ProtocolType = 11
)

type VCBCType int

const (
	DEFAULT_HASH VCBCType = 0
	MERKLE       VCBCType = 1
)
