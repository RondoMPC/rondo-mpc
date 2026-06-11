module hacss

go 1.24.0

toolchain go1.24.1

require reti v0.0.0

replace reti => ./third_party/reti

require (
	github.com/cbergoon/merkletree v0.2.0
	github.com/golang/protobuf v1.5.4
	github.com/zenazn/pkcs7pad v0.0.0-20170308005700-253a5b1f0e03
	go.dedis.ch/kyber/v3 v3.0.14
	google.golang.org/grpc v1.76.0
	google.golang.org/protobuf v1.36.11
)

require (
	github.com/kr/pretty v0.3.1 // indirect
	github.com/vmihailenco/msgpack v4.0.4+incompatible // indirect
	go.dedis.ch/fixbuf v1.0.3 // indirect
	golang.org/x/crypto v0.43.0 // indirect
	golang.org/x/net v0.46.0 // indirect
	golang.org/x/sys v0.37.0 // indirect
	golang.org/x/text v0.30.0 // indirect
	google.golang.org/appengine v1.6.8 // indirect
	google.golang.org/genproto v0.0.0-20200526211855-cb27e3aa2013 // indirect
)
