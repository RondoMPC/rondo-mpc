/*
Receiver functions.
It implements all the gRPC services defined in communication.proto file.
*/

package receiver

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"reti/src/aba/cobalt"
	coin "reti/src/aba/coin"
	pisa "reti/src/aba/pisa"
	"reti/src/apid/apid1"
	"reti/src/apid/apid2"
	"reti/src/broadcast/ecrbc"
	"reti/src/broadcast/ra1"
	"reti/src/broadcast/ra2"
	"reti/src/broadcast/rbc"
	"reti/src/broadcast/wrbc"
	"reti/src/communication"
	"reti/src/config"
	"reti/src/consensus"
	"reti/src/cryptolib"
	logging "reti/src/logging"
	"reti/src/monitor"
	"reti/src/mvba/constmvba"
	pb "reti/src/proto/proto/communication"
	"reti/src/utils"
	"sync"

	"google.golang.org/grpc"
)

var id string
var wg sync.WaitGroup
var sleepTimerValue int
var con int

type server struct {
	pb.UnimplementedSendServer
}

type reserver struct {
	pb.UnimplementedSendServer
}

/*
Handle replica messages (consensus normal operations)
*/
func (s *server) SendMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	return &pb.Empty{}, nil
}

func (s *server) SendRequest(ctx context.Context, in *pb.Request) (*pb.RawMessage, error) {
	return HandleRequest(in)
}

func (s *reserver) SendRequest(ctx context.Context, in *pb.Request) (*pb.RawMessage, error) {
	return HandleRequest(in)
}

func HandleRequest(in *pb.Request) (*pb.RawMessage, error) {
	wtype := in.GetType()
	switch wtype {
	case pb.MessageType_WRITE_BATCH:
		consensus.HandleBatchRequest(in.GetRequest())
		reply := []byte("batch rep")

		return &pb.RawMessage{Msg: reply}, nil
	default:
		h := cryptolib.GenHash(in.GetRequest())
		go consensus.HandleRequest(in.GetRequest(), utils.BytesToString(h))

		reply := []byte("rep")

		return &pb.RawMessage{Msg: reply}, nil
	}

}

func (s *server) RBCSendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	switch consensus.ConsensusType(con) {
	case consensus.ProtoConst:
		go wrbc.HandleRBCMsg(in.GetMsg())
	default:
		go rbc.HandleRBCMsg(in.GetMsg())
	}
	return &pb.Empty{}, nil
}

func (s *server) ECRBCSendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	go ecrbc.HandleECRBCMsg(in.GetMsg())
	return &pb.Empty{}, nil
}

func (s *server) MVBASendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	switch consensus.ConsensusType(con) {
	case consensus.ProtoConst:
		go constmvba.HandleDistributeMsg(in.GetMsg())
	}

	return &pb.Empty{}, nil
}

func (s *server) ABASendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	switch consensus.ConsensusType(con) {
	case consensus.PACE, consensus.ProtoConst, consensus.Reti:
		go pisa.HandleABAMsg(in.GetMsg()) // RABA
	case consensus.APIDMVBA:
		go cobalt.HandleABAMsg(in.GetMsg()) // ABA
	default:
		log.Fatalf("consensus type %v not supported in ABASendByteMsg function", con)
	}

	return &pb.Empty{}, nil
}

func (s *server) PRFSendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	go coin.HandleCoinMsg(in.GetMsg())
	return &pb.Empty{}, nil
}

func (s *server) RASendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	switch consensus.ConsensusType(con) {
	case consensus.APIDMVBA:
		go ra1.HandleRAMsg(in.GetMsg())
	case consensus.Reti:
		go ra2.HandleRAMsg(in.GetMsg())
	}
	return &pb.Empty{}, nil
}

func (s *server) APIDSendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	switch consensus.ConsensusType(con) {
	case consensus.APIDMVBA:
		go apid1.HandleAPIDMsg(in.GetMsg())
	case consensus.Reti:
		go apid2.HandleAPIDMsg(in.GetMsg())
	}
	return &pb.Empty{}, nil
}

/*
Handle join requests for both static membership (initialization) and dynamic membership.
Each replica gets a conformation for a membership request.
*/
func (s *server) Join(ctx context.Context, in *pb.RawMessage) (*pb.RawMessage, error) {

	reply := []byte("hi") //handler.HandleJoinRequest(in.GetMsg())
	result := true

	return &pb.RawMessage{Msg: reply, Result: result}, nil
}

/*
Register rpc socket via port number and ip address
*/
func register(port string, splitPort bool) {
	lis, err := net.Listen("tcp", port)

	if err != nil {
		p := fmt.Sprintf("[Communication Receiver Error] failed to listen %v", err)
		logging.PrintLog(true, logging.ErrorLog, p)
		os.Exit(1)
	}
	if config.FetchVerbose() {
		p := fmt.Sprintf("[Communication Receiver] listening to port %v", port)
		logging.PrintLog(config.FetchVerbose(), logging.NormalLog, p)
	}

	log.Printf("ready to listen to port %v", port)
	go serveGRPC(lis, splitPort)

}

/*
Have serve grpc as a function (could be used together with goroutine)
*/
func serveGRPC(lis net.Listener, splitPort bool) {
	defer wg.Done()

	if splitPort {

		s1 := grpc.NewServer(grpc.MaxRecvMsgSize(268435456), grpc.MaxSendMsgSize(268435456))

		pb.RegisterSendServer(s1, &reserver{})
		log.Printf("listening to split port")
		if err := s1.Serve(lis); err != nil {
			p := fmt.Sprintf("[Communication Receiver Error] failed to serve: %v", err)
			logging.PrintLog(true, logging.ErrorLog, p)
			os.Exit(1)
		}

		return
	}

	s := grpc.NewServer(grpc.MaxRecvMsgSize(268435456), grpc.MaxSendMsgSize(268435456))

	pb.RegisterSendServer(s, &server{})

	if err := s.Serve(lis); err != nil {
		p := fmt.Sprintf("[Communication Receiver Error] failed to serve: %v", err)
		logging.PrintLog(true, logging.ErrorLog, p)
		os.Exit(1)
	}

}

/*
Start receiver parameters initialization
*/
func StartReceiver(rid string, cons bool) {
	id = rid
	logging.SetID(rid)

	config.LoadConfig()
	logging.SetLogOpt(config.FetchLogOpt())
	con = config.Consensus()

	sleepTimerValue = config.FetchSleepTimer()
	if cons {
		consensus.StartHandler(rid)
	}
	monitor.StartResourceLogger()

	if config.SplitPorts() {
		//wg.Add(1)
		go register(communication.GetPortNumber(config.FetchPort(rid)), true)
	}
	wg.Add(1)
	register(config.FetchPort(rid), false)
	wg.Wait()

}
