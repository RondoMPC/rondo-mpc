/*
Receiver functions.
It implements all the gRPC services defined in communication.proto file.
*/

package receiver

import (
	"context"
	"fmt"
	"hacss/src/aba/waterbear"
	"hacss/src/communication"
	"hacss/src/config"
	"hacss/src/consensus"
	"hacss/src/cryptolib"
	"hacss/src/hacss"
	"hacss/src/hacss/acrdsdist"
	"hacss/src/hacss/iacsmvba"
	"hacss/src/hacss/triodist"
	logging "hacss/src/logging"
	pb "hacss/src/proto/communication"
	"hacss/src/utils"
	"log"
	"net"
	"os"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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
	//go handler.HandleByteMsg(in.GetMsg())
	return &pb.Empty{}, nil
}

func (s *server) SendRequest(ctx context.Context, in *pb.Request) (*pb.RawMessage, error) {
	return HandleRequest(in)
}

func (s *reserver) SendRequest(ctx context.Context, in *pb.Request) (*pb.RawMessage, error) {
	return HandleRequest(in)
}

func HandleRequest(in *pb.Request) (*pb.RawMessage, error) {
	/*h := cryptolib.GenHash(in.GetRequest())
	rtype := in.GetType()*/

	/*go handler.HandleRequest(in.GetRequest(), utils.BytesToString(h))


	replies := make(chan []byte)
	go handler.GetResponseViaChan(utils.BytesToString(h), replies)
	reply := <-replies*/
	wtype := in.GetType()
	switch wtype {
	case pb.MessageType_WRITE_BATCH:
		consensus.HandleBatchRequest(in.GetRequest())
		reply := []byte("batch rep")

		return &pb.RawMessage{Msg: reply}, nil
	case pb.MessageType_RECONSTRUCT:
		go hacss.HandleReconstructMsg(in.GetRequest())

		reply := []byte("rep")
		return &pb.RawMessage{Msg: reply}, nil
	case pb.MessageType_TEST_HACSS:
		go consensus.HandleTestHacssMsg(in.GetRequest())
		reply := []byte("rep")
		return &pb.RawMessage{Msg: reply}, nil
	case pb.MessageType_TEST_BREEZE:
		go consensus.HandleTestBreezeMsg(in.GetRequest())
		reply := []byte("rep")
		return &pb.RawMessage{Msg: reply}, nil
	case pb.MessageType_RECONSTRUCT_BREEZE:
		go hacss.HandleBreeze_ReconstructMsg(in.GetRequest())
		reply := []byte("rep")
		return &pb.RawMessage{Msg: reply}, nil
	case pb.MessageType_TEST_BLITZ:
		if triodist.HandleClientRequest(in.GetRequest()) {
			reply := []byte("rep")
			return &pb.RawMessage{Msg: reply}, nil
		}
		if acrdsdist.HandleClientRequest(in.GetRequest()) {
			reply := []byte("rep")
			return &pb.RawMessage{Msg: reply}, nil
		}
		go consensus.HandleTestBlitzMsg(in.GetRequest())
		reply := []byte("rep")
		return &pb.RawMessage{Msg: reply}, nil
	case pb.MessageType_RECONSTRUCT_BLITZ:
		go hacss.HandleBlitz_ReconstructMsg(in.GetRequest())
		reply := []byte("rep")
		return &pb.RawMessage{Msg: reply}, nil
	default:
		h := cryptolib.GenHash(in.GetRequest())
		go consensus.HandleRequest(in.GetRequest(), utils.BytesToString(h))
		go consensus.HandleRondoMsg(in.GetRequest())

		reply := []byte("rep")

		return &pb.RawMessage{Msg: reply}, nil
	}

}

func (s *server) ABASendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	if iacsmvba.HandleABA(in.GetMsg()) {
		return &pb.Empty{}, nil
	}
	switch consensus.ConsensusType(con) {

	case consensus.WaterBearBiased:
		go waterbear.HandleABAMsg(in.GetMsg())
	default:
		log.Fatalf("consensus type %v not supported in ABASendByteMsg function", con)
	}

	return &pb.Empty{}, nil
}

func (s *server) RBCSendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	iacsmvba.HandleWRBC(in.GetMsg())
	return &pb.Empty{}, nil
}

func (s *server) PRFSendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	iacsmvba.HandleCoin(in.GetMsg())
	return &pb.Empty{}, nil
}

func (s *server) MVBASendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	iacsmvba.HandleMVBADistribute(in.GetMsg())
	return &pb.Empty{}, nil
}

func (s *server) RASendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	iacsmvba.HandleRA(in.GetMsg())
	return &pb.Empty{}, nil
}

func (s *server) APIDSendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	iacsmvba.HandleAPID(in.GetMsg())
	return &pb.Empty{}, nil
}

func handleRetiMVBAUnknownService(srv interface{}, stream grpc.ServerStream) error {
	method, ok := grpc.MethodFromServerStream(stream)
	if !ok {
		return status.Error(codes.Unimplemented, "unknown Reti MVBA method")
	}
	switch method {
	case "/communication.Send/RASendByteMsg", "/communication.Send/APIDSendByteMsg":
		var in pb.RawMessage
		if err := stream.RecvMsg(&in); err != nil {
			return err
		}
		if method == "/communication.Send/RASendByteMsg" {
			iacsmvba.HandleRA(in.GetMsg())
		} else {
			iacsmvba.HandleAPID(in.GetMsg())
		}
		return stream.SendMsg(&pb.Empty{})
	default:
		return status.Errorf(codes.Unimplemented, "unknown method %s", method)
	}
}

func (s *server) HACSSSendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	go hacss.HandleHACSSMsg(in.GetMsg())
	return &pb.Empty{}, nil
}

func (s *server) BreezeSendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	go hacss.HandleBreezeMsg(in.GetMsg())
	return &pb.Empty{}, nil
}

func (s *server) BlitzSendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	if triodist.TryHandleRaw(in.GetMsg()) {
		return &pb.Empty{}, nil
	}
	if acrdsdist.TryHandleRaw(in.GetMsg()) {
		return &pb.Empty{}, nil
	}
	// ACRDS Fig. 4, Line 05:
	// "participate in other B1itz instances" is implemented by the original
	// Blitz receiver path. After filtering TRIO/ACRDS control messages above,
	// normal BLITZ_SHARE/BLITZ_REPLY/BLITZ_CONFIRM messages are handed to the
	// old Blitz handler, so this node participates in every B1itz_j instance.
	go func() {
		hacss.HandleBlitzMsg(in.GetMsg())
		acrdsdist.NotifyBlitzProgress()
	}()
	return &pb.Empty{}, nil
}

func (s *server) HotStuffSendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	go consensus.HandleQCByteMsg(in.GetMsg())
	return &pb.Empty{}, nil
}

/*
Handle join requests for both static membership (initialization) and dynamic membership.
Each replica gets a conformation for a membership request.
*/
func (s *server) Join(ctx context.Context, in *pb.RawMessage) (*pb.RawMessage, error) {

	reply := []byte("hi")
	result := true

	go consensus.HandleMembershipRequest(in.GetMsg())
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

		s1 := grpc.NewServer(grpc.MaxRecvMsgSize(52428800), grpc.MaxSendMsgSize(52428800), grpc.UnknownServiceHandler(handleRetiMVBAUnknownService))

		pb.RegisterSendServer(s1, &reserver{})
		log.Printf("listening to split port")
		if err := s1.Serve(lis); err != nil {
			p := fmt.Sprintf("[Communication Receiver Error] failed to serve: %v", err)
			logging.PrintLog(true, logging.ErrorLog, p)
			os.Exit(1)
		}

		return
	}

	s := grpc.NewServer(grpc.MaxRecvMsgSize(52428800), grpc.MaxSendMsgSize(52428800), grpc.UnknownServiceHandler(handleRetiMVBAUnknownService))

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
func StartReceiver(rid string, cons bool, mem string) {
	id = rid
	logging.SetID(rid)

	config.LoadConfig()
	logging.SetLogOpt(config.FetchLogOpt())
	con = config.Consensus()

	sleepTimerValue = config.FetchSleepTimer()
	if cons {
		consensus.StartHandler(rid, mem)
	}
	acrdsdist.InitFromConfig(rid)
	if consensus.ConsensusType(con) == consensus.Rondo {
		if err := iacsmvba.InitFromConfig(rid); err != nil {
			log.Printf("[Reti-ConstMVBA] init failed: %v", err)
		}
	}
	triodist.InitFromConfig(rid)

	if config.SplitPorts() {
		//wg.Add(1)
		go register(communication.GetPortNumber(config.FetchPort(rid)), true)
	}
	wg.Add(1)
	register(config.FetchPort(rid), false)
	wg.Wait()

}
