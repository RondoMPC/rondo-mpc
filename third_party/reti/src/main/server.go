/*
Main function for servers. Start a replica.
*/

package main

import (
	"flag"
	"log"
	"os"
	"reti/src/communication/receiver"
)

const (
	helpText = `
Main function for servers. Start a replica. 
server [ReplicaID]
`
)

func main() {
	helpPtr := flag.Bool("help", false, helpText)
	flag.Parse()

	if *helpPtr || len(os.Args) < 2 {
		log.Printf(helpText)
		return
	}

	id := "0"
	if len(os.Args) > 1 {
		id = os.Args[1]
	}

	log.Printf("**Starting replica %s", id)
	receiver.StartReceiver(id, true)

}
