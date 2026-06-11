package main

// import (
// 	"fmt"
// 	"testing"

// 	"go.dedis.ch/kyber/v3"
// 	"go.dedis.ch/kyber/v3/group/edwards25519"
// )

// func TestHash(test *testing.T) {
// 	var G = edwards25519.NewBlakeSHA256Ed25519()
// 	var S_hat1 = make([]kyber.Point, 3)
// 	for i := 0; i < 3; i++ {
// 		S_hat1[i] = G.Point().Base()
// 	}
// 	res1 := GenerateRandomNumberByFiatShamir(G, S_hat1)
// 	fmt.Println("hash result--", res1)

// 	var S_hat2 = make([]kyber.Point, 3)
// 	for i := 0; i < 3; i++ {
// 		S_hat2[i] = G.Point().Null()
// 	}
// 	res2 := GenerateRandomNumberByFiatShamir(G, S_hat2)
// 	fmt.Println("hash result--", res2)
// }
