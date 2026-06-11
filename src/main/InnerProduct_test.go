package main

// import (
// 	//"hacss"
// 	"fmt"
// 	"testing"

// 	"go.dedis.ch/kyber/v3"
// 	"go.dedis.ch/kyber/v3/group/edwards25519"
// )

// func TestInnerProduct(test *testing.T) {
// 	var group = edwards25519.NewBlakeSHA256Ed25519()
// 	p := 3
// 	n := 4
// 	b := make([][]kyber.Scalar, p)
// 	b = GenerateEvaluationPoints(group, p, n)
// 	fmt.Println(b)

// 	a := make([]kyber.Scalar, p)
// 	for j := 0; j < p; j++ {
// 		a[j] = group.Scalar().One()
// 	}
// 	fmt.Println(a)

// 	y := make([]kyber.Scalar, p)
// 	y = InnerProduct(group, a, b)
// 	fmt.Println(y)
// }
