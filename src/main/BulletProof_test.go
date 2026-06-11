package main

import (
	"fmt"
	"hacss/src/cryptolib"
	"math/rand"
	"time"

	"hacss/src/hacss"

	"testing"

	"go.dedis.ch/kyber/v3"
)

func TestBulletProof(test *testing.T) {
	p := 41  //degree
	n := 124 //parties

	// Set CRS
	CRS := cryptolib.GenerateCRS(p)
	// fmt.Println("CRS--", CRS)
	var CRS_bp hacss.CRS
	CRS_bp.G = CRS.Group
	CRS_bp.GVec = CRS.G
	CRS_bp.H = CRS.H
	// fmt.Println("CRS_bp--", CRS_bp)

	// Set the polynomial coefficients
	var a = make([]kyber.Scalar, p+1)
	for i := 0; i < p+1; i++ {
		a[i] = CRS.Group.Scalar().One()
	}
	// fmt.Println("a--", a)

	// Generate evaluation points
	y := make([][]kyber.Scalar, p)
	y = hacss.GenerateEvaluationPoints(CRS.Group, p, n)
	// fmt.Println("y--", y)

	// Calculate inner product
	V := make([]kyber.Scalar, n)
	V = hacss.InnerProduct(CRS.Group, a, y)
	// fmt.Println("V--", V)

	// Set group parameters
	var GroupPara hacss.GroupParameters
	GroupPara.G = CRS.Group
	GroupPara.GVec = CRS.G
	GroupPara.HVec = make([]kyber.Point, n)
	r := rand.New((rand.NewSource(time.Now().UnixNano())))
	for i := 0; i < n; i++ {
		z_i := CRS.Group.Scalar().SetInt64(int64(r.Intn(n + 100))) // test: let H = point.base()
		// fmt.Println("z_i--", z_i)
		GroupPara.HVec[i] = GroupPara.G.Point().Mul(z_i, CRS.H)
		// fmt.Println("GroupPara.HVec[i]--", GroupPara.HVec[i])
	}

	// Calculate commitment
	var Comm = CRS.Group.Point().Null()
	for i := 0; i < p+1; i++ {
		BatchCom_temp := CRS.Group.Point().Mul(a[i], CRS.G[i]) // g_i ** a_i
		//fmt.Println(BatchCom_temp)
		Comm = CRS.Group.Point().Add(BatchCom_temp, Comm)
		//fmt.Println(Comm)
	}
	// fmt.Println("Comm--", Comm)

	// Calculate A
	var A = make([]kyber.Point, n)
	for i := 0; i < len(A); i++ {
		temp := GroupPara.G.Point().Mul(V[i], GroupPara.HVec[i]) //h**(z_i * V_i)
		A[i] = GroupPara.G.Point().Add(Comm, temp)               //Comm * h**(z_i * V_i)
	}
	// fmt.Println("A--", A)
	var A_verify = make([]kyber.Point, n)
	for i := 0; i < len(A); i++ {
		A_verify[i] = A[i].Clone()
	}

	// Transpose y to satisfy InnerProductProofFunc
	y_ := make([][]kyber.Scalar, len(y[0]))
	for i := 0; i < len(y); i++ {
		for j := 0; j < len(y[0]); j++ {
			y_[j] = append(y_[j], y[i][j])
		}
	}
	// fmt.Println("y_--", y_)
	GroupPara_verify := make([]hacss.CRS, n)
	for i := 0; i < n; i++ {
		GroupPara_verify[i].G = GroupPara.G
		// fmt.Println("GroupPara_verify[i].G--", GroupPara_verify[i].G)
		GroupPara_verify[i].GVec = make([]kyber.Point, len(GroupPara.GVec))
		// fmt.Println("GroupPara_verify[i].GVec--", GroupPara_verify[i].GVec)
		for j := 0; j < len(GroupPara.GVec); j++ {
			// fmt.Println("GroupPara_verify[", j, "].GVec[", j, "]--", GroupPara_verify[i].GVec[j])
			GroupPara_verify[i].GVec[j] = GroupPara.GVec[j].Clone()
			// fmt.Println("GroupPara_verify[", j, "].GVec[", j, "]--", GroupPara_verify[i].GVec[j])
		}

		GroupPara_verify[i].H = GroupPara.HVec[i].Clone()
	}

	// Generate proof
	Phi := make([][]hacss.IProofUnit, 0)
	Phi = hacss.InnerProductProofFunc(Phi, GroupPara, A, y, p+1, a)
	// fmt.Println("out put len(Phi)--", len(Phi))
	// fmt.Println("Phi--", Phi)
	// fmt.Println("Phi[len(Phi)-1]--", Phi[len(Phi)-1])

	// Transpose Phi to satisfy InnerProductVerifyFunc
	Phi_ := make([][]hacss.IProofUnit, len(Phi[0]))
	for i := 0; i < len(Phi); i++ {
		for j := 0; j < len(Phi[0]); j++ {
			Phi_[j] = append(Phi_[j], Phi[i][j])
		}
	}
	// fmt.Println("len(Phi_[0])--", len(Phi_[0]))
	// fmt.Println("GroupPara_verify--", GroupPara_verify)

	// fmt.Println("verification A--", A[0])
	for i := 0; i < n; i++ {
		if !hacss.InnerProductVerifyFunc(GroupPara_verify[i], A_verify[i], y_[i], p+1, Phi_[i]) {
			fmt.Println("ID:", i, "Inner Product Proof Failed!")
			return
		} else {
			fmt.Println("ID:", i, "Inner Product Proof Succeeded!")
		}
	}
	fmt.Println("Inner Product Proof Succeeded!")
}
