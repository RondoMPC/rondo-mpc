package hacss

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hacss/src/cryptolib"

	"go.dedis.ch/kyber/v3"
)

// CRS parameters
type GroupParameters struct {
	G    kyber.Group
	GVec []kyber.Point
	HVec []kyber.Point
}

type CRS struct {
	G    kyber.Group
	GVec []kyber.Point
	H    kyber.Point
}

// Conversion
func IntToBytes(i int) []byte {
	var buf = make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(i))
	return buf
}

func HashMerkle1(group kyber.Group, g []kyber.Point, p int, h kyber.Point, y []kyber.Scalar, A_i kyber.Point, L_i kyber.Point, R_i kyber.Point, a_til kyber.Scalar) []byte {
	// Deserialize g and y to bytes
	bytes := make([]byte, 0)
	for i := 0; i < len(g); i++ {
		g_, _ := g[i].MarshalBinary()
		y_, _ := y[i].MarshalBinary()
		bytes = append(bytes, g_...)
		bytes = append(bytes, y_...)
	}
	// Deserialize p to bytes
	p_ := IntToBytes(p)
	// Deserialize h A L R a to bytes
	h_, _ := h.MarshalBinary()
	A_, _ := A_i.MarshalBinary()
	L_, _ := L_i.MarshalBinary()
	R_, _ := R_i.MarshalBinary()
	a_, _ := a_til.MarshalBinary()

	bytes = append(bytes, p_...)
	bytes = append(bytes, h_...)
	bytes = append(bytes, A_...)
	bytes = append(bytes, L_...)
	bytes = append(bytes, R_...)
	bytes = append(bytes, a_...)

	sym := cryptolib.GenHash(bytes)
	return sym
}

func HashMerkle2(group kyber.Group, g []kyber.Point, p int, h kyber.Point, y []kyber.Scalar, A_i kyber.Point, L_i kyber.Point, R_i kyber.Point) []byte {
	// Deserialize g and y to bytes
	bytes := make([]byte, 0)
	for i := 0; i < len(g); i++ {
		g_, _ := g[i].MarshalBinary()
		y_, _ := y[i].MarshalBinary()
		bytes = append(bytes, g_...)
		bytes = append(bytes, y_...)
	}
	// Deserialize p to bytes
	p_ := IntToBytes(p)
	// Deserialize h A L R a to bytes
	h_, _ := h.MarshalBinary()
	A_, _ := A_i.MarshalBinary()
	L_, _ := L_i.MarshalBinary()
	R_, _ := R_i.MarshalBinary()

	bytes = append(bytes, p_...)
	bytes = append(bytes, h_...)
	bytes = append(bytes, A_...)
	bytes = append(bytes, L_...)
	bytes = append(bytes, R_...)

	sym := cryptolib.GenHash(bytes)
	return sym
}

func InnerProduct(G kyber.Group, a []kyber.Scalar, b [][]kyber.Scalar) []kyber.Scalar {
	res := make([]kyber.Scalar, len(b[0]))
	for j := 0; j < len(b[0]); j++ {
		res[j] = G.Scalar().Zero()
	}
	//fmt.Println("lenth of Poly Coeffs is", len(a))
	//fmt.Println("lenth of Y_value is", len(b))

	if len(b) == 0 || len(a) != len(b) {
		panic("The sizes of matrices a and b do not match")
	}

	for i := 0; i < len(b[0]); i++ {
		for j := 0; j < len(a); j++ {
			res[i] = G.Scalar().Add(res[i], G.Scalar().Mul(a[j], b[j][i]))
		}
	}

	return res
}

// This is the InnerProductProof function, generating proof for
// an inner product computation.
//
// Input: an interface to use the hash function suite, proof Phi,
// crs group, commitment A, evaluation points y, vector size p,
// coefficient a
//
// Output: a matrix of proof
//
// This implementation is a bit different from the paper,
// for the fact that this p represents the size of the vectors
func InnerProductProofFunc(Phi [][]IProofUnit, group GroupParameters, A []kyber.Point, y [][]kyber.Scalar, p int, a []kyber.Scalar) [][]IProofUnit {
	// All of the input vectors must have the same length.
	//fmt.Println(len(group.GVec))
	//fmt.Println(len(a))
	//fmt.Println(len(y))
	//fmt.Println("HVec is", len(group.HVec), "A is", len(A))
	//fmt.Println("HVec is", len(group.HVec), "y[0] is", len(y[0]))
	if len(group.GVec) != p || len(a) != p || len(y) != p || len(group.HVec) != len(y[0]) || len(group.HVec) != len(A) {
		panic("Vectors must have the same length")
	}

	flag := 0
	var Phi_this = make([]IProofUnit, len(A)) // Proof in this iteration
	var z []byte                              // Merkle Root
	var branches [][][]byte                   // Merkle Path
	var idxResult [][]int64                   // Merkle Index Path
	var _ bool

	//line 14-16
	if p == 1 {
		//flag = 0
		// fmt.Println("final round is activated!")
		for idx := 0; idx < len(A); idx++ {
			Phi_this[idx].a_only = a[0]
			// fmt.Println("proof a[0]--", a[0])
			// fmt.Println("proof a_only--", Phi_this[idx].a_only)
		}
		res := append(Phi, Phi_this)
		return res
	}

	//fmt.Println("line 14-16 passes!")

	//line 17-18
	a_tilde := group.G.Scalar().Zero()
	if (p % 2) == 1 {
		flag = 1
		a_tilde = group.G.Scalar().Neg(a[p-1])
		// fmt.Println("a_tilde--", a_tilde)
		a = a[:(p - 1)]
		// fmt.Println("a--", a)
		// fmt.Println("A_old--", A)
		temp1 := group.G.Point().Mul(a_tilde, group.GVec[p-1]) // g_p**a~
		// fmt.Println("temp1--", temp1)
		for idx := 0; idx < len(A); idx++ {
			temp2 := group.G.Scalar().Mul(a_tilde, y[p-1][idx]) // a~ * y[p,i]
			// fmt.Println("temp2--", temp2)
			temp3 := group.G.Point().Mul(temp2, group.HVec[idx]) // h**(z_i * a~ * y[p,i])
			// fmt.Println("temp3--", temp3)
			temp4 := group.G.Point().Add(temp1, temp3) // g_p**a~ * h**(z_i * a~ * y[p,i])
			// fmt.Println("temp4--", temp4)
			A[idx] = group.G.Point().Add(A[idx], temp4)
			// fmt.Println("A[idx]--", A[idx])
			Phi_this[idx].a_tilde = a_tilde // Utilize this loop to add a_tilde into the proof
		}
		y = y[:(p - 1)]
		//fmt.Println("cut y--", y)
		group.GVec = group.GVec[:(p - 1)]
		p = p - 1
	}

	//fmt.Println("line 17-18 passes!")

	//line 19-28
	p = p / 2
	a_L, a_R := a[:p], a[p:]
	// fmt.Println("a_L--", a_L)
	// fmt.Println("a_R--", a_R)
	y_L, y_R := y[:p], y[p:]
	// fmt.Println("y_L--", y_L)
	// fmt.Println("y_R--", y_R)

	g_L, g_R := group.GVec[:p], group.GVec[p:]

	c_L := InnerProduct(group.G, a_L, y_R)
	c_R := InnerProduct(group.G, a_R, y_L)
	// fmt.Println("c_L--", c_L)
	// fmt.Println("c_R--", c_R)

	L := make([]kyber.Point, len(group.HVec))
	R := make([]kyber.Point, len(group.HVec))

	L_temp := group.G.Point().Null()
	R_temp := group.G.Point().Null()
	for idx := 0; idx < len(g_R); idx++ {
		// fmt.Println("test1--", group.G.Point().Mul(a_L[idx], g_R[idx]))
		L_temp = group.G.Point().Add(L_temp, group.G.Point().Mul(a_L[idx], g_R[idx])) //g_R ^ a_L
		// fmt.Println("L_temp--", L_temp)
		R_temp = group.G.Point().Add(R_temp, group.G.Point().Mul(a_R[idx], g_L[idx])) //g_L ^ a_R
	}

	for idx := 0; idx < len(group.HVec); idx++ {
		L[idx] = group.G.Point().Add(L_temp, group.G.Point().Mul(c_L[idx], group.HVec[idx]))
		R[idx] = group.G.Point().Add(R_temp, group.G.Point().Mul(c_R[idx], group.HVec[idx]))
	}
	// fmt.Println("L--", L)
	// fmt.Println("R--", R)

	// transpose y to satisfy HashMerkle
	y_ := make([][]kyber.Scalar, len(y[0]))
	for i := 0; i < len(y); i++ {
		for j := 0; j < len(y[0]); j++ {
			y_[j] = append(y_[j], y[i][j])
		}
	}

	// fmt.Println("group.G--", group.G)
	// fmt.Println("group.GVec--", group.GVec)
	// fmt.Println("p--", p)
	// fmt.Println("group.H--", group.HVec[0])
	// fmt.Println("y--", y_[0])
	// fmt.Println("A--", A)
	// fmt.Println("L--", L[0])
	// fmt.Println("R--", R[0])

	//if flag == 1 {
	//	// fmt.Println("flag--", flag)
	//	leafs := make([][]byte, len(group.HVec))
	//	for idx := 0; idx < len(group.HVec); idx++ {
	//		leafs[idx] = HashMerkle1(group.G, group.GVec, p, group.HVec[idx], y_[idx], A[idx], L[idx], R[idx], a_tilde)
	//	}
	//	z, branches, idxResult, _ = GenerateVectorCommitment(leafs)
	//} else {
	//	// fmt.Println("flag--", flag)
	//	leafs := make([][]byte, len(group.HVec))
	//	for idx := 0; idx < len(group.HVec); idx++ {
	//		leafs[idx] = HashMerkle2(group.G, group.GVec, p, group.HVec[idx], y_[idx], A[idx], L[idx], R[idx])
	//	}
	//	z, branches, idxResult, _ = GenerateVectorCommitment(leafs)
	//}
	if flag == 1 {
		leafs := make([][]byte, len(group.HVec))
		for idx := 0; idx < len(group.HVec); idx++ {
			leafs[idx] = HashMerkle1(group.G, group.GVec, p, group.HVec[idx], y_[idx], A[idx], L[idx], R[idx], a_tilde)
		}

		if len(leafs) == 1 {
			// Generation y_const single-column proof
			// Single-column proof: bypass Merkle tree
			z = leafs[0]
			branches = make([][][]byte, 1)
			idxResult = make([][]int64, 1)
		} else {
			z, branches, idxResult, _ = GenerateVectorCommitment(leafs)
		}
	} else {
		leafs := make([][]byte, len(group.HVec))
		for idx := 0; idx < len(group.HVec); idx++ {
			leafs[idx] = HashMerkle2(group.G, group.GVec, p, group.HVec[idx], y_[idx], A[idx], L[idx], R[idx])
		}

		if len(leafs) == 1 {
			// Generation y_const single-column proof
			// Single-column proof: bypass Merkle tree
			z = leafs[0]
			branches = make([][][]byte, 1)
			idxResult = make([][]int64, 1)
		} else {
			z, branches, idxResult, _ = GenerateVectorCommitment(leafs)
		}
	}

	// fmt.Println("line 19-28 passes!")

	z_scalar := group.G.Scalar().SetBytes(z)                   //z
	z_scalar_inv := group.G.Scalar().Inv(z_scalar)             //1/z
	z2 := group.G.Scalar().Mul(z_scalar, z_scalar)             //z**2
	z2_inv := group.G.Scalar().Mul(z_scalar_inv, z_scalar_inv) //1/z**2

	//line 30
	//Compute A_prime
	A_prime := make([]kyber.Point, len(A))
	L2 := make([]kyber.Point, len(A)) //L**{z**2}
	R2 := make([]kyber.Point, len(A)) //R**{1/z**2}

	//Update the proof
	for idx := 0; idx < len(A); idx++ {
		Phi_this[idx].a_only = nil
		Phi_this[idx].L = L[idx]
		Phi_this[idx].R = R[idx]
		Phi_this[idx].z = z
		Phi_this[idx].b_i.Branch = branches[idx]
		Phi_this[idx].b_i.Idxresult = idxResult[idx]
		L2[idx] = group.G.Point().Mul(z2, L[idx])
		R2[idx] = group.G.Point().Mul(z2_inv, R[idx])
		A_prime[idx] = group.G.Point().Add(L2[idx], group.G.Point().Add(A[idx], R2[idx])) //L**{z**2}*A*R**{1/z**2}
	}
	// fmt.Println("Update the proof passes!")
	// fmt.Println("Compute A_prime passes!")

	//line 30-32
	//Compute g_prime, y_prime, a_prime len(g_L) = len(y_L)
	g_prime := make([]kyber.Point, len(g_L))
	y_prime := make([][]kyber.Scalar, len(y_L))
	a_prime := make([]kyber.Scalar, len(y_L))
	for idx := 0; idx < len(g_L); idx++ {
		g_L[idx] = group.G.Point().Mul(z_scalar_inv, g_L[idx]) //g_L**{1/z}
		g_R[idx] = group.G.Point().Mul(z_scalar, g_R[idx])     //g_R**{z}
		g_prime[idx] = group.G.Point().Add(g_L[idx], g_R[idx]) //g_L**{1/z} * g_R**{z}
		//a_prime
		a_prime[idx] = group.G.Scalar().Mul(z_scalar, a_L[idx])                                         //z * a_L
		a_prime[idx] = group.G.Scalar().Add(a_prime[idx], group.G.Scalar().Mul(z_scalar_inv, a_R[idx])) //z * a_L + 1/z * a_R
		//y_prime
		y_prime[idx] = make([]kyber.Scalar, len(y_L[0]))
		for j := 0; j < len(y_L[0]); j++ {
			y_prime[idx][j] = group.G.Scalar().Mul(z_scalar_inv, y_L[idx][j])                                    //1/z * y_L
			y_prime[idx][j] = group.G.Scalar().Add(y_prime[idx][j], group.G.Scalar().Mul(z_scalar, y_R[idx][j])) //1/z * y_L + z * y_R
		}
	}
	// fmt.Println("Compute g_prime passes!")
	// fmt.Println("a_prime--", a_prime[0])
	// fmt.Println("line 32 passes!")
	// fmt.Println("g_prime ** a_prime--", group.G.Point().Mul(a_prime[0], g_prime[0]))

	//Update crs
	group.GVec = g_prime
	//Affix the proof in this round
	Phi = append(Phi, Phi_this)
	//Recursion
	res := InnerProductProofFunc(Phi, group, A_prime, y_prime, p, a_prime)
	return res
}

// --------------------------------------------
// --------------------------------------------
// --------------------------------------------
// --------------------------------------------
// --------------------------------------------
// --------------------------------------------
// --------------------------------------------
// --------------------------------------------
// Verification function of InnerProductProof
// Input:
func InnerProductVerifyFunc(group CRS, A kyber.Point, y []kyber.Scalar, p int, phi []IProofUnit) bool {
	//fmt.Println("--------------------------------------------")
	//fmt.Println("--------------------------------------------")
	//fmt.Println("--------------------------------------------")
	//fmt.Println("verification is activated!")
	var leaf []byte
	//line 06-08
	if p == 1 {
		//fmt.Println("final verification round is activated!")
		// fmt.Println("len(phi)--", len(phi))
		// fmt.Println("phi final round--", phi)
		a := phi[0].a_only
		// fmt.Println("verification a_only--", a)
		// fmt.Println("verification group.H--", group.H)
		// fmt.Println("g_prime--", group.GVec[0])
		temp1 := group.G.Point().Mul(a, group.GVec[0]) //g_0**a
		// fmt.Println("temp1--", temp1)
		temp2 := group.G.Point().Mul(group.G.Scalar().Mul(a, y[0]), group.H) //h**(z_i * a * y)
		// fmt.Println("Mul(a, y[0])--", group.G.Scalar().Mul(a, y[0]))
		// fmt.Println("temp2--", temp2)
		temp3 := group.G.Point().Add(temp1, temp2) //g_0**a * h**(z_i * a * y)
		// fmt.Println("temp3--", temp3)
		// fmt.Println("A--", A)
		return A.Equal(temp3)
	}
	// fmt.Println("line 06-08 passes!")
	//line 09-12
	if (p % 2) == 1 {
		a_tilde := phi[0].a_tilde
		//fmt.Println("a_tilde--", a_tilde)
		//Update A
		//fmt.Println("A_old--", A)
		temp1 := group.G.Point().Mul(a_tilde, group.GVec[p-1]) // g_p**a~
		//fmt.Println("temp1--", temp1)
		temp2 := group.G.Scalar().Mul(a_tilde, y[p-1]) // a~ * y[p,i]
		// fmt.Println("temp2--", temp2)
		temp3 := group.G.Point().Mul(temp2, group.H) // h**(z_i * a~ * y[p,i])
		// fmt.Println("temp3--", temp3)
		temp4 := group.G.Point().Add(temp1, temp3) // g_p**a~ * h**(z_i * a~ * y[p,i])
		// fmt.Println("temp4--", temp4)
		A = group.G.Point().Add(A, temp4)
		// fmt.Println("A--", A)
		//Update y g p
		y = y[:(p - 1)]
		group.GVec = group.GVec[:(p - 1)]
		p = p - 1
		p = p / 2
		//Parse L R
		L := phi[0].L
		R := phi[0].R
		// fmt.Println("group.G--", group.G)
		// fmt.Println("group.GVec--", group.GVec)
		// fmt.Println("p--", p)
		// fmt.Println("group.H--", group.H)
		// fmt.Println("y--", y)
		// fmt.Println("A--", A)
		// fmt.Println("L--", L)
		// fmt.Println("R--", R)
		leaf = HashMerkle1(group.G, group.GVec, p, group.H, y, A, L, R, a_tilde)
	} else {
		L := phi[0].L
		R := phi[0].R
		p = p / 2

		leaf = HashMerkle2(group.G, group.GVec, p, group.H, y, A, L, R)
		// fmt.Println("leaf--", leaf)
	}
	// fmt.Println("line 09-12 passes!")
	//If VerifyMerkle fails, then return false
	// fmt.Println("leaf--", leaf)
	// fmt.Println("phi[0].b_i.branch--", phi[0].b_i.branch)
	// fmt.Println("phi[0].b_i.idxresult--", phi[0].b_i.idxresult)
	// fmt.Println("phi[0].z--", phi[0].z)

	if len(phi[0].b_i.Branch) == 0 && len(phi[0].b_i.Idxresult) == 0 {
		// For y_const verification
		// Single-column proof: root is the leaf itself
		if !bytes.Equal(phi[0].z, leaf) {
			fmt.Println("Single-column transcript is wrong!")
			return false
		}
		return true
	} else {
		if !VerifyMerkleRoot(leaf, phi[0].b_i.Branch, phi[0].b_i.Idxresult, phi[0].z) {
			fmt.Println("Merkle Tree is wrong!")
			return false
		}
	}

	//if !VerifyMerkleRoot(leaf, phi[0].b_i.Branch, phi[0].b_i.Idxresult, phi[0].z) {
	//	fmt.Println("Merkle Tree is wrong!")
	//	return false
	//}
	//fmt.Println("Merkle tree is correct!")
	//line 18
	g_L, g_R := group.GVec[:p], group.GVec[p:]
	// fmt.Println("line 18 passes!")
	//line 19
	//Compute A_prime
	z_scalar := group.G.Scalar().SetBytes(phi[0].z)            //z
	z_scalar_inv := group.G.Scalar().Inv(z_scalar)             //1/z
	z2 := group.G.Scalar().Mul(z_scalar, z_scalar)             //z**2
	z2_inv := group.G.Scalar().Mul(z_scalar_inv, z_scalar_inv) //1/z**2
	// fmt.Println("z_scalar--", z_scalar)
	// fmt.Println("g_L--", g_L)
	// fmt.Println("g_R--", g_R)

	var A_prime kyber.Point
	var L2 kyber.Point //L**{z**2}
	var R2 kyber.Point //R**{1/z**2}
	L2 = group.G.Point().Mul(z2, phi[0].L)
	R2 = group.G.Point().Mul(z2_inv, phi[0].R)
	A_prime = group.G.Point().Add(L2, group.G.Point().Add(A, R2)) //L**{z**2}*A*R**{1/z**2}
	// fmt.Println("Compute A_prime passes!")
	//line 19-20
	//Compute g_prime, y_prime, len(g_L) = len(y_L)
	y_L, y_R := y[:p], y[p:]

	g_prime := make([]kyber.Point, len(g_L))
	y_prime := make([]kyber.Scalar, len(y_L))
	for idx := 0; idx < len(g_L); idx++ {
		gLScaled := group.G.Point().Mul(z_scalar_inv, g_L[idx]) //g_L**{1/z}
		gRScaled := group.G.Point().Mul(z_scalar, g_R[idx])     //g_R**{z}
		g_prime[idx] = group.G.Point().Add(gLScaled, gRScaled)  //g_L**{1/z} * g_R**{z}
		//y_prime
		y_prime[idx] = group.G.Scalar().Mul(z_scalar_inv, y_L[idx])                                 //1/z * y_L
		y_prime[idx] = group.G.Scalar().Add(y_prime[idx], group.G.Scalar().Mul(z_scalar, y_R[idx])) //1/z * y_L + z * y_R
	}
	// fmt.Println("Compute g_prime passes!")
	// fmt.Println("line 20 passes!")
	//Update crs
	group.GVec = g_prime
	phi = phi[1:]
	return InnerProductVerifyFunc(group, A_prime, y_prime, p, phi)
}
