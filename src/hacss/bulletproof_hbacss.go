package hacss

import (
	"hacss/src/cryptolib"
	"log"

	"go.dedis.ch/kyber/v3"
)

// Proof
type IProofUnit_HB struct {
	a_only  []kyber.Scalar // Only coefficient
	a_tilde []kyber.Scalar // Final entry
	L       []kyber.Point
	R       []kyber.Point
	z       []byte       // Merkle root
	b_i     MerkleBranch // Merkle branch
}

func HashMerkle11(group kyber.Group, g []kyber.Point, p int, h kyber.Point, y []kyber.Scalar, A_i []kyber.Point, L_i []kyber.Point, R_i []kyber.Point, a_til []kyber.Scalar) []byte {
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
	for i := 0; i < len(A_i); i++ {
		A_, _ := A_i[i].MarshalBinary()
		L_, _ := L_i[i].MarshalBinary()
		R_, _ := R_i[i].MarshalBinary()
		a_, _ := a_til[i].MarshalBinary()
		bytes = append(bytes, A_...)
		bytes = append(bytes, L_...)
		bytes = append(bytes, R_...)
		bytes = append(bytes, a_...)
	}
	bytes = append(bytes, p_...)
	bytes = append(bytes, h_...)

	sym := cryptolib.GenHash(bytes)
	return sym
}

func HashMerkle22(group kyber.Group, g []kyber.Point, p int, h kyber.Point, y []kyber.Scalar, A_i []kyber.Point, L_i []kyber.Point, R_i []kyber.Point) []byte {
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
	for i := 0; i < len(A_i); i++ {
		A_, _ := A_i[i].MarshalBinary()
		L_, _ := L_i[i].MarshalBinary()
		R_, _ := R_i[i].MarshalBinary()
		bytes = append(bytes, A_...)
		bytes = append(bytes, L_...)
		bytes = append(bytes, R_...)
	}
	bytes = append(bytes, p_...)
	bytes = append(bytes, h_...)

	sym := cryptolib.GenHash(bytes)
	return sym
}

func InnerProduct_matrix(G kyber.Group, a [][]kyber.Scalar, b [][]kyber.Scalar) [][]kyber.Scalar {
	res := make([][]kyber.Scalar, len(a))
	if len(a) == 0 || len(b) == 0 || len(b[0]) == 0 || len(a[0]) != len(b) {
		panic("The sizes of matrices a and b do not match")
	}
	for j := 0; j < len(a); j++ {
		res[j] = make([]kyber.Scalar, len(b[0]))
		for i := 0; i < len(b[0]); i++ {
			temp := G.Scalar().Zero()
			for k := 0; k < len(a[0]); k++ {
				temp = G.Scalar().Add(temp, G.Scalar().Mul(a[j][k], b[k][i]))
			}
			res[j][i] = temp.Clone()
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
func HBInnerProductProofFunc(Phi [][]IProofUnit_HB, group GroupParameters, A [][]kyber.Point, y [][]kyber.Scalar, p int, a [][]kyber.Scalar) [][]IProofUnit_HB {
	// All of the input vectors must have the same length.
	// fmt.Println("the size of the vector is ", p)
	if len(group.GVec) != p || len(a[0]) != p || len(y) != p || len(group.HVec) != len(y[0]) || len(group.HVec) != len(A[0]) || len(A) != len(a) {
		panic("Vectors must have the same length")
	}

	flag := 0
	var Phi_this = make([]IProofUnit_HB, len(group.HVec)) // Proof in this iteration
	var z []byte                                          // Merkle Root
	var branches [][][]byte                               // Merkle Path
	var idxResult [][]int64                               // Merkle Index Path
	var _ bool

	for i := 0; i < len(group.HVec); i++ {
		Phi_this[i].a_only = make([]kyber.Scalar, len(a))
		Phi_this[i].a_tilde = make([]kyber.Scalar, len(a))
		Phi_this[i].L = make([]kyber.Point, len(a))
		Phi_this[i].R = make([]kyber.Point, len(a))
	}
	// fmt.Println("len(Phi_this)--", len(Phi_this))
	// fmt.Println("len(Phi_this[i].a_tilde)--", len(Phi_this[0].a_tilde))
	// fmt.Println("Phi_this[1].a_tilde[0]--", Phi_this[1].a_tilde[0])

	//line 14-16
	if p == 1 {
		//flag = 0
		// fmt.Println("a--", a)
		// fmt.Println("a[1][0]--", a[1][0])
		// fmt.Println("len(a_only)--", len(Phi_this[0].a_only))
		// fmt.Println("len(a)--", len(a))
		// fmt.Println("Phi_this[i].a_only--", Phi_this[0].a_only)
		for i := 0; i < len(group.HVec); i++ {
			for j := 0; j < len(a); j++ {
				Phi_this[i].a_only[j] = a[j][0]
				// fmt.Println("proof a[0]--", a[j][0])
			}

			// fmt.Println("proof a_only--", Phi_this[idx].a_only)
		}
		res := append(Phi, Phi_this)
		return res
	}

	// fmt.Println("line 14-16 passes!")

	//line 17-18
	a_tilde := make([]kyber.Scalar, len(a))
	if (p % 2) == 1 {
		flag = 1
		for i := 0; i < len(a); i++ {
			a_tilde[i] = group.G.Scalar().Neg(a[i][p-1])
			// fmt.Println("a_tilde--", a_tilde)
			a[i] = a[i][:(p - 1)]
			// fmt.Println("a--", a)
			// fmt.Println("A_old--", A)
			temp1 := group.G.Point().Mul(a_tilde[i], group.GVec[p-1]) // g_p**a~
			// fmt.Println("temp1--", temp1)
			for idx := 0; idx < len(group.HVec); idx++ {
				temp2 := group.G.Scalar().Mul(a_tilde[i], y[p-1][idx]) // a~ * y[p,i]
				// fmt.Println("temp2--", temp2)
				temp3 := group.G.Point().Mul(temp2, group.HVec[idx]) // h**(z_i * a~ * y[p,i])
				// fmt.Println("temp3--", temp3)
				temp4 := group.G.Point().Add(temp1, temp3) // g_p**a~ * h**(z_i * a~ * y[p,i])
				// fmt.Println("temp4--", temp4)
				A[i][idx] = group.G.Point().Add(A[i][idx], temp4)
				// fmt.Println("A[i][idx]--", A[i][idx])
				Phi_this[idx].a_tilde[i] = a_tilde[i] // Utilize this loop to add a_tilde into the proof
				// fmt.Println("Phi_this[idx].a_tilde[i]--", a_tilde[i])
			}
		}

		y = y[:(p - 1)]
		// fmt.Println("cut y--", y)
		group.GVec = group.GVec[:(p - 1)]
		p = p - 1
	}

	// fmt.Println("line 17-18 passes!")

	//line 19-28
	p = p / 2
	a_L := make([][]kyber.Scalar, len(a))
	a_R := make([][]kyber.Scalar, len(a))
	for i := 0; i < len(a); i++ {
		a_L[i] = a[i][:p]
		a_R[i] = a[i][p:]
	}

	// fmt.Println("a_L--", a_L)
	// fmt.Println("a_R--", a_R)
	y_L, y_R := y[:p], y[p:]
	// fmt.Println("y_L--", y_L)
	// fmt.Println("y_R--", y_R)

	g_L, g_R := group.GVec[:p], group.GVec[p:]

	c_L := InnerProduct_matrix(group.G, a_L, y_R)
	c_R := InnerProduct_matrix(group.G, a_R, y_L)
	// fmt.Println("c_L--", c_L)
	// fmt.Println("c_R--", c_R)

	L := make([][]kyber.Point, len(a))
	R := make([][]kyber.Point, len(a))

	L_temp := make([]kyber.Point, len(a))
	R_temp := make([]kyber.Point, len(a))
	for i := 0; i < len(a); i++ {
		L_temp[i] = group.G.Point().Null()
		R_temp[i] = group.G.Point().Null()
		for idx := 0; idx < len(g_R); idx++ {
			// fmt.Println("test1--", group.G.Point().Mul(a_L[i][idx], g_R[idx]))
			L_temp[i] = group.G.Point().Add(L_temp[i], group.G.Point().Mul(a_L[i][idx], g_R[idx])) //g_R ^ a_L
			// fmt.Println("L_temp--", L_temp)
			R_temp[i] = group.G.Point().Add(R_temp[i], group.G.Point().Mul(a_R[i][idx], g_L[idx])) //g_L ^ a_R
		}
		L[i] = make([]kyber.Point, len(group.HVec))
		R[i] = make([]kyber.Point, len(group.HVec))
		for idx := 0; idx < len(group.HVec); idx++ {
			L[i][idx] = group.G.Point().Add(L_temp[i], group.G.Point().Mul(c_L[i][idx], group.HVec[idx]))
			R[i][idx] = group.G.Point().Add(R_temp[i], group.G.Point().Mul(c_R[i][idx], group.HVec[idx]))
		}
		// fmt.Println("L--", L)
		// fmt.Println("R--", R)
	}

	// transpose y,L,R to satisfy HashMerkle
	y_ := make([][]kyber.Scalar, len(y[0]))
	L_ := make([][]kyber.Point, len(L[0]))
	R_ := make([][]kyber.Point, len(R[0]))
	A_ := make([][]kyber.Point, len(A[0]))
	for i := 0; i < len(y); i++ {
		for j := 0; j < len(y[0]); j++ {
			y_[j] = append(y_[j], y[i][j])
		}
	}
	for i := 0; i < len(L); i++ {
		for j := 0; j < len(L[0]); j++ {
			L_[j] = append(L_[j], L[i][j])
			R_[j] = append(R_[j], R[i][j])
			A_[j] = append(A_[j], A[i][j])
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

	if flag == 1 {
		// fmt.Println("flag--", flag)
		leafs := make([][]byte, len(group.HVec))
		for idx := 0; idx < len(group.HVec); idx++ {
			leafs[idx] = HashMerkle11(group.G, group.GVec, p, group.HVec[idx], y_[idx], A_[idx], L_[idx], R_[idx], a_tilde)
		}
		z, branches, idxResult, _ = GenerateVectorCommitment(leafs)
	} else {
		// fmt.Println("flag--", flag)
		leafs := make([][]byte, len(group.HVec))
		for idx := 0; idx < len(group.HVec); idx++ {
			leafs[idx] = HashMerkle22(group.G, group.GVec, p, group.HVec[idx], y_[idx], A_[idx], L_[idx], R_[idx])
		}
		z, branches, idxResult, _ = GenerateVectorCommitment(leafs)
	}

	// fmt.Println("line 19-28 passes!")

	z_scalar := group.G.Scalar().SetBytes(z)                   //z
	z_scalar_inv := group.G.Scalar().Inv(z_scalar)             //1/z
	z2 := group.G.Scalar().Mul(z_scalar, z_scalar)             //z**2
	z2_inv := group.G.Scalar().Mul(z_scalar_inv, z_scalar_inv) //1/z**2

	//line 30
	//Compute A_prime
	A_prime := make([][]kyber.Point, len(A))
	L2 := make([][]kyber.Point, len(L)) //L**{z**2}
	R2 := make([][]kyber.Point, len(L)) //R**{1/z**2}

	//Update the proof
	for i := 0; i < len(L2); i++ {
		L2[i] = make([]kyber.Point, len(group.HVec))
		R2[i] = make([]kyber.Point, len(group.HVec))
		A_prime[i] = make([]kyber.Point, len(group.HVec))
		for idx := 0; idx < len(group.HVec); idx++ {
			Phi_this[idx].a_only = nil
			Phi_this[idx].L = L_[idx]
			Phi_this[idx].R = R_[idx]
			Phi_this[idx].z = z
			Phi_this[idx].b_i.Branch = branches[idx]
			Phi_this[idx].b_i.Idxresult = idxResult[idx]

			L2[i][idx] = group.G.Point().Mul(z2, L[i][idx])
			R2[i][idx] = group.G.Point().Mul(z2_inv, R[i][idx])
			A_prime[i][idx] = group.G.Point().Add(L2[i][idx], group.G.Point().Add(A[i][idx], R2[i][idx])) //L**{z**2}*A*R**{1/z**2}
		}
	}
	// fmt.Println("Update the proof passes!")
	// fmt.Println("Compute A_prime passes!")

	//line 30-32
	//Compute g_prime, y_prime, a_prime len(g_L) = len(y_L)
	g_prime := make([]kyber.Point, len(g_L))
	y_prime := make([][]kyber.Scalar, len(y_L))
	a_prime := make([][]kyber.Scalar, len(a))
	for idx := 0; idx < len(g_L); idx++ {
		g_L[idx] = group.G.Point().Mul(z_scalar_inv, g_L[idx]) //g_L**{1/z}
		g_R[idx] = group.G.Point().Mul(z_scalar, g_R[idx])     //g_R**{z}
		g_prime[idx] = group.G.Point().Add(g_L[idx], g_R[idx]) //g_L**{1/z} * g_R**{z}
		//y_prime
		for i := 0; i < len(y_L); i++ {
			y_prime[idx] = make([]kyber.Scalar, len(y_L[0]))
			for j := 0; j < len(y_L[0]); j++ {
				y_prime[idx][j] = group.G.Scalar().Mul(z_scalar_inv, y_L[idx][j])                                    //1/z * y_L
				y_prime[idx][j] = group.G.Scalar().Add(y_prime[idx][j], group.G.Scalar().Mul(z_scalar, y_R[idx][j])) //1/z * y_L + z * y_R
			}
		}
	}
	// fmt.Println("len(g_L)--", len(g_L))
	for i := 0; i < len(a_L); i++ {
		//a_prime
		a_prime[i] = make([]kyber.Scalar, len(g_L))
		for idx := 0; idx < len(g_L); idx++ {
			a_prime[i][idx] = group.G.Scalar().Mul(z_scalar, a_L[i][idx])                                            //z * a_L
			a_prime[i][idx] = group.G.Scalar().Add(a_prime[i][idx], group.G.Scalar().Mul(z_scalar_inv, a_R[i][idx])) //z * a_L + 1/z * a_R
		}

	}

	// fmt.Println("Compute g_prime passes!")
	// fmt.Println("a_prime--", a_prime)
	// fmt.Println("line 32 passes!")
	// fmt.Println("g_prime ** a_prime--", group.G.Point().Mul(a_prime[0], g_prime[0]))

	//Update crs
	group.GVec = g_prime
	//Affix the proof in this round
	Phi = append(Phi, Phi_this)
	//Recursion
	res := HBInnerProductProofFunc(Phi, group, A_prime, y_prime, p, a_prime)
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
func HBInnerProductVerifyFunc(group CRS, A []kyber.Point, y []kyber.Scalar, p int, phi []IProofUnit_HB) bool {
	var leaf []byte
	//line 06-08
	if p == 1 {
		// fmt.Println("len(phi)--", len(phi))
		// fmt.Println("phi final round--", phi)
		for i := 0; i < len(A); i++ {
			a := phi[0].a_only[i]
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
			if !A[i].Equal(temp3) {
				log.Printf("final verification failed")
				return false
			}
		}
		return true
	}
	// fmt.Println("line 06-08 passes!")
	//line 09-12
	if (p % 2) == 1 {
		a_tilde := phi[0].a_tilde
		// fmt.Println("a_tilde--", a_tilde)
		for i := 0; i < len(A); i++ {
			//Update A
			// fmt.Println("A_old--", A)
			temp1 := group.G.Point().Mul(a_tilde[i], group.GVec[p-1]) // g_p**a~
			// fmt.Println("temp1--", temp1)
			temp2 := group.G.Scalar().Mul(a_tilde[i], y[p-1]) // a~ * y[p,i]
			// fmt.Println("temp2--", temp2)
			temp3 := group.G.Point().Mul(temp2, group.H) // h**(z_i * a~ * y[p,i])
			// fmt.Println("temp3--", temp3)
			temp4 := group.G.Point().Add(temp1, temp3) // g_p**a~ * h**(z_i * a~ * y[p,i])
			// fmt.Println("temp4--", temp4)
			A[i] = group.G.Point().Add(A[i], temp4)
			// fmt.Println("A--", A)
		}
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
		leaf = HashMerkle11(group.G, group.GVec, p, group.H, y, A, L, R, a_tilde)
	} else {
		L := phi[0].L
		R := phi[0].R
		p = p / 2

		leaf = HashMerkle22(group.G, group.GVec, p, group.H, y, A, L, R)
		// fmt.Println("leaf--", leaf)
	}
	// fmt.Println("line 09-12 passes!")
	//If VerifyMerkle fails, then return false
	// fmt.Println("leaf--", leaf)
	// fmt.Println("phi[0].b_i.branch--", phi[0].b_i.branch)
	// fmt.Println("phi[0].b_i.idxresult--", phi[0].b_i.idxresult)
	// fmt.Println("phi[0].z--", phi[0].z)
	if !VerifyMerkleRoot(leaf, phi[0].b_i.Branch, phi[0].b_i.Idxresult, phi[0].z) {
		log.Printf("Merkle Tree is wrong")
		return false
	}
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

	var A_prime = make([]kyber.Point, len(A))
	var L2 = make([]kyber.Point, len(phi[0].L))
	var R2 = make([]kyber.Point, len(phi[0].R))
	for i := 0; i < len(A); i++ {
		L2[i] = group.G.Point().Mul(z2, phi[0].L[i])                              //L**{z**2}
		R2[i] = group.G.Point().Mul(z2_inv, phi[0].R[i])                          //R**{1/z**2}
		A_prime[i] = group.G.Point().Add(L2[i], group.G.Point().Add(A[i], R2[i])) //L**{z**2}*A*R**{1/z**2}
	}
	// fmt.Println("Compute A_prime passes!")
	//line 19-20
	//Compute g_prime, y_prime, len(g_L) = len(y_L)
	y_L, y_R := y[:p], y[p:]

	g_prime := make([]kyber.Point, len(g_L))
	y_prime := make([]kyber.Scalar, len(y_L))
	for idx := 0; idx < len(g_L); idx++ {
		g_L[idx] = group.G.Point().Mul(z_scalar_inv, g_L[idx]) //g_L**{1/z}
		g_R[idx] = group.G.Point().Mul(z_scalar, g_R[idx])     //g_R**{z}
		g_prime[idx] = group.G.Point().Add(g_L[idx], g_R[idx]) //g_L**{1/z} * g_R**{z}
		//y_prime
		y_prime[idx] = group.G.Scalar().Mul(z_scalar_inv, y_L[idx])                                 //1/z * y_L
		y_prime[idx] = group.G.Scalar().Add(y_prime[idx], group.G.Scalar().Mul(z_scalar, y_R[idx])) //1/z * y_L + z * y_R
	}
	// fmt.Println("Compute g_prime passes!")
	// fmt.Println("line 20 passes!")
	//Update crs
	group.GVec = g_prime
	phi = phi[1:]
	return HBInnerProductVerifyFunc(group, A_prime, y_prime, p, phi)
}
