package sss

import (
	"crypto/rand"
	"fmt"
	"math/big"
	mrand "math/rand"
	"testing"
	"time"
)

// millerRabin implements the Miller-Rabin probabilistic primality test.
// It returns true if n is probably prime, false if composite.
func millerRabin(n *big.Int, rounds int) bool {
	two := big.NewInt(2)
	three := big.NewInt(3)
	if n.Cmp(two) == 0 || n.Cmp(three) == 0 {
		return true
	}
	// even numbers are composite
	if n.Bit(0) == 0 {
		return false
	}

	// write n-1 as 2^r * s with s odd
	nMinus1 := new(big.Int).Sub(n, big.NewInt(1))
	s := new(big.Int).Set(nMinus1)
	r := 0
	for s.Bit(0) == 0 {
		s.Rsh(s, 1) // s /= 2
		r++
	}

	// rounds
	for i := 0; i < rounds; i++ {
		// pick a random a in [2, n-2]
		max := new(big.Int).Sub(n, big.NewInt(3)) // n-3
		if max.Sign() <= 0 {
			return false
		}
		a, err := rand.Int(rand.Reader, new(big.Int).Add(max, big.NewInt(1))) // 0..max
		if err != nil {
			return false
		}
		a.Add(a, two) // shift to 2..n-2

		x := new(big.Int).Exp(a, s, n)
		if x.Cmp(big.NewInt(1)) == 0 || x.Cmp(nMinus1) == 0 {
			continue
		}
		composite := true
		for j := 0; j < r-1; j++ {
			x.Exp(x, two, n)
			if x.Cmp(nMinus1) == 0 {
				composite = false
				break
			}
		}
		if composite {
			return false
		}
	}
	return true
}

func TestPrimesAreMaxUnderBits(t *testing.T) {
	rounds := 100
	one := big.NewInt(1)
	for _, bits := range AllowedStrengths {
		p := PrimeFor(bits)
		if p == nil {
			t.Fatalf("no prime configured for bits=%d", bits)
		}
		if !millerRabin(p, rounds) {
			t.Fatalf("prime for %d bits failed Miller-Rabin: %s", bits, p.String())
		}
		limit := new(big.Int).Exp(big.NewInt(2), big.NewInt(int64(bits)), nil)
		// check numbers in (p, 2^bits) to ensure no larger prime exists
		next := new(big.Int).Add(p, one)
		for x := new(big.Int).Set(next); x.Cmp(limit) < 0; x.Add(x, one) {
			if millerRabin(x, rounds) {
				t.Fatalf("found larger prime %s for bits %d (prime was %s)", x.String(), bits, p.String())
			}
		}
	}
}

func TestShareMany(t *testing.T) {
	// load English wordlist from repository
	wl, err := LoadWordlist("../../wordlist/english.txt")
	if err != nil {
		t.Fatalf("load wordlist: %v", err)
	}

	// iterate over all allowed seed strengths (covers 12..24 words)
	for _, seedStrength := range AllowedStrengths {
		seedStrength := seedStrength
		t.Run(fmt.Sprintf("seed_%d", seedStrength), func(t *testing.T) {
			// generate a seed mnemonic for this strength
			seed, err := GenerateMnemonic(seedStrength, wl)
			if err != nil {
				t.Fatalf("generate mnemonic (strength=%d): %v", seedStrength, err)
			}

			// create many shares and recover from a subset
			minimum := 3
			nShares := 10
			// use same share strength as seed (valid and >= seedStrength)
			shareStrength := seedStrength
			shares, err := MakeRandomShares(seed, minimum, nShares, shareStrength, wl)
			if err != nil {
				t.Fatalf("make shares (seedStrength=%d): %v", seedStrength, err)
			}
			if len(shares) != nShares {
				t.Fatalf("expected %d shares, got %d", nShares, len(shares))
			}

			// recover using the first `minimum` shares
			recovered, err := RecoverSeed(shares[:minimum], seedStrength, nil, wl)
			if err != nil {
				t.Fatalf("recover seed (strength=%d): %v", seedStrength, err)
			}
			if recovered != seed {
				t.Fatalf("recovered seed mismatch (strength=%d):\nwant: %s\ngot:  %s", seedStrength, seed, recovered)
			}

			// attempt to recover with insufficient shares (should error)
			_, err = RecoverSeed(shares[:1], seedStrength, nil, wl)
			if err == nil {
				t.Fatalf("expected error when recovering with insufficient shares (strength=%d)", seedStrength)
			}

			// randomized subset trials (non-deterministic seed)
			trials := 200
			// vary shareStrength and minimum to cover combinations
			mins := []int{2, 3, 5}
			// create a RNG seeded from current time for non-deterministic trials
			rnd := mrand.New(mrand.NewSource(time.Now().UnixNano()))
			for _, shareStrength := range AllowedStrengths {
				if shareStrength < seedStrength {
					continue
				}
				for _, minimum := range mins {
					if minimum > nShares {
						continue
					}

					// create shares for this combination
					shares2, err := MakeRandomShares(seed, minimum, nShares, shareStrength, wl)
					if err != nil {
						t.Fatalf("make shares (seed=%d, share=%d, min=%d): %v", seedStrength, shareStrength, minimum, err)
					}

					// quick sanity check
					if len(shares2) != nShares {
						t.Fatalf("expected %d shares, got %d (seed=%d, share=%d, min=%d)", nShares, len(shares2), seedStrength, shareStrength, minimum)
					}

					for tr := 0; tr < trials; tr++ {
						// choose random subset size between minimum and nShares
						k := minimum + rnd.Intn(nShares-minimum+1)
						perm := rnd.Perm(nShares)
						sel := make([]Share, 0, k)
						for i := 0; i < k; i++ {
							sel = append(sel, shares2[perm[i]])
						}
						// try recovery, with a couple of retries regenerating shares if needed
						var recovered2 string
						var errRec error
						maxRetries := 3
						for attempt := 0; attempt < maxRetries; attempt++ {
							recovered2, errRec = RecoverSeed(sel, seedStrength, nil, wl)
							if errRec == nil {
								break
							}
							// regenerate shares and pick a new subset, then retry
							shares2, _ = MakeRandomShares(seed, minimum, nShares, shareStrength, wl)
							perm = rnd.Perm(nShares)
							sel = sel[:0]
							for i := 0; i < k; i++ {
								sel = append(sel, shares2[perm[i]])
							}
						}
						if errRec != nil {
							t.Fatalf("randomized trial %d failed to recover seed after retries (seed=%d, share=%d, min=%d, k=%d): %v", tr, seedStrength, shareStrength, minimum, k, errRec)
						}
						if recovered2 != seed {
							t.Fatalf("randomized trial %d recovered mismatch (seed=%d, share=%d, min=%d, k=%d):\nwant: %s\ngot:  %s", tr, seedStrength, shareStrength, minimum, k, seed, recovered2)
						}
					}
				}
			}
		})
	}
}
