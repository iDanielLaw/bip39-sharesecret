package main

import (
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	mrand "math/rand"
	"os"

	// "sort"
	// "strings"
	"time"

	"bip39-sharesecret/pkg/sss"
)

func combinationsIndexes(n, k int) [][]int {
	var res [][]int
	idx := make([]int, k)
	var rec func(start, depth int)
	rec = func(start, depth int) {
		if depth == k {
			cp := make([]int, k)
			copy(cp, idx)
			res = append(res, cp)
			return
		}
		for i := start; i <= n-(k-depth); i++ {
			idx[depth] = i
			rec(i+1, depth+1)
		}
	}
	rec(0, 0)
	return res
}

func getLocalRand() *mrand.Rand {
	seedBytes := make([]byte, 8)
	_, _ = rand.Read(seedBytes)
	seed := int64(binary.LittleEndian.Uint64(seedBytes))
	return mrand.New(mrand.NewSource(seed ^ time.Now().UnixNano()))
}

// collectUsedOrder returns the used word indices in appearance order:
// seed words first (if present) then words appearing in shares.
func collectUsedOrder(wl map[int]string, seedPhrase string, shares []sss.Share) []int {
	used := make(map[int]bool)
	if seedPhrase != "" {
		if idxs, err := sss.MnemonicToIndices(seedPhrase, wl); err == nil {
			for _, id := range idxs {
				used[id] = true
			}
		}
	}
	for _, sh := range shares {
		for _, id := range sh.Phrase {
			used[id] = true
		}
	}

	order := make([]int, 0, len(used))
	seen := make(map[int]bool)
	if seedPhrase != "" {
		if idxs, err := sss.MnemonicToIndices(seedPhrase, wl); err == nil {
			for _, id := range idxs {
				if !seen[id] && used[id] {
					seen[id] = true
					order = append(order, id)
				}
			}
		}
	}
	// add remaining used words from shares in appearance order
	for _, sh := range shares {
		for _, id := range sh.Phrase {
			if !seen[id] && used[id] {
				seen[id] = true
				order = append(order, id)
			}
		}
	}
	return order
}

func printUsedWordsTable(wl map[int]string, order []int) {
	if len(order) == 0 {
		return
	}
	fmt.Printf("Pos\tKey\tWord\n")
	for i, k := range order {
		pos := i + 1
		if w, ok := wl[k]; ok {
			fmt.Printf("%d\t%04d\t%s\n", pos, k, w)
		} else {
			fmt.Printf("%d\t%04d\t<missing>\n", pos, k)
		}
	}
}

func printShareTable(sh sss.Share, wl map[int]string) {
	fmt.Println("========================================")
	fmt.Printf("SHARE #%d:\n", sh.Index)
	fmt.Printf("SEED word: ")
	for _, k := range sh.Phrase {
		if w, ok := wl[k]; ok {
			fmt.Printf("%s ", w)
		} else {
			fmt.Printf("<missing> ")
		}
	}
	fmt.Printf("\n")
	fmt.Printf("Pos\tKey\tWord\n")
	for i, k := range sh.Phrase {
		pos := i + 1
		if w, ok := wl[k]; ok {
			fmt.Printf("%d\t%04d\t%s\n", pos, k, w)
		} else {
			fmt.Printf("%d\t%04d\t<missing>\n", pos, k)
		}
	}
}

func main() {
	var seedPhrase string
	var genStrength int
	var minimum int
	var nShares int
	var shareStrength int
	var wlPath string

	flag.StringVar(&seedPhrase, "seed_phrase", "", "Seed phrase to split (12/15/18/21/24 words)")
	flag.IntVar(&genStrength, "generate_seed", 0, "If set, generate a seed with this strength in bits (128/160/192/224/256)")
	flag.IntVar(&minimum, "minimum", 2, "Minimum shares to recover the seed")
	flag.IntVar(&nShares, "n_shares", 3, "Number of shares to create")
	flag.IntVar(&shareStrength, "share_strength", 0, "Strength in bits of shares (defaults to seed strength)")
	flag.StringVar(&wlPath, "wordlist", "../../wordlist/english.txt", "Path to English wordlist file (default: ../../wordlist/english.txt)")
	flag.Parse()

	wl, err := sss.LoadWordlist(wlPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load wordlist: %v\n", err)
		os.Exit(2)
	}

	if genStrength != 0 {
		seed, err := sss.GenerateMnemonic(genStrength, wl)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to generate seed: %v\n", err)
			os.Exit(2)
		}
		seedPhrase = seed
	}

	if seedPhrase == "" {
		fmt.Fprintln(os.Stderr, "provide --seed_phrase or --generate_seed")
		os.Exit(2)
	}

	// determine seed strength from number of words
	words := len(sss.SplitWords(seedPhrase))
	if words == 0 {
		fmt.Fprintln(os.Stderr, "invalid seed phrase")
		os.Exit(2)
	}
	seedStrength := words / 3 * 32
	if shareStrength == 0 {
		shareStrength = seedStrength
	}

	// create shares
	shares, err := sss.MakeRandomShares(seedPhrase, minimum, nShares, shareStrength, wl)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to make shares: %v\n", err)
		os.Exit(2)
	}

	// verify recoverability for up to 100 permutations
	n := len(shares)
	comb := combinationsIndexes(n, minimum)
	if len(comb) > 100 {
		// sample 100 random combinations using local RNG helper
		rnd := getLocalRand()
		seen := make(map[string]bool)
		for len(seen) < 100 {
			i := rnd.Intn(len(comb))
			key := fmt.Sprint(comb[i])
			if seen[key] {
				continue
			}
			seen[key] = true
			sel := comb[i]
			var subset []sss.Share
			for _, idx := range sel {
				subset = append(subset, shares[idx])
			}
			seedRec, err := sss.RecoverSeed(subset, seedStrength, nil, wl)
			if err != nil || seedRec != seedPhrase {
				fmt.Fprintf(os.Stderr, "verification failed for subset %v: %v\n", sel, err)
				os.Exit(3)
			}
		}
	} else {
		for _, sel := range comb {
			var subset []sss.Share
			for _, idx := range sel {
				subset = append(subset, shares[idx])
			}
			seedRec, err := sss.RecoverSeed(subset, seedStrength, nil, wl)
			if err != nil || seedRec != seedPhrase {
				fmt.Fprintf(os.Stderr, "verification failed for subset %v: %v\n", sel, err)
				os.Exit(3)
			}
		}
	}
	fmt.Printf("MAIN SEED: %s\n", seedPhrase)
	// print only words used by the main seed (exclude words that only appear in shares)
	if seedPhrase != "" {
		if idxs, err := sss.MnemonicToIndices(seedPhrase, wl); err == nil {
			printUsedWordsTable(wl, idxs)
		}
	}

	for _, sh := range shares {
		printShareTable(sh, wl)
	}
	fmt.Printf("\n%d SHARES CREATED (you need at least %d of them to recover the original seed phrase)\n", nShares, minimum)
	fmt.Printf("PRIME NUMBER USED: %s\n", sss.PrettyPrimeString(shareStrength))
}
