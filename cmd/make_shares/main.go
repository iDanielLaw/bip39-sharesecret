package main

import (
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	"math"
	mrand "math/rand"
	"os"
	"time"

	// "sort"
	// "strings"

	"bip39-sharesecret/pkg/sss"

	"github.com/olekukonko/tablewriter"
	"github.com/olekukonko/tablewriter/renderer"
	"github.com/olekukonko/tablewriter/tw"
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
	printShareWordsTable(wl, sh.Phrase)
	/*fmt.Printf("Pos\tKey\tWord\n")
	for i, k := range sh.Phrase {
		pos := i + 1
		if w, ok := wl[k]; ok {
			fmt.Printf("%d\t%04d\t%s\n", pos, k, w)
		} else {
			fmt.Printf("%d\t%04d\t<missing>\n", pos, k)
		}
	}*/
}

func SeedToBytes(num int) []bool {
	b1 := false
	b2 := false
	b4 := false
	b8 := false
	if num&1 != 0 {
		b1 = true
	}
	if num&2 != 0 {
		b2 = true
	}
	if num&4 != 0 {
		b4 = true
	}
	if num&8 != 0 {
		b8 = true
	}
	return []bool{b1, b2, b4, b8}
}

func simpleCovertToSymbol(num int) []string {
	b1 := ""
	b2 := ""
	b4 := ""
	b8 := ""
	if num&1 != 0 {
		b1 = "O"
	}
	if num&2 != 0 {
		b2 = "O"
	}
	if num&4 != 0 {
		b4 = "O"
	}
	if num&8 != 0 {
		b8 = "O"
	}
	return []string{b1, b2, b4, b8}
}

// print the full patterned table when a seed index is provided
func printShareWordsTableForSeed(seed int) {
	table := tablewriter.NewTable(os.Stdout)

	// build 4-row header: top labels for 4 big columns, separator, sublabels (1,2,4,8), separator
	hdr1 := make([]string, 18)
	hdr2 := make([]string, 18)
	hdr3 := make([]string, 18)
	hdr4 := make([]string, 18)
	hdr1[0] = "#"
	hdr1[1] = "1"
	hdr1[5] = "2"
	hdr1[9] = "3"
	hdr1[13] = "4"
	hdr1[17] = "Num"

	for i := 0; i < 18; i++ {
		if i == 0 || i == 17 {
			hdr2[i] = ""
		} else {
			hdr2[i] = "---"
		}
	}

	// sublabels: repeated 1,2,4,8 for each big column
	hdr3[0] = ""
	for g := 0; g < 4; g++ {
		base := 1 + g*4
		hdr3[base+0] = "1"
		hdr3[base+1] = "2"
		hdr3[base+2] = "4"
		hdr3[base+3] = "8"
	}

	for i := 0; i < 18; i++ {
		hdr4[i] = "---"
	}

	table.Bulk([][]string{hdr1, hdr2, hdr3, hdr4})

	for i := 1; i <= 24; i++ {
		table.Append(covertToSymbol(i, seed))
	}
	table.Render()
}

func covertToSymbol(num, seed int) []string {

	// Build a row with: 1 leading column, 4 groups * 4 subcolumns, and a final seed column.
	// Total columns = 1 + 4*4 + 1 = 18
	symbols := make([]string, 18)
	symbols[0] = fmt.Sprintf("%d", num)

	// extract decimal digits for the four groups
	digits := []int{(seed / 1000) % 10, (seed / 100) % 10, (seed / 10) % 10, seed % 10}
	for g := 0; g < 4; g++ {
		bits := SeedToBytes(digits[g]) // [b1,b2,b4,b8]
		for b := 0; b < 4; b++ {
			if bits[b] {
				symbols[1+g*4+b] = "O"
			} else {
				symbols[1+g*4+b] = ""
			}
		}
	}

	symbols[17] = fmt.Sprintf("%04d", seed)
	return symbols
}

func printShareWordsTable(wl map[int]string, seed []int) {
	table := tablewriter.NewTable(os.Stdout,
		tablewriter.WithRenderer(renderer.NewBlueprint(tw.Rendition{
			Symbols: tw.NewSymbols(tw.StyleASCII),
			Settings: tw.Settings{
				Separators: tw.Separators{BetweenRows: tw.On},
				Lines:      tw.Lines{ShowFooterLine: tw.On},
			},
		})),
		tablewriter.WithConfig(tablewriter.Config{

			Row: tw.CellConfig{
				Alignment: tw.CellAlignment{Global: tw.AlignCenter},
			},
		}),
	)

	// Simple header: Num | 1 | 2 | 4 | 8
	table.Bulk([][]string{
		{"", "1", "", "", "2", "", "", "", "3", "", "", "", "4", "", "", "", ""},
		{"Num", "1", "2", "1", "2", "4", "8", "1", "2", "4", "8", "1", "2", "4", "8", "Seed", "Word"},
	})

	// Print numbers 0..9 as requested
	for i, s := range seed {
		n1 := simpleCovertToSymbol(int(math.Floor(float64(s) / 1000)))
		n2 := simpleCovertToSymbol(int(math.Floor(float64(s%1000))) / 100)
		n3 := simpleCovertToSymbol(int(math.Floor(float64(s%100))) / 10)
		n4 := simpleCovertToSymbol(int(math.Floor(float64(s%10))) / 1)
		row := []string{fmt.Sprintf("%d", i+1), n1[0], n1[1],
			n2[0], n2[1], n2[2], n2[3],
			n3[0], n3[1], n3[2], n3[3],
			n4[0], n4[1], n4[2], n4[3],
			fmt.Sprintf("%04d", s),
			wl[s],
		}
		table.Append(row)
	}

	table.Render()
}

func main() {
	var seedPhrase string
	var genStrength int
	var minimum int
	var nShares int
	var shareStrength int
	var seedIndex int
	var wlPath string
	flag.StringVar(&seedPhrase, "seed_phrase", "", "Seed phrase to split (12/15/18/21/24 words)")
	flag.IntVar(&genStrength, "generate_seed", 0, "If set, generate a seed with this strength in bits (128/160/192/224/256)")
	flag.IntVar(&minimum, "minimum", 2, "Minimum shares to recover the seed")
	flag.IntVar(&nShares, "n_shares", 3, "Number of shares to create")
	flag.IntVar(&shareStrength, "share_strength", 0, "Strength in bits of shares (defaults to seed strength)")
	flag.IntVar(&seedIndex, "seed_index", -1, "Seed index to display patterned table (>=0)")
	flag.StringVar(&wlPath, "wordlist", "../../wordlist/english.txt", "Path to English wordlist file (default: ../../wordlist/english.txt)")
	flag.Parse()

	// print table depending on whether a seed index was provided
	/*
		if seedIndex >= 0 {
			printShareWordsTableForSeed(seedIndex)
		} else {
			printShareWordsTable([]int{1296, 2001, 865, 964, 32, 26, 189, 265, 445, 514})
		}
	*/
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
			// printUsedWordsTable(wl, idxs)
			printShareWordsTable(wl, idxs)
		}
	}

	for _, sh := range shares {
		printShareTable(sh, wl)
	}
	fmt.Printf("\n%d SHARES CREATED (you need at least %d of them to recover the original seed phrase)\n", nShares, minimum)
	fmt.Printf("PRIME NUMBER USED: %s\n", sss.PrettyPrimeString(shareStrength))
}
