package main

import (
	"bufio"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"

	"bip39-sharesecret/pkg/sss"
)

func parsePrimeExpression(s string) (*big.Int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	// try decimal integer first
	p := new(big.Int)
	if _, ok := p.SetString(s, 10); ok {
		return p, nil
	}
	// try pattern like 2^128-159 or 2^128 - 159
	s2 := strings.ReplaceAll(s, " ", "")
	// expect format 2^<bits>-<offset>
	if strings.HasPrefix(s2, "2^") {
		parts := strings.SplitN(s2[2:], "-", 2)
		if len(parts) == 2 {
			bits, err := strconv.Atoi(parts[0])
			if err != nil {
				return nil, fmt.Errorf("invalid bits: %v", err)
			}
			off, err := strconv.Atoi(parts[1])
			if err != nil {
				return nil, fmt.Errorf("invalid offset: %v", err)
			}
			res := new(big.Int).Exp(big.NewInt(2), big.NewInt(int64(bits)), nil)
			res.Sub(res, big.NewInt(int64(off)))
			return res, nil
		}
	}
	return nil, fmt.Errorf("unsupported prime expression: %s", s)
}

func printShareTable(sh sss.Share, wl map[int]string) {
	fmt.Println("----------------------------------------")
	fmt.Printf("SHARE #%d:\n", sh.Index)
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

func printRecoveredSeedTable(recovered string, wl map[int]string) {
	if recovered == "" {
		fmt.Printf("Seed phrase recovered: %s\n", recovered)
		return
	}
	if idxs, err := sss.MnemonicToIndices(recovered, wl); err == nil {
		fmt.Println("RECOVERED SEED:")
		fmt.Printf("Pos\tKey\tWord\n")
		for i, k := range idxs {
			pos := i + 1
			if w, ok := wl[k]; ok {
				fmt.Printf("%d\t%04d\t%s\n", pos, k, w)
			} else {
				fmt.Printf("%d\t%04d\t<missing>\n", pos, k)
			}
		}
	} else {
		// fallback to printing the recovered phrase
		fmt.Printf("Seed phrase recovered: %s\n", recovered)
	}
}

func main() {
	var wlPath string
	flag.StringVar(&wlPath, "wordlist", "../../wordlist/english.txt", "Path to English wordlist file (default: ../../wordlist/english.txt)")
	flag.Parse()

	wl, err := sss.LoadWordlist(wlPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load wordlist: %v\n", err)
		os.Exit(2)
	}

	reader := bufio.NewReader(os.Stdin)

	fmt.Println()
	fmt.Println("Seed strength in bits:")
	fmt.Println("128 bits -> 12 words")
	fmt.Println("160 bits -> 15 words")
	fmt.Println("192 bits -> 18 words")
	fmt.Println("224 bits -> 21 words")
	fmt.Println("256 bits -> 24 words")
	fmt.Println("[OPTIONAL: Press ENTER if it's the same as the shares]:")
	seedStrengthStr, _ := reader.ReadString('\n')
	seedStrengthStr = strings.TrimSpace(seedStrengthStr)
	var seedStrength int
	if seedStrengthStr != "" {
		v, err := strconv.Atoi(seedStrengthStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, "invalid strength")
			os.Exit(2)
		}
		seedStrength = v
	}

	if seedStrength != 0 {
		valid := false
		for _, s := range sss.AllowedStrengths {
			if s == seedStrength {
				valid = true
			}
		}
		if !valid {
			fmt.Fprintf(os.Stderr, "Strength must be one of allowed values: %v\n", sss.AllowedStrengths)
			os.Exit(2)
		}
	}

	fmt.Println("Prime number used?")
	fmt.Println("[OPTIONAL: Press ENTER for default]:")
	primeStr, _ := reader.ReadString('\n')
	primeStr = strings.TrimSpace(primeStr)
	var prime *big.Int
	if primeStr != "" {
		p, err := parsePrimeExpression(primeStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid prime: %v\n", err)
			os.Exit(2)
		}
		prime = p
	}

	shares := make([]sss.Share, 0)
	for {
		fmt.Print("Share number (Press ENTER if done): ")
		idxStr, _ := reader.ReadString('\n')
		idxStr = strings.TrimSpace(idxStr)
		if idxStr == "" {
			break
		}
		idx, err := strconv.Atoi(idxStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, "invalid index")
			continue
		}
		fmt.Printf("Seed phrase for share #%d: ", idx)
		seedLine, _ := reader.ReadString('\n')
		seedLine = strings.TrimSpace(seedLine)
		if seedLine == "" {
			break
		}
		lenShare := len(sss.SplitWords(seedLine))
		validLen := false
		for _, l := range sss.LengthAllowed {
			if l == lenShare {
				validLen = true
			}
		}
		if !validLen {
			fmt.Fprintf(os.Stderr, "invalid number of words: %d\n", lenShare)
			os.Exit(2)
		}
		idxs, err := sss.MnemonicToIndices(seedLine, wl)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid mnemonic for provided wordlist: %v\n", err)
			os.Exit(2)
		}
		shares = append(shares, sss.Share{Index: idx, Phrase: idxs})
		// if not provided, assume seed strength same as shares'
		if seedStrength == 0 {
			seedStrength = lenShare / 3 * 32
		}
		if prime == nil {
			prime = sss.PrimeFor(lenShare / 3 * 32)
		}
	}

	if len(shares) == 0 {
		fmt.Println("Exit program")
		os.Exit(0)
	}

	recovered, err := sss.RecoverSeed(shares, seedStrength, prime, wl)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to recover seed: %v\n", err)
		os.Exit(3)
	}

	fmt.Println()
	fmt.Printf("Prime used: %s\n", sss.PrettyPrimeString(seedStrength))

	fmt.Println()
	fmt.Println("Shares used:")
	for _, sh := range shares {
		printShareTable(sh, wl)
	}

	fmt.Println()
	printRecoveredSeedTable(recovered, wl)
}
