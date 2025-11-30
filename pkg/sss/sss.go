package sss

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"strings"
)

var AllowedStrengths = []int{128, 160, 192, 224, 256}
var LengthAllowed = []int{12, 15, 18, 21, 24}

// PRIMES: computed as 2^bits - offset
func primeFor(bits int) *big.Int {
	var offset int64
	switch bits {
	case 128:
		offset = 159
	case 160:
		offset = 47
	case 192:
		offset = 237
	case 224:
		offset = 63
	case 256:
		offset = 189
	default:
		return nil
	}
	p := new(big.Int).Exp(big.NewInt(2), big.NewInt(int64(bits)), nil)
	p.Sub(p, big.NewInt(offset))
	return p
}

type Share struct {
	Index  int
	Phrase []int
}

// LoadWordlist loads newline-separated wordlist from path.
func LoadWordlist(path string) (map[int]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	wordmap := make(map[int]string)
	r := bufio.NewReader(f)
	idx := 1
	for {
		line, err := r.ReadString('\n')
		if err != nil && err != io.EOF {
			return nil, err
		}
		line = strings.TrimSpace(line)
		if line != "" {
			wordmap[idx] = line
			idx++
		}
		if err == io.EOF {
			break
		}
	}
	return wordmap, nil
}

// helper: get word by 0-based index
func wordForIndex(wordmap map[int]string, idx0 int) (string, error) {
	w, ok := wordmap[idx0+1]
	if !ok {
		return "", fmt.Errorf("index out of range: %d", idx0)
	}
	return w, nil
}

// helper: build reverse index map mapping word -> 0-based index
func buildIndexMap(wordmap map[int]string) map[string]int {
	im := make(map[string]int, len(wordmap))
	for k, v := range wordmap {
		im[v] = k - 1
	}
	return im
}

// indicesToMnemonic builds a mnemonic string from a slice of 0-based indices
func indicesToMnemonic(indices []int, wordmap map[int]string) (string, error) {
	out := make([]string, 0, len(indices))
	for _, idx := range indices {
		// indices are 1-based keys into wordmap
		w, ok := wordmap[idx]
		if !ok {
			return "", fmt.Errorf("index out of range: %d", idx)
		}
		out = append(out, w)
	}
	return strings.Join(out, " "), nil
}

// mnemonicToIndices converts a mnemonic string into 0-based indices using the wordmap
func mnemonicToIndices(mnemonic string, wordmap map[int]string) ([]int, error) {
	im := buildIndexMap(wordmap)
	words := strings.Fields(mnemonic)
	idxs := make([]int, 0, len(words))
	for _, w := range words {
		i, ok := im[w]
		if !ok {
			return nil, fmt.Errorf("word not in wordlist: %s", w)
		}
		// store 1-based index (map key) so indices are stable across map representations
		idxs = append(idxs, i+1)
	}
	return idxs, nil
}

// MnemonicToIndices converts a mnemonic string to 1-based indices using the provided wordlist.
func MnemonicToIndices(mnemonic string, wordmap map[int]string) ([]int, error) {
	return mnemonicToIndices(mnemonic, wordmap)
}

// IndicesToMnemonic converts 1-based indices back into a mnemonic using the provided wordlist.
func IndicesToMnemonic(indices []int, wordmap map[int]string) (string, error) {
	return indicesToMnemonic(indices, wordmap)
}

func bitsFromBytes(b []byte) string {
	var sb strings.Builder
	for _, by := range b {
		for i := 7; i >= 0; i-- {
			if (by>>uint(i))&1 == 1 {
				sb.WriteByte('1')
			} else {
				sb.WriteByte('0')
			}
		}
	}
	return sb.String()
}

func toMnemonic(data []byte, wordlist map[int]string) (string, error) {
	l := len(data)
	switch l {
	case 16, 20, 24, 28, 32:
	default:
		return "", fmt.Errorf("data length must be one of 16,20,24,28,32 bytes")
	}
	csLen := (l * 8) / 32
	h := sha256.Sum256(data)
	dataBits := bitsFromBytes(data)
	hBits := bitsFromBytes(h[:])
	b := dataBits + hBits[:csLen]
	out := make([]string, 0, len(b)/11)
	wlLen := len(wordlist)
	for i := 0; i < len(b)/11; i++ {
		chunk := b[i*11 : (i+1)*11]
		idx := 0
		for _, c := range chunk {
			idx <<= 1
			if c == '1' {
				idx |= 1
			}
		}
		if idx < 0 || idx >= wlLen {
			return "", fmt.Errorf("index out of range: %d", idx)
		}
		w, err := wordForIndex(wordlist, idx)
		if err != nil {
			return "", err
		}
		out = append(out, w)
	}
	return strings.Join(out, " "), nil
}

// GenerateMnemonic creates a random mnemonic using the provided strength and wordlist.
func GenerateMnemonic(strength int, wordlist map[int]string) (string, error) {
	if strength != 128 && strength != 160 && strength != 192 && strength != 224 && strength != 256 {
		return "", fmt.Errorf("invalid strength: %d", strength)
	}
	nbytes := strength / 8
	buf := make([]byte, nbytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return toMnemonic(buf, wordlist)
}

func toEntropy(mnemonic string, wordlist map[int]string) ([]byte, error) {
	words := strings.Fields(mnemonic)
	n := len(words)
	if n != 12 && n != 15 && n != 18 && n != 21 && n != 24 {
		return nil, fmt.Errorf("invalid mnemonic word count: %d", n)
	}
	// build a map for quick lookup
	index := buildIndexMap(wordlist)
	var bits strings.Builder
	for _, w := range words {
		idx, ok := index[w]
		if !ok {
			return nil, fmt.Errorf("word not in wordlist: %s", w)
		}
		for i := 10; i >= 0; i-- {
			if (idx>>uint(i))&1 == 1 {
				bits.WriteByte('1')
			} else {
				bits.WriteByte('0')
			}
		}
	}
	bstr := bits.String()
	checksumLen := len(bstr) / 33
	entropyLen := len(bstr) - checksumLen
	if entropyLen%8 != 0 {
		return nil, errors.New("invalid entropy length")
	}
	bytesCount := entropyLen / 8
	res := make([]byte, bytesCount)
	for i := 0; i < bytesCount; i++ {
		byteVal := byte(0)
		for j := 0; j < 8; j++ {
			if bstr[i*8+j] == '1' {
				byteVal |= 1 << uint(7-j)
			}
		}
		res[i] = byteVal
	}
	// verify checksum
	h := sha256.Sum256(res)
	hbits := bitsFromBytes(h[:])
	if bstr[entropyLen:] != hbits[:checksumLen] {
		return nil, errors.New("checksum mismatch")
	}
	return res, nil
}

func SeedToInt(mnemonic string, wordlist map[int]string) (*big.Int, error) {
	ent, err := toEntropy(mnemonic, wordlist)
	if err != nil {
		return nil, err
	}
	n := new(big.Int).SetBytes(ent)
	return n, nil
}

// SplitWords returns words in the mnemonic (convenience helper).
func SplitWords(mnemonic string) []string {
	return strings.Fields(mnemonic)
}

// PrettyPrimeString returns a short human-friendly representation of the prime used for given strength.
func PrettyPrimeString(strength int) string {
	switch strength {
	case 128:
		return "2^128 - 159"
	case 160:
		return "2^160 - 47"
	case 192:
		return "2^192 - 237"
	case 224:
		return "2^224 - 63"
	case 256:
		return "2^256 - 189"
	default:
		return ""
	}
}

// PrimeFor returns the prime used for a given strength (exported wrapper).
func PrimeFor(strength int) *big.Int {
	return primeFor(strength)
}

func IntToSeed(n *big.Int, strength int, wordlist map[int]string) (string, error) {
	allowed := map[int]bool{128: true, 160: true, 192: true, 224: true, 256: true}
	if !allowed[strength] {
		return "", fmt.Errorf("invalid strength: %d", strength)
	}
	bytesLen := strength / 8
	b := n.Bytes()
	if len(b) > bytesLen {
		return "", fmt.Errorf("integer too large for strength %d", strength)
	}
	// pad
	buf := make([]byte, bytesLen)
	copy(buf[bytesLen-len(b):], b)
	return toMnemonic(buf, wordlist)
}

// eval polynomial at x (Horner's rule) mod prime
func evalAt(poly []*big.Int, x *big.Int, prime *big.Int) *big.Int {
	acc := big.NewInt(0)
	for i := len(poly) - 1; i >= 0; i-- {
		acc.Mul(acc, x)
		acc.Add(acc, poly[i])
		acc.Mod(acc, prime)
	}
	return acc
}

func MakeRandomShares(seedPhrase string, minimum, nShares, shareStrength int, wordlist map[int]string) ([]Share, error) {
	if minimum > nShares {
		return nil, fmt.Errorf("minimum > nShares")
	}
	seedLen := len(strings.Fields(seedPhrase))
	valid := false
	for _, l := range LengthAllowed {
		if l == seedLen {
			valid = true
		}
	}
	if !valid {
		return nil, fmt.Errorf("invalid seed phrase length: %d", seedLen)
	}
	seedStrength := seedLen / 3 * 32
	ok := false
	for _, s := range AllowedStrengths {
		if s == shareStrength {
			ok = true
		}
	}
	if !ok {
		return nil, fmt.Errorf("invalid share strength: %d", shareStrength)
	}
	if shareStrength < seedStrength {
		return nil, errors.New("share strength < seed strength")
	}
	prime := primeFor(shareStrength)
	secret, err := SeedToInt(seedPhrase, wordlist)
	if err != nil {
		return nil, err
	}
	// build polynomial
	poly := make([]*big.Int, minimum)
	poly[0] = new(big.Int).Set(secret)
	for i := 1; i < minimum; i++ {
		rnd, err := rand.Int(rand.Reader, new(big.Int).Sub(prime, big.NewInt(1)))
		if err != nil {
			return nil, err
		}
		poly[i] = rnd
	}
	shares := make([]Share, 0, nShares)
	for i := 1; i <= nShares; i++ {
		x := big.NewInt(int64(i))
		y := evalAt(poly, x, prime)
		phrase, err := IntToSeed(y, shareStrength, wordlist)
		if err != nil {
			return nil, err
		}
		idxs, err := mnemonicToIndices(phrase, wordlist)
		if err != nil {
			return nil, err
		}
		shares = append(shares, Share{Index: i, Phrase: idxs})
	}
	return shares, nil
}

func lagrangeInterpolate(x *big.Int, xS []*big.Int, yS []*big.Int, p *big.Int) (*big.Int, error) {
	k := len(xS)
	if k != len(yS) {
		return nil, errors.New("xS and yS length mismatch")
	}
	result := big.NewInt(0)
	for i := 0; i < k; i++ {
		num := big.NewInt(1)
		den := big.NewInt(1)
		for j := 0; j < k; j++ {
			if i == j {
				continue
			}
			// num *= (x - xS[j])
			tmp := new(big.Int).Sub(x, xS[j])
			num.Mul(num, tmp)
			num.Mod(num, p)
			// den *= (xS[i] - xS[j])
			tmp2 := new(big.Int).Sub(xS[i], xS[j])
			den.Mul(den, tmp2)
			den.Mod(den, p)
		}
		invDen := new(big.Int).ModInverse(den, p)
		if invDen == nil {
			return nil, errors.New("no modular inverse")
		}
		term := new(big.Int).Mul(yS[i], num)
		term.Mul(term, invDen)
		result.Add(result, term)
		result.Mod(result, p)
	}
	return result, nil
}

func RecoverSeed(shares []Share, seedStrength int, prime *big.Int, wordlist map[int]string) (string, error) {
	if len(shares) < 2 {
		return "", errors.New("need at least two shares")
	}
	// check lengths (use length of index slice in each share)
	lenShares := make(map[int]bool)
	for _, s := range shares {
		if len(s.Phrase) == 0 {
			return "", errors.New("share contains no phrase")
		}
		lenShares[len(s.Phrase)] = true
	}
	if len(lenShares) != 1 {
		return "", errors.New("shares have different lengths")
	}
	valid := false
	for _, s := range AllowedStrengths {
		if s == seedStrength {
			valid = true
		}
	}
	if !valid {
		return "", fmt.Errorf("invalid seed strength: %d", seedStrength)
	}
	if prime == nil {
		// determine share strength from the first share's word count and verify it decodes
		shareWordLen := len(shares[0].Phrase)
		// reconstruct phrase using provided wordlist to ensure indices are valid
		phraseStr, err := indicesToMnemonic(shares[0].Phrase, wordlist)
		if err != nil {
			return "", fmt.Errorf("invalid indices in first share: %v", err)
		}
		if _, err := toEntropy(phraseStr, wordlist); err != nil {
			return "", fmt.Errorf("first share does not decode with provided wordlist: %v", err)
		}
		shareStrength := shareWordLen / 3 * 32
		prime = primeFor(shareStrength)
	}
	xs := make([]*big.Int, len(shares))
	ys := make([]*big.Int, len(shares))
	for i, s := range shares {
		xs[i] = big.NewInt(int64(s.Index))
		// reconstruct phrase: prefer stored Words, otherwise build from indices
		phraseStr, err := indicesToMnemonic(s.Phrase, wordlist)
		if err != nil {
			return "", fmt.Errorf("invalid indices in share %d: %v", s.Index, err)
		}
		iInt, err := SeedToInt(phraseStr, wordlist)
		if err != nil {
			return "", err
		}
		ys[i] = iInt
	}
	ent, err := lagrangeInterpolate(big.NewInt(0), xs, ys, prime)
	if err != nil {
		return "", err
	}
	seed, err := IntToSeed(ent, seedStrength, wordlist)
	if err != nil {
		return "", err
	}
	return seed, nil
}
