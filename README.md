This Go module provides core functionality ported from the Python `bip39-sss` (https://github.com/JeromeHoen/bip39-sss) project.

Files:
- `pkg/sss/sss.go` - core BIP39 mnemonic <-> entropy conversion and Shamir Secret Sharing helpers.

Notes:
- Wordlists are not duplicated here; load the English wordlist from the original Python location, e.g. `wordlist/english.txt`.

Quick example (in a Go program):

```go
import (
    "fmt"
    "bip39-sss/pkg/sss"
)

func main() {
    wl, err := sss.LoadWordlist("../wordlist/english.txt")
    if err != nil { panic(err) }
    // generate shares
    shares, err := sss.MakeRandomShares("abandon abandon ...", 2, 3, 256, wl)
    if err != nil { panic(err) }
    fmt.Println(shares)
}
```

Build:

```powershell
cd go
go build ./...
```
