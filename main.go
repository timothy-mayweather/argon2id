package main

import (
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"syscall"

	"golang.org/x/crypto/argon2"
	"golang.org/x/term"
)

func main() {
	mem := flag.Uint("m", 32*1024, "Memory in KiB")
	iter := flag.Uint("t", 3, "Number of iterations (time)")
	parallel := flag.Uint("p", 2, "Parallelism (threads)")
	saltLen := flag.Uint("s", 16, "Salt length in bytes")
	keyLen := flag.Uint("k", 32, "Key length in bytes")
	flag.Parse()

	// 2. Securely read password
	fmt.Print("Enter password to hash: ")
	bytePassword, err := term.ReadPassword(syscall.Stdin)
	if err != nil {
		panic("\nError reading password")
	}
	fmt.Println() // Print newline after hidden input

	// 3. Generate random salt
	salt := make([]byte, *saltLen)
	if _, err := rand.Read(salt); err != nil {
		panic("Error generating salt")
	}

	// 4. Generate Argon2id hash
	hash := argon2.IDKey(bytePassword, salt, uint32(*iter), uint32(*mem), uint8(*parallel), uint32(*keyLen))

	// 5. Encode to standard PHC string format
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)

	fmt.Printf("\nGenerated Hash:\n$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s\n",
		argon2.Version, *mem, *iter, *parallel, b64Salt, b64Hash)
}
