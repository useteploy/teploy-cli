// teploy-release assembles publisher metadata and runs the separate offline co-signer.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/useteploy/teploy/internal/releasesign"
)

const usage = `teploy-release keygen-ed PRIVATE.pkcs8 PUBLIC.der
teploy-release keygen-pq PRIVATE.seed PUBLIC.der
teploy-release root EPOCH ED-PUBLIC.der PQ-PUBLIC.der ROOT.json [staging|stable]
teploy-release gate ARTIFACT-DIR
teploy-release assemble ROOT.json TAG REVISION SEQUENCE ARTIFACT-DIR PRIVATE.pkcs8
teploy-release cosign ROOT.json TAG APPROVED-REVISION ARTIFACT-DIR APPROVAL.json GATE.json PRIVATE.seed`

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func read(paths ...string) ([][]byte, error) {
	var values [][]byte
	for _, path := range paths {
		data, err := releasesign.ReadMetadata(path)
		if err != nil {
			return nil, err
		}
		values = append(values, data)
	}
	return values, nil
}

func run(args []string, now time.Time) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "keygen-ed":
		if len(args) != 3 {
			break
		}
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		secret, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return err
		}
		if err := writeNew(args[1], secret, 0600); err != nil {
			return err
		}
		return writeNew(args[2], der, 0644)
	case "keygen-pq":
		if len(args) != 3 {
			break
		}
		var seed [mldsa65.SeedSize]byte
		rand.Read(seed[:])
		pub, _ := mldsa65.NewKeyFromSeed(&seed)
		der, err := releasesign.MLDSASPKI(pub)
		if err != nil {
			return err
		}
		if err := writeNew(args[1], seed[:], 0600); err != nil {
			return err
		}
		return writeNew(args[2], der, 0644)
	case "root":
		if len(args) != 5 && len(args) != 6 {
			break
		}
		channel := releasesign.Channel
		if len(args) == 6 {
			channel = args[5]
		}
		epoch, err := strconv.ParseUint(args[1], 10, 64)
		if err != nil {
			return err
		}
		der, err := read(args[2], args[3])
		if err != nil {
			return err
		}
		raw, err := releasesign.BundleFor(channel, epoch, der[0], der[1])
		if err != nil {
			return err
		}
		return writeNew(args[4], raw, 0644)
	case "gate":
		if len(args) != 2 {
			break
		}
		receipts, err := releasesign.GateArchives(args[1])
		if err != nil {
			return err
		}
		raw, err := json.Marshal(receipts)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(raw)
		return err
	case "assemble":
		if len(args) != 7 {
			break
		}
		inputs, err := read(args[1], args[6])
		if err != nil {
			return err
		}
		root, err := releasesign.ParseRoot(inputs[0])
		if err != nil {
			return err
		}
		parsed, err := x509.ParsePKCS8PrivateKey(inputs[1])
		key, ok := parsed.(ed25519.PrivateKey)
		if err != nil || !ok {
			return errors.New("required Ed25519 PKCS#8 private key")
		}
		sequence, err := strconv.ParseUint(args[4], 10, 64)
		if err != nil {
			return err
		}
		raw, sig, err := root.Assemble(args[2], args[3], sequence, args[5], key, now)
		if err != nil {
			return err
		}
		if err := writeNew(filepath.Join(args[5], "manifest.json"), raw, 0644); err != nil {
			return err
		}
		return writeNew(filepath.Join(args[5], "manifest.ed25519.sig"), sig, 0644)
	case "cosign":
		if len(args) != 8 {
			break
		}
		dir := args[4]
		inputs, err := read(args[1], filepath.Join(dir, "manifest.json"), filepath.Join(dir, "manifest.ed25519.sig"), args[5], args[6], args[7])
		if err != nil {
			return err
		}
		root, err := releasesign.ParseRoot(inputs[0])
		if err != nil {
			return err
		}
		sig, err := root.CoSign(inputs[1], inputs[2], inputs[3], inputs[4], inputs[5], args[2], args[3], dir, now)
		if err != nil {
			return err
		}
		return writeNew(filepath.Join(dir, "manifest.mldsa65.sig"), sig, 0644)
	}
	return errors.New(usage)
}

func main() {
	if err := run(os.Args[1:], time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
