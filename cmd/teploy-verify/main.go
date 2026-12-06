// teploy-verify authenticates staging artifacts before a consumer extracts them.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/useteploy/teploy/internal/releasesign"
)

func run(args []string, stdout io.Writer, now time.Time) error {
	flags := flag.NewFlagSet("teploy-verify", flag.ContinueOnError)
	root := flags.String("root", "", "independently provisioned staging root")
	product := flags.String("product", "", "expected product")
	channel := flags.String("channel", "", "expected channel")
	tag := flags.String("tag", "", "expected immutable release tag")
	manifest := flags.String("manifest", "", "canonical release manifest")
	ed := flags.String("ed25519-sig", "", "raw Ed25519 signature")
	pq := flags.String("mldsa65-sig", "", "raw ML-DSA-65 signature")
	archive := flags.String("archive", "", "archive to verify before extraction")
	checksums := flags.String("checksums", "", "checksums.txt to verify")
	dist := flags.String("emit-checksums", "", "verify all archives in this directory and print verified hashes")
	allowExpired := flags.Bool("allow-expired", false, "stable channel only: accept a manifest past its promotion window (as teploy update does)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || (*archive == "") == (*dist == "") || (*dist != "" && *checksums == "") {
		return errors.New("supply exactly one of --archive or --emit-checksums; --emit-checksums requires --checksums")
	}
	var metadata [][]byte
	for _, path := range []string{*root, *manifest, *ed, *pq} {
		data, err := releasesign.ReadMetadata(path)
		if err != nil {
			return err
		}
		metadata = append(metadata, data)
	}
	trust, err := releasesign.ParseRoot(metadata[0])
	if err != nil {
		return err
	}
	var m releasesign.Manifest
	if *allowExpired {
		if *channel != releasesign.ChannelStable || *product != releasesign.Product {
			return errors.New("--allow-expired applies to the stable channel only")
		}
		m, err = trust.VerifyInstalledUpdate(metadata[1], metadata[2], metadata[3], *tag, now)
	} else {
		m, err = trust.VerifyManifest(metadata[1], metadata[2], metadata[3], *product, *channel, *tag, now)
	}
	if err != nil {
		return err
	}
	if *dist != "" {
		result, err := m.VerifyDistribution(*dist, *checksums)
		if err != nil {
			return err
		}
		_, err = io.WriteString(stdout, result)
		return err
	}
	if *checksums != "" {
		if err := m.VerifyChecksums(*checksums); err != nil {
			return err
		}
	}
	return m.VerifyArchive(*archive)
}

func main() {
	if err := run(os.Args[1:], os.Stdout, time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
