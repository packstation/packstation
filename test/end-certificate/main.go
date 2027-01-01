// Command end-certificate lets the certificate of a worker end in five days, so that the worker renews it at its next start and
// not in 20 days. It signs the certificate again with the CA of Central Packstation. scripts/test-old-worker.sh runs it:
//
//	end-certificate CA-FILE WORKER-FILE
package main

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/packstation/packstation/internal/pki"
)

const left = 5 * 24 * time.Hour // less than pki.RenewBefore

func main() {
	if err := run(os.Args[1], os.Args[2]); err != nil {
		log.Fatal(err)
	}
}

func run(caFile, workerFile string) error {
	ca, err := pki.Load(caFile)
	if err != nil {
		return err
	}
	content, err := pki.ReadPrivate(workerFile)
	if err != nil {
		return err
	}
	// A release can have other fields than this source. They stay as they are.
	var worker map[string]json.RawMessage
	if err := json.Unmarshal(content, &worker); err != nil {
		return err
	}
	var der []byte
	if err := json.Unmarshal(worker["certificate"], &der); err != nil {
		return fmt.Errorf("the certificate in %s: %w", workerFile, err)
	}
	old, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	key, ok := old.PublicKey.(*mldsa.PublicKey)
	if !ok {
		return pki.ErrKey
	}

	// The same join with a higher number: Central Packstation takes it for a renewal that it has forgotten, as after a restore.
	now := time.Now()
	next := pki.Identity{ID: old.Subject.CommonName, Number: now.UnixMilli()}
	if _, err := fmt.Sscanf(old.Subject.SerialNumber, "%d.", &next.Join); err != nil {
		return fmt.Errorf("the number of the certificate: %w", err)
	}
	cert, err := ca.Issue(next, key, now.Add(left-pki.Lifetime))
	if err != nil {
		return err
	}
	if worker["certificate"], err = json.Marshal(cert.Raw); err != nil {
		return err
	}
	if content, err = json.Marshal(worker); err != nil {
		return err
	}
	return pki.ReplacePrivate(workerFile, content)
}
