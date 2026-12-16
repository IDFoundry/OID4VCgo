// Command attestationroots compares the embedded wallet attestation trust
// anchors with the vendor distributions. It never writes the trust stores.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"time"
)

type source struct {
	name, file, url string
	jsonList        bool
}

var sources = []source{
	{"Google", "walletprovider/androidkey/google_roots.pem", "https://android.googleapis.com/attestation/root", true},
	{"Apple", "walletprovider/appattest/apple_app_attestation_root_ca.pem", "https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem", false},
}

func fingerprints(data []byte, jsonList bool) ([]string, error) {
	if jsonList {
		var certificates []string
		if err := json.Unmarshal(data, &certificates); err != nil {
			return nil, err
		}
		var joined bytes.Buffer
		for _, cert := range certificates {
			joined.WriteString(cert)
			joined.WriteByte('\n')
		}
		data = joined.Bytes()
	}
	var out []string
	for len(bytes.TrimSpace(data)) > 0 {
		data = bytes.TrimSpace(data)
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("expected a PEM certificate")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("invalid PEM certificate")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, err
		}
		out = append(out, fmt.Sprintf("%x", sha256.Sum256(block.Bytes)))
		data = rest
	}
	if len(out) == 0 {
		return nil, errors.New("empty certificate distribution")
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func compare(s source, client *http.Client) error {
	local, err := os.ReadFile(s.file)
	if err != nil {
		return err
	}
	want, err := fingerprints(local, false)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodGet, s.url, nil)
	if err != nil {
		return err
	}
	// This daily check needs the publisher's current set. A shared cache can
	// otherwise serve yesterday's roots during a rollover.
	query := req.URL.Query()
	query.Set("checked", time.Now().UTC().Format(time.DateOnly))
	req.URL.RawQuery = query.Encode()
	req.Header.Set("Cache-Control", "no-cache")
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("publisher returned %s", res.Status)
	}
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return err
	}
	if len(body) > limit {
		return errors.New("distribution too large")
	}
	got, err := fingerprints(body, s.jsonList)
	if err != nil {
		return err
	}
	if !slices.Equal(want, got) {
		return fmt.Errorf("certificate fingerprints changed: embedded %v, publisher %v", want, got)
	}
	fmt.Printf("%s: %d matching attestation root certificates\n", s.name, len(got))
	return nil
}

func main() {
	failed := false
	client := &http.Client{Timeout: 30 * time.Second}
	for _, s := range sources {
		if err := compare(s, client); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", s.name, err)
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}
