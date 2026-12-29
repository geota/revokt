// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	ct "github.com/google/certificate-transparency-go"
	ctasn1 "github.com/google/certificate-transparency-go/asn1"
	cttls "github.com/google/certificate-transparency-go/tls"
	ctx509 "github.com/google/certificate-transparency-go/x509"
	ctpkix "github.com/google/certificate-transparency-go/x509/pkix"
)

// The outer elements of a certificate, and of its TBS down to the extensions: enough to find the SCT list without
// asking ct-go to accept the certificate's key.
type sctCertificate struct {
	TBS       ctasn1.RawValue
	Algorithm ctasn1.RawValue
	Signature ctasn1.BitString
}

type sctTBS struct {
	Version         int `asn1:"optional,explicit,default:0,tag:0"`
	Serial          ctasn1.RawValue
	Algorithm       ctasn1.RawValue
	Issuer          ctasn1.RawValue
	Validity        ctasn1.RawValue
	Subject         ctasn1.RawValue
	PublicKey       ctasn1.RawValue
	UniqueID        ctasn1.BitString   `asn1:"optional,tag:1"`
	SubjectUniqueID ctasn1.BitString   `asn1:"optional,tag:2"`
	Extensions      []ctpkix.Extension `asn1:"optional,explicit,tag:3"`
}

// exactly is asn1.Unmarshal with nothing after the value.
func exactly(der []byte, v any) error {
	rest, err := ctasn1.Unmarshal(der, v)
	if err == nil && len(rest) > 0 {
		err = errors.New("trailing data")
	}
	return err
}

// sctVerdict answers "sct" mode (test-plan "M3: SCTs and what a log signed") for one certificate, with
// certificate-transparency-go's own functions:
//
//	OK <sha256 of the precertificate TBS> <item>,<item>...
//	REJECT <error>
//
// An item is "-" when it does not decode, else <embedded>/<tls>: the SHA-256 of the bytes the log signs for that SCT as an
// embedded one and as a TLS one. The embedded entry's issuer key hash is the SHA-256 of the certificate, a stand-in,
// since the inputs are leaves without issuers.
func sctVerdict(der []byte) (v string) {
	defer func() {
		if r := recover(); r != nil {
			v = "REJECT " + oneLine(fmt.Errorf("panic: %v", r))
		}
	}()
	tbs, list, err := precert(der)
	if err != nil {
		return "REJECT " + oneLine(err)
	}
	sum := sha256.Sum256(tbs)
	items := make([]string, 0, len(list.SCTList))
	for _, raw := range list.SCTList {
		items = append(items, sctItem(raw.Val, der, tbs))
	}
	return "OK " + hex.EncodeToString(sum[:]) + " " + strings.Join(items, ",")
}

func precert(der []byte) (tbs []byte, list ctx509.SignedCertificateTimestampList, err error) {
	var cert sctCertificate
	if err = exactly(der, &cert); err != nil {
		return
	}
	if tbs, err = ctx509.RemoveSCTList(cert.TBS.FullBytes); err != nil {
		return
	}
	var fields sctTBS
	if err = exactly(cert.TBS.FullBytes, &fields); err != nil {
		return
	}
	for _, e := range fields.Extensions {
		if !e.Id.Equal(ctx509.OIDExtensionCTSCT) {
			continue
		}
		var inner []byte
		if err = exactly(e.Value, &inner); err != nil {
			return
		}
		rest, terr := cttls.Unmarshal(inner, &list)
		if terr == nil && len(rest) > 0 {
			terr = errors.New("trailing data after the SCT list")
		}
		if terr == nil && len(list.SCTList) == 0 {
			terr = errors.New("empty SCT list")
		}
		err = terr
		return
	}
	err = errors.New("no SCT list")
	return
}

func sctItem(raw, der, tbs []byte) string {
	var sct ct.SignedCertificateTimestamp
	if rest, err := cttls.Unmarshal(raw, &sct); err != nil || len(rest) > 0 {
		return "-"
	}
	embedded, err := signedBytes(sct, &ct.TimestampedEntry{
		EntryType:    ct.PrecertLogEntryType,
		PrecertEntry: &ct.PreCert{IssuerKeyHash: sha256.Sum256(der), TBSCertificate: tbs},
	})
	if err != nil {
		return "-"
	}
	x509, err := signedBytes(sct, &ct.TimestampedEntry{EntryType: ct.X509LogEntryType, X509Entry: &ct.ASN1Cert{Data: der}})
	if err != nil {
		return "-"
	}
	return embedded + "/" + x509
}

func signedBytes(sct ct.SignedCertificateTimestamp, entry *ct.TimestampedEntry) (string, error) {
	signed, err := ct.SerializeSCTSignatureInput(sct, ct.LogEntry{Leaf: ct.MerkleTreeLeaf{TimestampedEntry: entry}})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(signed)
	return hex.EncodeToString(sum[:]), nil
}
