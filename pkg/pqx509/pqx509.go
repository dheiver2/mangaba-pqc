// Package pqx509 issues and verifies X.509 certificates and PKCS#8 / SPKI keys
// for ML-DSA (RFC 9881, pure mode) and encodes ML-KEM public keys (RFC 9935),
// interoperable with OpenSSL >= 3.5. Go's crypto/x509 parses these
// certificates (unknown algorithm) and this package verifies the signatures.
package pqx509

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"
)

var (
	OIDMLDSA44   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	OIDMLDSA65   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	OIDMLDSA87   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
	OIDMLKEM768  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	OIDMLKEM1024 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}

	oidBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidSubjectKeyID     = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidAuthorityKeyID   = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidSAN              = asn1.ObjectIdentifier{2, 5, 29, 17}

	// ErrVerify is returned when a certificate or chain does not verify.
	ErrVerify = errors.New("pqx509: verification failed")
)

func paramsForOID(oid asn1.ObjectIdentifier) (mldsa.Parameters, bool) {
	switch {
	case oid.Equal(OIDMLDSA44):
		return mldsa.MLDSA44(), true
	case oid.Equal(OIDMLDSA65):
		return mldsa.MLDSA65(), true
	case oid.Equal(OIDMLDSA87):
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

func oidForPublic(pk *mldsa.PublicKey) asn1.ObjectIdentifier {
	switch len(pk.Bytes()) {
	case 1312:
		return OIDMLDSA44
	case 1952:
		return OIDMLDSA65
	default:
		return OIDMLDSA87
	}
}

type spki struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type pkcs8 struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
}

// MarshalPKIXPublicKey encodes an ML-DSA public key as SubjectPublicKeyInfo.
func MarshalPKIXPublicKey(pk *mldsa.PublicKey) ([]byte, error) {
	b := pk.Bytes()
	return asn1.Marshal(spki{pkix.AlgorithmIdentifier{Algorithm: oidForPublic(pk)}, asn1.BitString{Bytes: b, BitLength: 8 * len(b)}})
}

// MarshalMLKEMPublicKey encodes an ML-KEM-768/1024 encapsulation key as SPKI.
func MarshalMLKEMPublicKey(encapsulationKey []byte) ([]byte, error) {
	var oid asn1.ObjectIdentifier
	switch len(encapsulationKey) {
	case 1184:
		oid = OIDMLKEM768
	case 1568:
		oid = OIDMLKEM1024
	default:
		return nil, errors.New("pqx509: not an ML-KEM-768/1024 key")
	}
	return asn1.Marshal(spki{pkix.AlgorithmIdentifier{Algorithm: oid}, asn1.BitString{Bytes: encapsulationKey, BitLength: 8 * len(encapsulationKey)}})
}

// ParsePKIXPublicKey decodes an ML-DSA SubjectPublicKeyInfo.
func ParsePKIXPublicKey(der []byte) (*mldsa.PublicKey, error) {
	var s spki
	if rest, err := asn1.Unmarshal(der, &s); err != nil || len(rest) != 0 {
		return nil, errors.New("pqx509: malformed SubjectPublicKeyInfo")
	}
	params, ok := paramsForOID(s.Algorithm.Algorithm)
	if !ok || len(s.Algorithm.Parameters.FullBytes) != 0 {
		return nil, fmt.Errorf("pqx509: unsupported public key algorithm %v", s.Algorithm.Algorithm)
	}
	return mldsa.NewPublicKey(params, s.PublicKey.RightAlign())
}

// MarshalPKCS8PrivateKey encodes an ML-DSA key in the RFC 9881 seed form.
func MarshalPKCS8PrivateKey(sk *mldsa.PrivateKey) ([]byte, error) {
	inner, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: sk.Bytes()})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(pkcs8{0, pkix.AlgorithmIdentifier{Algorithm: oidForPublic(sk.PublicKey())}, inner})
}

// ParsePKCS8PrivateKey accepts the seed and seed+expanded (both) forms.
func ParsePKCS8PrivateKey(der []byte) (*mldsa.PrivateKey, error) {
	var p pkcs8
	if rest, err := asn1.Unmarshal(der, &p); err != nil || len(rest) != 0 {
		return nil, errors.New("pqx509: malformed PKCS#8")
	}
	params, ok := paramsForOID(p.Algorithm.Algorithm)
	if !ok {
		return nil, fmt.Errorf("pqx509: unsupported private key algorithm %v", p.Algorithm.Algorithm)
	}
	var raw asn1.RawValue
	if rest, err := asn1.Unmarshal(p.PrivateKey, &raw); err != nil || len(rest) != 0 {
		return nil, errors.New("pqx509: malformed ML-DSA private key")
	}
	switch {
	case raw.Class == asn1.ClassContextSpecific && raw.Tag == 0 && !raw.IsCompound:
		return mldsa.NewPrivateKey(params, raw.Bytes)
	case raw.Class == asn1.ClassUniversal && raw.Tag == asn1.TagSequence:
		var both struct{ Seed, Expanded []byte }
		if _, err := asn1.Unmarshal(raw.FullBytes, &both); err != nil {
			return nil, errors.New("pqx509: malformed seed/expanded pair")
		}
		sk, err := mldsa.NewPrivateKey(params, both.Seed)
		if err != nil {
			return nil, err
		}
		return sk, nil
	}
	return nil, errors.New("pqx509: expanded-only ML-DSA keys are not supported; export the seed")
}

// Template describes a certificate to issue.
type Template struct {
	Subject    pkix.Name
	Serial     *big.Int
	NotBefore  time.Time
	NotAfter   time.Time
	IsCA       bool
	MaxPathLen int // -1 = unlimited (CA only)
	KeyUsage   x509.KeyUsage
	DNSNames   []string
}

type tbsCertificate struct {
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       *big.Int
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Issuer             asn1.RawValue
	Validity           asn1.RawValue
	Subject            asn1.RawValue
	PublicKey          asn1.RawValue
	Extensions         []pkix.Extension `asn1:"omitempty,optional,explicit,tag:3"`
}

type certificate struct {
	TBS                asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
}

func marshalTime(t time.Time) ([]byte, error) {
	t = t.UTC().Truncate(time.Second)
	if t.Year() >= 1950 && t.Year() < 2050 {
		return asn1.MarshalWithParams(t, "utc")
	}
	return asn1.MarshalWithParams(t, "generalized")
}

func reverse(b byte) byte {
	var r byte
	for i := 0; i < 8; i++ {
		r = r<<1 | b&1
		b >>= 1
	}
	return r
}

func keyUsageExt(ku x509.KeyUsage) (pkix.Extension, error) {
	a := []byte{reverse(byte(ku)), reverse(byte(ku >> 8))}
	if a[1] == 0 {
		a = a[:1]
	}
	bitLen := len(a) * 8
	for i := 0; i < 8; i++ {
		if a[len(a)-1]&(1<<uint(i)) != 0 {
			break
		}
		bitLen--
	}
	v, err := asn1.Marshal(asn1.BitString{Bytes: a, BitLength: bitLen})
	return pkix.Extension{Id: oidKeyUsage, Critical: true, Value: v}, err
}

func keyID(spkiDER []byte) []byte {
	var s spki
	asn1.Unmarshal(spkiDER, &s)
	h := sha256.Sum256(s.PublicKey.Bytes)
	return h[:20]
}

// CreateCertificate issues a certificate for subjectSPKI (any SPKI DER, e.g.
// from MarshalPKIXPublicKey or MarshalMLKEMPublicKey) signed by issuerKey.
// For a self-signed certificate pass issuer == nil.
func CreateCertificate(t Template, subjectSPKI []byte, issuer *x509.Certificate, issuerKey *mldsa.PrivateKey) ([]byte, error) {
	serial := t.Serial
	if serial == nil {
		b := make([]byte, 16)
		rand.Read(b)
		b[0] &= 0x7f
		serial = new(big.Int).SetBytes(b)
	}
	subject, err := asn1.Marshal(t.Subject.ToRDNSequence())
	if err != nil {
		return nil, err
	}
	issuerName, authorityKeyID := subject, keyID(subjectSPKI)
	if issuer != nil {
		issuerName, authorityKeyID = issuer.RawSubject, issuer.SubjectKeyId
		if len(authorityKeyID) == 0 {
			authorityKeyID = keyID(issuer.RawSubjectPublicKeyInfo)
		}
	}
	nb, err := marshalTime(t.NotBefore)
	if err != nil {
		return nil, err
	}
	na, err := marshalTime(t.NotAfter)
	if err != nil {
		return nil, err
	}
	validity, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(nb, na...)})

	bc := struct {
		IsCA       bool `asn1:"optional"`
		MaxPathLen int  `asn1:"optional,default:-1"`
	}{t.IsCA, -1}
	if t.IsCA && t.MaxPathLen >= 0 {
		bc.MaxPathLen = t.MaxPathLen
	}
	bcDER, _ := asn1.Marshal(bc)
	skid, _ := asn1.Marshal(keyID(subjectSPKI))
	akid, _ := asn1.Marshal(struct {
		ID []byte `asn1:"optional,tag:0"`
	}{authorityKeyID})
	exts := []pkix.Extension{
		{Id: oidBasicConstraints, Critical: true, Value: bcDER},
		{Id: oidSubjectKeyID, Value: skid},
		{Id: oidAuthorityKeyID, Value: akid},
	}
	if t.KeyUsage != 0 {
		ku, err := keyUsageExt(t.KeyUsage)
		if err != nil {
			return nil, err
		}
		exts = append(exts, ku)
	}
	if len(t.DNSNames) > 0 {
		var names []asn1.RawValue
		for _, n := range t.DNSNames {
			names = append(names, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(n)})
		}
		san, _ := asn1.Marshal(names)
		exts = append(exts, pkix.Extension{Id: oidSAN, Value: san})
	}
	sigAlg := pkix.AlgorithmIdentifier{Algorithm: oidForPublic(issuerKey.PublicKey())}
	tbs, err := asn1.Marshal(tbsCertificate{2, serial, sigAlg, asn1.RawValue{FullBytes: issuerName},
		asn1.RawValue{FullBytes: validity}, asn1.RawValue{FullBytes: subject}, asn1.RawValue{FullBytes: subjectSPKI}, exts})
	if err != nil {
		return nil, err
	}
	sig, err := issuerKey.Sign(rand.Reader, tbs, &mldsa.Options{})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(certificate{asn1.RawValue{FullBytes: tbs}, sigAlg, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}})
}

// CheckSignatureFrom verifies that issuer's ML-DSA key signed cert.
func CheckSignatureFrom(cert, issuer *x509.Certificate) error {
	var c certificate
	if _, err := asn1.Unmarshal(cert.Raw, &c); err != nil {
		return ErrVerify
	}
	pk, err := ParsePKIXPublicKey(issuer.RawSubjectPublicKeyInfo)
	if err != nil {
		return fmt.Errorf("%w: issuer key: %v", ErrVerify, err)
	}
	if !c.SignatureAlgorithm.Algorithm.Equal(oidForPublic(pk)) || !bytes.Equal(cert.RawIssuer, issuer.RawSubject) {
		return ErrVerify
	}
	if mldsa.Verify(pk, cert.RawTBSCertificate, cert.Signature, &mldsa.Options{}) != nil {
		return ErrVerify
	}
	return nil
}

// VerifyChain checks leaf -> chain[0] -> ... -> root (last, self-signed and trusted).
func VerifyChain(leaf *x509.Certificate, chain []*x509.Certificate, now time.Time) error {
	if len(chain) == 0 {
		return fmt.Errorf("%w: empty chain", ErrVerify)
	}
	certs := append([]*x509.Certificate{leaf}, chain...)
	for i, c := range certs {
		if now.Before(c.NotBefore) || now.After(c.NotAfter) {
			return fmt.Errorf("%w: certificate %d expired or not yet valid", ErrVerify, i)
		}
		issuer := c
		if i+1 < len(certs) {
			issuer = certs[i+1]
		}
		if i > 0 || issuer != c {
			if !issuer.BasicConstraintsValid || !issuer.IsCA {
				return fmt.Errorf("%w: issuer %d is not a CA", ErrVerify, i+1)
			}
			if issuer.KeyUsage != 0 && issuer.KeyUsage&x509.KeyUsageCertSign == 0 {
				return fmt.Errorf("%w: issuer %d may not sign certificates", ErrVerify, i+1)
			}
			if issuer != c && (issuer.MaxPathLen > 0 || issuer.MaxPathLenZero) && i > issuer.MaxPathLen {
				return fmt.Errorf("%w: path length exceeded", ErrVerify)
			}
		}
		if err := CheckSignatureFrom(c, issuer); err != nil {
			return fmt.Errorf("certificate %d: %w", i, err)
		}
	}
	return nil
}

// PEM helpers.
func EncodePEM(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

// DecodePEM returns the first block of the given type.
func DecodePEM(data []byte, kind string) ([]byte, error) {
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return nil, fmt.Errorf("pqx509: no %s PEM block", kind)
		}
		if b.Type == kind {
			return b.Bytes, nil
		}
	}
}
