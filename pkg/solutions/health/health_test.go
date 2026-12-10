package health

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dheiver2/mangaba-pqc/pkg/envelope"
	"github.com/dheiver2/mangaba-pqc/pkg/suite"
)

var record = map[string]any{
	"record_id": "PRN-000123", "hospital": "Hospital Exemplo", "updated": "2026-12-10",
	"cpf": "000.000.000-00", "diagnosis": "J45.9 asthma", "medications": []any{"salbutamol"},
	"allergies": []any{"penicillin"}, "notes": "follow-up in 30 days",
}

type actors map[string]envelope.KeyPair

func setup(t *testing.T) (*Vault, actors, Protected) {
	a := actors{}
	for _, n := range []string{"patient", "dr-silva", "hospital", "clinic-b", "insurer"} {
		a[n], _ = envelope.GenerateKey(suite.P384x1024)
	}
	v := NewVault(suite.NewPolicy())
	p, err := v.Protect(record, a.recips("patient", "dr-silva", "hospital"))
	if err != nil {
		t.Fatal(err)
	}
	return v, a, p
}

func (a actors) recips(names ...string) []envelope.Recipient {
	var rs []envelope.Recipient
	for _, n := range names {
		rs = append(rs, envelope.Recipient{KID: n, Public: a[n].Public})
	}
	return rs
}

func TestAuthorisedReaders(t *testing.T) {
	v, a, p := setup(t)
	for _, n := range []string{"patient", "dr-silva", "hospital"} {
		got, err := v.Reveal(p, n, a[n].Secret)
		if err != nil || got["diagnosis"] != "J45.9 asthma" || got["record_id"] != "PRN-000123" {
			t.Fatalf("%s: %v", n, err)
		}
	}
}

func TestNoSensitiveDataInClear(t *testing.T) {
	_, _, p := setup(t)
	raw, _ := json.Marshal(p)
	for _, s := range []string{"000.000.000-00", "J45.9", "salbutamol", "penicillin", "follow-up"} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("%q leaked", s)
		}
	}
	if p.Clear["record_id"] != "PRN-000123" {
		t.Fatal("routing field missing")
	}
}

func TestInsurerAndTransplant(t *testing.T) {
	v, a, p := setup(t)
	if _, err := v.Reveal(p, "insurer", a["insurer"].Secret); err == nil {
		t.Fatal("unauthorised insurer read the record")
	}
	moved := Protected{map[string]any{"record_id": "PRN-999999", "hospital": "Hospital Exemplo", "updated": "2026-12-10"}, p.Blob}
	if _, err := v.Reveal(moved, "patient", a["patient"].Secret); err == nil {
		t.Fatal("blob transplanted to another patient")
	}
}

func TestConsentShareRevoke(t *testing.T) {
	v, a, p := setup(t)
	shared, err := v.Share(p, "patient", a["patient"].Secret, a.recips("patient", "clinic-b"))
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := v.Readers(shared); strings.Join(r, ",") != "clinic-b,patient" {
		t.Fatalf("readers %v", r)
	}
	if got, err := v.Reveal(shared, "clinic-b", a["clinic-b"].Secret); err != nil || got["cpf"] != "000.000.000-00" {
		t.Fatal("new clinic cannot read")
	}
	if _, err := v.Reveal(shared, "dr-silva", a["dr-silva"].Secret); err == nil {
		t.Fatal("revoked doctor can read")
	}
}

func TestLevel5Suite(t *testing.T) {
	_, _, p := setup(t)
	if id, _ := envelope.SuiteOf(p.Blob); id != suite.P384x1024 {
		t.Fatalf("suite %d", id)
	}
}
