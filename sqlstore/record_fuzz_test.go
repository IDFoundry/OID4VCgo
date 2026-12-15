package sqlstore

import (
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/sealing"
)

func FuzzNotificationRecordRoundTrip(f *testing.F) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		f.Fatal(err)
	}
	sealer, err := sealing.AESGCMSealer(key)
	if err != nil {
		f.Fatal(err)
	}
	for mode := range uint8(3) {
		f.Add([]byte("issuance"), int32(42), mode)
	}
	f.Fuzz(func(t *testing.T, reference []byte, epoch int32, mode uint8) {
		if len(reference) > 1024 {
			t.Skip()
		}
		db := DB{}
		if mode%3 != 0 {
			db.sealer = sealer
		}
		if mode%3 == 2 {
			db.sealContext = "wallet-tenant"
		}
		want := issuer.NotificationRecord{ClientID: "wallet", Reference: base64.RawURLEncoding.EncodeToString(reference), ExpiresAt: time.Unix(int64(epoch), 0).UTC()}
		raw, err := db.encodeRecord(t.Context(), "notifications", "id", want)
		if err != nil {
			t.Fatal(err)
		}
		var got issuer.NotificationRecord
		if err := db.decodeRecord(t.Context(), "notifications", "id", raw, &got); err != nil || got != want {
			t.Fatalf("decode returned %+v, %v", got, err)
		}
	})
}
