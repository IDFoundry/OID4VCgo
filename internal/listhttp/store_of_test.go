package listhttp

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// ownToken and ownHead are a store's own types, as
// statuslist.StoredToken and statuslist.TokenHead are.
type ownToken struct {
	Bytes         []byte
	Version       int64
	SignedAt, Exp time.Time
	Signer        []byte
}

type ownHead struct {
	Version int64
	Stored  bool
	Token   ownToken
}

type ownTokens struct {
	uri, holder string
	form        int
	head        ownHead
	token       ownToken
	err         error
	now, until  time.Time
}

func (s *ownTokens) Head(_ context.Context, uri string, form int) (ownHead, error) {
	s.uri, s.form = uri, form
	return s.head, s.err
}

func (s *ownTokens) Token(_ context.Context, uri string, form int) (ownToken, bool, error) {
	s.uri, s.form = uri, form
	return s.token, s.err == nil, s.err
}

func (s *ownTokens) Claim(_ context.Context, uri string, form int, holder string, now, until time.Time) (bool, error) {
	s.uri, s.form, s.holder, s.now, s.until = uri, form, holder, now, until
	return s.err == nil, s.err
}

func (s *ownTokens) Put(_ context.Context, uri string, form int, holder string, token ownToken) error {
	s.uri, s.form, s.holder, s.token = uri, form, holder, token
	return s.err
}

// TestStoreOfCarriesEveryField: a store declared with its own token and
// head types gives and takes each field unchanged through StoreOf, with
// the list's uri and form, and its errors.
func TestStoreOfCarriesEveryField(t *testing.T) {
	signed := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	token := ownToken{Bytes: []byte("token"), Version: 7, SignedAt: signed, Exp: signed.Add(time.Hour), Signer: []byte("signer")}
	want := Stored{Bytes: []byte("token"), Version: 7, SignedAt: signed, Exp: signed.Add(time.Hour), Signer: []byte("signer")}
	tokens := &ownTokens{head: ownHead{Version: 9, Stored: true, Token: token}, token: token}
	store := StoreOf[int, ownToken, ownHead](tokens, "https://issuer.example/lists/1", 2)
	ctx := context.Background()

	head, err := store.Head(ctx)
	if err != nil || !reflect.DeepEqual(head, Head{Version: 9, Stored: true, Token: want}) {
		t.Errorf("Head = %+v, %v", head, err)
	}
	got, ok, err := store.Token(ctx)
	if err != nil || !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("Token = %+v, %v, %v", got, ok, err)
	}
	if held, err := store.Claim(ctx, "replica", signed, signed.Add(time.Minute)); err != nil || !held ||
		tokens.holder != "replica" || !tokens.now.Equal(signed) || !tokens.until.Equal(signed.Add(time.Minute)) {
		t.Errorf("Claim = %v, %v; the store saw holder %q, %v to %v", held, err, tokens.holder, tokens.now, tokens.until)
	}
	put := Stored{Bytes: []byte("next"), Version: 8, SignedAt: signed.Add(time.Second), Exp: signed.Add(2 * time.Hour), Signer: []byte("other")}
	if err := store.Put(ctx, "replica-2", put); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(Stored(tokens.token), put) || tokens.holder != "replica-2" {
		t.Errorf("Put stored %+v for %q", tokens.token, tokens.holder)
	}
	if tokens.uri != "https://issuer.example/lists/1" || tokens.form != 2 {
		t.Errorf("the store saw list %q, form %d", tokens.uri, tokens.form)
	}

	tokens.err = errors.New("store down")
	if _, err := store.Head(ctx); !errors.Is(err, tokens.err) {
		t.Errorf("Head error = %v", err)
	}
	if _, ok, err := store.Token(ctx); ok || !errors.Is(err, tokens.err) {
		t.Errorf("Token = %v, %v", ok, err)
	}
	if err := store.Put(ctx, "replica", put); !errors.Is(err, tokens.err) {
		t.Errorf("Put error = %v", err)
	}
}
