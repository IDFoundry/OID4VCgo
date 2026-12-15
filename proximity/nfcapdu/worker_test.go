package nfcapdu

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestExchangeWorkerFailure(t *testing.T) {
	x := newExchange(func(send func([]byte, time.Duration) ([]byte, error)) ([]byte, error) {
		if _, err := send([]byte{1}, 0); err != nil {
			return nil, err
		}
		panic("private exchange detail")
	})
	defer x.Close()
	if err := x.Next([]byte{2}); err != nil {
		t.Fatal(err)
	}
	result, err := x.Result()
	if result != nil || !errors.Is(err, ErrExchangeFailed) || strings.Contains(err.Error(), "private") {
		t.Fatalf("result %x, %v", result, err)
	}
}
