package nfcapdu

import (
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
	if result != nil || err == nil || strings.Contains(err.Error(), "private") {
		t.Fatalf("result %x, %v", result, err)
	}
}
