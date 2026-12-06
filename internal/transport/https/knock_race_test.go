package https

import (
	"crypto/rand"
	"net/http"
	"net/url"
	"sync"
	"testing"
)

// Peers are registered from gossip callbacks while incoming connections are
// being validated; under -race this fails if the client set is unguarded.
func TestKnockValidatorConcurrentAddAndValidate(t *testing.T) {
	secret := make([]byte, 32)
	rand.Read(secret)
	kv := NewKnockValidator(secret, DefaultKnockWindow)

	req := &http.Request{
		URL:    &url.URL{Path: KnockPathPrefix + "00112233445566778899aabbccddeeff"},
		Header: http.Header{},
	}
	req.Header.Set(KnockHeaderRequestID, "00112233445566778899aabbccddeeff")
	req.Header.Set(KnockHeaderClientToken, "00112233445566778899aabbccddeeff")

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				key := make([]byte, 32)
				rand.Read(key)
				kv.AddKnownClient(key)
				kv.RemoveKnownClient(key)
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				kv.Validate(req)
			}
		}()
	}
	wg.Wait()
}
