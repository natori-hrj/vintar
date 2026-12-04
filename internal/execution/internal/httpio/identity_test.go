package httpio

import "testing"

func TestNewIdentityClientDisablesProxyAndAutoCompression(t *testing.T) {
	client := NewIdentityClient()
	defer client.Close()

	if client.transport == nil {
		t.Fatal("expected non-nil transport")
	}
	if client.transport.Proxy != nil {
		t.Fatal("IdentityClient transport must disable proxies (Proxy == nil)")
	}
	if !client.transport.DisableCompression {
		t.Fatal("IdentityClient transport must disable automatic decompression")
	}
}
