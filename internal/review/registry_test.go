package review

import (
	"context"
	"testing"
)

type registryStubProvider struct {
	name string
}

func (p *registryStubProvider) Name() string                   { return p.name }
func (p *registryStubProvider) NormalizeConfig(*ChannelConfig) {}
func (p *registryStubProvider) Capabilities(ChannelConfig) Capabilities {
	return Capabilities{}
}
func (p *registryStubProvider) ValidateConfig(ChannelConfig) error { return nil }
func (p *registryStubProvider) Review(context.Context, ChannelConfig, ReviewRequest) (ChannelResult, error) {
	return ChannelResult{}, nil
}

func TestGetProviderReusesInstanceAndRegisterInvalidates(t *testing.T) {
	const name = "registry-test-shared"
	calls := 0
	Register(name, func() Provider {
		calls++
		return &registryStubProvider{name: name}
	})
	first, ok := GetProvider(name)
	if !ok {
		t.Fatal("GetProvider returned ok=false after Register")
	}
	second, ok := GetProvider(name)
	if !ok {
		t.Fatal("second GetProvider returned ok=false")
	}
	if first != second || calls != 1 {
		t.Fatalf("GetProvider did not reuse instance: calls=%d", calls)
	}

	Register(name, func() Provider {
		calls++
		return &registryStubProvider{name: name}
	})
	third, ok := GetProvider(name)
	if !ok {
		t.Fatal("GetProvider returned ok=false after re-Register")
	}
	if third == first || calls != 2 {
		t.Fatalf("re-Register did not replace cached instance: calls=%d", calls)
	}
}
