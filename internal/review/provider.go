package review

import "context"

// Provider is the protocol adapter for one review backend. Implementations live
// in internal/review/<provider> and register themselves in init().
type Provider interface {
	// Name is the stable provider identifier stored on a channel.
	Name() string
	// NormalizeConfig fills provider-specific defaults without validating.
	NormalizeConfig(cfg *ChannelConfig)
	// Capabilities reports whether the provider can inspect text and images for
	// the given channel configuration (model/service names can change support).
	Capabilities(cfg ChannelConfig) Capabilities
	// ValidateConfig checks provider-specific configuration before it is saved.
	ValidateConfig(cfg ChannelConfig) error
	// Review performs one review call and returns a normalized result. Errors
	// should be *ProviderError so the orchestrator can classify cooldown and
	// failover behavior.
	Review(ctx context.Context, cfg ChannelConfig, req ReviewRequest) (ChannelResult, error)
}
