package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/dnsimple"
)

const (
	providerType = "dnsimple-dns"
	accessType   = "dnsimple-dns"
)

type accessConfig struct {
	OauthToken setting `json:"oauthToken"`
}

func (c accessConfig) validate() error {
	if c.OauthToken == "" {
		return fmt.Errorf("DNS access config requires %s", "oauthToken")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	BaseUrl setting `json:"baseUrl"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	config := upstream.NewDefaultConfig()
	config.AccessToken = string(access.OauthToken)
	config.BaseURL = string(opts.BaseUrl)
	if opts.TTL > 0 {
		config.TTL = opts.TTL
	}
	return upstream.NewDNSProviderConfig(config)
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}
