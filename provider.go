package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/go-acme/lego/v5/platform/env"
	upstream "github.com/go-acme/lego/v5/providers/dns/comlaude"
)

const (
	providerType = "comlaude-dns"
	accessType   = "comlaude-dns"
)

type accessConfig struct {
	Username setting `json:"username"`
	Password setting `json:"password"`
	ApiKey   setting `json:"apiKey"`
	GroupId  setting `json:"groupId"`
}

func (c accessConfig) validate() error {
	if c.Username == "" {
		return fmt.Errorf("DNS access config requires %s", "username")
	}
	if c.Password == "" {
		return fmt.Errorf("DNS access config requires %s", "password")
	}
	if c.ApiKey == "" {
		return fmt.Errorf("DNS access config requires %s", "apiKey")
	}
	if c.GroupId == "" {
		return fmt.Errorf("DNS access config requires %s", "groupId")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	HttpTimeout setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	config := upstream.NewDefaultConfig()
	config.Username = string(access.Username)
	config.Password = string(access.Password)
	config.APIKey = string(access.ApiKey)
	config.GroupID = string(access.GroupId)
	config.HTTPClient.Timeout = 30 * time.Second
	if timeout, err := env.ParseSecond(string(opts.HttpTimeout)); err == nil {
		config.HTTPClient.Timeout = timeout
	}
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
