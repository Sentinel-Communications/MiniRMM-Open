package httpd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/secrets"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

const (
	tunnelSettingKey = "tunnel"
	tunnelSecretAAD  = "setting:tunnel.client_secret"
)

// tunnelConfig is the tunnel setting as stored (JSON in the settings table).
// The Access client secret is sealed with secret.key. Version increases on
// every change, including turning the tunnel off, so agents can tell they are
// out of date.
type tunnelConfig struct {
	Enabled      bool   `json:"enabled"`
	Version      int    `json:"version"`
	URL          string `json:"url"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret_sealed"`
}

func (s *Server) tunnelSettings(ctx context.Context) (*tunnelConfig, error) {
	raw, err := s.st.GetSetting(ctx, tunnelSettingKey)
	if errors.Is(err, store.ErrNotFound) {
		return &tunnelConfig{}, nil
	} else if err != nil {
		return nil, err
	}
	var c tunnelConfig
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		return nil, fmt.Errorf("tunnel setting: %w", err)
	}
	return &c, nil
}

func (s *Server) saveTunnelSettings(ctx context.Context, c *tunnelConfig) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return s.st.SetSetting(ctx, tunnelSettingKey, string(b))
}

// forAgent opens the secret for delivery over an authenticated check-in.
func (c *tunnelConfig) forAgent(box *secrets.Box) (*api.TunnelSettings, error) {
	sec, err := box.Open(c.ClientSecret, tunnelSecretAAD)
	if err != nil {
		return nil, err
	}
	return &api.TunnelSettings{Version: c.Version, URL: c.URL, ClientID: c.ClientID, ClientSecret: sec}, nil
}
