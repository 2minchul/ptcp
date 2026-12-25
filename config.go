package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/2minchul/ptcp/internal/auth"
	"github.com/2minchul/ptcp/internal/xfer"
)

type config struct {
	Name    string   `json:"name"`
	Peer    string   `json:"peer"`
	Key     string   `json:"key"`
	Paths   []string `json:"paths"`
	Listen  string   `json:"listen,omitempty"`
	Dir     string   `json:"dir"`
	Streams int      `json:"streams,omitempty"`
}

func configPath() (string, error) {
	if p := os.Getenv("PTCP_CONFIG"); p != "" {
		return p, nil
	}
	home, err := os.UserHomeDir()
	return filepath.Join(home, ".ptcp", "config.json"), err
}

func loadConfig() (*config, error) {
	p, err := configPath()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s does not exist; run \"ptcp init\" first", p)
	}
	if err != nil {
		return nil, err
	}
	c := new(config)
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return c, nil
}

func (c *config) save(force bool) (string, error) {
	p, err := configPath()
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(p); err == nil && !force {
		return "", fmt.Errorf("%s already exists; pass --force to replace it and its key", p)
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	return p, os.WriteFile(p, append(b, '\n'), 0o600)
}

func (c *config) node() (*xfer.Node, error) {
	key, err := auth.DecodeKey(c.Key)
	if err != nil {
		return nil, err
	}
	return xfer.NewNode(c.Name, c.Peer, c.Dir, c.Paths, key)
}
