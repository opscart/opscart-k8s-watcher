package clientconfig

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"gopkg.in/yaml.v3"
)

// Load reads and validates the cluster configuration at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading cluster configuration: %w", err)
	}
	return Parse(data)
}

// Parse decodes and fully validates a cluster configuration. Unknown fields
// are errors, so a misspelled or unsupported option (for example an attempt
// to disable certificate verification) fails loudly instead of being
// silently ignored. Validation reads each token-based cluster's CA file.
func Parse(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("cluster configuration is empty")
		}
		return nil, fmt.Errorf("parsing cluster configuration: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("cluster configuration must contain exactly one YAML document")
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}
