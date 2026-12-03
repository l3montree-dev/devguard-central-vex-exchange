package exchange

import (
	"errors"
	"fmt"
	"os"

	"go.yaml.in/yaml/v3"
)

// Config is read from a YAML file. Environment variables like ${COLLECTOR_SECRET} are expanded, so the secrets
// do not have to be stored in the file.
type Config struct {
	Collectors []CollectorConfig `yaml:"collectors"`
}

// CollectorConfig allows a collector to publish the listed datasets, authenticated by its shared secret.
type CollectorConfig struct {
	ID       string   `yaml:"id"`
	Secret   string   `yaml:"secret"`
	Datasets []string `yaml:"datasets"`
}

// minimumSecretLength keeps guessable secrets out of the configuration
const minimumSecretLength = 32

// LoadConfig returns an empty configuration if the file does not exist, no collector can publish then.
func LoadConfig(path string) (Config, error) {
	content, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Config{}, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("could not read config: %w", err)
	}

	var config Config
	if err := yaml.Unmarshal([]byte(os.ExpandEnv(string(content))), &config); err != nil {
		return Config{}, fmt.Errorf("could not parse config: %w", err)
	}
	return config, config.validate()
}

func (config Config) validate() error {
	ids := make(map[string]struct{}, len(config.Collectors))
	for _, collector := range config.Collectors {
		if collector.ID == "" {
			return errors.New("collector without id")
		}
		if _, ok := ids[collector.ID]; ok {
			return fmt.Errorf("collector %s is configured twice", collector.ID)
		}
		ids[collector.ID] = struct{}{}
		if len(collector.Secret) < minimumSecretLength {
			return fmt.Errorf("secret of collector %s is shorter than %d characters", collector.ID, minimumSecretLength)
		}
		if len(collector.Datasets) == 0 {
			return fmt.Errorf("collector %s has no datasets", collector.ID)
		}
	}
	return nil
}
