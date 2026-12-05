package exchange

import (
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/l3montree-dev/devguard-central-vex-exchange/artifact"
	"go.yaml.in/yaml/v3"
)

// environment variables like ${COLLECTOR_SECRET} are expanded, so the secrets do not have to be in the file
type Config struct {
	Collectors []CollectorConfig `yaml:"collectors"`

	// from the environment, a deployment mounts the key as a file
	ArtifactDir string `yaml:"-"`
	SigningKey  []byte `yaml:"-"`
}

type CollectorConfig struct {
	ID       string   `yaml:"id"`
	Secret   string   `yaml:"secret"`
	Datasets []string `yaml:"datasets"`
}

const minimumSecretLength = 32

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
		if slices.Contains(collector.Datasets, artifact.GlobalCrowdsourcedVexingDataset) {
			return fmt.Errorf("collector %s may not publish the dataset %s, the exchange publishes it", collector.ID, artifact.GlobalCrowdsourcedVexingDataset)
		}
	}
	return nil
}
