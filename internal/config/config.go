package config

import (
	"log"
	"os"
	"time"

	"github.com/ilyakaznacheev/cleanenv"
)

type Config struct {
	Env         string `yaml:"env"          env-default:"local"`
	StoragePath string `yaml:"storage_path"                     env-required:"true"`
	HTTPServer  `       yaml:"http_server"`
	SSO         SSO `yaml:"sso"`
}

type HTTPServer struct {
	Address     string        `yaml:"address"      env-default:"localhost:8080"`
	Timeout     time.Duration `yaml:"timeout"      env-default:"4s"`
	IdleTimeout time.Duration `yaml:"idle_timeout" env-default:"60s"`
}

type SSO struct {
	Address   string `yaml:"address" env:"SSO_ADDR"       env-required:"true"`
	AppSecret string `yaml:"-"       env:"SSO_APP_SECRET"`
}

func MustLoad() *Config {
	configPath := os.Getenv("CONFIG_PATH")
	if configPath == "" {
		configPath = "config/local.yaml"
	}

	// check if file exists
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		log.Fatalf("config file does not exist: %s", configPath)
	}

	var cfg Config

	if err := cleanenv.ReadConfig(configPath, &cfg); err != nil {
		log.Fatalf("cannot read config: %s", err)
	}
	if cfg.SSO.AppSecret == "" {
		log.Fatal("SSO_APP_SECRET is not set")
	}

	return &cfg
}
