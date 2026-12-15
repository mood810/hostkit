package config

import (
	"errors"
	"os"

	"github.com/joho/godotenv"
)

// LoadDotEnv loads variables from .env in the working directory without
// overriding variables already provided by the process environment.
func LoadDotEnv() (int, bool, error) {
	return loadDotEnv(".env")
}

func loadDotEnv(path string) (int, bool, error) {
	values, err := godotenv.Read(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, false, nil
		}
		return 0, true, err
	}

	loaded := 0
	for key, value := range values {
		if _, exists := os.LookupEnv(key); exists {
			continue
		}
		if err := os.Setenv(key, value); err != nil {
			return loaded, true, err
		}
		loaded++
	}
	return loaded, true, nil
}
