package proxyutil

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"
)

const maxTunnelCABytes = 4 << 20

type tunnelBridgeKey struct {
	config   tunnelConfig
	caDigest [sha256.Size]byte
}

func tunnelBridgeConfig(config tunnelConfig) (tunnelBridgeKey, []byte, error) {
	key := tunnelBridgeKey{config: config}
	if config.CAFile == "" {
		return key, nil, nil
	}
	info, errStat := os.Stat(config.CAFile)
	if errStat != nil || !info.Mode().IsRegular() {
		return key, nil, errors.New("tunnel proxy CA must be a readable regular file")
	}
	ca, errOpen := os.Open(config.CAFile)
	if errOpen != nil {
		return key, nil, errors.New("could not open tunnel proxy CA")
	}
	defer ca.Close()
	data, errRead := io.ReadAll(io.LimitReader(ca, maxTunnelCABytes+1))
	if errRead != nil || len(data) == 0 || len(data) > maxTunnelCABytes {
		return key, nil, errors.New("tunnel proxy CA must contain between 1 byte and 4 MiB")
	}
	key.caDigest = sha256.Sum256(data)
	return key, data, nil
}

func spoolTunnelCA(bundle []byte) (string, error) {
	snapshot, errCreate := os.CreateTemp("", "cli-proxy-bridge-ca-*.pem")
	if errCreate != nil {
		return "", errors.New("could not create tunnel proxy CA snapshot")
	}
	_, errWrite := snapshot.Write(bundle)
	errClose := snapshot.Close()
	if errWrite != nil || errClose != nil {
		_ = os.Remove(snapshot.Name())
		return "", errors.New("could not write tunnel proxy CA snapshot")
	}
	return snapshot.Name(), nil
}
