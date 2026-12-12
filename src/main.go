package main

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"gopkg.in/yaml.v3"
)

type CertTarget struct {
	Name  string `yaml:"name"`
	Path  string `yaml:"path"`
	Group string `yaml:"group"`
}

type Config struct {
	Certs []CertTarget `yaml:"certs"`
}

// Минимальная структура kubeconfig.
// Читаем исключительно client-certificate-data.
type KubeConfig struct {
	Users []struct {
		User struct {
			ClientCertificateData string `yaml:"client-certificate-data"`
		} `yaml:"user"`
	} `yaml:"users"`
}

var certs []CertTarget

var (
	certExpiry = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "kubeadm_cert_expiry_seconds",
			Help: "Expiry time of kubeadm certificates",
		},
		[]string{"name", "group", "path"},
	)
)

func init() {
	prometheus.MustRegister(certExpiry)
}

// Загрузка конфигурации из ConfigMap.
func loadConfig(path string) ([]CertTarget, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var cfg Config

	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}

	return cfg.Certs, nil
}

// Парсинг PEM-сертификата.
func parseCert(data []byte, path string) (time.Time, error) {
	block, _ := pem.Decode(data)

	if block == nil {
		return time.Time{}, fmt.Errorf("invalid PEM: %s", path)
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, fmt.Errorf(
			"failed to parse certificate %s: %w", path, err,
		)
	}

	return cert.NotAfter, nil
}

// Чтение обычного PEM-сертификата.
func readPEMCert(path string) (time.Time, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}

	return parseCert(data, path)
}

// Чтение сертификата из стандартного kubeadm kubeconfig.
// Используется только client-certificate-data.
func readKubeConfigCert(path string) (time.Time, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}

	var kubeConfig KubeConfig

	if err := yaml.Unmarshal(data, &kubeConfig); err != nil {
		return time.Time{}, fmt.Errorf(
			"failed to parse kubeconfig %s: %w", path, err,
		)
	}

	if len(kubeConfig.Users) == 0 {
		return time.Time{}, fmt.Errorf(
			"no users found in kubeconfig: %s", path,
		)
	}

	for _, user := range kubeConfig.Users {
		certData := user.User.ClientCertificateData

		if certData == "" {
			continue
		}

		decoded, err := base64.StdEncoding.DecodeString(certData)
		if err != nil {
			return time.Time{}, fmt.Errorf(
				"failed to decode certificate in %s: %w",
				path, err,
			)
		}

		return parseCert(decoded, path)
	}

	return time.Time{}, fmt.Errorf(
		"client-certificate-data not found in %s", path,
	)
}

// Определение типа файла и получение срока действия сертификата.
func readCertExpiry(path string, group string) (time.Time, error) {

	// Kubeconfig-файлы.
	if group == "config" {
		return readKubeConfigCert(path)
	}

	// Обычные PEM-сертификаты.
	return readPEMCert(path)
}

// Сбор метрик.
func collect() {
	for _, c := range certs {
		expiry, err := readCertExpiry(c.Path, c.Group)
		if err != nil {
			fmt.Printf(
				"failed to read certificate %s (%s): %v\n",
				c.Name,
				c.Path,
				err,
			)
			continue
		}

		fmt.Printf(
			"loaded cert %s [%s] expires %s\n",
			c.Name,
			c.Group,
			expiry.Format(time.RFC3339),
		)

		certExpiry.WithLabelValues(
			c.Name,
			c.Group,
			c.Path,
		).Set(float64(expiry.Unix()))
	}
}

// HTTP endpoint для Prometheus.
func metrics(w http.ResponseWriter, r *http.Request) {
	collect()
	promhttp.Handler().ServeHTTP(w, r)
}

func main() {
	configPath := os.Getenv("CONFIG_PATH")

	if configPath == "" {
		configPath = "/config/certs.yaml"
	}

	loadedCerts, err := loadConfig(configPath)
	if err != nil {
		panic(fmt.Sprintf("failed to load config: %v", err))
	}

	certs = loadedCerts

	http.HandleFunc("/metrics", metrics)

	http.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	fmt.Printf("loaded %d certificate targets\n", len(certs))
	fmt.Println("kubecert exporter running :9100")

	if err := http.ListenAndServe(":9100", nil); err != nil {
		panic(err)
	}
}
