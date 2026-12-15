package clientconfig

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// namePattern keeps identifiers lower-case, URL-safe and unambiguous, so two
// names can never differ only by case or punctuation.
var namePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// reservedNames collide with identifiers the dashboard already gives
// meaning to: displayName("") renders the implicit kubeconfig context as
// "current-context", and the auth type names would read as ambiguous.
var reservedNames = map[string]bool{
	"current-context":      true,
	"all":                  true,
	string(AuthInCluster):  true,
	string(AuthKubeconfig): true,
}

func (c *Config) validate() error {
	if len(c.Clusters) == 0 {
		return errors.New("clusters: at least one cluster is required")
	}
	var errs []error
	seen := make(map[string]int, len(c.Clusters))
	for i := range c.Clusters {
		spec := &c.Clusters[i]
		label := fmt.Sprintf("clusters[%d]", i)
		if spec.Name != "" {
			label = fmt.Sprintf("%s %q", label, spec.Name)
		}
		if err := spec.validate(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", label, err))
		}
		if spec.Name == "" {
			continue
		}
		if first, dup := seen[spec.Name]; dup {
			errs = append(errs, fmt.Errorf("%s: duplicate cluster name (first used by clusters[%d])", label, first))
		} else {
			seen[spec.Name] = i
		}
	}
	return errors.Join(errs...)
}

func (s *Spec) validate() error {
	errs := []error{s.validateName()}
	switch s.Auth.Type {
	case AuthInCluster:
		errs = append(errs, s.rejectFields(AuthInCluster, "server", s.Server, "caFile", s.CAFile, "auth.context", s.Auth.Context))
	case AuthKubeconfig:
		if strings.TrimSpace(s.Auth.Context) == "" {
			errs = append(errs, errors.New("auth.context is required for kubeconfig auth"))
		}
		errs = append(errs, s.rejectFields(AuthKubeconfig, "server", s.Server, "caFile", s.CAFile))
	case AuthAzureWorkloadIdentity:
		errs = append(errs, s.rejectFields(AuthAzureWorkloadIdentity, "auth.context", s.Auth.Context))
		errs = append(errs, s.validateEndpoint())
	case "":
		errs = append(errs, errors.New("auth.type is required"))
	default:
		errs = append(errs, fmt.Errorf("unknown auth.type %q (use %q, %q or %q)",
			s.Auth.Type, AuthInCluster, AuthKubeconfig, AuthAzureWorkloadIdentity))
	}
	return errors.Join(errs...)
}

func (s *Spec) validateName() error {
	switch {
	case s.Name == "":
		return errors.New("name is required")
	case reservedNames[s.Name]:
		return fmt.Errorf("name %q is reserved", s.Name)
	case !namePattern.MatchString(s.Name):
		return fmt.Errorf("name %q must be 1-63 lower-case letters, digits or '-', starting and ending alphanumeric", s.Name)
	}
	return nil
}

// rejectFields reports every set field that the auth type does not accept.
// Arguments alternate field name and value.
func (s *Spec) rejectFields(t AuthType, nameValue ...string) error {
	var errs []error
	for i := 0; i+1 < len(nameValue); i += 2 {
		if nameValue[i+1] != "" {
			errs = append(errs, fmt.Errorf("%s conflicts with auth.type %q", nameValue[i], t))
		}
	}
	return errors.Join(errs...)
}

func (s *Spec) validateEndpoint() error {
	var errs []error
	if _, err := parseServer(s.Server); err != nil {
		errs = append(errs, err)
	}
	pem, err := readCA(s.CAFile)
	if err != nil {
		errs = append(errs, err)
	} else {
		s.caPEM = pem
	}
	return errors.Join(errs...)
}

// parseServer accepts only a well-formed HTTPS API endpoint. HTTP is
// rejected outright: a bearer token must never cross a plaintext link.
func parseServer(raw string) (*url.URL, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("server is required")
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return nil, errors.New("server is not a valid URL")
	case u.Scheme != "https":
		return nil, errors.New("server must be an https:// URL")
	case u.Hostname() == "":
		return nil, errors.New("server must include a host")
	case u.User != nil:
		return nil, errors.New("server must not embed credentials")
	case u.RawQuery != "" || u.Fragment != "":
		return nil, errors.New("server must not include a query or fragment")
	}
	return u, nil
}

func readCA(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("caFile is required: the API server certificate must be verified against an explicit CA")
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("caFile %q must be an absolute path", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("caFile: %w", err)
	}
	if !x509.NewCertPool().AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("caFile %q contains no valid PEM certificate", path)
	}
	return data, nil
}
