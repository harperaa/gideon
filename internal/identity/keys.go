package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"time"

	"github.com/harperaa/gideon/v3/internal/safefile"
	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/ssh"
)

const (
	// hostKeyBits is what ssh-keygen uses for RSA. Old clients know RSA too.
	hostKeyBits = 3072
	// certificateDays is a usual lifetime of certificates that somebody signed
	// once and forgot.
	certificateDays = 3650
)

// HostKey returns the SSH host key of the installation. It is random, created
// once and stored next to the seed. A nil Install has none.
func (i *Install) HostKey() (ssh.Signer, error) {
	return i.HostKeyOf("")
}

// HostKeyOf returns the SSH host key of another host of the installation, which
// is made and stored like the one of HostKey. An empty role is HostKey itself.
func (i *Install) HostKeyOf(role string) (ssh.Signer, error) {
	if i == nil {
		return nil, nil
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if key := i.hostKeys[role]; key != nil {
		return key, nil
	}
	// The name depends on the seed, so another seed also gets another key.
	id := i.id()
	if role != "" {
		id = i.text("host-key/" + role)[:16]
	}
	name := hostKeyPrefix + id + pemSuffix
	data, err := i.keyFile(name, func() ([]byte, error) {
		if role != "" && i.temporary {
			log.Warn("The SSH host key of a service with hostRole cannot be stored: it changes with every start. " +
				"Start gideon once with a writable identity directory to create it")
		}
		key, err := rsa.GenerateKey(rand.Reader, hostKeyBits)
		if err != nil {
			return nil, err
		}
		return encodeKey(key)
	})
	if err != nil {
		return nil, fmt.Errorf("SSH host key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("SSH host key: %s is damaged: remove it to create a new one", name)
	}
	if i.hostKeys == nil {
		i.hostKeys = make(map[string]ssh.Signer)
	}
	i.hostKeys[role] = signer
	return signer, nil
}

// Certificate returns the self-signed certificate of the installation for a
// host name or address. It is created once and stored, and is dated back so
// that it does not show when the decoy was set up.
func (i *Install) Certificate(host, organization string) (*tls.Certificate, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	name := tlsPrefix + i.text("tls/" + host + "\x00" + organization)[:16] + pemSuffix
	if certificate := i.certificates[name]; certificate != nil && time.Now().Before(certificate.Leaf.NotAfter) {
		return certificate, nil
	}
	create := func() ([]byte, error) { return i.createCertificate(host, organization) }
	data, err := i.keyFile(name, create)
	if err != nil {
		return nil, fmt.Errorf("TLS certificate: %w", err)
	}
	certificate, err := parseCertificate(data)
	if err != nil {
		return nil, fmt.Errorf("TLS certificate: %s is damaged: remove it to create a new one", name)
	}
	if !time.Now().Before(certificate.Leaf.NotAfter) {
		if data, err = create(); err == nil {
			err = i.store(name, data)
		}
		if err != nil {
			return nil, fmt.Errorf("TLS certificate: %w", err)
		}
		if certificate, err = parseCertificate(data); err != nil {
			return nil, fmt.Errorf("TLS certificate: %w", err)
		}
	}
	i.certificates[name] = certificate
	return certificate, nil
}

func parseCertificate(data []byte) (*tls.Certificate, error) {
	certificate, err := tls.X509KeyPair(data, data)
	if err != nil {
		return nil, err
	}
	if certificate.Leaf == nil {
		if certificate.Leaf, err = x509.ParseCertificate(certificate.Certificate[0]); err != nil {
			return nil, err
		}
	}
	return &certificate, nil
}

func (i *Install) createCertificate(host, organization string) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	notBefore := time.Now().Add(-i.Age()).UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    notBefore,
		NotAfter:     notBefore.AddDate(0, 0, certificateDays),
		// The key is ECDSA: keyEncipherment would not fit and give it away.
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if organization != "" {
		template.Subject.Organization = []string{organization}
	}
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	private, err := encodeKey(key)
	if err != nil {
		return nil, err
	}
	return append(private, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...), nil
}

func encodeKey(key any) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// keyFile returns the content of a stored key, or creates and stores it. The
// caller holds the mutex.
func (i *Install) keyFile(name string, create func() ([]byte, error)) ([]byte, error) {
	if i.root != nil {
		data, err := i.readPrivate(name)
		if err == nil || !errors.Is(err, fs.ErrNotExist) {
			return data, err
		}
	}
	data, err := create()
	if err != nil {
		return nil, err
	}
	return data, i.store(name, data)
}

// store writes a key. A directory that cannot be written is no error: the key
// then lasts until the process ends.
func (i *Install) store(name string, data []byte) error {
	if i.temporary || i.root == nil {
		return nil
	}
	err := safefile.WriteAtomic(i.root, name, data, fileMode)
	if err != nil && notWritable(err) {
		i.temporary = true
		log.Warnf("Keys cannot be stored next to the install seed (%s): they change with every start", reason(err))
		return nil
	}
	return err
}
