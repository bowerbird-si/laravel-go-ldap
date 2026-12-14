package laravelldap

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/bowerbird-si/laravel-go-ldap"
)

func TestServiceWrapperRedaction(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Hosts = []string{"ldap://svc:canary-host-secret@ldap.example.com"}
	cfg.Password = ldap.NewSecret("canary-bind-secret")
	cfg.TLSCACert = "-----BEGIN CERTIFICATE-----\ncanary-ca-secret\n-----END CERTIFICATE-----"
	svc := &service{manager: NewManager("default"), config: cfg}

	data, err := json.Marshal(svc)
	if err != nil {
		t.Fatal(err)
	}
	outputs := []string{
		fmt.Sprintf("%v", svc),
		fmt.Sprintf("%+v", svc),
		fmt.Sprintf("%#v", svc),
		fmt.Sprintf("%+v", *svc),
		string(data),
	}
	for _, out := range outputs {
		for _, secret := range []string{"canary-host-secret", "canary-bind-secret", "canary-ca-secret"} {
			if strings.Contains(out, secret) {
				t.Fatalf("service wrapper leaked %q in %s", secret, out)
			}
		}
	}
}
