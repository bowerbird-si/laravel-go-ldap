package laravelldap

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/bowerbird-si/laravel-go-ldap"
)

// Manager stores named connections as in LdapRecord's Container. A Manager
// can be shared by goroutines and must not be copied after first use.
type Manager struct {
	mu          sync.RWMutex
	defaultName string
	connections map[string]*ldap.Client
}

// NewManager creates an empty registry with defaultName as its default.
// A blank name selects "default".
func NewManager(defaultName string) *Manager {
	if strings.TrimSpace(defaultName) == "" {
		defaultName = defaultConnection
	}
	return &Manager{defaultName: defaultName}
}

// NewManagerWithDefault creates a registry and registers client under
// defaultName when client is non-nil.
func NewManagerWithDefault(defaultName string, client *ldap.Client) *Manager {
	m := NewManager(defaultName)
	if client != nil {
		m.connections = map[string]*ldap.Client{m.defaultName: client}
	}
	return m
}

// AddConnection registers or replaces a named client as in Container::addConnection.
func (m *Manager) AddConnection(name string, client *ldap.Client) error {
	if strings.TrimSpace(name) == "" || client == nil {
		return invalidConfig("a connection requires a name and a client")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.connections == nil {
		m.connections = make(map[string]*ldap.Client)
	}
	m.connections[name] = client
	return nil
}

// DefaultName returns the name used by Container::getDefaultConnection.
func (m *Manager) DefaultName() string { return cmp.Or(m.defaultName, defaultConnection) }

// DefaultConnection resolves the default client as in Container::getDefaultConnection.
func (m *Manager) DefaultConnection() (*ldap.Client, error) {
	return m.Connection(m.DefaultName())
}

// Connection resolves a client as in Container::getConnection.
// Missing names return ldap.ErrConfiguration.
func (m *Manager) Connection(name string) (*ldap.Client, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	client := m.connections[name]
	if client == nil {
		return nil, invalidConfig("LDAP connection is not registered")
	}
	return client, nil
}

// HasConnection reports whether a client is registered under name.
func (m *Manager) HasConnection(name string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.connections[name] != nil
}

// ConnectionNames returns the registered connection names in sorted order.
func (m *Manager) ConnectionNames() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Sorted(maps.Keys(m.connections))
}
