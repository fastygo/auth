package authwire

import (
	"context"
	"flag"
	"fmt"
	"strings"

	"go.laravel.com/console"

	fgauth "github.com/fastygo/auth"
)

// MakeUser creates or updates a local user account, as adminity:make-user does
// for the users table. The AdminitY command also writes the panel's user
// metadata, which is specific to fastygo/core.
type MakeUser struct {
	Users *fgauth.Users

	email    string
	username string
	name     string
	password string
	role     string
}

func (*MakeUser) Name() string { return "auth:make-user" }

func (*MakeUser) Description() string {
	return "Create or update a user account: --email, --username, --name, --password, --role"
}

func (m *MakeUser) Flags(fs *flag.FlagSet) {
	fs.StringVar(&m.email, "email", "", "email address")
	fs.StringVar(&m.username, "username", "", "username")
	fs.StringVar(&m.name, "name", "", "display name")
	fs.StringVar(&m.password, "password", "", "password (minimum 8 characters)")
	fs.StringVar(&m.role, "role", "admin", "role")
}

func (m *MakeUser) Run(ctx context.Context, c *console.Console) error {
	email := strings.TrimSpace(m.email)
	username := strings.TrimSpace(m.username)
	name := strings.TrimSpace(m.name)
	password := m.password
	role := strings.TrimSpace(m.role)
	if role == "" {
		role = "admin"
	}
	if email == "" && username == "" {
		var err error
		if email, err = c.Ask(ctx, "Email"); err != nil {
			return err
		}
		email = strings.TrimSpace(email)
	}
	if username == "" {
		if local, _, ok := strings.Cut(email, "@"); ok && local != "" {
			username = local
		} else {
			username = email
		}
	}
	if email == "" {
		if strings.Contains(username, "@") {
			email = username
		} else {
			email = username + "@localhost"
		}
	}
	if name == "" {
		name = username
	}
	if password == "" {
		var err error
		if password, err = c.Secret(ctx, "Password"); err != nil {
			return err
		}
	}
	if len(password) < 8 {
		return fmt.Errorf("password must be at least 8 characters")
	}
	if _, err := m.Users.UpsertUser(ctx, email, username, role, password); err != nil {
		return err
	}
	c.Successf("User %s (%s) is ready with the %s role.", username, email, role)
	return nil
}
