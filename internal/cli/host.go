package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/attempts"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/config"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/local"
	"github.com/packstation/packstation/internal/pki"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/release"
)

// The commands in this file work on the database directly, so they also work while nobody can sign in.

func hostCommand(cmd *cobra.Command, run func(context.Context, *cobra.Command, config.Config, *pgxpool.Pool, audit.Source, []string) error) *cobra.Command {
	return hostCommandWith(database.Open, cmd, run)
}

func hostCommandWith(open func(context.Context, string) (*pgxpool.Pool, error), cmd *cobra.Command, run func(context.Context, *cobra.Command, config.Config, *pgxpool.Pool, audit.Source, []string) error) *cobra.Command {
	var path string
	configFlag(cmd, &path)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		cfg, err := config.Load(path, os.LookupEnv)
		if err != nil {
			return err
		}
		if cfg.Database.URL == "" {
			return errors.New("database.url is not set")
		}
		if _, err := database.Secure(cfg.Database.URL); err != nil {
			return fmt.Errorf("database.url: %w", err)
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), startTimeout)
		defer cancel()
		db, err := open(ctx, cfg.Database.URL)
		if err != nil {
			return err
		}
		defer db.Close()
		by := audit.Source{Actor: audit.Actor{Type: audit.Operator, Name: hostUser()}, CorrelationID: rand.Text()}
		return run(ctx, cmd, cfg, db, by, args)
	}
	return cmd
}

// hostUser names who runs the command, also behind sudo. It is a hint for the audit trail and not proven.
func hostUser() string {
	if name := os.Getenv("SUDO_USER"); name != "" {
		return name
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

func newInitCommand() *cobra.Command {
	var group, groupName, name, email, worker, tokenFile string
	var trial bool
	cmd := hostCommand(&cobra.Command{
		Use:   "init (--admin-group NAME | --admin-user NAME [--admin-email ADDRESS]) [--worker NAME]",
		Short: "prepare a new installation",
		Long:  "Create the default policy, and the CA for workers and the key for local users if keysDir is set, and grant the admin role to a group of the identity provider or of the LDAP directory, or to a new local user. Run it once, after packstation migrate.\nIf the last admin grant was removed or has expired, run it again. It then keeps the current policy, CA and key.\nWith --worker, it also registers a worker with the scanners that the policy requires, and prints its join token. The token works once and for one hour.",
		Args:  cobra.NoArgs,
	}, func(ctx context.Context, cmd *cobra.Command, cfg config.Config, db *pgxpool.Pool, by audit.Source, _ []string) error {
		if group == "" && name == "" {
			return errors.New("--admin-group or --admin-user cannot be empty")
		}
		if cmd.Flags().Changed("admin-email") {
			if name == "" {
				return errors.New("--admin-email needs --admin-user")
			}
			if !access.ValidEmail(email) {
				return errors.New("--admin-email: this is not an email address")
			}
		}
		if cmd.Flags().Changed("worker") {
			if !component.ValidName(worker) {
				return errors.New("--worker: use 1 to 64 characters from a-z, 0-9, dot, underscore and hyphen, and start with a letter or digit")
			}
			if cfg.KeysDir == "" {
				return errors.New("--worker: set internal.listen and keysDir, because workers cannot join without them")
			}
		} else if tokenFile != "" {
			return errors.New("--join-token-file needs --worker")
		}
		if trial {
			if err := checkTrial(cfg); err != nil {
				return err
			}
			if err := trialCertificate(cfg.TLS, time.Now()); err != nil {
				return err
			}
			var there bool
			var code string
			err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) (err error) {
				there, code, err = trialAgain(ctx, tx, name, by)
				return err
			})
			switch {
			case err != nil:
				return err
			case code != "":
				showSetupCode(cmd, code)
				return nil
			case there:
				fmt.Fprintln(cmd.OutOrStdout(), "there already is an admin, nothing was changed")
				return nil
			}
		}
		if len(cfg.Providers()) > 0 || cfg.Auth.LDAP != nil {
			if err := cfg.CheckProviders(); err != nil {
				return err
			}
		}
		var g access.Grant
		var code, keys string
		var token component.Token
		err := withGroup(ctx, cfg, db, group, groupName, by, func(tx pgx.Tx) (err error) {
			if name != "" {
				g, code, err = access.InitLocal(ctx, tx, access.NewLocalUser{Username: name, Email: email}, by)
			} else if err = rememberProvider(ctx, tx, cfg, group); err == nil {
				g, err = access.Init(ctx, tx, group, by)
			}
			if err != nil {
				return err
			}
			if err := policy.Init(ctx, tx, by); err != nil {
				return err
			}
			if trial { // there is nobody else who could release the files of the admin
				if err := allowOwnUploads(ctx, tx, g.User.ID, by); err != nil {
					return err
				}
			}
			if keys, err = createKeys(ctx, tx, cfg); err != nil || worker == "" { // late, because it cannot be rolled back
				return err
			}
			token, err = firstWorker(ctx, tx, cfg.KeysDir, worker, tokenFile, by)
			return err
		})
		if err != nil && token.Value != "" && tokenFile != "" { // nothing was saved, and the next attempt creates the file again
			err = errors.Join(err, os.Remove(tokenFile))
		}
		if errors.Is(err, access.ErrOwnBlock) {
			return fmt.Errorf("--admin-email: %w, nothing was changed", err)
		}
		if errors.Is(err, access.ErrUsernameTaken) {
			user, err := access.FindLocalUser(ctx, db, name)
			if err != nil {
				return err
			}
			return fmt.Errorf("there already is a local user %q, use packstation grant --role admin --user %s", name, user)
		}
		if err != nil {
			return err
		}
		fmt.Fprint(cmd.OutOrStdout(), keys)
		if worker != "" {
			showJoinToken(cmd, worker, tokenFile, token)
		}
		if name != "" {
			fmt.Fprintf(cmd.OutOrStdout(), "the local user %q (%s) is an admin now (%s)\n", name, g.User.ID, g.ID)
			showSetupCode(cmd, code)
			if !cfg.Auth.Local.Enabled {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning: local users are turned off, set auth.local.enabled")
			}
			return nil
		}
		fmt.Fprintf(cmd.OutOrStdout(), "members of the group %q are admins now (%s)\n", group, g.ID)
		return nil
	})
	cmd.Flags().StringVar(&group, "admin-group", "", "group of the first admins, exactly as the identity provider names it, with its groupPrefix in front, or ldap: and the permanent ID of a group in the LDAP directory")
	cmd.Flags().StringVar(&groupName, "group-name", "", groupNameUsage)
	cmd.Flags().StringVar(&name, "admin-user", "", "username of a new local user, for an installation without an identity provider")
	cmd.Flags().StringVar(&email, "admin-email", "", "email address of this user, the same as at the identity provider if there is one")
	cmd.Flags().StringVar(&worker, "worker", "", "name of a first worker, with the scanners that the policy requires")
	cmd.Flags().StringVar(&tokenFile, "join-token-file", "", "write the join token of the worker to this new file and do not print it")
	cmd.Flags().BoolVar(&trial, "trial", false, "for a trial on localhost: create a certificate too, add a role with which the admin can release their own uploads, and end without an error if there already is an admin")
	cmd.MarkFlagsMutuallyExclusive("trial", "admin-group")
	cmd.MarkFlagsOneRequired("admin-group", "admin-user")
	cmd.MarkFlagsMutuallyExclusive("admin-group", "admin-user")
	return cmd
}

// firstWorker registers a worker with the scanners of the policy in force. It writes the join token to tokenFile, if that is
// set, and never replaces a file. It returns a token only if it has created the file.
func firstWorker(ctx context.Context, tx pgx.Tx, keysDir, name, tokenFile string, by audit.Source) (component.Token, error) {
	ca, err := pki.Load(filepath.Join(keysDir, pki.File))
	if err != nil {
		return component.Token{}, fmt.Errorf("keysDir: %w", err)
	}
	current, err := policy.Current(ctx, tx)
	if err != nil {
		return component.Token{}, err
	}
	p, err := policy.Parse(current.Document)
	if err != nil {
		return component.Token{}, fmt.Errorf("%s: %w", current.Name(), err)
	}
	_, token, err := component.AddWorker(ctx, tx, name, p.Scanners(), pki.Fingerprint(ca.Certificate), by)
	if err != nil {
		return component.Token{}, fmt.Errorf("--worker %s: %w", name, err)
	}
	if tokenFile != "" {
		if err := pki.CreatePrivate(tokenFile, []byte(token.Value+"\n")); err != nil {
			return component.Token{}, fmt.Errorf("--join-token-file: %w", err)
		}
	}
	return token, nil
}

func showJoinToken(cmd *cobra.Command, worker, file string, token component.Token) {
	const valid = "It is valid for one hour and one use"
	if file != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "registered the worker %q, its join token is in %s\n%s.\n", worker, file, valid)
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "registered the worker %q\njoin token: %s\n%s, and is not shown again.\n", worker, token.Value, valid)
}

// rememberProvider makes sure that the members of the first admin group can sign in, unless there is an admin already.
func rememberProvider(ctx context.Context, tx pgx.Tx, cfg config.Config, group string) error {
	if admins, err := access.Admins(ctx, tx); err != nil || len(admins) > 0 {
		return err
	}
	if strings.HasPrefix(group, directoryPrefix) { // see withGroup
		return nil
	}
	if len(cfg.Providers()) == 0 && !strings.HasPrefix(group, "local:") {
		if cfg.Auth.LDAP != nil {
			return fmt.Errorf("no identity provider is configured: use a group of the LDAP directory, which begins with %s, or create a local user with --admin-user", directoryPrefix)
		}
		return errors.New("no identity provider is configured: set auth.oidc.issuer, or create a local user with --admin-user")
	}
	inPolicy, err := policyGroups(ctx, tx)
	if err != nil {
		return err
	}
	err = access.Remember(ctx, tx, group, inPolicy, configured(cfg)...)
	if errors.As(err, new(*access.SourceError)) || errors.As(err, new(*access.PrefixError)) {
		err = fmt.Errorf("%w. If the configuration is right, run packstation serve once, look for the reason in its log, and run this command again", err)
	}
	if err != nil {
		return fmt.Errorf("members of the group %q could not sign in: %w", group, err)
	}
	return nil
}

// createKeys creates the files in keysDir that are not there yet, and says what it did.
func createKeys(ctx context.Context, tx pgx.Tx, cfg config.Config) (said string, err error) {
	if cfg.KeysDir == "" {
		return "", nil
	}
	registered, err := component.Any(ctx, tx)
	if err != nil {
		return "", err
	}
	if said, err = initKeys(cfg.KeysDir, registered); err != nil || cfg.Auth.Local.KeyFile != "" {
		return said + "\n", err
	}
	names, err := local.NeedKey(ctx, tx)
	if err != nil {
		return "", err
	}
	key, err := initLocalKey(filepath.Join(cfg.KeysDir, local.KeyFile), names)
	return said + "\n" + key + "\n", err
}

// initLocalKey creates the key for local users, and says what it did. It keeps a key that is there. names are the users who
// need the one from before.
func initLocalKey(path string, names []string) (string, error) {
	if _, err := os.Stat(path); len(names) > 0 && errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("%s is missing, but local users have an authenticator app: restore it from your backup. If it is lost, run packstation setup-code for each of them, and then packstation ca create: %s", path, strings.Join(names, ", "))
	}
	switch err := local.CreateKey(path); {
	case err == nil:
		return "created the key for local users: " + path, nil
	case !errors.Is(err, fs.ErrExist):
		return "", fmt.Errorf("keysDir: %w", err)
	}
	if _, err := local.ReadKey(path); err != nil {
		return "", fmt.Errorf("keysDir: %w", err)
	}
	return "kept the key for local users: " + path, nil
}

// initKeys creates the CA for workers and Substations, and says what it did. It keeps a CA that is there.
func initKeys(dir string, registered bool) (string, error) {
	path := filepath.Join(dir, pki.File)
	if _, err := os.Stat(path); registered && errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("%s is missing, but workers are registered: restore it from your backup, or run packstation ca replace, and every worker has to join again", path)
	}
	switch _, err := pki.Create(path, time.Now()); {
	case err == nil:
		return "created the internal CA: " + path, nil
	case !errors.Is(err, fs.ErrExist):
		return "", fmt.Errorf("keysDir: %w", err)
	}
	if _, err := pki.Load(path); err != nil {
		return "", fmt.Errorf("keysDir: %w", err)
	}
	return "kept the internal CA: " + path, nil
}

func newCACommand() *cobra.Command {
	cmd := &cobra.Command{
		Use: "ca", Short: "manage the internal CA", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() }, // without a function, Args is not checked
	}
	cmd.AddCommand(hostCommand(&cobra.Command{
		Use:   "create",
		Short: "create the CA for workers and the key for local users, unless they are there",
		Long:  "Create the CA for workers and the key for local users in keysDir, or keep the ones that are there. The key is not created if auth.local.keyFile is set. packstation init does this too.\nUse it if packstation serve has to start before packstation init, for example in an init container.\nRun it after packstation migrate, as the user that runs Packstation.",
		Args:  cobra.NoArgs,
	}, func(ctx context.Context, cmd *cobra.Command, cfg config.Config, db *pgxpool.Pool, _ audit.Source, _ []string) error {
		if cfg.KeysDir == "" {
			return errors.New("keysDir is not set")
		}
		var keys string
		err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) (err error) {
			keys, err = createKeys(ctx, tx, cfg)
			return err
		})
		if err != nil {
			return err
		}
		fmt.Fprint(cmd.OutOrStdout(), keys)
		return nil
	}), hostCommand(&cobra.Command{
		Use:   "replace",
		Short: "replace the CA for workers with a new one",
		Long:  "Create a new CA for workers, for example because its key was stolen or lost.\nAll certificates and join tokens stop working: restart packstation serve, and let every worker join again.\nRun it as the user that runs Packstation, who has to be able to read the file.",
		Args:  cobra.NoArgs,
	}, func(ctx context.Context, cmd *cobra.Command, cfg config.Config, db *pgxpool.Pool, by audit.Source, _ []string) error {
		if cfg.KeysDir == "" {
			return errors.New("keysDir is not set")
		}
		path := filepath.Join(cfg.KeysDir, pki.File)
		var names []string
		// If the transaction fails after the file was written, nothing is recorded and the command can run again.
		err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) (err error) {
			now := time.Now()
			if names, err = component.ReplaceCA(ctx, tx, pki.End(now), by); err != nil {
				return err
			}
			if _, err = pki.Replace(path, now); err != nil {
				return fmt.Errorf("keysDir: %w", err)
			}
			return nil
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "created a new internal CA: %s\nRestart packstation serve now. Until then, it uses the old CA.\n", path)
		if len(names) > 0 {
			fmt.Fprintf(cmd.OutOrStdout(), "Then create a new join token for each worker: %s\n", strings.Join(names, ", "))
		}
		return nil
	}))
	return cmd
}

func showSetupCode(cmd *cobra.Command, code string) {
	fmt.Fprintf(cmd.OutOrStdout(), "setup code: %s\nIt is valid for 3 days and one use, and is not shown again.\n", code)
}

func newSetupCodeCommand() *cobra.Command {
	return hostCommand(&cobra.Command{
		Use:   "setup-code USER",
		Short: "create a new setup code for a local user",
		Long:  "Create a new setup code for a local user, for example for the last admin after they lost their phone.\nTheir password and second factor stop working, and their sessions end.\nUSER is a username or a user ID.",
		Args:  cobra.ExactArgs(1),
	}, func(ctx context.Context, cmd *cobra.Command, _ config.Config, db *pgxpool.Pool, by audit.Source, args []string) error {
		var u access.LocalUser
		var code string
		err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			user, err := access.FindLocalUser(ctx, tx, args[0])
			if err == nil {
				u, code, err = access.NewSetupCode(ctx, tx, user, by)
			}
			return err
		})
		if errors.Is(err, access.ErrNoLocalUser) {
			return fmt.Errorf("there is no local user %q", args[0])
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "new setup code for the local user %q (%s)\n", u.Username, u.ID)
		showSetupCode(cmd, code)
		if u.Blocked {
			fmt.Fprintf(cmd.ErrOrStderr(), "warning: the user is blocked and cannot use the code before packstation unblock-user %s\n", u.ID)
		}
		return nil
	})
}

const groupNameUsage = "name in Packstation for a group that is added from the LDAP directory (default: its name in the directory)"

func newGrantCommand() *cobra.Command {
	var n access.NewGrant
	var groupName string
	var from access.Limit
	var lasts time.Duration
	cmd := hostCommand(&cobra.Command{
		Use:   "grant --role ROLE (--group NAME | --user ID)",
		Short: "give a role to a group or a user",
		Long:  "Give a role to a group or a user, for example after a mistake left nobody with the admin role.\nIt only knows the default roles. An admin assigns custom roles in the browser or with the API.\nIf the role is already granted, the command changes when the grant ends. A grant with a different limit is a different grant.",
		Args:  cobra.NoArgs,
	}, func(ctx context.Context, cmd *cobra.Command, cfg config.Config, db *pgxpool.Pool, by audit.Source, _ []string) error {
		if !access.IsDefaultRole(n.Role) {
			return fmt.Errorf("there is no role %q", n.Role)
		}
		if n.Group == "" && n.UserID == "" {
			return errors.New("--group or --user cannot be empty")
		}
		if cmd.Flags().Changed("for") && lasts <= 0 {
			return errors.New("--for must be longer than 0, such as 2h; leave it out for a grant that does not end")
		}
		if lasts > 0 {
			end := time.Now().Add(lasts)
			n.ExpiresAt = &end
		}
		if len(from.Groups)+len(from.Users) > 0 {
			n.Limit = &from
		}
		var g, before access.Grant
		var exists bool
		err := withGroup(ctx, cfg, db, n.Group, groupName, by, func(tx pgx.Tx) (err error) {
			g, err = access.AddGrant(ctx, tx, n, by)
			if exists = errors.Is(err, access.ErrGrantExists); exists {
				before, g, err = access.ChangeEnd(ctx, tx, n, by)
			}
			return err
		})
		if err != nil {
			return err
		}
		if exists {
			fmt.Fprintf(cmd.OutOrStdout(), "%s was already granted to %s (%s)\nend before: %s\nend now: %s\n", n.Role, n.Group+n.UserID, g.ID, end(before), end(g))
			return nil
		}
		fmt.Fprintf(cmd.OutOrStdout(), "granted %s to %s (%s)\nend: %s\n", n.Role, n.Group+n.UserID, g.ID, end(g))
		if n.Limit != nil {
			fmt.Fprintf(cmd.OutOrStdout(), "only for uploads of: %s\n", strings.Join(slices.Concat(from.Groups, from.Users), ", "))
		}
		return nil
	})
	cmd.Flags().StringVar(&n.Role, "role", "", "submitter, releaser, auditor, security_officer or admin")
	cmd.Flags().StringVar(&n.Group, "group", "", "group, exactly as the identity provider names it, or ldap: and the permanent ID of a group in the LDAP directory")
	cmd.Flags().StringVar(&groupName, "group-name", "", groupNameUsage)
	cmd.Flags().StringVar(&n.UserID, "user", "", "user ID, such as usr_7Qk2mX9aLr4T")
	cmd.Flags().StringArrayVar(&from.Groups, "uploads-from-group", nil, "limit a releaser to uploads of this group, can be repeated (default: all uploads)")
	cmd.Flags().StringArrayVar(&from.Users, "uploads-from-user", nil, "limit a releaser to uploads of this user ID, can be repeated")
	cmd.Flags().DurationVar(&lasts, "for", 0, "end the grant after this time, such as 2h (default: never)")
	_ = cmd.MarkFlagRequired("role")
	cmd.MarkFlagsOneRequired("group", "user")
	cmd.MarkFlagsMutuallyExclusive("group", "user")
	return cmd
}

func end(g access.Grant) string {
	if g.ExpiresAt == nil {
		return "never"
	}
	return g.ExpiresAt.Format(time.RFC3339)
}

func newRetrySearchAccountCommand() *cobra.Command {
	return hostCommand(&cobra.Command{
		Use:   "retry-search-account",
		Short: "try the refused password of the LDAP search account again",
		Long:  "Let the server try the password of auth.ldap.searchAccount once more, after the LDAP directory has refused it. Use it after the account was unlocked, or after its password was set to the one in auth.ldap.searchPasswordFile.\nPackstation tries it within 30 seconds. If it is still wrong, the directory counts one more failed sign-in, and Packstation waits again.\nA new password in the file usually needs no command.",
		Args:  cobra.NoArgs,
	}, func(ctx context.Context, cmd *cobra.Command, cfg config.Config, db *pgxpool.Pool, by audit.Source, _ []string) error {
		if cfg.Auth.LDAP == nil {
			return errors.New("auth.ldap is not set")
		}
		var servers []string
		if err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) (err error) {
			servers, err = attempts.RetrySearchAccount(ctx, tx, cfg.Auth.LDAP.SearchAccount, by)
			return err
		}); err != nil {
			return err
		}
		if len(servers) == 0 {
			fmt.Fprintln(cmd.OutOrStdout(), "the search account was not refused, nothing was changed")
			return nil
		}
		fmt.Fprintf(cmd.OutOrStdout(), "the server tries the search account %q again within 30 seconds (%s)\n", cfg.Auth.LDAP.SearchAccount, strings.Join(servers, ", "))
		return nil
	})
}

func newBlockCommand(block bool) *cobra.Command {
	c := &cobra.Command{Use: "block-user USER", Short: "refuse every request of a user", Args: cobra.ExactArgs(1)}
	c.Long = "Refuse every request of a user from now on, also with a token that is still valid, and end the sessions of their browsers.\nUSER is a user ID, or the exact username, email address or subject of the user."
	done := "blocked"
	if !block {
		c.Use, c.Short, done = "unblock-user USER", "allow a blocked user again", "unblocked"
		c.Long = "Allow a blocked user again.\nUSER is a user ID, or the exact username, email address or subject of the user."
	}
	return hostCommand(c, func(ctx context.Context, cmd *cobra.Command, _ config.Config, db *pgxpool.Pool, by audit.Source, args []string) error {
		found, err := access.Block(ctx, db, args[0], block, by)
		if err != nil {
			return err
		}
		if len(found) == 0 {
			return fmt.Errorf("there is no user %q", args[0])
		}
		if len(found) > 1 {
			for _, u := range found {
				fmt.Fprintf(cmd.OutOrStdout(), "%s source=%q username=%q name=%q subject=%q email=%q\n", u.ID, u.Source, u.Username, u.Name, u.Subject, u.Email)
			}
			return fmt.Errorf("%q fits %d users, nothing was changed: use one of these IDs", args[0], len(found))
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%s %s source=%q username=%q name=%q subject=%q email=%q\n", done, found[0].ID, found[0].Source, found[0].Username, found[0].Name, found[0].Subject, found[0].Email)
		return nil
	})
}

func newMoveSignInCommand() *cobra.Command {
	var newUsers, yes bool
	cmd := hostCommand(&cobra.Command{
		Use:   "move-sign-in OLD NEW",
		Short: "change the issuer of the identity provider",
		Long: `Change the issuer of the identity provider in the database. OLD and NEW are issuers, exactly as in auth.oidc.issuer. For an LDAP directory, they are the two IDs from the log. A move between an identity provider and an LDAP directory is not possible. All browser sessions of the users of OLD end. Restart the server afterwards.

Without --new-users, NEW is the same provider with another address. Users, groups and roles stay. Until a user has signed in again, releasing their files requires the permission submissions:release-own. An admin can add a role with it. If no admin can sign in, use packstation grant --role admin first.

With --new-users, NEW is another provider. All its users are new, and the users of OLD can't sign in any more. Roles of groups and the rules of the policy stay, so they apply to everyone in a group with the same name at NEW. If a group of the provider is responsible for a service account, an admin has to confirm the account afterwards. The command shows all of them and asks before it changes anything. In a script, use --yes. To go back, run it again with NEW and OLD swapped.`,
		Args: cobra.ExactArgs(2),
	}, func(ctx context.Context, cmd *cobra.Command, cfg config.Config, db *pgxpool.Pool, by audit.Source, args []string) error {
		from, to := args[0], args[1]
		toDirectory := directory.IsID(to)
		if !toDirectory {
			if err := config.CheckIssuer(to); err != nil {
				return err
			}
		}
		out, change := cmd.OutOrStdout(), access.Move
		if newUsers {
			change = func(ctx context.Context, tx pgx.Tx, from, to string, by audit.Source) (access.Moved, error) {
				inForce, err := policy.InForce(ctx, tx) // a save at the same time could name another group
				if err != nil {
					return access.Moved{}, err
				}
				p, err := policy.Parse(inForce.Document)
				if err != nil {
					return access.Moved{}, err
				}
				return access.Replace(ctx, tx, from, to, p.RulesByGroup(), by)
			}
		}
		var m access.Moved
		run := func(ctx context.Context, end error) error {
			err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) (err error) {
				if known, fromDirectory, err := access.Known(ctx, tx, from); err != nil {
					return err
				} else if known && fromDirectory != toDirectory {
					return fmt.Errorf("%s is %s and %s is %s. This command cannot change one into the other. Add the new one to the configuration next to the old one, and give its groups their roles", from, kind(fromDirectory), to, kind(toDirectory))
				}
				if m, err = change(ctx, tx, from, to, by); err != nil {
					return err
				}
				return end
			})
			switch {
			case errors.Is(err, access.ErrUnknownSource):
				return fmt.Errorf("%q: %w", from, err)
			case errors.Is(err, access.ErrSourceExists):
				return fmt.Errorf("the issuer %q is already in the database, nothing was changed", to)
			}
			return err
		}
		if newUsers && !yes {
			try := errors.New("only to see what it would do")
			if err := run(ctx, try); !errors.Is(err, try) {
				return err
			}
			fmt.Fprintf(out, "%d users of %s can't sign in any more.\n", m.Users, from)
			fmt.Fprintf(out, "These %d roles, memberships and policy rules then apply to users of %s in a group with the same name:\n", len(m.Groups), to)
			for _, g := range m.Groups {
				fmt.Fprintf(out, "  %q\n", g)
			}
			if len(m.Blocked) > 0 {
				fmt.Fprintf(out, "These %d users are blocked. A new account of theirs is blocked only if it has the same email address. Otherwise block them at the provider, or again after their first sign-in:\n", len(m.Blocked))
				for _, name := range m.Blocked {
					fmt.Fprintf(out, "  %q\n", name)
				}
			}
			if n := len(m.NoAddress); n > 0 {
				fmt.Fprintf(out, "These %d local users have no email address. Enter it under Administration > Users, or uploads with a new account of the same person don't count as their own:\n", n)
				for _, name := range m.NoAddress[:min(n, 50)] {
					fmt.Fprintf(out, "  %q\n", name)
				}
				if n > 50 {
					fmt.Fprintf(out, "  and %d more\n", n-50)
				}
			}
			if len(m.Accounts) > 0 {
				fmt.Fprintln(out, "An admin has to confirm these service accounts. Until then, releasing their files requires the permission submissions:release-own:")
				for _, name := range m.Accounts {
					fmt.Fprintf(out, "  %q\n", name)
				}
			}
			if !confirmed(cmd, "Files released to these groups are for them too.") {
				return errors.New("nothing was changed: answer y, or use --yes if nobody can answer")
			}
			var cancel context.CancelFunc // the answer can have taken longer than the timeout
			ctx, cancel = context.WithTimeout(cmd.Context(), startTimeout)
			defer cancel()
		}
		if err := run(ctx, nil); err != nil {
			return err
		}
		if newUsers {
			fmt.Fprintf(out, "%s replaces %s: %d users stay behind, %d roles, memberships and policy rules of groups stay, and %d sessions ended, restart the server now\n", to, from, m.Users, len(m.Groups), m.Sessions)
			if len(m.Accounts) > 0 {
				fmt.Fprintf(out, "confirm these service accounts under Administration > Service accounts: %s\n", strings.Join(m.Accounts, ", "))
			}
		} else {
			fmt.Fprintf(out, "moved %d users from %s to %s and ended %d sessions, restart the server now\n", m.Users, from, to, m.Sessions)
		}
		if !toDirectory && !slices.ContainsFunc(cfg.Providers(), func(p config.AdditionalProvider) bool { return p.Issuer == to }) {
			fmt.Fprintf(cmd.ErrOrStderr(), "warning: no identity provider in the configuration has the issuer %q, change it there\n", to)
		}
		return nil
	})
	cmd.Flags().BoolVar(&newUsers, "new-users", false, "NEW is another provider with other users")
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask")
	return cmd
}

func kind(directory bool) string {
	if directory {
		return "an LDAP directory"
	}
	return "an identity provider"
}

func newRevokeCommand() *cobra.Command {
	var reason string
	cmd := hostCommand(&cobra.Command{
		Use:   "revoke RELEASE --reason TEXT",
		Short: "end a release",
		Long:  "End a release for good, for example while nobody can sign in. New downloads are refused at once, and running ones end within a minute.\nRELEASE is the ID of the release or of its submission.",
		Args:  cobra.ExactArgs(1),
	}, func(ctx context.Context, cmd *cobra.Command, _ config.Config, db *pgxpool.Pool, by audit.Source, args []string) error {
		if reason = strings.TrimSpace(reason); reason == "" {
			return errors.New("--reason cannot be empty")
		}
		var id, name string
		err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			found, submission, err := release.Find(ctx, tx, args[0])
			if err != nil {
				return err
			}
			id = found
			if err := tx.QueryRow(ctx, "SELECT filename FROM submissions WHERE id = $1", submission).Scan(&name); err != nil {
				return err
			}
			return release.Revoke(ctx, tx, found, reason, by)
		})
		switch {
		case errors.Is(err, release.ErrNotFound):
			return fmt.Errorf("there is no release %q", args[0])
		case errors.Is(err, release.ErrInactive):
			return fmt.Errorf("the release %s was already revoked or has expired", id)
		case err != nil:
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "revoked %s filename=%q\n", id, name)
		return nil
	})
	cmd.Flags().StringVar(&reason, "reason", "", "why, the uploader and the recipients can read it")
	_ = cmd.MarkFlagRequired("reason")
	return cmd
}
