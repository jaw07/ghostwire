package cli

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ghostwire/ghostwire/internal/gui"
)

func newGUICmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gui",
		Short: "Manage the web UI login",
	}
	cmd.AddCommand(newGUIPasswdCmd())
	return cmd
}

func newGUIPasswdCmd() *cobra.Command {
	var (
		configDir string
		username  string
	)
	cmd := &cobra.Command{
		Use:   "passwd",
		Short: "Set the username and password for the web UI",
		Long: `Set the username and password used to sign in to this node's web UI.

Only a bcrypt hash of the password is stored, in the gui-auth file in the
config directory. A running daemon uses the new login at the next sign-in; no
restart is needed.

Without a terminal, the password is read from GHOSTWIRE_GUI_PASSWORD. A daemon
can also be given a login directly through GHOSTWIRE_GUI_USER and
GHOSTWIRE_GUI_PASSWORD in its environment, with no file.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if configDir == "" {
				home, err := os.UserHomeDir()
				if err != nil {
					return fmt.Errorf("get home dir: %w", err)
				}
				configDir = filepath.Join(home, ".config", "gw")
			}
			if err := os.MkdirAll(configDir, 0700); err != nil {
				return fmt.Errorf("create config dir: %w", err)
			}

			password, fromEnv := os.LookupEnv("GHOSTWIRE_GUI_PASSWORD")
			if username == "" {
				username = os.Getenv("GHOSTWIRE_GUI_USER")
			}
			if username == "" && !fromEnv {
				fmt.Print("Username [admin]: ")
				line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
				username = strings.TrimSpace(line)
			}
			if username == "" {
				username = "admin"
			}
			if !fromEnv {
				var err error
				if password, err = promptPassphrase("Password: "); err != nil {
					return fmt.Errorf("read password: %w", err)
				}
				confirm, err := promptPassphrase("Confirm password: ")
				if err != nil {
					return fmt.Errorf("read password: %w", err)
				}
				if password != confirm {
					return fmt.Errorf("passwords do not match")
				}
			}

			if err := gui.SetCredentials(filepath.Join(configDir, gui.AuthFileName), username, password); err != nil {
				return err
			}
			fmt.Printf("Web UI login set for user %q\n", username)
			return nil
		},
	}
	cmd.Flags().StringVarP(&configDir, "config", "c", "", "config directory (default: ~/.config/gw)")
	cmd.Flags().StringVar(&username, "user", "", "username (default: prompt, or admin)")
	return cmd
}
