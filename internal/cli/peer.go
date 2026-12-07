package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

func newPeerCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "peer",
		Short: "List or remove enrolled nodes via the running admin daemon",
	}
	cmd.AddCommand(newPeerListCmd(), newPeerRemoveCmd())
	return cmd
}

func daemonAPI(configDir, method, path string) (*http.Response, error) {
	return daemonAPIBody(configDir, method, path, nil)
}

// daemonAPIBody calls the running daemon's local API, with an optional JSON body.
func daemonAPIBody(configDir, method, path string, body []byte) (*http.Response, error) {
	if configDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("get home dir: %w", err)
		}
		configDir = filepath.Join(home, ".config", "gw")
	}
	baseURL, authToken, err := readDaemonAPI(configDir)
	if err != nil {
		return nil, fmt.Errorf("read daemon API info (is 'ghostwire up' running on this node?): %w", err)
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, baseURL+path, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+authToken)
	return (&http.Client{Timeout: 15 * time.Second}).Do(req)
}

func newPeerListCmd() *cobra.Command {
	var configDir string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the nodes enrolled in the mesh",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := daemonAPI(configDir, http.MethodGet, "/api/enroll/peers")
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			var out struct {
				Peers []struct {
					NodeID string   `json:"node_id"`
					MeshIP string   `json:"mesh_ip"`
					Roles  []string `json:"roles"`
				} `json:"peers"`
				Error string `json:"error"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&out)
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("daemon returned %d: %s", resp.StatusCode, out.Error)
			}
			for _, p := range out.Peers {
				fmt.Printf("%-24s %-16s %s\n", p.NodeID, p.MeshIP, strings.Join(p.Roles, ","))
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configDir, "config", "c", "", "config directory (default: ~/.config/gw)")
	return cmd
}

func newPeerRemoveCmd() *cobra.Command {
	var configDir string
	cmd := &cobra.Command{
		Use:   "remove NODE",
		Short: "Remove a node from the mesh and revoke its certificates",
		Long: `Remove a node from the mesh.

The node is deleted from the admin's peer list and its mesh IP is released, so
it can no longer renew its certificate. The admin drops it from the tunnel at
once and gossips a CA-signed revocation; every node that receives it drops the
removed node as well and refuses its existing certificates.

A node that was offline when the revocation went out learns of it when it next
hears from the admin. The node can be enrolled again later with a new token.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := daemonAPI(configDir, http.MethodDelete, "/api/enroll/peers?name="+url.QueryEscape(args[0]))
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			var out struct {
				Error string `json:"error"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&out)
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("daemon returned %d: %s", resp.StatusCode, out.Error)
			}
			fmt.Printf("Removed %s and revoked its certificates\n", args[0])
			return nil
		},
	}
	cmd.Flags().StringVarP(&configDir, "config", "c", "", "config directory (default: ~/.config/gw)")
	return cmd
}
