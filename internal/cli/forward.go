package cli

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

func newForwardCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "forward",
		Short: "Forward a local TCP or UDP port to another address",
		Long: `Forward a port on this machine to any host:port, on the mesh or off it.

Forwards belong to the running daemon and are gone when it stops. Examples:

  # Reach a service on another node from an app that only talks to localhost
  ghostwire forward add telemetry --to 10.100.0.2:5760

  # On a node with a device on its own LAN: offer that device to the mesh
  ghostwire forward add camera --udp --listen 10.100.0.2:8554 --to 192.168.144.25:8554`,
	}
	cmd.AddCommand(newForwardAddCmd(), newForwardListCmd(), newForwardRemoveCmd())
	return cmd
}

func forwardError(resp *http.Response) error {
	var out struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return fmt.Errorf("daemon returned %d: %s", resp.StatusCode, out.Error)
}

func newForwardAddCmd() *cobra.Command {
	var (
		configDir, target, listen string
		udp                       bool
	)
	cmd := &cobra.Command{
		Use:   "add NAME --to HOST:PORT",
		Short: "Add a forward",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, port, err := net.SplitHostPort(target)
			if err != nil {
				return fmt.Errorf("--to must be host:port: %w", err)
			}
			switch {
			case listen == "":
				listen = net.JoinHostPort("127.0.0.1", port)
			case !strings.Contains(listen, ":"):
				listen = net.JoinHostPort("127.0.0.1", listen) // a bare port
			}
			protocol := "tcp"
			if udp {
				protocol = "udp"
			}
			body, _ := json.Marshal(map[string]string{
				"name": args[0], "protocol": protocol, "listen_addr": listen, "target_addr": target,
			})
			resp, err := daemonAPIBody(configDir, http.MethodPost, "/api/forwards", body)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return forwardError(resp)
			}
			fmt.Printf("Forwarding %s %s -> %s\n", protocol, listen, target)
			return nil
		},
	}
	cmd.Flags().StringVarP(&configDir, "config", "c", "", "config directory (default: ~/.config/gw)")
	cmd.Flags().StringVar(&target, "to", "", "where to send the traffic (host:port)")
	cmd.Flags().StringVar(&listen, "listen", "", "local address or port to listen on (default: 127.0.0.1 and the target's port)")
	cmd.Flags().BoolVar(&udp, "udp", false, "forward UDP instead of TCP")
	_ = cmd.MarkFlagRequired("to")
	return cmd
}

func newForwardListCmd() *cobra.Command {
	var configDir string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the forwards on this node",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := daemonAPI(configDir, http.MethodGet, "/api/forwards")
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return forwardError(resp)
			}
			var links []struct {
				Name       string `json:"name"`
				Protocol   string `json:"protocol"`
				ListenAddr string `json:"listen_addr"`
				TargetAddr string `json:"target_addr"`
				BytesSent  uint64 `json:"bytes_sent"`
				BytesRecv  uint64 `json:"bytes_recv"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&links); err != nil {
				return fmt.Errorf("read daemon reply: %w", err)
			}
			for _, l := range links {
				fmt.Printf("%-20s %-4s %-22s -> %-22s sent %d  received %d\n",
					l.Name, l.Protocol, l.ListenAddr, l.TargetAddr, l.BytesSent, l.BytesRecv)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configDir, "config", "c", "", "config directory (default: ~/.config/gw)")
	return cmd
}

func newForwardRemoveCmd() *cobra.Command {
	var configDir string
	cmd := &cobra.Command{
		Use:   "remove NAME",
		Short: "Remove a forward",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := daemonAPI(configDir, http.MethodDelete, "/api/forwards?name="+url.QueryEscape(args[0]))
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return forwardError(resp)
			}
			fmt.Printf("Removed %s\n", args[0])
			return nil
		},
	}
	cmd.Flags().StringVarP(&configDir, "config", "c", "", "config directory (default: ~/.config/gw)")
	return cmd
}
