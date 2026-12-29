package cli

import (
	"fmt"
	"net"
	"os"

	"github.com/spf13/cobra"

	"github.com/packstation/packstation/internal/config"
	"github.com/packstation/packstation/internal/gate"
	"github.com/packstation/packstation/internal/link"
)

func newGateCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "gate",
		Short: "pass the connection of a worker on to Central Packstation",
		Long:  "Pass the connection of a worker on to Central Packstation in PACKSTATION_CENTRAL_URL, and to nothing else. The gate listens on port 9443. It reads no other settings, and has no key for what it passes on.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			target, err := link.Host(os.Getenv("PACKSTATION_CENTRAL_URL"))
			if err != nil {
				return fmt.Errorf("PACKSTATION_CENTRAL_URL: %w", err)
			}
			l, err := (&net.ListenConfig{}).Listen(cmd.Context(), "tcp", ":9443")
			if err != nil {
				return err
			}
			log := newLogger(cmd.ErrOrStderr(), config.Log{})
			log.Info("the gate is open", "address", l.Addr().String(), "central", target)
			return gate.Run(cmd.Context(), l, target, log)
		},
	}
}
