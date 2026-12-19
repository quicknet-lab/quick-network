// Command qnet runs and controls a qnet interface.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/quicknet-lab/quick-network/internal/config"
	"github.com/quicknet-lab/quick-network/internal/daemon"
	"github.com/quicknet-lab/quick-network/internal/keys"
	"github.com/quicknet-lab/quick-network/internal/version"
)

// Exit codes.
const (
	exitOK      = 0
	exitRuntime = 1
	exitUsage   = 2
)

const usage = `Usage: qnet <command> [arguments]

Commands:
  genkey                 print a new private key
  pubkey                 read a private key on stdin, print its public key
  up [--debug] <ifname|conf path>
                         run the daemon in the foreground
  down <ifname>          stop the running daemon and remove the interface
  show [ifname]          show peers and counters (all running interfaces by default)
  version                print version information
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "version":
		if len(args) != 1 {
			fmt.Fprint(stderr, usage)
			return exitUsage
		}
		fmt.Fprintf(stdout, "qnet %s\ncommit: %s\ngo: %s\nquic-go: %s\n",
			version.Version, version.Commit, version.GoVersion(), version.Library())
		return exitOK
	case "genkey":
		if len(args) != 1 {
			fmt.Fprint(stderr, usage)
			return exitUsage
		}
		priv, err := keys.Generate()
		if err != nil {
			fmt.Fprintf(stderr, "qnet: %v\n", err)
			return exitRuntime
		}
		fmt.Fprintln(stdout, keys.EncodePrivate(priv))
		return exitOK
	case "pubkey":
		if len(args) != 1 {
			fmt.Fprint(stderr, usage)
			return exitUsage
		}
		priv, err := keys.ReadPrivate(stdin)
		if err != nil {
			fmt.Fprintf(stderr, "qnet: %v\n", err)
			return exitUsage
		}
		fmt.Fprintln(stdout, keys.EncodePublic(priv.Public().(ed25519.PublicKey)))
		return exitOK
	case "up":
		return up(args[1:], stderr)
	case "show":
		return show(args[1:], stdout, stderr)
	case "down":
		return down(args[1:], stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "qnet: unknown command %q\n\n%s", args[0], usage)
		return exitUsage
	}
}

// up runs the daemon until SIGINT or SIGTERM.
func up(args []string, stderr io.Writer) int {
	debug := false
	var target []string
	for _, a := range args {
		if a == "--debug" {
			debug = true
			continue
		}
		target = append(target, a)
	}
	if len(target) != 1 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	name, path, err := config.InterfaceName(target[0])
	if err != nil {
		fmt.Fprintf(stderr, "qnet: %v\n", err)
		return exitUsage
	}
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	err = daemon.Run(ctx, daemon.Options{Interface: name, ConfigPath: path, Log: log})
	var ce *daemon.ConfigError
	switch {
	case err == nil:
		return exitOK
	case errors.As(err, &ce):
		log.Error("config", "err", err)
		return exitUsage
	default:
		log.Error("qnet stopped", "err", err)
		return exitRuntime
	}
}
