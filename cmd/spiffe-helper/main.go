package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/sirupsen/logrus"
	"github.com/spiffe/spiffe-helper/cmd/spiffe-helper/config"
	"github.com/spiffe/spiffe-helper/pkg/health"
	"github.com/spiffe/spiffe-helper/pkg/sidecar"
	"github.com/spiffe/spiffe-helper/pkg/util"
	"github.com/spiffe/spiffe-helper/pkg/version"
)

const (
	daemonModeFlagName = "daemon-mode"
)

func main() {
	versionFlag := flag.Bool("version", false, "print version")
	configFile := flag.String("config", "helper.conf", "<configFile> Configuration file path")
	configFormat := flag.String("config-format", "auto", "Configuration format: hcl, json, yaml, or auto (default: auto)")
	daemonModeFlag := flag.Bool(daemonModeFlagName, true, "Toggle running as a daemon to rotate X.509/JWT or just fetch and exit")
	flag.Parse()
	configFileSet := false
	flag.Visit(func(f *flag.Flag) {
		configFileSet = configFileSet || f.Name == "config"
	})

	if *versionFlag {
		fmt.Println(version.Version())
		os.Exit(0)
	}

	log := logrus.WithField("system", "spiffe-helper")

	helperConfig, err := config.ParseConfig(*configFile, *configFormat, configFileSet, *daemonModeFlag, daemonModeFlagName)
	if err != nil {
		log.WithError(err).Errorf("failed to parse configuration")
		os.Exit(1)
	}

	// Log level is read from the reconciled config, which already includes env overrides.
	if helperConfig.LogLevel != "" {
		level, err := logrus.ParseLevel(helperConfig.LogLevel)
		if err != nil {
			log.WithError(err).Errorf("invalid log level %q (valid values: panic, fatal, error, warn, info, debug, trace)", helperConfig.LogLevel)
			os.Exit(1)
		}

		logrus.SetLevel(level)
	}

	if err := helperConfig.ValidateConfig(log); err != nil {
		log.WithError(err).Errorf("invalid configuration")
		os.Exit(1)
	}

	if err = startSidecar(helperConfig, log); err != nil {
		log.WithError(err).Errorf("Error starting spiffe-helper")
		os.Exit(1)
	}

	log.Infof("Exiting")
	os.Exit(0)
}

func startSidecar(helperConfig *config.Config, log logrus.FieldLogger) error {
	sidecarConfig := config.NewSidecarConfig(helperConfig, log)
	spiffeSidecar, err := sidecar.New(sidecarConfig)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if !*helperConfig.DaemonMode {
		log.Info("Daemon mode disabled")
		return spiffeSidecar.Run(ctx)
	}

	log.Info("Launching daemon")
	tasks := []func(context.Context) error{
		spiffeSidecar.RunDaemon,
	}

	if helperConfig.HealthCheck.ListenerEnabled {
		healthServer := health.New(&helperConfig.HealthCheck, log, spiffeSidecar)
		tasks = append(tasks, healthServer.Start)
	}

	err = util.RunTasks(ctx, tasks...)
	if errors.Is(err, context.Canceled) {
		return nil
	}

	return err
}
