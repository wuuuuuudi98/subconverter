package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"subconverter/internal/config"
	"subconverter/internal/logging"
	"subconverter/internal/metrics"
	"subconverter/internal/server"
)

func main() {
	envFile := flag.String("env-file", "", "path to .env configuration file (default .env or SUBCONVERTER_ENV_FILE)")
	addr := flag.String("addr", "", "HTTP listen address (overrides SUBCONVERTER_ADDR)")
	logDir := flag.String("log-dir", "", "log directory (overrides SUBCONVERTER_LOG_DIR)")
	logLevel := flag.String("log-level", "", "log level: debug|info|warn|error (overrides SUBCONVERTER_LOG_LEVEL)")
	flag.Parse()

	cfgMgr, generatedPassword, err := config.Load(config.Overrides{
		EnvFile:  *envFile,
		Addr:     *addr,
		LogDir:   *logDir,
		LogLevel: *logLevel,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "subconverter: failed to load config: %v\n", err)
		os.Exit(1)
	}

	cfg := cfgMgr.Snapshot()
	logMgr, err := logging.New(logging.Options{
		Dir:        cfg.LogDir,
		Level:      cfg.LogLevel,
		AlsoStderr: true,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "subconverter: failed to init logging: %v\n", err)
		os.Exit(1)
	}
	defer logMgr.Close()

	cfgMgr.SetLogLevelHook(logMgr.SetLevel)

	if cfg.AdminEnabled {
		adminURL := buildAdminURL(cfg.Addr, cfg.AdminPath)
		fmt.Fprintln(os.Stdout, "============================================================")
		fmt.Fprintln(os.Stdout, " subconverter Admin Dashboard")
		fmt.Fprintf(os.Stdout, "   Admin URL : %s\n", adminURL)
		fmt.Fprintf(os.Stdout, "   Username  : %s\n", cfg.AdminUser)
		fmt.Fprintf(os.Stdout, "   Password  : %s\n", generatedPassword)
		fmt.Fprintln(os.Stdout, " NOTE: This runtime password was generated in memory only and")
		fmt.Fprintln(os.Stdout, " is printed ONCE to this console. It is NEVER written to disk logs.")
		fmt.Fprintln(os.Stdout, "============================================================")
	}

	metricsStore := metrics.New()
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           server.NewRouter(cfgMgr, logMgr, metricsStore),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logMgr.Logger().Info("http server starting", "addr", cfg.Addr, "admin_enabled", cfg.AdminEnabled)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		logMgr.Logger().Info("shutdown signal received")
	case err := <-errCh:
		if err != nil {
			logMgr.Logger().Error("http server failed", "error", err.Error())
			_ = logMgr.Close()
			os.Exit(1)
		}
		return
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logMgr.Logger().Warn("graceful shutdown timed out", "error", err.Error())
		_ = srv.Close()
	}
	logMgr.Logger().Info("http server stopped")
	_ = logMgr.Close()
}

func buildAdminURL(addr, adminPath string) string {
	host := addr
	if strings.HasPrefix(host, ":") {
		host = "localhost" + host
	} else if strings.HasPrefix(host, "0.0.0.0:") {
		host = "localhost" + strings.TrimPrefix(host, "0.0.0.0")
	} else if strings.HasPrefix(host, "[::]:") {
		host = "localhost" + strings.TrimPrefix(host, "[::]")
	}
	return "http://" + host + adminPath
}
