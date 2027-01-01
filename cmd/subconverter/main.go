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
	"subconverter/internal/emit"
	"subconverter/internal/logging"
	"subconverter/internal/metrics"
	"subconverter/internal/profile"
	"subconverter/internal/server"
)

func main() {
	var overrides config.Overrides
	flag.StringVar(&overrides.EnvFile, "env-file", "", "path to .env configuration file")
	flag.StringVar(&overrides.Addr, "addr", "", "HTTP listen address override")
	flag.StringVar(&overrides.LogDir, "log-dir", "", "log directory override")
	flag.StringVar(&overrides.LogLevel, "log-level", "", "log level: debug|info|warn|error")
	flag.StringVar(&overrides.TemplateDir, "template-dir", "", "template directory override")
	flag.StringVar(&overrides.ProfileDir, "profile-dir", "", "expert profile directory override")
	flag.Parse()
	cfgMgr, password, err := config.Load(overrides)
	if err != nil {
		fmt.Fprintf(os.Stderr, "subconverter: failed to load config: %v\n", err)
		os.Exit(1)
	}
	cfg := cfgMgr.Snapshot()
	if err := emit.InitTemplateStore(cfg.TemplateDir, cfg.DefaultTemplate); err != nil {
		fmt.Fprintf(os.Stderr, "subconverter: failed to init template store: %v\n", err)
		os.Exit(1)
	}
	logMgr, err := logging.New(logging.Options{Dir: cfg.LogDir, Level: cfg.LogLevel, AlsoStderr: true})
	if err != nil {
		fmt.Fprintf(os.Stderr, "subconverter: failed to init logging: %v\n", err)
		os.Exit(1)
	}
	defer logMgr.Close()
	cfgMgr.SetLogLevelHook(logMgr.SetLevel)
	if cfg.AdminEnabled {
		host := cfg.Addr
		if strings.HasPrefix(host, ":") || strings.HasPrefix(host, "0.0.0.0:") || strings.HasPrefix(host, "[::]:") {
			host = "localhost" + strings.TrimPrefix(strings.TrimPrefix(host, "0.0.0.0"), "[::]")
		}
		fmt.Fprintf(os.Stdout, "============================================================\n subconverter Admin Dashboard\n   Admin URL : http://%s%s\n   Username  : %s\n   Password  : %s\n NOTE: This runtime password was generated in memory only and\n is printed ONCE to this console. It is NEVER written to disk logs.\n============================================================\n", host, cfg.AdminPath, cfg.AdminUser, password)
	}
	profileStore, err := profile.NewStore(cfg.ProfileDir, cfgMgr.Snapshot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "subconverter: failed to init profile store: %v\n", err)
		os.Exit(1)
	}
	defer profileStore.Close()
	// WriteTimeout 非 0 时 Go 会在 keep-alive 的每个新请求重置写截止时间，因此不能为 0。
	// 必须大于单次请求最长合法处理耗时：上游拉取单 URL 受 FetchTimeoutSec 上限 120s 约束
	// （fetch.FetchWithOptions 同时设置 context.WithTimeout(timeout) 和 http.Client.Timeout），
	// 最多 maxURLsPerRequest=10 个 URL 在 fetchSources 中并发拉取，拉取阶段约 ≤120s（非 10×120s）；
	// 之后规则展开共享 maxRuleExpandDuration=45s 会话超时（子请求 context 派生自会话 ctx，不会超出 45s），
	// 合计约 165s；再加 ReadTimeout=30s 请求体读取预算和 5 万节点解析/过滤/序列化余量，取 300s。
	// 转换结果开始写出前由 handler 用 ResponseController.SetWriteDeadline 收紧到 60s。
	srv := &http.Server{Addr: cfg.Addr, Handler: server.NewRouterWithProfileStore(cfgMgr, logMgr, metrics.New(), profileStore), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 300 * time.Second, IdleTimeout: 60 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		if rs, rp, cerr := profileStore.CleanupExpired(false); cerr == nil && (rs > 0 || rp > 0) {
			logMgr.Logger().Info("cleaned up expired expert spaces", "removed_spaces", rs, "removed_profiles", rp)
		}
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if rs, rp, cerr := profileStore.CleanupExpired(false); cerr == nil && (rs > 0 || rp > 0) {
					logMgr.Logger().Info("cleaned up expired expert spaces", "removed_spaces", rs, "removed_profiles", rp)
				}
			}
		}
	}()
	errCh := make(chan error, 1)
	go func() {
		logMgr.Logger().Info("http server starting", "addr", cfg.Addr, "admin_enabled", cfg.AdminEnabled)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	select {
	case <-ctx.Done():
		logMgr.Logger().Info("shutdown signal received")
	case err := <-errCh:
		logMgr.Logger().Error("http server failed", "error", err.Error())
		os.Exit(1)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logMgr.Logger().Warn("graceful shutdown timed out", "error", err.Error())
		_ = srv.Close()
	}
}
