// doctor.go:只读运维自检子命令(`imtreed doctor [--config <path>] [--json]`)。
package main

import (
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"imtree/internal/backup"
	"imtree/internal/config"
)

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // PASS | WARN | FAIL
	Detail string `json:"detail"`
}

func runDoctor(args []string) int {
	return runDoctorTo(args, os.Stdout)
}

func runDoctorTo(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgPath := fs.String("config", "", "配置文件路径")
	asJSON := fs.Bool("json", false, "以 JSON 输出检查结果")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}

	checks := make([]doctorCheck, 0, 8)
	add := func(name, status, detail string) {
		checks = append(checks, doctorCheck{Name: name, Status: status, Detail: detail})
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		add("config", "FAIL", err.Error())
		return printDoctorResults(out, checks, *asJSON)
	}
	add("config", "PASS", fmt.Sprintf("listen=%s data_dir=%s", cfg.ListenAddr, cfg.DataDir))

	// 2. DB readability & schema_migrations version
	dbPath := filepath.Join(cfg.DataDir, cfg.DB.Filename)
	if _, err := os.Stat(dbPath); err != nil {
		add("database", "WARN", fmt.Sprintf("数据库文件尚不存在: %s", dbPath))
	} else {
		db, err := sql.Open("sqlite3", "file:"+dbPath+"?mode=ro&_busy_timeout=5000")
		if err != nil {
			add("database", "FAIL", fmt.Sprintf("打开数据库失败: %v", err))
		} else {
			var ver int
			qerr := db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&ver)
			_ = db.Close()
			if qerr != nil {
				add("database", "FAIL", fmt.Sprintf("读取 schema_migrations 失败: %v", qerr))
			} else {
				add("database", "PASS", fmt.Sprintf("可读，schema_migrations v%d", ver))
			}
		}
	}

	// 3. Blobs dir & disk free space
	blobDir := filepath.Join(cfg.DataDir, "blobs")
	if info, err := os.Stat(blobDir); err != nil {
		add("storage", "WARN", fmt.Sprintf("blobs 目录不存在: %s", blobDir))
	} else if !info.IsDir() {
		add("storage", "FAIL", fmt.Sprintf("blobs 路径不是目录: %s", blobDir))
	} else {
		var st syscall.Statfs_t
		if err := syscall.Statfs(blobDir, &st); err != nil {
			add("storage", "WARN", fmt.Sprintf("无法读取磁盘剩余空间: %v", err))
		} else {
			free := st.Bavail * uint64(st.Bsize)
			if free < uint64(cfg.Disk.FreeEmergencyByte) {
				add("storage", "FAIL", fmt.Sprintf("磁盘剩余空间过低: %d MiB", free>>20))
			} else if free < uint64(cfg.Disk.FreeWarnBytes) {
				add("storage", "WARN", fmt.Sprintf("磁盘剩余空间偏低: %d MiB", free>>20))
			} else {
				add("storage", "PASS", fmt.Sprintf("blobs 可用，剩余 %d MiB", free>>20))
			}
		}
	}

	// 4. TLS / public_url / web_dir
	if cfg.TLS.CertFile != "" || cfg.TLS.KeyFile != "" {
		_, cerr := os.Stat(cfg.TLS.CertFile)
		_, kerr := os.Stat(cfg.TLS.KeyFile)
		if cerr != nil || kerr != nil {
			add("tls", "FAIL", fmt.Sprintf("TLS 证书或私钥不可读: cert=%v key=%v", cerr, kerr))
		} else {
			add("tls", "PASS", fmt.Sprintf("外部证书可读: %s", cfg.TLS.CertFile))
		}
	} else {
		add("tls", "WARN", "未配置外部 TLS 证书，浏览器口将使用自签证书")
	}
	if cfg.WebDir != "" {
		idx := filepath.Join(cfg.WebDir, "index.html")
		if _, err := os.Stat(idx); err != nil {
			add("web_dir", "FAIL", fmt.Sprintf("web_dir 缺少 index.html: %s", idx))
		} else {
			add("web_dir", "PASS", fmt.Sprintf("SPA 静态目录就绪: %s", cfg.WebDir))
		}
	} else {
		add("web_dir", "WARN", "未配置 web_dir（前后端分离部署可忽略）")
	}

	// 5. allowed_origins & trusted_proxies
	for _, o := range cfg.AllowedOrigins {
		if strings.TrimSpace(o) == "*" {
			add("origins", "WARN", "allowed_origins 包含通配符 *，生产环境建议显式配置")
			goto afterOrigins
		}
	}
	if len(cfg.AllowedOrigins) == 0 {
		add("origins", "PASS", "默认严格同源（无跨域白名单）")
	} else {
		add("origins", "PASS", fmt.Sprintf("已配置 %d 个允许来源", len(cfg.AllowedOrigins)))
	}
afterOrigins:

	// 6. Mail config
	switch cfg.Mail.Provider {
	case "":
		add("mail", "WARN", "未配置邮件通道（密码找回/邮箱验证码登录不可用）")
	case "log":
		add("mail", "WARN", "mail.provider=log（仅限本地开发）")
	case "smtp":
		add("mail", "PASS", fmt.Sprintf("SMTP=%s:%d from=%s", cfg.Mail.Host, cfg.Mail.Port, cfg.Mail.From))
	}

	// 7. Push config
	if !cfg.Push.Enabled {
		add("push", "WARN", "离线推送未启用（可在 config.json 设置 push.enabled=true）")
	} else {
		vapidPath := filepath.Join(cfg.DataDir, "pki", "vapid.key")
		if _, err := os.Stat(vapidPath); err != nil {
			add("push", "PASS", fmt.Sprintf("已启用，启动时将自动生成 VAPID 密钥: %s", vapidPath))
		} else {
			add("push", "PASS", fmt.Sprintf("已启用，VAPID 密钥存在: %s", vapidPath))
		}
	}

	// 8. Backup inspect
	backupDir := filepath.Join(cfg.DataDir, "backups")
	info := backup.Inspect(backupDir)
	if info.Snapshots == 0 {
		add("backup", "WARN", fmt.Sprintf("尚未发现冷备快照: %s", backupDir))
	} else {
		age := time.Since(time.Unix(info.LatestSnapshotUnix, 0))
		status := "PASS"
		if age > 48*time.Hour || info.MissingManifests > 0 {
			status = "WARN"
		}
		add("backup", status, fmt.Sprintf("共 %d 份，缺清单 %d 份，最新 %.1fh 前（%d MiB）",
			info.Snapshots, info.MissingManifests, age.Hours(), info.LatestSizeBytes>>20))
	}

	return printDoctorResults(out, checks, *asJSON)
}

func printDoctorResults(out io.Writer, checks []doctorCheck, asJSON bool) int {
	hasFail := false
	for _, c := range checks {
		if c.Status == "FAIL" {
			hasFail = true
		}
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"ok": !hasFail, "checks": checks})
	} else {
		for _, c := range checks {
			fmt.Fprintf(out, "[%-4s] %-10s %s\n", c.Status, c.Name, c.Detail)
		}
	}
	if hasFail {
		return 1
	}
	return 0
}
