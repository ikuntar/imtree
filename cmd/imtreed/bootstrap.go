// bootstrap:离线自举首管理员(审计 H-1「无自举路径」修复)。
//
// 背景:imtree 是邀请制自建服务器——成员只能由管理员签发邀请码产生,而管理员
// 此前没有任何创建入口(auth.RedeemInvite 只核销邀请、不建号),新装实例因此
// 永远没有第一个可登录账号,整套邀请链断在起点。
//
// 拍板形态:新增 `imtreed bootstrap` 子命令,纯离线直接写库(不经网络面、不依赖
// PKI/HTTP 监听),语义三条:
//  1. 库里没有任何 role='admin' 用户 → 用 argon2id 口令创建该管理员;
//  2. 幂等:已有 admin → 打印提示、不重复建(退出码 0);
//  3. 成功后打印引导:登录发邀请。
//
// 口令来源:优先 -password flag,缺省读 IMTREE_ADMIN_PASSWORD;用户名同理
// (-username / IMTREE_ADMIN_USER)。口令走环境变量可避开 shell history/ps。
//
// 用法:
//
//	IMTREE_ADMIN_USER=root IMTREE_ADMIN_PASSWORD='...' imtreed bootstrap
//	imtreed bootstrap -config /etc/imtree/config.json -username root
package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"imtree/internal/auth"
	"imtree/internal/config"
	"imtree/internal/store"
)

const (
	// envAdminUser/envAdminPass:CI/容器部署不便传 flag 时的口令来源
	// (口令优先走环境变量,避免出现在进程参数与 shell history 里)。
	envAdminUser  = "IMTREE_ADMIN_USER"
	envAdminPass  = "IMTREE_ADMIN_PASSWORD"
	envAdminEmail = "IMTREE_ADMIN_EMAIL"

	// minAdminPasswordLen 口令下界。bootstrap 是提权入口,不设下界等于给弱口令
	// 开管理员后门;8 为最低可接受值(auth 侧无统一口令策略,故在此钉死)。
	minAdminPasswordLen = 8
)

// errAdminExists 事务内哨兵:已有管理员 → 幂等返回,不当作失败。
var errAdminExists = errors.New("imtreed: 库中已有管理员")

// bootstrapResult 一次自举的结果(created=false 表示幂等跳过)。
type bootstrapResult struct {
	Created   bool
	UserID    string
	AdminName string
}

// runBootstrap `imtreed bootstrap` 子命令入口:解析参数 → 加载配置(决定库路径)
// → store.Open(建库/迁移)→ 直写首管理员 → 打印引导。
//
// 离线语义:不初始化 PKI、不起任何监听、不签发凭证;建库只依赖 db/schema.sql。
func runBootstrap(args []string) error {
	fs := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "配置文件路径(与 imtreed 启动同语义)")
	username := fs.String("username", "", "管理员用户名(登录名);缺省读 "+envAdminUser)
	password := fs.String("password", "", "管理员口令(≥8 位);缺省读 "+envAdminPass+"(推荐)")
	email := fs.String("email", "", "管理员邮箱(可选);缺省读 "+envAdminEmail)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil // -h/--help 属正常退出,不当失败
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("bootstrap: 不认识的参数 %v(用法: imtreed bootstrap [-config f] [-username u] [-password p])", fs.Args())
	}

	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))

	user := strings.TrimSpace(*username)
	if user == "" {
		user = strings.TrimSpace(os.Getenv(envAdminUser))
	}
	pass := *password
	if pass == "" {
		pass = os.Getenv(envAdminPass)
	}
	em := strings.TrimSpace(*email)
	if em == "" {
		em = strings.TrimSpace(os.Getenv(envAdminEmail))
	}
	if user == "" || pass == "" {
		return fmt.Errorf("bootstrap: 需要用户名与口令(-username/-password,或环境变量 %s/%s)", envAdminUser, envAdminPass)
	}
	if err := auth.ValidateUsername(user); err != nil {
		return fmt.Errorf("bootstrap: 用户名非法: %w", err)
	}
	if em != "" {
		if _, err := auth.NormalizeEmail(em); err != nil {
			return fmt.Errorf("bootstrap: 邮箱非法: %w", err)
		}
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	// 与 run() 同一兜底:SchemaDir 默认相对 CWD,找不到时退到二进制同目录 db/。
	resolveSchemaDir(cfg)

	// 离线命令:60s 上限足够建库 + 一次 argon2id(64MiB/t=3)与写事务。
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	db, err := store.Open(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	res, err := bootstrapAdmin(ctx, db, user, pass, em)
	if err != nil {
		return err
	}
	if !res.Created {
		fmt.Printf("已有管理员 %q,跳过创建(幂等,不重复建号)。\n", res.AdminName)
		if res.AdminName != user {
			fmt.Printf("注意:本次指定的用户名 %q 未创建——管理员已存在,一个实例只自举首位。\n", user)
		}
	}
	fmt.Printf("首管理员已就绪: name=%s user_id=%s role=admin\n", res.AdminName, res.UserID)
	fmt.Println("下一步:用该账号登录(password 方式,客户端 AUTH method=password)后签发邀请码:")
	fmt.Println("        POST /v1/invites(管理员 Bearer → 得明文邀请码,交给新成员核销建号)")
	return nil
}

// bootstrapAdmin 直写首管理员(审计 H-1 的核心):
//   - 已存在 role='admin' → Created=false(幂等,不重复建);
//   - 用户名已被占用(含 member)→ 报错,绝不建同名账号(登录按 name 查,同名会歧义);
//   - 否则 argon2id 哈希口令后 INSERT users(role='admin', quota_bytes=NULL=全局默认)。
//
// 为什么不用 auth.Service:auth 包当前没有「建号」API(RedeemInvite 只核销邀请),
// 而 bootstrap 必须在零管理员状态下可用,故按 RedeemInvite 的单事务直写模式,
// 在 store.InTx 内做「查 admin + 查重名 + INSERT」——单写队列串行化,天然防并发
// 双建(两个 bootstrap 进程并发也只有一个能过 admin 存在性检查)。
// 口令哈希在事务外算:argon2id 约百毫秒,不应占住单写连接。
func bootstrapAdmin(ctx context.Context, db *store.DB, username, password string, email ...string) (bootstrapResult, error) {
	var res bootstrapResult
	if err := auth.ValidateUsername(username); err != nil {
		return res, fmt.Errorf("bootstrap: 用户名非法: %w", err)
	}
	if len(password) < minAdminPasswordLen {
		return res, fmt.Errorf("bootstrap: 口令至少 %d 位", minAdminPasswordLen)
	}
	var emailArg any
	if len(email) > 0 && strings.TrimSpace(email[0]) != "" {
		normEmail, err := auth.NormalizeEmail(email[0])
		if err != nil {
			return res, fmt.Errorf("bootstrap: 邮箱非法: %w", err)
		}
		emailArg = normEmail
	}
	encoded, err := auth.HashPassword(password)
	if err != nil {
		return res, fmt.Errorf("bootstrap: 口令哈希: %w", err)
	}
	uid, err := newBootstrapID()
	if err != nil {
		return res, err
	}
	now := time.Now().Unix()

	err = db.InTx(ctx, func(tx *sql.Tx) error {
		// ① 已有管理员?取最早一位用于提示(幂等分支)。
		var existingID, existingName string
		err := tx.QueryRowContext(ctx,
			`SELECT id, name FROM users WHERE role='admin' ORDER BY created_at, id LIMIT 1`).
			Scan(&existingID, &existingName)
		if err == nil {
			res.UserID, res.AdminName = existingID, existingName
			return errAdminExists
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("bootstrap: 查管理员: %w", err)
		}
		// ② 重名检查:登录路径按 name 查用户(adapters.authPassword),同名会歧义。
		var dup int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM users WHERE name=?`, username).Scan(&dup); err != nil {
			return fmt.Errorf("bootstrap: 查用户名: %w", err)
		}
		if dup > 0 {
			return fmt.Errorf("bootstrap: 用户名 %q 已被占用(登录按用户名定位,不能重名)", username)
		}
		// ③ 建号。quota_bytes=NULL → 走全局默认配额(Q14);created_at=unixepoch。
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO users(id, name, email, pass_hash, role, quota_bytes, created_at)
			 VALUES(?, ?, ?, ?, 'admin', NULL, ?)`,
			uid, username, emailArg, encoded, now); err != nil {
			return fmt.Errorf("bootstrap: 建管理员: %w", err)
		}
		res.Created, res.UserID, res.AdminName = true, uid, username
		return nil
	})
	if errors.Is(err, errAdminExists) {
		return res, nil // 幂等:已有管理员不算失败
	}
	if err != nil {
		return bootstrapResult{}, err
	}
	slog.Info("首管理员已创建", "name", username, "user_id", uid)
	return res, nil
}

// newBootstrapID 生成 users 主键:16 字节随机 → 32 hex(schema 头约定 2:
// 应用生成 TEXT id,不用自增)。与 auth.newID 同形态但不跨包导出。
func newBootstrapID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("bootstrap: 随机源: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
