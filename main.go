package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"waf-firewall/Admin"
	"waf-firewall/Common/config"
	"waf-firewall/Common/models"
	"waf-firewall/Common/utils"
	"waf-firewall/Proxy"
)

// 控制Proxy服务的全局变量
var (
	proxyServerRunning = true
	proxyMu            = &sync.Mutex{}
)

var (
	cfg         *config.Config
	redisClient *redis.Client
	db          *gorm.DB
	// Proxy服务器实例，用于停止和重启
	proxyHTTPServer  *http.Server
	proxyHTTPSServer *http.Server
	proxyHandler     http.Handler
)

func main() {
	// 创建证书目录
	if err := os.MkdirAll("httpsLicenses", 0755); err != nil {
		log.Printf("Warning: Failed to create httpsLicenses directory: %v", err)
	}

	// 加载配置
	var err error
	cfg, err = config.LoadConfig("config.yaml")
	if err != nil {
		log.Fatal("Failed to load config:", err)
	}

	// 调试：打印配置信息
	log.Printf("Loaded configuration - Main Port: %d, Admin Port: %d", cfg.MainPort, cfg.AdminPort)

	// 初始化Redis连接
	redisClient = redis.NewClient(&redis.Options{
		Addr:     cfg.Redis.Addr,
		Password: cfg.Redis.Password,
		DB:       cfg.Redis.DB,
	})

	// 测试Redis连接
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := redisClient.Ping(ctx).Err(); err != nil {
		log.Fatal("Failed to connect to Redis:", err)
	}

	// 初始化PostgreSQL连接
	dsn := fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
		cfg.PostgreSQL.Host,
		cfg.PostgreSQL.Port,
		cfg.PostgreSQL.User,
		cfg.PostgreSQL.Password,
		cfg.PostgreSQL.DBName,
		cfg.PostgreSQL.SSLMode,
	)

	// 启用详细日志以查看连接信息
	db, err = gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		log.Fatal("Failed to connect to PostgreSQL:", err)
	}

	// 测试数据库连接
	sqlDB, err := db.DB()
	if err != nil {
		log.Fatal("Failed to get database connection:", err)
	}
	if err := sqlDB.Ping(); err != nil {
		log.Fatal("Failed to ping database:", err)
	}
	log.Println("Successfully connected to PostgreSQL")

	// 跳过数据库迁移，直接从数据库加载配置
	log.Println("Skipping database migration, loading configurations from database...")

	// 注释掉清空数据库的代码
	// log.Println("Cleaning up old tables...")

	// // 2. 【关键步骤】直接使用 GORM 删除旧表
	// // 这能确保删除的是当前连接可见的那个表，无视 Schema 问题
	/*err = db.Migrator().DropTable(
		&models.Whitelist{},
		&models.BanCondition{},
		&models.BannedIP{},
		&models.PathSpecificRateLimit{},
		&models.SystemConfig{},
		&models.HostConfig{},
		&models.WafRule{}, // 添加WafRule模型迁移
	)*/
	// if err != nil {
	// 	log.Printf("Warning during drop table: %v", err)
	// }
	// log.Println("Old tables dropped successfully.")

	// 3. 恢复正常的 AutoMigrate
	/*log.Println("Starting database migration...")
	err = db.Debug().AutoMigrate(
		&models.Whitelist{},
		&models.BanCondition{},
		&models.BannedIP{},
		&models.PathSpecificRateLimit{},
		&models.SystemConfig{},
		&models.HostConfig{},
		&models.WafRule{}, // 添加WafRule模型迁移
	)
	if err != nil {
		log.Fatal("Failed to migrate database:", err)
	}
	// 注释掉导入配置到数据库的代码
	// // 数据库迁移完成后，将config.yaml中的host配置导入到数据库
	if err := ImportHostConfigsToDatabase(); err != nil {
		log.Fatal("Failed to import host configs to database:", err)
	}
	*/
	// // 将配置文件中的host配置导入数据库
	if err := ImportHostConfigsToDatabase(); err != nil {
		log.Printf("Warning: Failed to import host configs to database: %v", err)
	}

	// 从数据库加载系统配置
	if err := LoadConfigFromDatabase(); err != nil {
		log.Fatal("Failed to load system config from database:", err)
	}

	// 从数据库加载host配置
	if err := LoadHostConfigsFromDatabase(); err != nil {
		log.Fatal("Failed to load host configs from database:", err)
	}

	log.Println("Successfully loaded configurations from database")

	// 启动Admin服务器
	go func() {
		adminServer, err := Admin.SetupAdminServer(db, redisClient, cfg)
		if err != nil {
			log.Fatal("Failed to setup Admin server:", err)
		}
		log.Printf("Admin server starting on %s", adminServer.Addr)
		// 注意：Admin服务器在SetupAdminServer函数内部已经启动
	}()

	// 为每个host创建证书目录
	for host := range cfg.HostConfigs {
		certDir := fmt.Sprintf("httpsLicenses/%s", host)
		if err := os.MkdirAll(certDir, 0755); err != nil {
			log.Printf("Warning: Failed to create certificate directory for %s: %v", host, err)
		}
	}

	// 启动Proxy服务器
	proxyHandler := Proxy.SetupProxyServer(db, redisClient, cfg)

	// 设置Proxy控制函数
	utils.SetProxyControlFunctions(
		StopProxyServer,
		StartProxyServer,
		RestartProxyServer,
	)

	serverAddr := fmt.Sprintf("0.0.0.0:%d", cfg.MainPort)
	log.Printf("Proxy server starting on %s", serverAddr)

	// 创建HTTP服务器
	proxyHTTPServer = &http.Server{
		Addr: serverAddr,
	}

	// 启动HTTP服务器
	go func() {
		// 如果启用了HTTP到HTTPS的重定向
		if cfg.RedirectHTTPToHTTPS {
			// 创建重定向处理函数
			httpRedirectHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// 检查请求路径是否以/api开头
				if strings.HasPrefix(r.URL.Path, "/api") {
					// 对/api开头的路由不进行重定向，直接传递给proxyHandler处理
					////log.Printf("Skipping HTTPS redirect for API request: %s", r.URL.String())
					proxyHandler.ServeHTTP(w, r)
					return
				}

				// 获取请求的host
				requestHost := r.Host
				// 移除端口号
				if colonIndex := strings.LastIndex(requestHost, ":"); colonIndex != -1 {
					requestHost = requestHost[:colonIndex]
				}

				// 安全检查：确保重定向只使用配置中允许的主机名
				host := requestHost
				// 检查请求的主机是否在配置的HostConfigs中
				if _, exists := cfg.HostConfigs[requestHost]; !exists {
					// 如果不在配置中，尝试从X-Forwarded-Host获取真实主机
					forwardedHost := r.Header.Get("X-Forwarded-Host")
					if forwardedHost != "" {
						if colonIndex := strings.LastIndex(forwardedHost, ":"); colonIndex != -1 {
							forwardedHost = forwardedHost[:colonIndex]
						}
						if _, exists := cfg.HostConfigs[forwardedHost]; exists {
							host = forwardedHost
						}
					}
				}

				// 如果仍然不在配置中，使用默认主机或记录错误
				if _, exists := cfg.HostConfigs[host]; !exists {
					////log.Printf("警告：请求的主机名 %s 不在配置中，使用默认处理", host)
					// 对于未知主机，我们不应该进行重定向，而是传递给proxyHandler处理
					proxyHandler.ServeHTTP(w, r)
					return
				}

				// 构建HTTPS URL
				httpsURL := fmt.Sprintf("https://%s%s", host, r.RequestURI)
				// 记录重定向日志
				////log.Printf("Redirecting HTTP request to HTTPS: %s -> %s", r.URL.String(), httpsURL)

				// 对非/api路由使用301永久重定向
				http.Redirect(w, r, httpsURL, http.StatusMovedPermanently)
			})
			// 启动HTTP重定向服务器
			proxyHTTPServer.Handler = httpRedirectHandler
			if err := proxyHTTPServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatal("HTTP Redirect server failed:", err)
			}
		} else {
			// 正常启动HTTP服务器
			proxyHTTPServer.Handler = proxyHandler
			if err := proxyHTTPServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatal("HTTP Proxy server failed:", err)
			}
		}
	}()

	// 启动HTTPS服务器（如果启用）
	if cfg.EnableHTTPS {
		// 创建TLS配置，支持基于SNI的证书选择
		tlsConfig := &tls.Config{
			GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
				// 获取客户端请求的host
				host := info.ServerName

				// 移除端口号
				if colonIndex := strings.LastIndex(host, ":"); colonIndex != -1 {
					host = host[:colonIndex]
				}

				// 检查host是否在配置中
				hostConfig, exists := cfg.HostConfigs[host]
				if !exists {
					////log.Printf("Unknown host: %s, using default certificate", host)
					// 如果没有找到host配置，尝试使用全局默认证书
					if cfg.HTTPSCertFile != "" && cfg.HTTPSKeyFile != "" {
						cert, err := tls.LoadX509KeyPair(cfg.HTTPSCertFile, cfg.HTTPSKeyFile)
						if err == nil {
							return &cert, nil
						}
					}
					return nil, fmt.Errorf("no certificate found for host: %s", host)
				}

				// 检查host是否启用了HTTPS
				if !hostConfig.EnableHTTPS {
					return nil, fmt.Errorf("HTTPS not enabled for host: %s", host)
				}

				// 确定证书文件路径
				var certFile, keyFile string

				// 如果host配置了自定义证书路径，使用自定义路径
				if hostConfig.HTTPSCertFile != "" && hostConfig.HTTPSKeyFile != "" {
					certFile = hostConfig.HTTPSCertFile
					keyFile = hostConfig.HTTPSKeyFile
				} else {
					// 否则使用默认路径格式：httpsLicenses/{host}/server.crt 和 httpsLicenses/{host}/server.key
					certFile = fmt.Sprintf("httpsLicenses/%s/server.crt", host)
					keyFile = fmt.Sprintf("httpsLicenses/%s/server.key", host)
				}

				// 检查证书文件是否存在
				if _, err := os.Stat(certFile); os.IsNotExist(err) {
					////log.Printf("Certificate file not found for %s: %s", host, certFile)
					return nil, err
				}

				if _, err := os.Stat(keyFile); os.IsNotExist(err) {
					////log.Printf("Key file not found for %s: %s", host, keyFile)
					return nil, err
				}

				// 加载证书
				cert, err := tls.LoadX509KeyPair(certFile, keyFile)
				if err != nil {
					////log.Printf("Failed to load certificate for %s: %v", host, err)
					return nil, err
				}

				////log.Printf("Using certificate for host: %s", host)
				return &cert, nil
			},
			InsecureSkipVerify: false,
		}

		// 创建HTTPS服务器
		httpsAddr := fmt.Sprintf("0.0.0.0:%s", cfg.HTTPSPort)
		proxyHTTPSServer = &http.Server{
			Addr:      httpsAddr,
			Handler:   proxyHandler,
			TLSConfig: tlsConfig,
		}

		////log.Printf("HTTPS Proxy server starting on %s", httpsAddr)
		// 启动HTTPS服务器
		go func() {
			if err := proxyHTTPSServer.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
				////log.Printf("HTTPS Proxy server failed: %v, falling back to HTTP", err)
				// 如果HTTPS服务器启动失败，不终止程序，继续使用HTTP
			}
		}()
	}

	// 设置全局Proxy控制函数
	utils.SetProxyControlFunctions(
		StopProxyServer,
		StartProxyServer,
		RestartProxyServer,
	)

	// 保持主程序运行
	select {}

}

// StopProxyServer 停止Proxy服务器
func StopProxyServer() error {
	proxyMu.Lock()
	defer proxyMu.Unlock()

	if !proxyServerRunning {
		return fmt.Errorf("Proxy server is not running")
	}

	// 停止HTTP服务器
	if proxyHTTPServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := proxyHTTPServer.Shutdown(ctx); err != nil {
			log.Printf("Error stopping HTTP server: %v", err)
			return err
		}
		log.Println("HTTP Proxy server stopped")
	}

	// 停止HTTPS服务器
	if proxyHTTPSServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := proxyHTTPSServer.Shutdown(ctx); err != nil {
			log.Printf("Error stopping HTTPS server: %v", err)
			return err
		}
		log.Println("HTTPS Proxy server stopped")
	}

	proxyServerRunning = false
	return nil
}

// LoadConfigFromDatabase 从数据库加载配置并更新全局配置
func LoadConfigFromDatabase() error {
	var configs []models.SystemConfig
	// 查询所有激活的配置，确保程序启动时能加载所有已保存的配置
	// 同时也加载已修改但未生效的配置，这样重启后能应用最新修改
	result := db.Where("is_active = ? OR is_modified = ?", true, true).Find(&configs)
	if result.Error != nil {
		return fmt.Errorf("从数据库加载配置失败: %v", result.Error)
	}

	// 应用配置到全局cfg变量
	for _, config := range configs {
		// 根据配置键设置相应的全局配置
		switch config.ConfigKey {
		// Redis配置
		case "redis.addr":
			cfg.Redis.Addr = config.ConfigValue
		case "redis.password":
			cfg.Redis.Password = config.ConfigValue
		case "redis.db":
			if dbNum, err := strconv.Atoi(config.ConfigValue); err == nil {
				cfg.Redis.DB = dbNum
			}

		// 代理配置
		case "proxy.target_url":
			cfg.Proxy.TargetURL = config.ConfigValue
		case "proxy.headers":
			var headers map[string]string
			if err := json.Unmarshal([]byte(config.ConfigValue), &headers); err == nil {
				cfg.Proxy.Headers = headers
			}
		// PostgreSQL配置
		case "postgresql.host":
			cfg.PostgreSQL.Host = config.ConfigValue
		case "postgresql.port":
			if port, err := strconv.Atoi(config.ConfigValue); err == nil {
				cfg.PostgreSQL.Port = port
			}
		case "postgresql.user":
			cfg.PostgreSQL.User = config.ConfigValue
		case "postgresql.password":
			cfg.PostgreSQL.Password = config.ConfigValue
		case "postgresql.dbname":
			cfg.PostgreSQL.DBName = config.ConfigValue
		case "postgresql.sslmode":
			cfg.PostgreSQL.SSLMode = config.ConfigValue
		// 主端口配置
		case "main_port":
			if port, err := strconv.Atoi(config.ConfigValue); err == nil {
				cfg.MainPort = port
			}
		// HTTPS配置
		case "https_port":
			cfg.HTTPSPort = config.ConfigValue
		case "enable_https":
			if enable, err := strconv.ParseBool(config.ConfigValue); err == nil {
				cfg.EnableHTTPS = enable
			}
		case "https_cert_file":
			cfg.HTTPSCertFile = config.ConfigValue
		case "https_key_file":
			cfg.HTTPSKeyFile = config.ConfigValue
		case "redirect_http_to_https":
			if redirect, err := strconv.ParseBool(config.ConfigValue); err == nil {
				cfg.RedirectHTTPToHTTPS = redirect
			}
		// 安全配置
		case "security.waf_exclude_paths":
			cfg.Security.WAFExcludePaths = config.ConfigValue
		case "security.enable_cors":
			if enable, err := strconv.ParseBool(config.ConfigValue); err == nil {
				cfg.Security.EnableCORS = enable
			}
		case "security.allowed_origins":
			var origins []string
			if err := json.Unmarshal([]byte(config.ConfigValue), &origins); err == nil {
				cfg.Security.AllowedOrigins = origins
			}
		case "security.enable_rate_limit":
			if enable, err := strconv.ParseBool(config.ConfigValue); err == nil {
				cfg.Security.EnableRateLimit = enable
			}
		case "security.enable_ip_ban":
			if enable, err := strconv.ParseBool(config.ConfigValue); err == nil {
				cfg.Security.EnableIPBan = enable
			}
		case "security.ban_duration_minutes":
			if duration, err := strconv.Atoi(config.ConfigValue); err == nil {
				cfg.Security.BanDurationMinutes = duration
			}

		case "security.enable_waf_rules":
			if enable, err := strconv.ParseBool(config.ConfigValue); err == nil {
				cfg.Security.EnableWAFRules = enable
			}
		case "security.default_action":
			cfg.Security.DefaultAction = config.ConfigValue
		case "security.built_in_rules_enabled":
			if enable, err := strconv.ParseBool(config.ConfigValue); err == nil {
				cfg.Security.BuiltInRulesEnabled = enable
			}
		case "security.custom_rules_enabled":
			if enable, err := strconv.ParseBool(config.ConfigValue); err == nil {
				cfg.Security.CustomRulesEnabled = enable
			}
		// 限流配置
		case "rate_limit.api.requests_per_minute":
			if rate, err := strconv.Atoi(config.ConfigValue); err == nil {
				cfg.RateLimit.API.RequestsPerMinute = rate
			}
		case "rate_limit.static.requests_per_minute":
			if rate, err := strconv.Atoi(config.ConfigValue); err == nil {
				cfg.RateLimit.Static.RequestsPerMinute = rate
			}
		case "rate_limit.path_specific.enabled":
			if enable, err := strconv.ParseBool(config.ConfigValue); err == nil {
				cfg.RateLimit.PathSpecific.Enabled = enable
			}
		case "rate_limit.path_specific.track_individual_files":
			if track, err := strconv.ParseBool(config.ConfigValue); err == nil {
				cfg.RateLimit.PathSpecific.TrackIndividualFiles = track
			}
		// 静态文件配置
		case "static_files.cache_duration_minutes":
			if duration, err := strconv.Atoi(config.ConfigValue); err == nil {
				cfg.StaticFiles.CacheDurationMinutes = duration
			}
		case "static_files.base_path":
			cfg.StaticFiles.BasePath = config.ConfigValue

		}

	}

	// 将已应用的配置标记为已生效且未修改
	if len(configs) > 0 {
		result = db.Model(&models.SystemConfig{}).Where("is_modified = ?", true).Updates(map[string]interface{}{
			"is_active":   true,
			"is_modified": false,
		})
		if result.Error != nil {
			return fmt.Errorf("更新配置状态失败: %v", result.Error)
		}
	}

	return nil
}

// ImportHostConfigsToDatabase 将配置文件中的host配置导入到数据库
func ImportHostConfigsToDatabase() error {
	// 检查数据库中是否已经有host配置
	var count int64
	db.Model(&models.HostConfig{}).Count(&count)
	if count > 0 {
		log.Println("Host configs already exist in database, skipping import")
		return nil
	}

	// 将配置文件中的host配置导入到数据库
	for host, config := range cfg.HostConfigs {
		// 将结构体字段转换为JSON字符串
		maintenanceSkipParams, _ := json.Marshal(config.MaintenanceSkipParams)
		maintenanceExcludePaths, _ := json.Marshal(config.MaintenanceExcludePaths)
		maintenanceFiles, _ := json.Marshal(config.MaintenanceFiles)
		pathSpecificRateLimit, _ := json.Marshal(config.PathSpecificRateLimit)

		// 创建数据库记录
		hostConfig := models.HostConfig{
			Host:                    host,
			TargetIP:                config.TargetIP,
			TargetPort:              config.TargetPort,
			StaticDir:               config.StaticDir,
			IsAdminHost:             config.IsAdminHost,
			SkipRateLimit:           config.SkipRateLimit,
			EnableHTTPS:             config.EnableHTTPS,
			HTTPSCertFile:           config.HTTPSCertFile,
			HTTPSKeyFile:            config.HTTPSKeyFile,
			MaintenanceMode:         config.MaintenanceMode,
			PageMaintenanceMode:     config.PageMaintenanceMode,
			MaintenanceSkipParams:   string(maintenanceSkipParams),
			MaintenanceExcludePaths: string(maintenanceExcludePaths),
			MaintenanceFiles:        string(maintenanceFiles),
			PathSpecificRateLimit:   string(pathSpecificRateLimit),
			IsActive:                true,
			IsModified:              false,
			CreatedAt:               time.Now(),
			UpdatedAt:               time.Now(),
		}

		// 保存到数据库
		if err := db.Create(&hostConfig).Error; err != nil {
			log.Printf("Error importing host config for %s: %v", host, err)
			return err
		}
	}

	log.Println("Successfully imported host configs to database")
	return nil
}

// LoadHostConfigsFromDatabase 从数据库加载host配置并更新全局配置
func LoadHostConfigsFromDatabase() error {
	var hostConfigs []models.HostConfig
	// 查询所有host配置
	result := db.Find(&hostConfigs)
	if result.Error != nil {
		return fmt.Errorf("从数据库加载host配置失败: %v", result.Error)
	}

	// 应用配置到全局cfg变量
	cfg.HostConfigs = make(map[string]config.HostConfig)

	for _, dbConfig := range hostConfigs {
		// 将数据库中的JSON字段解析为相应的结构体
		var maintenanceSkipParams []string
		if dbConfig.MaintenanceSkipParams != "" {
			if err := json.Unmarshal([]byte(dbConfig.MaintenanceSkipParams), &maintenanceSkipParams); err != nil {
				log.Printf("Warning: Failed to parse maintenance_skip_params for host %s: %v", dbConfig.Host, err)
				maintenanceSkipParams = []string{}
			}
		}

		var maintenanceExcludePaths []string
		if dbConfig.MaintenanceExcludePaths != "" {
			if err := json.Unmarshal([]byte(dbConfig.MaintenanceExcludePaths), &maintenanceExcludePaths); err != nil {
				log.Printf("Warning: Failed to parse maintenance_exclude_paths for host %s: %v", dbConfig.Host, err)
				maintenanceExcludePaths = []string{}
			}
		}

		var maintenanceFiles []string
		if dbConfig.MaintenanceFiles != "" {
			if err := json.Unmarshal([]byte(dbConfig.MaintenanceFiles), &maintenanceFiles); err != nil {
				log.Printf("Warning: Failed to parse maintenance_files for host %s: %v", dbConfig.Host, err)
				maintenanceFiles = []string{}
			}
		}

		var pathSpecificRateLimit config.PathSpecificRateLimit
		if dbConfig.PathSpecificRateLimit != "" {
			if err := json.Unmarshal([]byte(dbConfig.PathSpecificRateLimit), &pathSpecificRateLimit); err != nil {
				log.Printf("Warning: Failed to parse path_specific_rate_limit for host %s: %v", dbConfig.Host, err)
				pathSpecificRateLimit = config.PathSpecificRateLimit{}
			}
		}

		// 创建host配置
		cfg.HostConfigs[dbConfig.Host] = config.HostConfig{
			TargetIP:                dbConfig.TargetIP,
			TargetPort:              dbConfig.TargetPort,
			StaticDir:               dbConfig.StaticDir,
			IsAdminHost:             dbConfig.IsAdminHost,
			SkipRateLimit:           dbConfig.SkipRateLimit,
			EnableHTTPS:             dbConfig.EnableHTTPS,
			HTTPSCertFile:           dbConfig.HTTPSCertFile,
			HTTPSKeyFile:            dbConfig.HTTPSKeyFile,
			MaintenanceMode:         dbConfig.MaintenanceMode,
			PageMaintenanceMode:     dbConfig.PageMaintenanceMode,
			MaintenanceSkipParams:   maintenanceSkipParams,
			MaintenanceExcludePaths: maintenanceExcludePaths,
			MaintenanceFiles:        maintenanceFiles,
			PathSpecificRateLimit:   pathSpecificRateLimit,
		}
	}

	// 将已应用的配置标记为已生效且未修改
	if len(hostConfigs) > 0 {
		result = db.Model(&models.HostConfig{}).Where("is_modified = ?", true).Updates(map[string]interface{}{
			"is_active":   true,
			"is_modified": false,
		})
		if result.Error != nil {
			return fmt.Errorf("更新host配置状态失败: %v", result.Error)
		}
	}

	return nil
}

// StartProxyServer 启动Proxy服务器
func StartProxyServer() error {
	proxyMu.Lock()
	defer proxyMu.Unlock()

	if proxyServerRunning {
		return fmt.Errorf("Proxy server is already running")
	}

	// 从数据库加载最新配置
	if err := LoadConfigFromDatabase(); err != nil {
		log.Printf("Warning: Failed to load system config from database: %v, using existing config", err)
	}

	// 从数据库加载host配置
	if err := LoadHostConfigsFromDatabase(); err != nil {
		log.Printf("Warning: Failed to load host config from database: %v, using existing config", err)
	}

	// 重新创建Proxy处理器
	proxyHandler = Proxy.SetupProxyServer(db, redisClient, cfg)

	// 重新创建HTTP服务器
	serverAddr := fmt.Sprintf("0.0.0.0:%d", cfg.MainPort)
	proxyHTTPServer = &http.Server{
		Addr: serverAddr,
	}

	// 启动HTTP服务器
	go func() {
		if cfg.RedirectHTTPToHTTPS {
			httpRedirectHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/api") {
					proxyHandler.ServeHTTP(w, r)
					return
				}

				requestHost := r.Host
				if colonIndex := strings.LastIndex(requestHost, ":"); colonIndex != -1 {
					requestHost = requestHost[:colonIndex]
				}

				host := requestHost
				if _, exists := cfg.HostConfigs[requestHost]; !exists {
					forwardedHost := r.Header.Get("X-Forwarded-Host")
					if forwardedHost != "" {
						if colonIndex := strings.LastIndex(forwardedHost, ":"); colonIndex != -1 {
							forwardedHost = forwardedHost[:colonIndex]
						}
						if _, exists := cfg.HostConfigs[forwardedHost]; exists {
							host = forwardedHost
						}
					}
				}

				if _, exists := cfg.HostConfigs[host]; !exists {
					proxyHandler.ServeHTTP(w, r)
					return
				}

				httpsURL := fmt.Sprintf("https://%s%s", host, r.RequestURI)
				http.Redirect(w, r, httpsURL, http.StatusMovedPermanently)
			})
			proxyHTTPServer.Handler = httpRedirectHandler
		} else {
			proxyHTTPServer.Handler = proxyHandler
		}

		if err := proxyHTTPServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal("HTTP Proxy server failed:", err)
		}
	}()

	// 启动HTTPS服务器（如果启用）
	if cfg.EnableHTTPS {
		// 重新创建TLS配置
		tlsConfig := &tls.Config{
			GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
				host := info.ServerName
				if colonIndex := strings.LastIndex(host, ":"); colonIndex != -1 {
					host = host[:colonIndex]
				}

				hostConfig, exists := cfg.HostConfigs[host]
				if !exists {
					if cfg.HTTPSCertFile != "" && cfg.HTTPSKeyFile != "" {
						cert, err := tls.LoadX509KeyPair(cfg.HTTPSCertFile, cfg.HTTPSKeyFile)
						if err == nil {
							return &cert, nil
						}
					}
					return nil, fmt.Errorf("no certificate found for host: %s", host)
				}

				if !hostConfig.EnableHTTPS {
					return nil, fmt.Errorf("HTTPS not enabled for host: %s", host)
				}

				var certFile, keyFile string
				if hostConfig.HTTPSCertFile != "" && hostConfig.HTTPSKeyFile != "" {
					certFile = hostConfig.HTTPSCertFile
					keyFile = hostConfig.HTTPSKeyFile
				} else {
					certFile = fmt.Sprintf("httpsLicenses/%s/server.crt", host)
					keyFile = fmt.Sprintf("httpsLicenses/%s/server.key", host)
				}

				if _, err := os.Stat(certFile); os.IsNotExist(err) {
					return nil, err
				}
				if _, err := os.Stat(keyFile); os.IsNotExist(err) {
					return nil, err
				}

				cert, err := tls.LoadX509KeyPair(certFile, keyFile)
				if err != nil {
					return nil, err
				}

				return &cert, nil
			},
			InsecureSkipVerify: false,
		}

		httpsAddr := fmt.Sprintf("0.0.0.0:%s", cfg.HTTPSPort)
		proxyHTTPSServer = &http.Server{
			Addr:      httpsAddr,
			Handler:   proxyHandler,
			TLSConfig: tlsConfig,
		}

		go func() {
			if err := proxyHTTPSServer.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
				log.Printf("HTTPS Proxy server failed: %v, falling back to HTTP", err)
			}
		}()
	}

	proxyServerRunning = true
	return nil
}

// RestartProxyServer 重启Proxy服务器
func RestartProxyServer() error {
	// 先停止服务器
	if err := StopProxyServer(); err != nil && err.Error() != "Proxy server is not running" {
		return err
	}

	// 等待一下确保服务器完全停止
	time.Sleep(1 * time.Second)

	// 再启动服务器
	if err := StartProxyServer(); err != nil {
		return err
	}

	return nil
}
