package Admin

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"waf-firewall/Admin/handlers"
	"waf-firewall/Admin/middleware"
	"waf-firewall/Common/config"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// SetupAdminServer 设置管理服务器
func SetupAdminServer(db *gorm.DB, redisClient *redis.Client, cfg *config.Config) (*http.Server, error) {
	// 创建路由
	gin.SetMode(gin.ReleaseMode)
	r := gin.Default()

	// 添加主机检查中间件，确保只有waf.ops-gw.internal和本地开发地址可以访问
	r.Use(func(c *gin.Context) {
		host := c.Request.Host
		// 处理可能的端口后缀
		if idx := len(host) - 1; idx >= 0 && host[idx] == '/' {
			host = host[:idx]
		}
		// 简单的主机名检查
		c.Next()
		/*
			if host == "waf.ops-gw.internal" || host == "localhost:9000" || host == "127.0.0.1:9000"  {
				c.Next()
			} else {
				c.JSON(http.StatusForbidden, gin.H{"error": "不允许的主机"})
				c.Abort()
			}*/
	})

	// 创建处理器
	adminHandlers := handlers.NewAdminHandlers(db, redisClient)
	adminConfigHandlers := handlers.NewAdminConfigHandlers(db, redisClient)
	adminHostHandlers := handlers.NewAdminHostHandlers(db, redisClient)

	// 应用中间件
	r.Use(func(c *gin.Context) {
		middleware.SecurityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c.Next()
		})).ServeHTTP(c.Writer, c.Request)
	})

	if cfg.Security.EnableCORS {
		r.Use(func(c *gin.Context) {
			middleware.CORSMiddleware(cfg.Security.AllowedOrigins, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c.Next()
			})).ServeHTTP(c.Writer, c.Request)
		})
	}

	r.Use(func(c *gin.Context) {
		middleware.AdminLoggingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c.Next()
		})).ServeHTTP(c.Writer, c.Request)
	})

	// 动态静态文件服务和路由处理
	r.Use(func(c *gin.Context) {
		// 获取当前主机名（移除端口号）
		host := c.Request.Host
		if idx := strings.LastIndex(host, ":"); idx != -1 {
			host = host[:idx]
		}

		// 存储主机名到上下文，供后续处理使用
		c.Set("currentHost", host)
		c.Next()
	})

	// 设置动态静态文件服务 - 提供管理界面
	r.GET("/static/*filepath", func(c *gin.Context) {
		host, exists := c.Get("currentHost")
		if !exists {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "无法确定主机名"})
			return
		}

		staticDir := fmt.Sprintf("resources/%s/build/static", host)
		filePath := c.Param("filepath")
		fullPath := filepath.Join(staticDir, filePath)

		// 检查文件是否存在
		if _, err := os.Stat(fullPath); err == nil {
			c.File(fullPath)
		} else {
			// 尝试使用默认主机的静态文件
			c.File(fmt.Sprintf("./resources/waf.ops-gw.internal/build/static%s", filePath))
		}
	})

	// 处理React路由，将所有非API请求重定向到index.html
	r.NoRoute(func(c *gin.Context) {
		// 根路径或非API路径都应该返回index.html
		if c.Request.URL.Path == "/" || (len(c.Request.URL.Path) >= 4 && c.Request.URL.Path[:4] != "/api") {
			host, exists := c.Get("currentHost")
			if !exists {
				host = "waf.ops-gw.internal" // 默认回退到waf.ops-gw.internal
			}

			indexPath := fmt.Sprintf("./resources/%s/build/index.html", host)
			// 检查文件是否存在
			if _, err := os.Stat(indexPath); err == nil {
				c.File(indexPath)
			} else {
				// 尝试使用默认主机的index.html
				c.File("./resources/waf.ops-gw.internal/build/index.html")
			}
		} else {
			c.JSON(http.StatusNotFound, gin.H{"error": "接口不存在"})
		}
	})

	// 静态文件路由
	r.GET("/admin/*filepath", func(c *gin.Context) {
		// 提取管理主机列表
		var adminHosts []string
		for host, config := range cfg.HostConfigs {
			if config.IsAdminHost {
				adminHosts = append(adminHosts, host)
			}
		}
		adminAuthMiddleware := middleware.AdminAuthMiddleware(adminHosts, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			adminHandlers.ServeStaticFiles(w, r)
		}))
		adminAuthMiddleware.ServeHTTP(c.Writer, c.Request)
	})

	// API路由组
	api := r.Group("/api")
	api.Use(func(c *gin.Context) {
		// 提取管理主机列表
		var adminHosts []string
		for host, config := range cfg.HostConfigs {
			if config.IsAdminHost {
				adminHosts = append(adminHosts, host)
			}
		}
		adminAuthMiddleware := middleware.AdminAuthMiddleware(adminHosts, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c.Next()
		}))
		adminAuthMiddleware.ServeHTTP(c.Writer, c.Request)
	})

	// 白名单路由
	api.GET("/whitelist", func(c *gin.Context) {
		adminHandlers.GetWhitelist(c.Writer, c.Request)
	})
	api.POST("/whitelist", func(c *gin.Context) {
		adminHandlers.AddWhitelist(c.Writer, c.Request)
	})
	api.DELETE("/whitelist", func(c *gin.Context) {
		adminHandlers.RemoveWhitelist(c.Writer, c.Request)
	})

	// 封禁条件路由
	api.GET("/ban-conditions", func(c *gin.Context) {
		adminHandlers.GetBanConditions(c.Writer, c.Request)
	})
	api.POST("/ban-conditions", func(c *gin.Context) {
		adminHandlers.AddBanCondition(c.Writer, c.Request)
	})
	api.DELETE("/ban-conditions/:id", func(c *gin.Context) {
		adminHandlers.RemoveBanCondition(c.Writer, c.Request)
	})

	// 封禁IP路由
	api.GET("/banned-ips", func(c *gin.Context) {
		adminHandlers.GetBannedIPs(c.Writer, c.Request)
	})
	api.DELETE("/banned-ips", func(c *gin.Context) {
		adminHandlers.UnbanIP(c.Writer, c.Request)
	})

	// 路径特定限流规则路由
	// 将所有路径特定限流规则的API路由改为使用查询参数
	api.GET("/path-specific-rate-limits", func(c *gin.Context) {
		adminHandlers.GetPathSpecificRateLimits(c.Writer, c.Request)
	})
	api.POST("/path-specific-rate-limits", func(c *gin.Context) {
		adminHandlers.AddPathSpecificRateLimit(c.Writer, c.Request)
	})
	api.PUT("/path-specific-rate-limits", func(c *gin.Context) {
		adminHandlers.UpdatePathSpecificRateLimit(c.Writer, c.Request)
	})
	api.DELETE("/path-specific-rate-limits", func(c *gin.Context) {
		adminHandlers.RemovePathSpecificRateLimit(c.Writer, c.Request)
	})

	// Proxy服务器控制路由
	api.POST("/proxy/stop", func(c *gin.Context) {
		adminHandlers.StopProxyServer(c.Writer, c.Request)
	})
	api.POST("/proxy/start", func(c *gin.Context) {
		adminHandlers.StartProxyServer(c.Writer, c.Request)
	})
	api.POST("/proxy/restart", func(c *gin.Context) {
		adminHandlers.RestartProxyServer(c.Writer, c.Request)
	})

	// 配置管理路由
	api.GET("/config", func(c *gin.Context) {
		adminConfigHandlers.GetSystemConfig(c.Writer, c.Request)
	})
	api.PUT("/config", func(c *gin.Context) {
		adminConfigHandlers.UpdateSystemConfig(c.Writer, c.Request)
	})

	// 主机配置管理路由
	api.GET("/host-configs", func(c *gin.Context) {
		adminHostHandlers.GetHostConfigs(c.Writer, c.Request)
	})
	api.GET("/host-config", func(c *gin.Context) {
		adminHostHandlers.GetHostConfigByHost(c.Writer, c.Request)
	})
	api.PUT("/host-config", func(c *gin.Context) {
		adminHostHandlers.UpdateHostConfig(c.Writer, c.Request)
	})

	//Waf规则管理

	// 创建WAF规则处理器
	adminWafHandlers := handlers.NewAdminWafHandlers(db, redisClient)

	// WAF规则管理路由
	api.GET("/waf/rules/built-in", func(c *gin.Context) {
		adminWafHandlers.GetBuiltInRules(c.Writer, c.Request)
	})
	api.PUT("/waf/rules/built-in/status", func(c *gin.Context) {
		adminWafHandlers.UpdateBuiltInRuleStatus(c.Writer, c.Request)
	})
	api.GET("/waf/rules/custom", func(c *gin.Context) {
		adminWafHandlers.GetCustomRules(c.Writer, c.Request)
	})
	api.POST("/waf/rules/custom", func(c *gin.Context) {
		adminWafHandlers.AddCustomRule(c.Writer, c.Request)
	})
	api.PUT("/waf/rules/custom", func(c *gin.Context) {
		adminWafHandlers.UpdateCustomRule(c.Writer, c.Request)
	})
	api.DELETE("/waf/rules/custom", func(c *gin.Context) {
		adminWafHandlers.DeleteCustomRule(c.Writer, c.Request)
	})
	api.POST("/waf/rules/import-cve", func(c *gin.Context) {
		adminWafHandlers.ImportCVERules(c.Writer, c.Request)
	})
	api.POST("/waf/rules/custom/enable", func(c *gin.Context) {
		adminWafHandlers.EnableCustomRule(c.Writer, c.Request)
	})
	api.POST("/waf/rules/custom/disable", func(c *gin.Context) {
		adminWafHandlers.DisableCustomRule(c.Writer, c.Request)
	})
	api.GET("/waf/rules/all", func(c *gin.Context) {
		adminWafHandlers.GetAllWafRules(c.Writer, c.Request)
	})

	// 根据requestId查询日志
	api.GET("/waf/logs/by-request-id", func(c *gin.Context) {
		adminWafHandlers.GetWafLogByRequestID(c.Writer, c.Request)
	})

	// 根据requestId查询时间戳表，支持分页
	api.GET("/waf/logs/timestamps/by-request-id", func(c *gin.Context) {
		adminWafHandlers.GetWafLogTimestampsByRequestID(c.Writer, c.Request)
	})
	// 创建服务器 - 确保运行在9000端口
	server := &http.Server{
		Addr:    ":9000",
		Handler: r,
	}

	// 启动服务器
	go func() {
		log.Printf("管理服务器启动在端口 9000 (waf.ops-gw.internal)\n")
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("启动管理服务器失败: %v", err)
		}
	}()

	return server, nil
}
