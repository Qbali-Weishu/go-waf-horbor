package Common

import (
	"waf-firewall/Common/config"
	"waf-firewall/Common/utils"
)

// 导出配置相关函数
var (
	LoadConfig = config.LoadConfig
)

// 导出工具函数
var (
	IsAdminHost      = utils.IsAdminHost
	IsWhitelisted    = utils.IsWhitelisted
	GetClientIP      = utils.GetClientIP
	IsIPBanned       = utils.IsIPBanned
	BanIP            = utils.BanIP
	CleanExpiredBans = utils.CleanExpiredBans
	CheckRateLimit   = utils.CheckRateLimit
)

// 移除直接导出整个包的语句，在Go中不允许这种用法
