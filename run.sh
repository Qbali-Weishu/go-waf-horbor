#!/bin/bash
# 构建并前台启动网关（工作目录必须包含 config.yaml）
set -e
cd "$(dirname "$0")"
go build -o /tmp/waf-gateway .
exec /tmp/waf-gateway
