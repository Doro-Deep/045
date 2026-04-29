#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网主机探测与网络嗅探工具 - 配置文件
"""

# 默认扫描配置
DEFAULT_CONFIG = {
    # 扫描超时时间（秒）
    'scan_timeout': 3,
    
    # ARP扫描重试次数
    'arp_retry': 3,
    
    # 端口扫描默认超时时间（秒）
    'port_timeout': 1,
    
    # 默认扫描的端口范围
    'default_ports': [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 
                       993, 995, 3306, 3389, 5432, 6379, 8080, 8443, 9090],
    
    # 实时监控间隔时间（秒）
    'monitor_interval': 60,
    
    # 数据库文件名
    'db_name': 'network_scanner.db',
    
    # 日志文件名
    'log_file': 'network_scanner.log',
    
    # 已知设备列表（用于陌生设备检测）
    'known_devices': [],
}
