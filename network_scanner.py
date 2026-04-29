#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网主机探测与网络嗅探工具 - 主程序入口
功能：整合所有模块，提供命令行界面
"""

import argparse
import sys
import signal
from typing import Optional
from host_scanner import HostScanner
from port_scanner import PortScanner
from monitor import NetworkMonitor
from database import Database
from logger import LogManager
from config import DEFAULT_CONFIG


# 全局监控实例，用于信号处理
_monitor_instance: Optional[NetworkMonitor] = None


def signal_handler(sig, frame):
    """处理中断信号"""
    global _monitor_instance
    print("\n\n收到中断信号，正在退出...")
    
    if _monitor_instance and _monitor_instance.get_status()['running']:
        _monitor_instance.stop()
    
    sys.exit(0)


def print_banner():
    """打印程序横幅"""
    banner = """
╔══════════════════════════════════════════════════════════════╗
║              局域网主机探测与网络嗅探工具 v1.0                  ║
╠══════════════════════════════════════════════════════════════╣
║  功能: 主机扫描 | 端口扫描 | 实时监控 | 日志管理 | 数据导出    ║
║  作者: Network Scanner Tool                                    ║
╚══════════════════════════════════════════════════════════════╝
"""
    print(banner)


def cmd_scan_hosts(args):
    """执行主机扫描命令"""
    print(f"[*] 开始主机扫描...")
    
    scanner = HostScanner()
    
    # 获取目标网段
    target = args.target
    if not target:
        interfaces = scanner.get_interface_info()
        if interfaces:
            target = interfaces[0]['segment']
            print(f"[*] 自动检测到网段: {target}")
        else:
            print("[!] 无法自动检测网段，请使用 --target 指定")
            return
    
    # 执行扫描
    devices = scanner.scan(target)
    
    if devices:
        print(f"\n[+] 扫描完成，共发现 {len(devices)} 台在线主机")
        
        # 保存到数据库
        if not args.no_save:
            db = Database()
            scan_id = db.save_scan_record(
                target=target,
                scan_type='host',
                devices=devices
            )
            if scan_id > 0:
                print(f"[+] 扫描记录已保存，ID: {scan_id}")
    else:
        print("[!] 未发现任何在线主机")


def cmd_scan_ports(args):
    """执行端口扫描命令"""
    scanner = PortScanner()
    target = args.target
    
    if not target:
        print("[!] 请指定目标IP地址 (--target)")
        return
    
    # 确定要扫描的端口
    ports = None
    
    if args.quick:
        # 快速扫描（常见端口）
        print(f"[*] 快速扫描模式 - 扫描常见端口")
        open_ports = scanner.quick_scan(target, max_workers=args.threads)
        
    elif args.full:
        # 全端口扫描
        print(f"[*] 全端口扫描模式 - 扫描 1-65535")
        open_ports = scanner.full_scan(target, max_workers=args.threads)
        
    elif args.ports:
        # 指定端口
        try:
            # 解析端口参数，支持范围和列表
            # 例如: 22,80,443 或 1-1000 或 22,80,1000-2000
            ports = []
            port_specs = args.ports.split(',')
            
            for spec in port_specs:
                if '-' in spec:
                    # 范围
                    start, end = map(int, spec.split('-'))
                    ports.extend(range(start, end + 1))
                else:
                    # 单个端口
                    ports.append(int(spec))
            
            # 去重并排序
            ports = sorted(list(set(ports)))
            print(f"[*] 扫描端口: {len(ports)} 个")
            
            open_ports = scanner.scan_ports(
                target, 
                ports=ports, 
                max_workers=args.threads
            )
        except ValueError as e:
            print(f"[!] 端口格式错误: {e}")
            return
    else:
        # 默认扫描
        print(f"[*] 使用默认端口列表")
        open_ports = scanner.scan_ports(
            target, 
            max_workers=args.threads
        )
    
    if open_ports:
        print(f"\n[+] 发现 {len(open_ports)} 个开放端口")
        
        # 保存到数据库
        if not args.no_save:
            db = Database()
            # 为每个开放端口添加目标IP
            port_results = []
            for p in open_ports:
                port_result = p.copy()
                port_result['target_ip'] = target
                port_results.append(port_result)
            
            scan_id = db.save_scan_record(
                target=target,
                scan_type='port',
                port_results=port_results
            )
            if scan_id > 0:
                print(f"[+] 扫描记录已保存，ID: {scan_id}")
    else:
        print("[!] 未发现开放端口")


def cmd_monitor(args):
    """执行实时监控命令"""
    global _monitor_instance
    
    print(f"[*] 启动实时监控...")
    print(f"[*] 扫描间隔: {args.interval} 秒")
    print(f"[*] 按 Ctrl+C 停止监控\n")
    
    monitor = NetworkMonitor(target=args.target)
    monitor.monitor_interval = args.interval
    _monitor_instance = monitor
    
    # 设置信号处理
    signal.signal(signal.SIGINT, signal_handler)
    
    # 启动监控
    if monitor.start(daemon=False):
        try:
            # 主线程保持运行
            while monitor.get_status()['running']:
                import time
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        finally:
            monitor.stop()


def cmd_logs(args):
    """执行日志管理命令"""
    log_manager = LogManager()
    
    # 查看扫描历史
    if args.history:
        log_manager.view_scan_history(
            limit=args.limit,
            scan_type=args.type,
            start_date=args.start,
            end_date=args.end,
            verbose=args.verbose
        )
    
    # 查看扫描详情
    elif args.detail:
        try:
            record_id = int(args.detail)
            log_manager.view_scan_detail(record_id)
        except ValueError:
            print("[!] 记录ID必须是数字")
    
    # 查看设备列表
    elif args.devices:
        log_manager.view_devices(known_only=args.known)
    
    # 查看设备详情
    elif args.device:
        log_manager.view_device_detail(args.device)
    
    # 标记设备为已知
    elif args.known:
        mac = args.known
        alias = args.alias if args.alias else None
        trusted = args.trusted if args.trusted else False
        log_manager.mark_device_known(mac, alias, trusted)
    
    # 查看告警
    elif args.alerts:
        log_manager.view_alerts(unread_only=args.unread, limit=args.limit)
    
    # 标记告警为已读
    elif args.read:
        db = Database()
        if args.read == 'all':
            count = db.mark_all_alerts_read()
            print(f"[+] 已标记 {count} 条告警为已读")
        else:
            try:
                alert_id = int(args.read)
                if db.mark_alert_read(alert_id):
                    print(f"[+] 告警 {alert_id} 已标记为已读")
                else:
                    print(f"[!] 未找到告警 {alert_id}")
            except ValueError:
                print("[!] 告警ID必须是数字或 'all'")
    
    else:
        # 默认显示扫描历史
        log_manager.view_scan_history(limit=args.limit)


def cmd_export(args):
    """执行数据导出命令"""
    log_manager = LogManager()
    
    # 生成报告
    if args.report:
        output = args.output or f"report_{__import__('datetime').datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        days = args.days if args.days else 7
        log_manager.generate_report(output, days=days)
    
    # 导出数据
    else:
        if not args.output:
            print("[!] 请指定输出文件 (--output)")
            return
        
        # 导出数据
        if args.format == 'json':
            log_manager.export_data(
                output_path=args.output,
                format='json',
                table=args.table
            )
        elif args.format == 'csv':
            if not args.table:
                # 显示可用的表
                tables = log_manager.get_tables_info()
                print("[!] CSV导出需要指定表名 (--table)")
                print(f"[*] 可用的表: {', '.join(tables)}")
                return
            
            log_manager.export_data(
                output_path=args.output,
                format='csv',
                table=args.table
            )


def cmd_interactive():
    """交互式模式"""
    print_banner()
    print("[*] 交互式模式")
    print("[*] 输入 'help' 查看可用命令，输入 'exit' 退出\n")
    
    db = Database()
    scanner = HostScanner()
    
    while True:
        try:
            cmd = input("\nnet-scan> ").strip().lower()
            
            if cmd == 'exit' or cmd == 'quit':
                print("[*] 再见！")
                break
                
            elif cmd == 'help' or cmd == '?':
                print("\n可用命令:")
                print("  scan          - 扫描当前网段的在线主机")
                print("  scan <网段>   - 扫描指定网段 (如: 192.168.1.0/24)")
                print("  devices       - 查看所有设备")
                print("  history       - 查看扫描历史")
                print("  alerts        - 查看告警")
                print("  export <文件> - 导出数据到JSON")
                print("  stats         - 显示统计信息")
                print("  clear         - 清屏")
                print("  help          - 显示此帮助")
                print("  exit          - 退出程序")
                
            elif cmd == 'scan':
                # 自动检测网段
                interfaces = scanner.get_interface_info()
                if interfaces:
                    target = interfaces[0]['segment']
                    devices = scanner.scan(target)
                    if devices:
                        db.save_scan_record(target, 'host', devices)
                else:
                    print("[!] 无法自动检测网段")
                    
            elif cmd.startswith('scan '):
                target = cmd[5:].strip()
                if target:
                    devices = scanner.scan(target)
                    if devices:
                        db.save_scan_record(target, 'host', devices)
                        
            elif cmd == 'devices':
                log_manager = LogManager(db)
                log_manager.view_devices()
                
            elif cmd == 'history':
                log_manager = LogManager(db)
                log_manager.view_scan_history(limit=20)
                
            elif cmd == 'alerts':
                log_manager = LogManager(db)
                log_manager.view_alerts()
                
            elif cmd == 'stats':
                # 显示简单统计
                records = db.get_scan_records(limit=1000)
                devices = db.get_all_devices()
                alerts = db.get_alerts(limit=1000)
                
                print("\n统计信息:")
                print(f"  总扫描次数: {len(records)}")
                print(f"  已知设备数: {len(devices)}")
                print(f"  总告警数: {len(alerts)}")
                
            elif cmd == 'clear':
                import os
                os.system('cls' if os.name == 'nt' else 'clear')
                
            elif cmd == '':
                continue
                
            else:
                print(f"[!] 未知命令: {cmd}")
                print("[*] 输入 'help' 查看可用命令")
                
        except KeyboardInterrupt:
            print("\n[*] 使用 'exit' 退出程序")
        except EOFError:
            print("\n[*] 再见！")
            break


def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description='局域网主机探测与网络嗅探工具',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
示例:
  # 主机扫描
  python network_scanner.py scan --host
  python network_scanner.py scan --host --target 192.168.1.0/24
  
  # 端口扫描
  python network_scanner.py scan --port --target 192.168.1.100 --quick
  python network_scanner.py scan --port --target 192.168.1.100 --ports 22,80,443
  python network_scanner.py scan --port --target 192.168.1.100 --full
  
  # 实时监控
  python network_scanner.py monitor
  python network_scanner.py monitor --interval 30 --target 192.168.1.0/24
  
  # 查看日志
  python network_scanner.py logs --history
  python network_scanner.py logs --history --verbose
  python network_scanner.py logs --detail 1
  python network_scanner.py logs --devices
  python network_scanner.py logs --device 00:11:22:33:44:55
  python network_scanner.py logs --alerts
  
  # 导出数据
  python network_scanner.py export --output scan_data.json --format json
  python network_scanner.py export --output devices.csv --format csv --table devices
  python network_scanner.py export --report --output report.txt --days 7
  
  # 交互式模式
  python network_scanner.py
        '''
    )
    
    # 子命令解析器
    subparsers = parser.add_subparsers(dest='command', help='可用命令')
    
    # scan 命令
    scan_parser = subparsers.add_parser('scan', help='执行扫描')
    scan_parser.add_argument('--host', action='store_true', help='主机扫描')
    scan_parser.add_argument('--port', action='store_true', help='端口扫描')
    scan_parser.add_argument('-t', '--target', help='目标网段或IP地址')
    
    # 端口扫描特定参数
    scan_parser.add_argument('--quick', action='store_true', help='快速扫描（常见端口）')
    scan_parser.add_argument('--full', action='store_true', help='全端口扫描（1-65535）')
    scan_parser.add_argument('-p', '--ports', help='指定端口（支持逗号分隔和范围，如: 22,80,1000-2000）')
    scan_parser.add_argument('--threads', type=int, default=100, help='并发线程数（默认: 100）')
    scan_parser.add_argument('--no-save', action='store_true', help='不保存扫描记录到数据库')
    
    # monitor 命令
    monitor_parser = subparsers.add_parser('monitor', help='实时监控')
    monitor_parser.add_argument('-t', '--target', help='监控的目标网段')
    monitor_parser.add_argument('-i', '--interval', type=int, default=60, help='扫描间隔（秒，默认: 60）')
    
    # logs 命令
    logs_parser = subparsers.add_parser('logs', help='日志管理')
    logs_parser.add_argument('--history', action='store_true', help='查看扫描历史')
    logs_parser.add_argument('--detail', help='查看指定扫描记录详情（ID）')
    logs_parser.add_argument('--devices', action='store_true', help='查看设备列表')
    logs_parser.add_argument('--device', help='查看指定设备详情（MAC地址）')
    logs_parser.add_argument('--known', help='标记设备为已知（MAC地址）')
    logs_parser.add_argument('--alias', help='设备别名（配合--known使用）')
    logs_parser.add_argument('--trusted', action='store_true', help='标记为受信任（配合--known使用）')
    logs_parser.add_argument('--alerts', action='store_true', help='查看告警')
    logs_parser.add_argument('--unread', action='store_true', help='只显示未读告警')
    logs_parser.add_argument('--read', help='标记告警为已读（ID 或 all）')
    logs_parser.add_argument('--type', help='按扫描类型筛选')
    logs_parser.add_argument('--start', help='起始日期（YYYY-MM-DD）')
    logs_parser.add_argument('--end', help='结束日期（YYYY-MM-DD）')
    logs_parser.add_argument('--limit', type=int, default=20, help='显示数量限制（默认: 20）')
    logs_parser.add_argument('-v', '--verbose', action='store_true', help='显示详细信息')
    
    # export 命令
    export_parser = subparsers.add_parser('export', help='数据导出')
    export_parser.add_argument('-o', '--output', help='输出文件路径')
    export_parser.add_argument('-f', '--format', choices=['json', 'csv'], default='json', help='导出格式（默认: json）')
    export_parser.add_argument('--table', help='导出指定表（CSV格式需要）')
    export_parser.add_argument('--report', action='store_true', help='生成统计报告')
    export_parser.add_argument('--days', type=int, help='报告统计天数（默认: 7）')
    
    # 解析参数
    args = parser.parse_args()
    
    # 如果没有指定子命令，进入交互式模式
    if not args.command:
        cmd_interactive()
        return
    
    print_banner()
    
    # 执行对应命令
    if args.command == 'scan':
        if args.host:
            cmd_scan_hosts(args)
        elif args.port:
            cmd_scan_ports(args)
        else:
            print("[!] 请指定扫描类型: --host 或 --port")
            scan_parser.print_help()
            
    elif args.command == 'monitor':
        cmd_monitor(args)
        
    elif args.command == 'logs':
        cmd_logs(args)
        
    elif args.command == 'export':
        cmd_export(args)


if __name__ == "__main__":
    main()
