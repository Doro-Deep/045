#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网主机探测与网络嗅探工具 - 端口扫描模块
功能：端口开放检测、服务识别
"""

import socket
import threading
from typing import List, Dict, Optional, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed
from config import DEFAULT_CONFIG


class PortScanner:
    """端口扫描类，用于检测目标主机的开放端口"""
    
    # 常见端口与服务映射表
    COMMON_PORTS = {
        21: 'FTP',
        22: 'SSH',
        23: 'Telnet',
        25: 'SMTP',
        53: 'DNS',
        67: 'DHCP',
        68: 'DHCP',
        69: 'TFTP',
        80: 'HTTP',
        110: 'POP3',
        111: 'RPC',
        119: 'NNTP',
        123: 'NTP',
        135: 'RPC',
        139: 'NetBIOS',
        143: 'IMAP',
        161: 'SNMP',
        162: 'SNMP Trap',
        179: 'BGP',
        389: 'LDAP',
        443: 'HTTPS',
        445: 'SMB',
        464: 'Kerberos',
        465: 'SMTPS',
        500: 'IKE',
        514: 'Syslog',
        515: 'LPD',
        520: 'RIP',
        546: 'DHCPv6',
        547: 'DHCPv6',
        636: 'LDAPS',
        873: 'Rsync',
        993: 'IMAPS',
        995: 'POP3S',
        1025: 'NFS',
        1080: 'SOCKS',
        1433: 'MSSQL',
        1434: 'MSSQL',
        1521: 'Oracle',
        1701: 'L2TP',
        1723: 'PPTP',
        1900: 'UPnP',
        2049: 'NFS',
        2100: 'Oracle',
        3128: 'Squid',
        3306: 'MySQL',
        3389: 'RDP',
        3690: 'SVN',
        4333: 'mSQL',
        5000: 'UPnP',
        5060: 'SIP',
        5061: 'SIPS',
        5355: 'LLMNR',
        5432: 'PostgreSQL',
        5500: 'VNC',
        5800: 'VNC',
        5900: 'VNC',
        6000: 'X11',
        6379: 'Redis',
        6667: 'IRC',
        8000: 'HTTP-Alt',
        8008: 'HTTP-Alt',
        8080: 'HTTP-Proxy',
        8081: 'HTTP-Alt',
        8443: 'HTTPS-Alt',
        8888: 'HTTP-Alt',
        9090: 'HTTP-Alt',
        9100: 'JetDirect',
        27017: 'MongoDB',
        27018: 'MongoDB',
        27019: 'MongoDB',
    }
    
    def __init__(self, config: Dict = None):
        """
        初始化端口扫描器
        :param config: 配置字典
        """
        self.config = config or DEFAULT_CONFIG
        self.port_timeout = self.config.get('port_timeout', 1)
        self.default_ports = self.config.get('default_ports', [])
    
    def scan_single_port(self, target: str, port: int) -> Tuple[int, bool, str]:
        """
        扫描单个端口
        :param target: 目标IP地址
        :param port: 端口号
        :return: (端口号, 是否开放, 服务名称)
        """
        try:
            # 创建TCP套接字
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            # 设置超时时间
            sock.settimeout(self.port_timeout)
            
            # 尝试连接
            result = sock.connect_ex((target, port))
            sock.close()
            
            # 0 表示连接成功（端口开放）
            is_open = result == 0
            
            # 获取服务名称
            service = self.COMMON_PORTS.get(port, 'Unknown')
            
            return (port, is_open, service)
        
        except socket.error as e:
            return (port, False, 'Error')
        except Exception as e:
            return (port, False, 'Error')
    
    def scan_ports(
        self, 
        target: str, 
        ports: List[int] = None,
        max_workers: int = 100,
        show_progress: bool = True
    ) -> List[Dict]:
        """
        扫描目标主机的多个端口（并发扫描）
        :param target: 目标IP地址
        :param ports: 要扫描的端口列表，如果为None则使用默认端口
        :param max_workers: 最大并发线程数
        :param show_progress: 是否显示扫描进度
        :return: 开放端口列表，每个端口包含 port, service, status 字段
        """
        # 如果没有指定端口，使用默认端口
        if ports is None:
            ports = self.default_ports
        
        # 去重并排序
        ports = sorted(list(set(ports)))
        
        if not ports:
            print("没有指定要扫描的端口")
            return []
        
        if show_progress:
            print(f"\n开始扫描 {target} 的端口...")
            print(f"共 {len(ports)} 个端口，使用 {max_workers} 个并发线程")
            print("-" * 50)
        
        open_ports = []
        completed = 0
        
        # 使用线程池进行并发扫描
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # 提交所有扫描任务
            futures = {
                executor.submit(self.scan_single_port, target, port): port 
                for port in ports
            }
            
            # 处理完成的任务
            for future in as_completed(futures):
                port = futures[future]
                completed += 1
                
                try:
                    port_num, is_open, service = future.result()
                    
                    if is_open:
                        open_ports.append({
                            'port': port_num,
                            'service': service,
                            'status': 'open'
                        })
                        
                        if show_progress:
                            print(f"[开放] 端口 {port_num:5d} - {service}")
                    
                except Exception as e:
                    if show_progress:
                        print(f"[错误] 端口 {port}: {e}")
                
                # 显示进度（每20个端口显示一次）
                if show_progress and completed % 20 == 0:
                    print(f"[进度] 已完成 {completed}/{len(ports)} 端口")
        
        # 按端口号排序
        open_ports.sort(key=lambda x: x['port'])
        
        if show_progress:
            print("-" * 50)
            if open_ports:
                print(f"扫描完成！发现 {len(open_ports)} 个开放端口:")
                print("-" * 50)
                print(f"{'端口号':<10} {'服务':<15} {'状态':<10}")
                print("-" * 50)
                for p in open_ports:
                    print(f"{p['port']:<10} {p['service']:<15} {p['status']:<10}")
            else:
                print("扫描完成！未发现开放端口。")
        
        return open_ports
    
    def scan_port_range(
        self,
        target: str,
        start_port: int,
        end_port: int,
        max_workers: int = 100,
        show_progress: bool = True
    ) -> List[Dict]:
        """
        扫描连续的端口范围
        :param target: 目标IP地址
        :param start_port: 起始端口
        :param end_port: 结束端口
        :param max_workers: 最大并发线程数
        :param show_progress: 是否显示进度
        :return: 开放端口列表
        """
        # 验证端口范围
        if start_port < 1 or end_port > 65535:
            print("端口号必须在 1-65535 之间")
            return []
        
        if start_port > end_port:
            start_port, end_port = end_port, start_port
        
        # 生成端口列表
        ports = list(range(start_port, end_port + 1))
        
        return self.scan_ports(
            target=target,
            ports=ports,
            max_workers=max_workers,
            show_progress=show_progress
        )
    
    def quick_scan(
        self,
        target: str,
        max_workers: int = 50,
        show_progress: bool = True
    ) -> List[Dict]:
        """
        快速扫描（只扫描常见端口）
        :param target: 目标IP地址
        :param max_workers: 最大并发线程数
        :param show_progress: 是否显示进度
        :return: 开放端口列表
        """
        # 使用常见端口列表
        common_ports = list(self.COMMON_PORTS.keys())
        
        if show_progress:
            print(f"\n[快速模式] 扫描 {len(common_ports)} 个常见端口...")
        
        return self.scan_ports(
            target=target,
            ports=common_ports,
            max_workers=max_workers,
            show_progress=show_progress
        )
    
    def full_scan(
        self,
        target: str,
        max_workers: int = 200,
        show_progress: bool = True
    ) -> List[Dict]:
        """
        全端口扫描（1-65535）
        警告：这会花费很长时间！
        :param target: 目标IP地址
        :param max_workers: 最大并发线程数
        :param show_progress: 是否显示进度
        :return: 开放端口列表
        """
        if show_progress:
            print("\n" + "!" * 60)
            print("警告：全端口扫描会扫描 65535 个端口，可能需要很长时间！")
            print("建议使用 --ports 参数指定端口范围，或使用 --quick 快速扫描")
            print("!" * 60)
            print(f"\n[全端口模式] 开始扫描 1-65535 所有端口...")
        
        return self.scan_port_range(
            target=target,
            start_port=1,
            end_port=65535,
            max_workers=max_workers,
            show_progress=show_progress
        )
    
    def get_service_by_port(self, port: int) -> str:
        """
        根据端口号获取服务名称
        :param port: 端口号
        :return: 服务名称
        """
        return self.COMMON_PORTS.get(port, 'Unknown')


# 测试代码
if __name__ == "__main__":
    scanner = PortScanner()
    
    # 测试快速扫描
    print("测试快速扫描（常见端口）:")
    target_ip = "127.0.0.1"  # 测试本机
    open_ports = scanner.quick_scan(target_ip, show_progress=True)
    
    if open_ports:
        print(f"\n开放端口详情:")
        for p in open_ports:
            print(f"  端口 {p['port']} ({p['service']}) 开放")
    else:
        print(f"\n未发现开放端口")
    
    # 测试扫描指定端口
    print("\n" + "=" * 50)
    print("测试扫描指定端口 (22, 80, 443, 3306):")
    test_ports = [22, 80, 443, 3306, 8080]
    open_ports2 = scanner.scan_ports(target_ip, test_ports, show_progress=True)
