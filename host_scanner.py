#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网主机探测与网络嗅探工具 - 主机扫描模块
功能：网段在线主机存活扫描、ARP探测、获取设备IP与MAC地址
"""

import ipaddress
import socket
import struct
import threading
from typing import List, Dict, Optional, Tuple
from scapy.all import ARP, Ether, srp
from config import DEFAULT_CONFIG


class HostScanner:
    """主机扫描类，用于探测局域网中的在线主机"""
    
    def __init__(self, config: Dict = None):
        """
        初始化主机扫描器
        :param config: 配置字典，默认为 DEFAULT_CONFIG
        """
        self.config = config or DEFAULT_CONFIG
        self.scan_timeout = self.config.get('scan_timeout', 3)
        self.arp_retry = self.config.get('arp_retry', 3)
    
    def get_local_ip(self) -> str:
        """
        获取本机IP地址
        :return: 本机IP地址字符串
        """
        try:
            # 创建一个UDP套接字连接到外部地址（不会真正连接）
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            # 连接到一个不存在的地址，以获取本机的出口IP
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            return local_ip
        except Exception:
            # 如果获取失败，返回回环地址
            return "127.0.0.1"
    
    def get_network_segment(self, ip: str, netmask: str = "255.255.255.0") -> str:
        """
        根据IP地址和子网掩码计算网段
        :param ip: IP地址
        :param netmask: 子网掩码，默认为 255.255.255.0
        :return: 网段地址（如 192.168.1.0/24）
        """
        try:
            # 解析IP地址
            ip_obj = ipaddress.IPv4Address(ip)
            # 解析子网掩码
            netmask_obj = ipaddress.IPv4Address(netmask)
            # 计算网络地址
            network_address = int(ip_obj) & int(netmask_obj)
            # 计算前缀长度
            prefix_length = bin(int(netmask_obj)).count('1')
            # 返回网段地址
            return f"{ipaddress.IPv4Address(network_address)}/{prefix_length}"
        except Exception as e:
            print(f"计算网段失败: {e}")
            # 失败时返回默认网段
            return f"{ip}/24"
    
    def get_interface_info(self) -> List[Dict]:
        """
        获取本机所有网络接口信息
        :return: 网络接口信息列表
        """
        interfaces = []
        try:
            import netifaces
            # 获取所有网络接口
            iface_names = netifaces.interfaces()
            for iface_name in iface_names:
                try:
                    iface_info = netifaces.ifaddresses(iface_name)
                    # 只处理IPv4地址
                    if netifaces.AF_INET in iface_info:
                        for addr in iface_info[netifaces.AF_INET]:
                            ip = addr.get('addr', '')
                            netmask = addr.get('netmask', '255.255.255.0')
                            # 跳过回环地址
                            if ip and ip != '127.0.0.1':
                                segment = self.get_network_segment(ip, netmask)
                                interfaces.append({
                                    'name': iface_name,
                                    'ip': ip,
                                    'netmask': netmask,
                                    'segment': segment
                                })
                except Exception:
                    continue
        except ImportError:
            # 如果没有安装 netifaces，使用简单方法
            local_ip = self.get_local_ip()
            if local_ip != '127.0.0.1':
                segment = self.get_network_segment(local_ip)
                interfaces.append({
                    'name': 'default',
                    'ip': local_ip,
                    'netmask': '255.255.255.0',
                    'segment': segment
                })
        
        return interfaces
    
    def arp_scan(self, target: str) -> List[Dict[str, str]]:
        """
        使用ARP协议扫描指定网段的在线主机
        :param target: 目标网段（如 192.168.1.0/24）
        :return: 在线主机列表，每个主机包含 ip 和 mac 字段
        """
        devices = []
        try:
            # 创建ARP请求数据包
            # ARP: op=1 表示请求，pdst 是目标IP
            arp = ARP(pdst=target)
            
            # 创建以太网帧，目标MAC为广播地址
            # Ether: dst="ff:ff:ff:ff:ff:ff" 表示广播
            ether = Ether(dst="ff:ff:ff:ff:ff:ff")
            
            # 组合数据包
            packet = ether / arp
            
            # 发送数据包并接收响应
            # srp: 发送和接收第2层数据包
            # timeout: 超时时间
            # verbose: 0 表示不显示详细信息
            # retry: 重试次数
            answered, unanswered = srp(
                packet, 
                timeout=self.scan_timeout, 
                verbose=0, 
                retry=self.arp_retry
            )
            
            # 解析响应
            for sent, received in answered:
                # received.psrc: 源IP地址
                # received.hwsrc: 源MAC地址
                devices.append({
                    'ip': received.psrc,
                    'mac': received.hwsrc.upper()
                })
            
            # 按IP地址排序
            devices.sort(key=lambda x: self._ip_to_int(x['ip']))
            
        except Exception as e:
            print(f"ARP扫描失败: {e}")
            # 在Windows上可能需要管理员权限，这里提供一个降级方案
            try:
                devices = self._ping_sweep(target)
            except Exception as e2:
                print(f"备用扫描也失败: {e2}")
        
        return devices
    
    def _ip_to_int(self, ip: str) -> int:
        """
        将IP地址转换为整数，用于排序
        :param ip: IP地址字符串
        :return: 整数形式的IP地址
        """
        return struct.unpack("!I", socket.inet_aton(ip))[0]
    
    def _int_to_ip(self, ip_int: int) -> str:
        """
        将整数转换为IP地址
        :param ip_int: 整数形式的IP地址
        :return: IP地址字符串
        """
        return socket.inet_ntoa(struct.pack("!I", ip_int))
    
    def _ping_sweep(self, target: str) -> List[Dict[str, str]]:
        """
        备用扫描方法：使用ICMP ping扫描网段
        :param target: 目标网段
        :return: 在线主机列表
        """
        devices = []
        try:
            # 解析网段
            network = ipaddress.IPv4Network(target, strict=False)
            
            # 用于线程同步
            lock = threading.Lock()
            
            def check_ip(ip_str: str):
                try:
                    # 在Windows上使用ping命令
                    import subprocess
                    result = subprocess.run(
                        ['ping', '-n', '1', '-w', '1000', ip_str],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        timeout=2
                    )
                    if result.returncode == 0:
                        with lock:
                            devices.append({'ip': ip_str, 'mac': 'Unknown'})
                except Exception:
                    pass
            
            # 创建线程列表
            threads = []
            max_threads = 50  # 限制并发线程数
            
            for ip in network.hosts():
                ip_str = str(ip)
                # 控制并发线程数
                while len(threads) >= max_threads:
                    # 等待一些线程完成
                    for t in threads[:]:
                        if not t.is_alive():
                            t.join()
                            threads.remove(t)
                
                thread = threading.Thread(target=check_ip, args=(ip_str,))
                thread.daemon = True
                thread.start()
                threads.append(thread)
            
            # 等待所有线程完成
            for thread in threads:
                if thread.is_alive():
                    thread.join(timeout=3)
            
        except Exception as e:
            print(f"Ping扫描失败: {e}")
        
        return devices
    
    def scan(self, target: str = None) -> List[Dict[str, str]]:
        """
        执行主机扫描
        :param target: 目标网段，如果为None则自动检测
        :return: 在线主机列表
        """
        # 如果没有指定目标，自动检测本机网段
        if target is None:
            interfaces = self.get_interface_info()
            if interfaces:
                target = interfaces[0]['segment']
                print(f"自动检测到网段: {target}")
            else:
                print("无法自动检测网段，请手动指定")
                return []
        
        print(f"开始扫描网段: {target}")
        print(f"使用ARP协议进行探测...")
        
        # 执行ARP扫描
        devices = self.arp_scan(target)
        
        # 输出扫描结果
        if devices:
            print(f"\n扫描完成！共发现 {len(devices)} 台在线主机:")
            print("-" * 40)
            print(f"{'IP地址':<18} {'MAC地址':<18}")
            print("-" * 40)
            for device in devices:
                print(f"{device['ip']:<18} {device['mac']:<18}")
        else:
            print("\n未发现任何在线主机。")
            print("提示：在Windows上可能需要以管理员权限运行，")
            print("       或者确保目标网段正确。")
        
        return devices
    
    def get_device_vendor(self, mac: str) -> str:
        """
        根据MAC地址前三位获取设备厂商（简单实现）
        :param mac: MAC地址
        :return: 厂商名称
        """
        # 这是一个简化的厂商映射表，实际应用中可以使用完整的OUI数据库
        oui_map = {
            '00:1A:2B': 'Intel',
            '00:1C:42': 'Apple',
            '00:1D:D8': 'Apple',
            '00:21:E9': 'Apple',
            '00:22:41': 'Apple',
            '00:23:12': 'Apple',
            '00:23:DF': 'Apple',
            '00:24:36': 'Apple',
            '00:25:00': 'Apple',
            '00:26:08': 'Apple',
            '00:26:4A': 'Apple',
            '00:26:B0': 'Apple',
            '00:26:BB': 'Apple',
            '00:27:10': 'Apple',
            '00:30:65': 'Apple',
            '00:50:E4': 'Intel',
            '00:1B:21': 'Intel',
            '00:1D:72': 'Intel',
            '00:1F:3B': 'Intel',
            '00:21:5D': 'Intel',
            '00:22:FA': 'Intel',
            '00:23:15': 'Intel',
            '00:24:E3': 'Intel',
            '00:25:64': 'Intel',
            '00:26:BB': 'Intel',
            '00:27:13': 'Intel',
            '00:1E:8F': 'Realtek',
            '00:1F:C6': 'Realtek',
            '00:21:85': 'Realtek',
            '00:22:FA': 'Realtek',
            '00:23:CD': 'Realtek',
            '00:24:E8': 'Realtek',
            '00:25:6C': 'Realtek',
            '00:26:18': 'Realtek',
            '00:27:19': 'Realtek',
            '00:1A:A0': 'Dell',
            '00:1E:68': 'Dell',
            '00:1F:29': 'Dell',
            '00:21:70': 'Dell',
            '00:22:FA': 'Dell',
            '00:23:AE': 'Dell',
            '00:24:E8': 'Dell',
            '00:25:64': 'Dell',
            '00:26:B9': 'Dell',
            '00:27:13': 'Dell',
            '00:1B:FC': 'HP',
            '00:1E:CE': 'HP',
            '00:1F:29': 'HP',
            '00:21:5A': 'HP',
            '00:22:FA': 'HP',
            '00:23:8B': 'HP',
            '00:24:D7': 'HP',
            '00:25:64': 'HP',
            '00:26:B9': 'HP',
            '00:27:13': 'HP',
            '00:1A:73': 'Cisco',
            '00:1B:0C': 'Cisco',
            '00:1C:0F': 'Cisco',
            '00:1D:A2': 'Cisco',
            '00:1E:F7': 'Cisco',
            '00:1F:CA': 'Cisco',
            '00:21:55': 'Cisco',
            '00:22:90': 'Cisco',
            '00:23:33': 'Cisco',
            '00:24:14': 'Cisco',
            '00:25:84': 'Cisco',
            '00:26:0A': 'Cisco',
            '00:27:0D': 'Cisco',
        }
        
        # 统一MAC地址格式
        mac_upper = mac.upper().replace('-', ':')
        # 获取前6位（OUI）
        if len(mac_upper) >= 8:
            oui = mac_upper[:8]
            return oui_map.get(oui, 'Unknown')
        
        return 'Unknown'


# 测试代码
if __name__ == "__main__":
    scanner = HostScanner()
    # 获取本机网络接口信息
    interfaces = scanner.get_interface_info()
    if interfaces:
        print("本机网络接口信息:")
        for iface in interfaces:
            print(f"  接口: {iface['name']}")
            print(f"  IP地址: {iface['ip']}")
            print(f"  子网掩码: {iface['netmask']}")
            print(f"  网段: {iface['segment']}")
            print()
        
        # 执行扫描
        scanner.scan()
    else:
        print("无法获取网络接口信息")
