#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网主机探测与网络嗅探工具 - 实时监控模块
功能：后台常驻实时监控、陌生设备接入提醒、设备离线检测
"""

import threading
import time
import sys
from datetime import datetime
from typing import List, Dict, Optional, Callable, Set, Tuple
from host_scanner import HostScanner
from port_scanner import PortScanner
from database import Database
from config import DEFAULT_CONFIG


class NetworkMonitor:
    """网络监控类，提供后台常驻监控功能"""
    
    def __init__(
        self, 
        target: str = None,
        config: Dict = None,
        db: Database = None
    ):
        """
        初始化监控器
        :param target: 监控的目标网段
        :param config: 配置字典
        :param db: 数据库实例
        """
        self.config = config or DEFAULT_CONFIG
        self.target = target
        self.monitor_interval = self.config.get('monitor_interval', 60)
        
        # 数据库实例
        self.db = db or Database()
        
        # 扫描器实例
        self.host_scanner = HostScanner(self.config)
        self.port_scanner = PortScanner(self.config)
        
        # 监控状态和停止事件（用于精确控制停止）
        self._running = False
        self._monitor_thread = None
        self._stop_event = threading.Event()
        
        # 上次扫描的设备信息（MAC -> 完整设备信息字典）
        self._last_device_map: Dict[str, Dict] = {}  # 存储 MAC -> device 映射
        
        # 回调函数
        self._on_device_join: Optional[Callable] = None
        self._on_device_leave: Optional[Callable] = None
        self._on_scan_complete: Optional[Callable] = None
        
        # 统计信息
        self._scan_count = 0
        self._new_devices_found = 0
        self._start_time: Optional[datetime] = None
    
    def set_callbacks(
        self,
        on_device_join: Callable = None,
        on_device_leave: Callable = None,
        on_scan_complete: Callable = None
    ):
        """
        设置回调函数
        :param on_device_join: 设备接入时回调 (device: Dict) -> None
        :param on_device_leave: 设备离线时回调 (device: Dict) -> None
        :param on_scan_complete: 扫描完成时回调 (devices: List[Dict]) -> None
        """
        self._on_device_join = on_device_join
        self._on_device_leave = on_device_leave
        self._on_scan_complete = on_scan_complete
    
    def start(self, daemon: bool = True) -> bool:
        """
        启动监控
        :param daemon: 是否作为守护线程运行
        :return: 是否成功启动
        """
        if self._running:
            print("监控已经在运行中")
            return False
        
        # 重置停止事件
        self._stop_event.clear()
        
        # 如果没有指定目标网段，自动检测
        if self.target is None:
            interfaces = self.host_scanner.get_interface_info()
            if interfaces:
                self.target = interfaces[0]['segment']
                print(f"自动检测到监控网段: {self.target}")
            else:
                print("无法自动检测网段，请手动指定")
                return False
        
        # 初始化上次设备映射（存储完整设备信息）
        print("正在进行初始扫描...")
        initial_devices = self.host_scanner.arp_scan(self.target)
        self._last_device_map = {d['mac'].upper(): d for d in initial_devices}
        print(f"初始扫描完成，发现 {len(initial_devices)} 台设备")
        
        # 保存初始扫描到数据库
        self.db.save_scan_record(
            target=self.target,
            scan_type='monitor_initial',
            devices=initial_devices
        )
        
        # 启动监控线程
        self._running = True
        self._start_time = datetime.now()
        self._scan_count = 1
        
        self._monitor_thread = threading.Thread(
            target=self._monitor_loop,
            name='NetworkMonitor'
        )
        self._monitor_thread.daemon = daemon
        self._monitor_thread.start()
        
        print(f"\n监控已启动，扫描间隔: {self.monitor_interval} 秒")
        print(f"按 Ctrl+C 停止监控\n")
        
        return True
    
    def stop(self):
        """停止监控"""
        if not self._running:
            return
        
        print("\n正在停止监控...")
        self._running = False
        
        # 触发停止事件，立即唤醒等待中的线程
        self._stop_event.set()
        
        if self._monitor_thread and self._monitor_thread.is_alive():
            # 因为使用了 Event，这里 join 应该会很快返回
            self._monitor_thread.join(timeout=5)
        
        print("监控已停止")
        self._print_stats()
    
    def _monitor_loop(self):
        """监控主循环"""
        while self._running:
            try:
                # 使用 Event.wait() 替代 time.sleep()，可以被立即唤醒
                # wait() 返回 True 表示事件被触发（停止信号），返回 False 表示超时
                if self._stop_event.wait(timeout=self.monitor_interval):
                    # 收到停止信号，退出循环
                    break
                
                if not self._running:
                    break
                
                # 执行扫描
                current_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                print(f"\n[{current_time}] 开始扫描...")
                
                # 扫描网段
                devices = self.host_scanner.arp_scan(self.target)
                
                # 构建当前设备映射（MAC -> 完整设备信息）
                current_device_map = {d['mac'].upper(): d for d in devices}
                
                # 检测设备变化
                self._detect_changes(devices, current_device_map)
                
                # 更新上次设备映射
                self._last_device_map = current_device_map
                
                # 保存扫描记录（数据库层会处理去重和增量更新）
                self.db.save_scan_record(
                    target=self.target,
                    scan_type='monitor',
                    devices=devices
                )
                
                # 更新统计
                self._scan_count += 1
                
                # 调用扫描完成回调
                if self._on_scan_complete:
                    self._on_scan_complete(devices)
                
                # 显示统计
                print(f"[{current_time}] 扫描完成，发现 {len(devices)} 台设备")
                
            except Exception as e:
                print(f"监控循环出错: {e}")
                import traceback
                traceback.print_exc()
    
    def _detect_changes(self, devices: List[Dict], current_device_map: Dict[str, Dict]):
        """
        检测设备变化（接入/离线）
        :param devices: 当前设备列表
        :param current_device_map: 当前设备映射 (MAC -> 完整设备信息字典)
        """
        # 获取MAC地址集合用于比较
        current_macs = set(current_device_map.keys())
        last_macs = set(self._last_device_map.keys())
        
        # 检测新接入的设备
        joined_macs = current_macs - last_macs
        if joined_macs:
            print("\n" + "!" * 50)
            print(f"检测到 {len(joined_macs)} 台新设备接入!")
            print("!" * 50)
            
            for mac in joined_macs:
                # 从当前设备映射中获取完整设备信息
                device = current_device_map[mac]
                
                # 检查是否是已知设备
                known_device = self.db.get_device_by_mac(mac)
                is_known = known_device and known_device.get('is_known', 0)
                
                status = "已知设备" if is_known else "陌生设备"
                print(f"  [接入] {device['ip']} ({device['mac']}) - {status}")
                
                self._new_devices_found += 1
                
                # 调用回调（传入完整设备信息字典）
                if self._on_device_join:
                    self._on_device_join(device)
        
        # 检测离线的设备
        left_macs = last_macs - current_macs
        if left_macs:
            print(f"\n检测到 {len(left_macs)} 台设备离线")
            
            for mac in left_macs:
                # 从上次设备映射中获取完整设备信息（保持与接入回调一致的格式）
                if mac in self._last_device_map:
                    # 使用上次扫描时的完整设备信息
                    device = self._last_device_map[mac].copy()
                    # 添加离线状态标记
                    device['status'] = 'offline'
                    device['leave_time'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                    
                    print(f"  [离线] {device['ip']} ({device['mac']})")
                    
                    # 调用回调（传入完整设备信息字典，与接入回调格式统一）
                    if self._on_device_leave:
                        self._on_device_leave(device)
                else:
                    # 备用方案：从数据库获取信息
                    device_info = self.db.get_device_by_mac(mac)
                    if device_info:
                        # 构建统一格式的设备信息字典
                        device = {
                            'mac': mac,
                            'ip': device_info.get('ip', 'Unknown'),
                            'vendor': device_info.get('vendor', 'Unknown'),
                            'hostname': device_info.get('hostname', ''),
                            'status': 'offline',
                            'leave_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                        }
                        
                        print(f"  [离线] {device['ip']} ({device['mac']})")
                        
                        # 调用回调（传入完整设备信息字典）
                        if self._on_device_leave:
                            self._on_device_leave(device)
                    else:
                        print(f"  [离线] ({mac})")
    
    def get_status(self) -> Dict:
        """
        获取监控状态
        :return: 状态字典
        """
        runtime = 0
        if self._start_time:
            runtime = int((datetime.now() - self._start_time).total_seconds())
        
        # 从设备映射中提取MAC地址列表
        last_device_macs = list(self._last_device_map.keys())
        
        return {
            'running': self._running,
            'target': self.target,
            'interval': self.monitor_interval,
            'scan_count': self._scan_count,
            'new_devices_found': self._new_devices_found,
            'runtime_seconds': runtime,
            'start_time': self._start_time.strftime('%Y-%m-%d %H:%M:%S') if self._start_time else None,
            'last_device_macs': last_device_macs,
            'last_device_count': len(self._last_device_map)
        }
    
    def _print_stats(self):
        """打印统计信息"""
        status = self.get_status()
        runtime = status['runtime_seconds']
        hours = runtime // 3600
        minutes = (runtime % 3600) // 60
        seconds = runtime % 60
        
        print("\n" + "=" * 50)
        print("监控统计信息")
        print("=" * 50)
        print(f"监控网段: {status['target']}")
        print(f"扫描间隔: {status['interval']} 秒")
        print(f"运行时间: {hours}小时 {minutes}分 {seconds}秒")
        print(f"扫描次数: {status['scan_count']}")
        print(f"发现新设备: {status['new_devices_found']} 台")
        print("=" * 50)
    
    def scan_once(self) -> List[Dict]:
        """
        执行一次扫描（不启动监控循环）
        :return: 发现的设备列表
        """
        target = self.target
        
        if target is None:
            interfaces = self.host_scanner.get_interface_info()
            if interfaces:
                target = interfaces[0]['segment']
            else:
                print("无法确定扫描目标")
                return []
        
        print(f"执行单次扫描: {target}")
        devices = self.host_scanner.arp_scan(target)
        
        # 保存到数据库
        self.db.save_scan_record(
            target=target,
            scan_type='single',
            devices=devices
        )
        
        return devices


# 回调函数示例
def on_device_join(device: Dict):
    """设备接入回调示例"""
    print(f"[回调] 新设备接入: {device['ip']} ({device['mac']})")
    # 这里可以添加更多操作，如发送邮件、播放声音等


def on_device_leave(device: Dict):
    """设备离线回调示例"""
    print(f"[回调] 设备离线: {device['ip']} ({device['mac']})")


def on_scan_complete(devices: List[Dict]):
    """扫描完成回调示例"""
    # print(f"[回调] 扫描完成，发现 {len(devices)} 台设备")
    pass


# 测试代码
if __name__ == "__main__":
    print("=" * 50)
    print("网络监控模块测试")
    print("=" * 50)
    
    # 创建监控器
    monitor = NetworkMonitor()
    
    # 设置回调
    monitor.set_callbacks(
        on_device_join=on_device_join,
        on_device_leave=on_device_leave,
        on_scan_complete=on_scan_complete
    )
    
    # 测试单次扫描
    print("\n测试单次扫描...")
    devices = monitor.scan_once()
    print(f"发现 {len(devices)} 台设备")
    
    # 测试监控启动（只运行一小段时间）
    print("\n测试监控启动（运行10秒）...")
    
    # 修改扫描间隔用于测试
    monitor.monitor_interval = 5
    
    if monitor.start(daemon=True):
        try:
            # 运行10秒
            time.sleep(12)
        except KeyboardInterrupt:
            pass
        finally:
            monitor.stop()
    
    # 显示最终状态
    status = monitor.get_status()
    print(f"\n最终状态:")
    print(f"  运行中: {status['running']}")
    print(f"  扫描次数: {status['scan_count']}")
    print(f"  发现新设备: {status['new_devices_found']}")
