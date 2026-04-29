#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网主机探测与网络嗅探工具 - 日志管理模块
功能：日志回看、数据导出、报表生成
"""

import json
import os
from datetime import datetime, timedelta
from typing import List, Dict, Optional
from tabulate import tabulate
from database import Database


class LogManager:
    """日志管理器，提供日志回看和导出功能"""
    
    def __init__(self, db: Database = None):
        """
        初始化日志管理器
        :param db: 数据库实例
        """
        self.db = db or Database()
    
    def view_scan_history(
        self,
        limit: int = 20,
        scan_type: str = None,
        start_date: str = None,
        end_date: str = None,
        verbose: bool = False
    ):
        """
        查看扫描历史记录
        :param limit: 显示记录数限制
        :param scan_type: 按类型筛选 (host, port, monitor, single)
        :param start_date: 起始日期 (YYYY-MM-DD)
        :param end_date: 结束日期 (YYYY-MM-DD)
        :param verbose: 是否显示详细信息
        """
        records = self.db.get_scan_records(
            limit=limit,
            scan_type=scan_type,
            start_date=start_date,
            end_date=end_date
        )
        
        if not records:
            print("没有找到扫描记录")
            return
        
        print("\n" + "=" * 80)
        print("扫描历史记录")
        print("=" * 80)
        
        if verbose:
            # 详细模式
            for i, record in enumerate(records, 1):
                print(f"\n--- 记录 #{record['id']} ---")
                print(f"扫描时间: {record['scan_time']}")
                print(f"目标: {record['target']}")
                print(f"类型: {record['scan_type']}")
                print(f"设备数: {record['devices_count']}")
                print(f"端口数: {record['ports_count']}")
                
                # 显示设备详情
                if record.get('result'):
                    try:
                        devices = json.loads(record['result'])
                        if devices:
                            print(f"\n发现的设备 ({len(devices)}):")
                            for dev in devices:
                                print(f"  IP: {dev.get('ip', 'N/A'):15}  MAC: {dev.get('mac', 'N/A')}")
                    except:
                        pass
        else:
            # 表格模式
            table_data = []
            headers = ['ID', '扫描时间', '目标', '类型', '设备数', '端口数']
            
            for record in records:
                table_data.append([
                    record['id'],
                    record['scan_time'],
                    record['target'],
                    record['scan_type'],
                    record['devices_count'],
                    record['ports_count']
                ])
            
            print(tabulate(table_data, headers=headers, tablefmt='grid'))
        
        print(f"\n共 {len(records)} 条记录")
    
    def view_scan_detail(self, record_id: int):
        """
        查看指定扫描记录的详细信息
        :param record_id: 扫描记录ID
        """
        record = self.db.get_scan_record_by_id(record_id)
        
        if not record:
            print(f"未找到ID为 {record_id} 的扫描记录")
            return
        
        print("\n" + "=" * 80)
        print(f"扫描记录详情 (ID: {record_id})")
        print("=" * 80)
        
        print(f"\n基本信息:")
        print(f"  扫描时间: {record['scan_time']}")
        print(f"  目标: {record['target']}")
        print(f"  扫描类型: {record['scan_type']}")
        print(f"  创建时间: {record['created_at']}")
        
        # 显示设备信息
        devices = record.get('devices', [])
        if devices:
            print(f"\n发现的设备 ({len(devices)} 台):")
            print("-" * 80)
            
            device_table = []
            device_headers = ['序号', 'IP地址', 'MAC地址', '厂商']
            
            for i, dev in enumerate(devices, 1):
                device_table.append([
                    i,
                    dev.get('ip', 'N/A'),
                    dev.get('mac', 'N/A'),
                    dev.get('vendor', 'N/A')
                ])
            
            print(tabulate(device_table, headers=device_headers, tablefmt='grid'))
        
        # 显示端口扫描结果
        port_results = record.get('port_results', [])
        if port_results:
            print(f"\n端口扫描结果 ({len(port_results)} 个):")
            print("-" * 80)
            
            port_table = []
            port_headers = ['序号', '目标IP', '端口', '服务', '状态']
            
            for i, pr in enumerate(port_results, 1):
                port_table.append([
                    i,
                    pr.get('target_ip', 'N/A'),
                    pr.get('port', 'N/A'),
                    pr.get('service', 'N/A'),
                    pr.get('status', 'N/A')
                ])
            
            print(tabulate(port_table, headers=port_headers, tablefmt='grid'))
    
    def view_devices(self, known_only: bool = False):
        """
        查看所有设备
        :param known_only: 只显示已知设备
        """
        devices = self.db.get_all_devices(include_unknown=not known_only)
        
        if not devices:
            print("没有找到设备记录")
            return
        
        title = "已知设备列表" if known_only else "所有设备列表"
        print("\n" + "=" * 80)
        print(title)
        print("=" * 80)
        
        table_data = []
        headers = ['ID', 'MAC地址', 'IP地址', '别名', '已知', '信任', '首次发现', '最后发现', '出现次数']
        
        for dev in devices:
            table_data.append([
                dev['id'],
                dev['mac'],
                dev.get('ip', 'N/A'),
                dev.get('alias', '-'),
                '是' if dev.get('is_known') else '否',
                '是' if dev.get('is_trusted') else '否',
                dev.get('first_seen', 'N/A')[:19],
                dev.get('last_seen', 'N/A')[:19],
                dev.get('seen_count', 0)
            ])
        
        print(tabulate(table_data, headers=headers, tablefmt='grid'))
        print(f"\n共 {len(devices)} 台设备")
    
    def view_device_detail(self, mac: str):
        """
        查看指定设备的详细信息
        :param mac: MAC地址
        """
        device = self.db.get_device_by_mac(mac)
        
        if not device:
            print(f"未找到MAC地址为 {mac} 的设备")
            return
        
        print("\n" + "=" * 80)
        print(f"设备详情 ({mac})")
        print("=" * 80)
        
        print(f"\n基本信息:")
        print(f"  MAC地址: {device['mac']}")
        print(f"  最新IP: {device.get('ip', 'N/A')}")
        print(f"  主机名: {device.get('hostname', 'N/A')}")
        print(f"  厂商: {device.get('vendor', 'N/A')}")
        print(f"  别名: {device.get('alias', '未设置')}")
        print(f"  已知设备: {'是' if device.get('is_known') else '否'}")
        print(f"  受信任: {'是' if device.get('is_trusted') else '否'}")
        print(f"  首次发现: {device.get('first_seen', 'N/A')}")
        print(f"  最后发现: {device.get('last_seen', 'N/A')}")
        print(f"  出现次数: {device.get('seen_count', 0)}")
        print(f"  备注: {device.get('notes', '无')}")
        
        # 显示历史记录
        history = device.get('history', [])
        if history:
            print(f"\n出现历史 (最近 {len(history)} 次):")
            print("-" * 80)
            
            history_table = []
            history_headers = ['序号', 'IP地址', '发现时间', '扫描记录ID']
            
            for i, h in enumerate(history, 1):
                history_table.append([
                    i,
                    h.get('ip', 'N/A'),
                    h.get('seen_time', 'N/A'),
                    h.get('scan_record_id', 'N/A')
                ])
            
            print(tabulate(history_table, headers=history_headers, tablefmt='grid'))
    
    def view_alerts(self, unread_only: bool = False, limit: int = 100):
        """
        查看告警记录
        :param unread_only: 只显示未读告警
        :param limit: 显示数量限制
        """
        alerts = self.db.get_alerts(unread_only=unread_only, limit=limit)
        
        if not alerts:
            print("没有告警记录")
            return
        
        title = "未读告警" if unread_only else "告警记录"
        print("\n" + "=" * 80)
        print(title)
        print("=" * 80)
        
        table_data = []
        headers = ['ID', '时间', '类型', '设备MAC', '设备IP', '消息', '已读']
        
        for alert in alerts:
            table_data.append([
                alert['id'],
                alert.get('alert_time', 'N/A')[:19],
                alert.get('alert_type', 'N/A'),
                alert.get('device_mac', 'N/A'),
                alert.get('device_ip', 'N/A'),
                alert.get('message', 'N/A')[:40],
                '是' if alert.get('is_read') else '否'
            ])
        
        print(tabulate(table_data, headers=headers, tablefmt='grid'))
        print(f"\n共 {len(alerts)} 条告警")
    
    def mark_device_known(self, mac: str, alias: str = None, trusted: bool = False):
        """
        标记设备为已知
        :param mac: MAC地址
        :param alias: 设备别名
        :param trusted: 是否信任
        """
        success = self.db.mark_device_known(mac, alias, trusted)
        
        if success:
            status = "并标记为受信任" if trusted else ""
            alias_msg = f"，别名: {alias}" if alias else ""
            print(f"设备 {mac} 已标记为已知{status}{alias_msg}")
        else:
            print(f"标记失败，可能设备不存在: {mac}")
    
    def export_data(
        self,
        output_path: str,
        format: str = 'json',
        table: str = None
    ) -> bool:
        """
        导出数据
        :param output_path: 输出文件路径
        :param format: 导出格式 (json, csv)
        :param table: 要导出的表名（仅CSV格式需要）
        :return: 是否成功
        """
        if format.lower() == 'json':
            return self.db.export_to_json(output_path, table)
        elif format.lower() == 'csv':
            if not table:
                print("CSV导出需要指定表名")
                return False
            return self.db.export_to_csv(output_path, table)
        else:
            print(f"不支持的导出格式: {format}")
            return False
    
    def generate_report(
        self,
        output_path: str,
        days: int = 7
    ) -> bool:
        """
        生成统计报告
        :param output_path: 输出文件路径
        :param days: 统计天数
        :return: 是否成功
        """
        try:
            # 计算日期范围
            end_date = datetime.now()
            start_date = end_date - timedelta(days=days)
            
            # 获取数据
            scan_records = self.db.get_scan_records(
                limit=1000,
                start_date=start_date.strftime('%Y-%m-%d')
            )
            
            devices = self.db.get_all_devices()
            alerts = self.db.get_alerts(limit=1000)
            
            # 统计数据
            total_scans = len(scan_records)
            total_devices = len(devices)
            known_devices = sum(1 for d in devices if d.get('is_known'))
            trusted_devices = sum(1 for d in devices if d.get('is_trusted'))
            total_alerts = len(alerts)
            unread_alerts = sum(1 for a in alerts if not a.get('is_read'))
            
            # 生成报告
            report_lines = [
                "=" * 70,
                "局域网监控报告",
                "=" * 70,
                "",
                f"报告生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                f"统计时间范围: {start_date.strftime('%Y-%m-%d')} 至 {end_date.strftime('%Y-%m-%d')}",
                "",
                "-" * 70,
                "一、扫描统计",
                "-" * 70,
                f"总扫描次数: {total_scans}",
                "",
                "-" * 70,
                "二、设备统计",
                "-" * 70,
                f"总设备数: {total_devices}",
                f"已知设备: {known_devices}",
                f"受信任设备: {trusted_devices}",
                f"陌生设备: {total_devices - known_devices}",
                "",
                "-" * 70,
                "三、告警统计",
                "-" * 70,
                f"总告警数: {total_alerts}",
                f"未读告警: {unread_alerts}",
                "",
                "-" * 70,
                "四、设备列表",
                "-" * 70,
            ]
            
            # 添加设备列表
            if devices:
                report_lines.append("")
                report_lines.append(f"{'MAC地址':<20} {'IP地址':<18} {'状态':<10} {'最后出现':<20}")
                report_lines.append("-" * 70)
                
                for dev in devices:
                    status = []
                    if dev.get('is_known'):
                        status.append("已知")
                    if dev.get('is_trusted'):
                        status.append("信任")
                    if not status:
                        status.append("陌生")
                    
                    report_lines.append(
                        f"{dev['mac']:<20} "
                        f"{dev.get('ip', 'N/A'):<18} "
                        f"{','.join(status):<10} "
                        f"{dev.get('last_seen', 'N/A')[:19]:<20}"
                    )
            else:
                report_lines.append("无设备记录")
            
            report_lines.append("")
            report_lines.append("=" * 70)
            report_lines.append("报告结束")
            report_lines.append("=" * 70)
            
            # 写入文件
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write('\n'.join(report_lines))
            
            print(f"报告已生成: {output_path}")
            return True
            
        except Exception as e:
            print(f"生成报告失败: {e}")
            import traceback
            traceback.print_exc()
            return False
    
    def get_tables_info(self) -> List[str]:
        """获取所有表名"""
        conn = self.db._get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [row[0] for row in cursor.fetchall()]
        conn.close()
        return tables


# 测试代码
if __name__ == "__main__":
    print("=" * 50)
    print("日志管理模块测试")
    print("=" * 50)
    
    log_manager = LogManager()
    
    # 查看数据库表
    tables = log_manager.get_tables_info()
    print(f"\n数据库表: {tables}")
    
    # 查看扫描历史
    print("\n查看扫描历史:")
    log_manager.view_scan_history(limit=10)
    
    # 查看设备
    print("\n查看设备列表:")
    log_manager.view_devices()
    
    # 查看告警
    print("\n查看告警:")
    log_manager.view_alerts()
