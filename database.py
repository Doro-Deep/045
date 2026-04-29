#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网主机探测与网络嗅探工具 - 数据持久化模块
功能：SQLite数据库存储、扫描记录持久化、历史日志查询
"""

import sqlite3
import os
import json
from datetime import datetime
from typing import List, Dict, Optional, Any
from config import DEFAULT_CONFIG


class Database:
    """数据库管理类，处理所有数据持久化操作"""
    
    # 数据库表结构定义
    TABLES = {
        'scan_records': '''
            CREATE TABLE IF NOT EXISTS scan_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time TEXT NOT NULL,
                target TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                devices_count INTEGER DEFAULT 0,
                ports_count INTEGER DEFAULT 0,
                result TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        ''',
        'devices': '''
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mac TEXT NOT NULL UNIQUE,
                ip TEXT,
                hostname TEXT,
                vendor TEXT,
                is_known INTEGER DEFAULT 0,
                is_trusted INTEGER DEFAULT 0,
                alias TEXT,
                first_seen TEXT DEFAULT CURRENT_TIMESTAMP,
                last_seen TEXT DEFAULT CURRENT_TIMESTAMP,
                seen_count INTEGER DEFAULT 1,
                notes TEXT
            )
        ''',
        'device_history': '''
            CREATE TABLE IF NOT EXISTS device_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mac TEXT NOT NULL,
                ip TEXT,
                seen_time TEXT DEFAULT CURRENT_TIMESTAMP,
                scan_record_id INTEGER,
                FOREIGN KEY (scan_record_id) REFERENCES scan_records (id)
            )
        ''',
        'port_scan_results': '''
            CREATE TABLE IF NOT EXISTS port_scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_record_id INTEGER,
                target_ip TEXT NOT NULL,
                port INTEGER NOT NULL,
                service TEXT,
                status TEXT,
                scan_time TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (scan_record_id) REFERENCES scan_records (id)
            )
        ''',
        'alerts': '''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_time TEXT DEFAULT CURRENT_TIMESTAMP,
                alert_type TEXT NOT NULL,
                device_mac TEXT,
                device_ip TEXT,
                message TEXT NOT NULL,
                is_read INTEGER DEFAULT 0,
                details TEXT
            )
        ''',
        'settings': '''
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        '''
    }
    
    def __init__(self, db_path: str = None):
        """
        初始化数据库连接
        :param db_path: 数据库文件路径，如果为None则使用默认路径
        """
        if db_path is None:
            db_path = DEFAULT_CONFIG.get('db_name', 'network_scanner.db')
        
        self.db_path = db_path
        self._init_database()
    
    def _init_database(self):
        """初始化数据库，创建所有表"""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()
            
            # 创建所有表
            for table_name, create_sql in self.TABLES.items():
                cursor.execute(create_sql)
            
            conn.commit()
            conn.close()
            
            # 检查并添加缺失的列（用于升级）
            self._migrate_database()
            
        except Exception as e:
            print(f"初始化数据库失败: {e}")
    
    def _migrate_database(self):
        """数据库迁移，添加可能缺失的列"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        # 检查 devices 表的列
        try:
            cursor.execute("PRAGMA table_info(devices)")
            columns = [col[1] for col in cursor.fetchall()]
            
            # 添加可能缺失的列
            if 'hostname' not in columns:
                cursor.execute("ALTER TABLE devices ADD COLUMN hostname TEXT")
            if 'vendor' not in columns:
                cursor.execute("ALTER TABLE devices ADD COLUMN vendor TEXT")
            if 'alias' not in columns:
                cursor.execute("ALTER TABLE devices ADD COLUMN alias TEXT")
            if 'notes' not in columns:
                cursor.execute("ALTER TABLE devices ADD COLUMN notes TEXT")
            
            conn.commit()
        except Exception as e:
            print(f"数据库迁移警告: {e}")
        
        conn.close()
    
    def _get_connection(self) -> sqlite3.Connection:
        """获取数据库连接"""
        conn = sqlite3.connect(self.db_path)
        # 启用外键支持
        conn.execute("PRAGMA foreign_keys = ON")
        return conn
    
    # ==================== 扫描记录相关 ====================
    
    def save_scan_record(
        self,
        target: str,
        scan_type: str,
        devices: List[Dict] = None,
        port_results: List[Dict] = None,
        result: str = None
    ) -> int:
        """
        保存扫描记录（优化版：批量查询、增量更新）
        :param target: 扫描目标（网段或IP）
        :param scan_type: 扫描类型（host, port, full）
        :param devices: 发现的设备列表
        :param port_results: 端口扫描结果
        :param result: 额外结果信息
        :return: 扫描记录ID
        """
        scan_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        devices_count = len(devices) if devices else 0
        ports_count = len(port_results) if port_results else 0
        
        # 序列化结果为JSON
        if result is None and devices:
            result = json.dumps(devices, ensure_ascii=False)
        
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            # 插入扫描记录
            cursor.execute('''
                INSERT INTO scan_records 
                (scan_time, target, scan_type, devices_count, ports_count, result)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (scan_time, target, scan_type, devices_count, ports_count, result))
            
            scan_id = cursor.lastrowid
            
            # 保存设备信息（优化版：批量查询、增量更新）
            if devices:
                self._save_devices_batch(devices, scan_id, cursor)
            
            # 保存端口扫描结果
            if port_results:
                self._save_port_results_batch(port_results, scan_id, cursor)
            
            conn.commit()
            return scan_id
            
        except Exception as e:
            conn.rollback()
            print(f"保存扫描记录失败: {e}")
            import traceback
            traceback.print_exc()
            return -1
        finally:
            conn.close()
    
    def _save_devices_batch(self, devices: List[Dict], scan_id: int, cursor):
        """
        批量保存设备信息（优化版）
        优化点：
        1. 批量查询现有设备，减少数据库查询次数
        2. 检测设备信息是否真正变化，只在变化时更新
        3. 批量插入历史记录
        """
        if not devices:
            return
        
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        # 构建当前设备的MAC映射
        device_map = {}
        mac_list = []
        for device in devices:
            mac = device.get('mac', '').upper()
            if mac:
                device_map[mac] = device
                mac_list.append(mac)
        
        if not mac_list:
            return
        
        # ========== 优化点1：批量查询现有设备 ==========
        # 构建IN查询条件
        placeholders = ','.join(['?' for _ in mac_list])
        cursor.execute(f'''
            SELECT mac, ip, vendor, hostname, seen_count 
            FROM devices 
            WHERE mac IN ({placeholders})
        ''', mac_list)
        
        # 构建现有设备的映射：MAC -> (ip, vendor, hostname, seen_count)
        existing_devices = {row[0]: row for row in cursor.fetchall()}
        
        # 分类处理设备
        new_devices = []  # 全新设备（需要INSERT）
        updated_devices = []  # 有变化的设备（需要UPDATE）
        unchanged_devices = []  # 无变化的设备（只需更新seen_count和last_seen）
        history_records = []  # 设备历史记录（批量插入）
        
        for mac, device in device_map.items():
            ip = device.get('ip', '')
            vendor = device.get('vendor', '')
            hostname = device.get('hostname', '')
            
            # 准备历史记录
            history_records.append((mac, ip, now, scan_id))
            
            if mac in existing_devices:
                # 设备已存在，检测是否有变化
                existing = existing_devices[mac]
                existing_ip = existing[1] or ''
                existing_vendor = existing[2] or ''
                existing_hostname = existing[3] or ''
                existing_seen_count = existing[4] or 0
                
                # ========== 优化点2：检测设备信息是否真正变化 ==========
                has_changes = (
                    ip != existing_ip or
                    vendor != existing_vendor or
                    hostname != existing_hostname
                )
                
                if has_changes:
                    # 有变化，需要更新所有字段
                    updated_devices.append({
                        'mac': mac,
                        'ip': ip,
                        'vendor': vendor,
                        'hostname': hostname,
                        'seen_count': existing_seen_count + 1,
                        'last_seen': now
                    })
                else:
                    # 无变化，只需更新seen_count和last_seen
                    unchanged_devices.append({
                        'mac': mac,
                        'seen_count': existing_seen_count + 1,
                        'last_seen': now
                    })
            else:
                # 全新设备
                new_devices.append({
                    'mac': mac,
                    'ip': ip,
                    'vendor': vendor,
                    'hostname': hostname,
                    'first_seen': now,
                    'last_seen': now,
                    'seen_count': 1,
                    'device_info': device  # 完整设备信息，用于告警
                })
        
        # ========== 执行数据库操作 ==========
        
        # 1. 插入全新设备
        for dev in new_devices:
            cursor.execute('''
                INSERT INTO devices 
                (mac, ip, vendor, hostname, first_seen, last_seen, seen_count)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                dev['mac'],
                dev['ip'],
                dev['vendor'],
                dev['hostname'],
                dev['first_seen'],
                dev['last_seen'],
                dev['seen_count']
            ))
            
            # 新设备，创建陌生设备提醒
            cursor.execute('''
                INSERT INTO alerts 
                (alert_time, alert_type, device_mac, device_ip, message, details)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                now,
                'new_device',
                dev['mac'],
                dev['ip'],
                f'发现新设备接入: {dev["ip"]} ({dev["mac"]})',
                json.dumps(dev['device_info'], ensure_ascii=False)
            ))
        
        # 2. 更新有变化的设备
        for dev in updated_devices:
            cursor.execute('''
                UPDATE devices 
                SET ip = ?, vendor = ?, hostname = ?, last_seen = ?, seen_count = ?
                WHERE mac = ?
            ''', (
                dev['ip'],
                dev['vendor'],
                dev['hostname'],
                dev['last_seen'],
                dev['seen_count'],
                dev['mac']
            ))
        
        # 3. 更新无变化的设备（只需更新seen_count和last_seen）
        for dev in unchanged_devices:
            cursor.execute('''
                UPDATE devices 
                SET last_seen = ?, seen_count = ?
                WHERE mac = ?
            ''', (
                dev['last_seen'],
                dev['seen_count'],
                dev['mac']
            ))
        
        # ========== 优化点3：批量插入设备历史记录 ==========
        if history_records:
            # 使用 executemany 批量插入
            cursor.executemany('''
                INSERT INTO device_history (mac, ip, seen_time, scan_record_id)
                VALUES (?, ?, ?, ?)
            ''', history_records)
    
    def _save_port_results_batch(self, port_results: List[Dict], scan_id: int, cursor):
        """
        批量保存端口扫描结果
        """
        if not port_results:
            return
        
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        # 构建批量插入数据
        records = []
        for port_result in port_results:
            target_ip = port_result.get('target_ip', '')
            port = port_result.get('port', 0)
            service = port_result.get('service', '')
            status = port_result.get('status', '')
            
            if target_ip and port > 0:
                records.append((scan_id, target_ip, port, service, status, now))
        
        if records:
            cursor.executemany('''
                INSERT INTO port_scan_results 
                (scan_record_id, target_ip, port, service, status, scan_time)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', records)
    
    def get_scan_records(
        self,
        limit: int = 100,
        scan_type: str = None,
        start_date: str = None,
        end_date: str = None
    ) -> List[Dict]:
        """
        获取扫描记录
        :param limit: 返回记录数限制
        :param scan_type: 按扫描类型筛选
        :param start_date: 起始日期
        :param end_date: 结束日期
        :return: 扫描记录列表
        """
        conn = self._get_connection()
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        query = 'SELECT * FROM scan_records WHERE 1=1'
        params = []
        
        if scan_type:
            query += ' AND scan_type = ?'
            params.append(scan_type)
        
        if start_date:
            query += ' AND scan_time >= ?'
            params.append(start_date)
        
        if end_date:
            query += ' AND scan_time <= ?'
            params.append(end_date)
        
        query += ' ORDER BY id DESC LIMIT ?'
        params.append(limit)
        
        cursor.execute(query, params)
        rows = cursor.fetchall()
        
        records = []
        for row in rows:
            records.append(dict(row))
        
        conn.close()
        return records
    
    def get_scan_record_by_id(self, record_id: int) -> Optional[Dict]:
        """
        根据ID获取扫描记录详情
        :param record_id: 扫描记录ID
        :return: 扫描记录详情
        """
        conn = self._get_connection()
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute('SELECT * FROM scan_records WHERE id = ?', (record_id,))
        row = cursor.fetchone()
        
        if row:
            record = dict(row)
            
            # 解析结果JSON
            if record.get('result'):
                try:
                    record['devices'] = json.loads(record['result'])
                except:
                    record['devices'] = []
            
            # 获取相关端口扫描结果
            cursor.execute('''
                SELECT * FROM port_scan_results WHERE scan_record_id = ?
            ''', (record_id,))
            port_rows = cursor.fetchall()
            record['port_results'] = [dict(r) for r in port_rows]
            
            conn.close()
            return record
        
        conn.close()
        return None
    
    # ==================== 设备管理相关 ====================
    
    def get_all_devices(self, include_unknown: bool = True) -> List[Dict]:
        """
        获取所有设备
        :param include_unknown: 是否包含未知设备
        :return: 设备列表
        """
        conn = self._get_connection()
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        query = 'SELECT * FROM devices ORDER BY last_seen DESC'
        params = []
        
        if not include_unknown:
            query = 'SELECT * FROM devices WHERE is_known = 1 ORDER BY last_seen DESC'
        
        cursor.execute(query, params)
        rows = cursor.fetchall()
        
        devices = [dict(row) for row in rows]
        conn.close()
        return devices
    
    def get_device_by_mac(self, mac: str) -> Optional[Dict]:
        """
        根据MAC地址获取设备信息
        :param mac: MAC地址
        :return: 设备信息
        """
        conn = self._get_connection()
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute('SELECT * FROM devices WHERE mac = ?', (mac.upper(),))
        row = cursor.fetchone()
        
        if row:
            device = dict(row)
            
            # 获取设备历史
            cursor.execute('''
                SELECT * FROM device_history 
                WHERE mac = ? ORDER BY seen_time DESC LIMIT 20
            ''', (mac.upper(),))
            history_rows = cursor.fetchall()
            device['history'] = [dict(h) for h in history_rows]
            
            conn.close()
            return device
        
        conn.close()
        return None
    
    def mark_device_known(self, mac: str, alias: str = None, trusted: bool = False) -> bool:
        """
        标记设备为已知
        :param mac: MAC地址
        :param alias: 设备别名
        :param alias: 是否信任
        :return: 是否成功
        """
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            if alias:
                cursor.execute('''
                    UPDATE devices 
                    SET is_known = 1, is_trusted = ?, alias = ? 
                    WHERE mac = ?
                ''', (1 if trusted else 0, alias, mac.upper()))
            else:
                cursor.execute('''
                    UPDATE devices 
                    SET is_known = 1, is_trusted = ? 
                    WHERE mac = ?
                ''', (1 if trusted else 0, mac.upper()))
            
            conn.commit()
            return cursor.rowcount > 0
        except Exception as e:
            conn.rollback()
            print(f"标记设备失败: {e}")
            return False
        finally:
            conn.close()
    
    # ==================== 告警相关 ====================
    
    def get_alerts(self, unread_only: bool = False, limit: int = 100) -> List[Dict]:
        """
        获取告警记录
        :param unread_only: 只获取未读告警
        :param limit: 返回数量限制
        :return: 告警列表
        """
        conn = self._get_connection()
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        if unread_only:
            cursor.execute('''
                SELECT * FROM alerts WHERE is_read = 0 
                ORDER BY id DESC LIMIT ?
            ''', (limit,))
        else:
            cursor.execute('''
                SELECT * FROM alerts ORDER BY id DESC LIMIT ?
            ''', (limit,))
        
        rows = cursor.fetchall()
        alerts = [dict(row) for row in rows]
        
        conn.close()
        return alerts
    
    def mark_alert_read(self, alert_id: int) -> bool:
        """
        标记告警为已读
        :param alert_id: 告警ID
        :return: 是否成功
        """
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute('UPDATE alerts SET is_read = 1 WHERE id = ?', (alert_id,))
            conn.commit()
            return cursor.rowcount > 0
        except Exception as e:
            print(f"标记告警失败: {e}")
            return False
        finally:
            conn.close()
    
    def mark_all_alerts_read(self) -> int:
        """
        标记所有告警为已读
        :return: 标记的数量
        """
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute('UPDATE alerts SET is_read = 1 WHERE is_read = 0')
            count = cursor.rowcount
            conn.commit()
            return count
        except Exception as e:
            print(f"标记告警失败: {e}")
            return 0
        finally:
            conn.close()
    
    # ==================== 数据导出 ====================
    
    def export_to_json(self, output_path: str, table: str = None) -> bool:
        """
        导出数据到JSON文件
        :param output_path: 输出文件路径
        :param table: 指定导出的表，如果为None则导出所有表
        :return: 是否成功
        """
        try:
            conn = self._get_connection()
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            export_data = {
                'export_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'database': self.db_path,
                'tables': {}
            }
            
            # 获取所有表名
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = [row[0] for row in cursor.fetchall()]
            
            # 筛选要导出的表
            if table:
                if table not in tables:
                    print(f"表 {table} 不存在")
                    conn.close()
                    return False
                tables = [table]
            
            # 导出每个表的数据
            for table_name in tables:
                cursor.execute(f'SELECT * FROM {table_name}')
                rows = cursor.fetchall()
                export_data['tables'][table_name] = [dict(row) for row in rows]
            
            # 写入JSON文件
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(export_data, f, ensure_ascii=False, indent=2)
            
            conn.close()
            print(f"数据已成功导出到: {output_path}")
            return True
            
        except Exception as e:
            print(f"导出数据失败: {e}")
            return False
    
    def export_to_csv(self, output_path: str, table: str) -> bool:
        """
        导出指定表到CSV文件
        :param output_path: 输出文件路径
        :param table: 要导出的表名
        :return: 是否成功
        """
        try:
            import csv
            
            conn = self._get_connection()
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            # 检查表是否存在
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,))
            if not cursor.fetchone():
                print(f"表 {table} 不存在")
                conn.close()
                return False
            
            # 获取数据
            cursor.execute(f'SELECT * FROM {table}')
            rows = cursor.fetchall()
            
            if not rows:
                print(f"表 {table} 没有数据")
                conn.close()
                return True
            
            # 写入CSV
            with open(output_path, 'w', newline='', encoding='utf-8-sig') as f:
                writer = csv.DictWriter(f, fieldnames=rows[0].keys())
                writer.writeheader()
                for row in rows:
                    writer.writerow(dict(row))
            
            conn.close()
            print(f"数据已成功导出到: {output_path}")
            return True
            
        except Exception as e:
            print(f"导出CSV失败: {e}")
            return False


# 测试代码
if __name__ == "__main__":
    # 创建数据库实例
    db = Database('test.db')
    
    # 测试保存扫描记录
    test_devices = [
        {'ip': '192.168.1.1', 'mac': '00:11:22:33:44:55', 'vendor': 'Cisco'},
        {'ip': '192.168.1.100', 'mac': 'AA:BB:CC:DD:EE:FF', 'vendor': 'Intel'},
    ]
    
    scan_id = db.save_scan_record(
        target='192.168.1.0/24',
        scan_type='host',
        devices=test_devices
    )
    
    print(f"保存扫描记录，ID: {scan_id}")
    
    # 测试获取扫描记录
    records = db.get_scan_records(limit=10)
    print(f"\n最近扫描记录数: {len(records)}")
    
    # 测试获取设备
    devices = db.get_all_devices()
    print(f"\n设备数: {len(devices)}")
    for dev in devices:
        print(f"  {dev['ip']} ({dev['mac']}) - {dev['vendor']}")
    
    # 测试导出
    db.export_to_json('export_test.json')
    
    # 清理测试数据
    import os
    if os.path.exists('test.db'):
        os.remove('test.db')
    if os.path.exists('export_test.json'):
        os.remove('export_test.json')
    
    print("\n测试完成")
