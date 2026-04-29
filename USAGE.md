# 局域网主机探测与网络嗅探工具

## 项目简介

这是一个功能完整的局域网主机探测与网络嗅探工具，使用 Python 开发，适合学习网络编程、作为课程作业或个人使用。

### 主要功能

- **主机扫描**: 使用 ARP 协议探测局域网内的在线主机，获取 IP 和 MAC 地址
- **端口扫描**: 多线程并发扫描目标主机的开放端口，支持常见端口、自定义端口、全端口扫描
- **实时监控**: 后台常驻监控局域网，自动检测新设备接入和设备离线
- **陌生设备提醒**: 发现新设备时自动记录并可配置提醒
- **数据持久化**: 所有扫描记录、设备信息、告警都保存到 SQLite 数据库
- **日志回看**: 查看历史扫描记录、设备历史、告警记录
- **数据导出**: 支持导出为 JSON、CSV 格式，生成统计报告

## 项目结构

```
network_scanner/
├── config.py           # 配置文件
├── host_scanner.py     # 主机扫描模块（ARP探测）
├── port_scanner.py     # 端口扫描模块
├── database.py         # 数据持久化模块（SQLite）
├── monitor.py          # 实时监控模块
├── logger.py           # 日志管理模块
├── network_scanner.py  # 主程序入口（命令行界面）
├── requirements.txt    # 依赖包列表
└── USAGE.md            # 使用说明
```

## 环境要求

- Python 3.7+
- Windows/macOS/Linux

**注意**: 在 Windows 上运行 ARP 扫描需要以管理员权限运行。

## 安装步骤

### 1. 安装 Python

确保已安装 Python 3.7 或更高版本：

```bash
python --version
```

### 2. 安装依赖

```bash
pip install -r requirements.txt
```

或者手动安装：

```bash
pip install scapy netifaces psutil tabulate
```

### 3. 验证安装

运行以下命令查看帮助：

```bash
python network_scanner.py --help
```

## 快速开始

### 进入交互式模式

```bash
python network_scanner.py
```

这将进入交互式命令行界面，输入 `help` 查看可用命令。

### 主机扫描

#### 自动检测网段扫描

```bash
python network_scanner.py scan --host
```

#### 指定网段扫描

```bash
python network_scanner.py scan --host --target 192.168.1.0/24
```

### 端口扫描

#### 快速扫描（常见端口）

```bash
python network_scanner.py scan --port --target 192.168.1.100 --quick
```

#### 扫描指定端口

```bash
# 扫描单个端口
python network_scanner.py scan --port --target 192.168.1.100 --ports 80

# 扫描多个端口
python network_scanner.py scan --port --target 192.168.1.100 --ports 22,80,443,3306

# 扫描端口范围
python network_scanner.py scan --port --target 192.168.1.100 --ports 1-1000

# 混合模式
python network_scanner.py scan --port --target 192.168.1.100 --ports 22,80,1000-2000
```

#### 全端口扫描（1-65535）

```bash
python network_scanner.py scan --port --target 192.168.1.100 --full
```

**注意**: 全端口扫描可能需要较长时间。

### 实时监控

#### 默认监控（自动检测网段）

```bash
python network_scanner.py monitor
```

#### 指定监控参数

```bash
# 指定网段，每30秒扫描一次
python network_scanner.py monitor --target 192.168.1.0/24 --interval 30
```

按 `Ctrl+C` 停止监控。

### 日志管理

#### 查看扫描历史

```bash
# 查看最近20条记录
python network_scanner.py logs --history

# 查看详细信息
python network_scanner.py logs --history --verbose

# 查看最近50条记录
python network_scanner.py logs --history --limit 50

# 按类型筛选
python network_scanner.py logs --history --type monitor

# 按日期筛选
python network_scanner.py logs --history --start 2024-01-01 --end 2024-01-31
```

#### 查看扫描详情

```bash
# 查看ID为1的扫描记录详情
python network_scanner.py logs --detail 1
```

#### 查看设备列表

```bash
# 查看所有设备
python network_scanner.py logs --devices

# 只查看已知设备
python network_scanner.py logs --devices --known
```

#### 查看设备详情

```bash
python network_scanner.py logs --device 00:11:22:33:44:55
```

#### 标记设备为已知

```bash
# 标记为已知设备
python network_scanner.py logs --known 00:11:22:33:44:55

# 标记并设置别名
python network_scanner.py logs --known 00:11:22:33:44:55 --alias "我的手机"

# 标记为受信任设备
python network_scanner.py logs --known 00:11:22:33:44:55 --trusted
```

#### 查看告警

```bash
# 查看所有告警
python network_scanner.py logs --alerts

# 只查看未读告警
python network_scanner.py logs --alerts --unread
```

#### 标记告警为已读

```bash
# 标记单个告警
python network_scanner.py logs --read 1

# 标记所有告警
python network_scanner.py logs --read all
```

### 数据导出

#### 导出为 JSON

```bash
# 导出所有数据
python network_scanner.py export --output all_data.json --format json

# 导出指定表
python network_scanner.py export --output devices.json --format json --table devices
```

#### 导出为 CSV

```bash
# 查看可用的表
python network_scanner.py export --format csv --table help

# 导出设备表
python network_scanner.py export --output devices.csv --format csv --table devices

# 导出扫描记录表
python network_scanner.py export --output scans.csv --format csv --table scan_records

# 导出告警表
python network_scanner.py export --output alerts.csv --format csv --table alerts
```

#### 生成统计报告

```bash
# 生成最近7天的报告
python network_scanner.py export --report --output report.txt

# 生成最近30天的报告
python network_scanner.py export --report --output report.txt --days 30
```

## 交互式模式命令

直接运行 `python network_scanner.py` 进入交互式模式，支持以下命令：

| 命令 | 说明 |
|------|------|
| `scan` | 扫描当前网段的在线主机 |
| `scan <网段>` | 扫描指定网段，如 `scan 192.168.1.0/24` |
| `devices` | 查看所有设备 |
| `history` | 查看扫描历史 |
| `alerts` | 查看告警 |
| `stats` | 显示统计信息 |
| `export <文件>` | 导出数据到JSON |
| `clear` | 清屏 |
| `help` | 显示帮助 |
| `exit` | 退出程序 |

## 常见问题

### 1. Windows 上无法扫描设备

**原因**: ARP 扫描在 Windows 上需要管理员权限。

**解决方法**: 
- 以管理员身份运行命令提示符或 PowerShell
- 或者使用 Python 的管理员权限运行

### 2. 扫描速度慢

**原因**: 并发线程数不足或目标设备较多。

**解决方法**:
- 增加并发线程数：`--threads 200`
- 缩小扫描端口范围

### 3. 数据库文件过大

**原因**: 长期运行产生大量记录。

**解决方法**:
- 定期导出数据后删除 `network_scanner.db` 文件
- 程序会自动创建新的数据库

### 4. 监控时无法检测到某些设备

**原因**: 某些设备可能处于休眠状态或有防火墙。

**解决方法**:
- 缩短扫描间隔：`--interval 30`
- 确保设备在线

## 模块说明

### host_scanner.py（主机扫描模块）

- `HostScanner` 类：负责 ARP 探测
- 主要方法：
  - `arp_scan(target)`: ARP 扫描指定网段
  - `get_local_ip()`: 获取本机 IP
  - `get_interface_info()`: 获取网络接口信息
  - `get_device_vendor(mac)`: 获取设备厂商

### port_scanner.py（端口扫描模块）

- `PortScanner` 类：负责端口扫描
- 主要方法：
  - `scan_single_port(target, port)`: 扫描单个端口
  - `scan_ports(target, ports)`: 扫描多个端口
  - `scan_port_range(target, start, end)`: 扫描端口范围
  - `quick_scan(target)`: 快速扫描常见端口
  - `full_scan(target)`: 全端口扫描

### database.py（数据持久化模块）

- `Database` 类：SQLite 数据库管理
- 主要表：
  - `scan_records`: 扫描记录表
  - `devices`: 设备表
  - `device_history`: 设备历史表
  - `port_scan_results`: 端口扫描结果表
  - `alerts`: 告警表
  - `settings`: 设置表

### monitor.py（实时监控模块）

- `NetworkMonitor` 类：实时监控
- 主要功能：
  - 后台线程运行
  - 设备接入/离线检测
  - 回调机制
  - 统计信息

### logger.py（日志管理模块）

- `LogManager` 类：日志管理
- 主要功能：
  - 扫描历史查看
  - 设备管理
  - 告警管理
  - 数据导出
  - 报告生成

## 扩展开发

### 添加新的扫描方式

在 `host_scanner.py` 或 `port_scanner.py` 中添加新方法。

### 添加新的导出格式

在 `logger.py` 的 `export_data` 方法中添加新格式支持。

### 自定义告警

在 `monitor.py` 中修改回调函数或扩展告警逻辑。

## 注意事项

1. **法律合规**: 仅在您拥有权限的网络中使用此工具
2. **权限要求**: ARP 扫描可能需要管理员/root 权限
3. **网络影响**: 大量扫描可能影响网络性能
4. **隐私保护**: 请遵守相关隐私法规

## 学习资源

- **Scapy 文档**: https://scapy.readthedocs.io/
- **Python 网络编程**: 了解 socket 编程
- **ARP 协议**: 学习地址解析协议工作原理
- **TCP/IP 协议**: 深入理解网络通信

## 许可证

本项目仅供学习和教学使用。

---

**如有问题或建议，请查看代码中的详细注释或参考相关文档。**
