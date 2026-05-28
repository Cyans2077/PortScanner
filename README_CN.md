# PortScanner

一个多线程端口扫描器，支持服务识别、Banner抓取和漏洞检测。

## 功能

- TCP 和 UDP 端口扫描
- 通过 Banner 分析、主动探测和指纹匹配识别服务
- 支持多种协议的 Banner 抓取（HTTP、FTP、SSH、SMTP、MySQL、PostgreSQL、Redis、IRC、SMB 等）
- 通过 OSV API、NVD API 和本地插件检测漏洞
- 基于 ICMP ping 的主机发现
- 可自定义扫描配置（常用端口、Web服务、数据库等）
- 支持多种 IP 范围格式（如 192.168.1.1-254、192.168.1.1-192.168.1.254）
- 生成 HTML 格式扫描报告
- 基于 customtkinter 的图形界面

## 运行环境

- Python 3.8+
- Windows（使用 ipconfig 获取网络信息，ping 命令进行主机发现）
- 依赖包见 requirements.txt

## 快速开始

```
pip install -r requirements.txt
python main.py
```

### 命令行参数

```
python main.py --target 192.168.1.1 --ports 22,80,443 --tcp
python main.py --target 192.168.1.1-254 --ports all --tcp
python main.py --target 10.0.0.1 --ports 1-1024 --tcp --no-gui
```

## 项目结构

```
PortScanner/
  core/             扫描引擎和网络工具
    scanner.py      PortScanner、NetworkUtils、IP范围解析
  probes/           各协议的探测探针
    tcp.py          TCP探针定义
    udp.py          UDP探针定义
  fingerprint/      Banner解析和指纹识别
    banner.py       Banner文本组装
    binary.py       二进制协议指纹检测
    mysql.py        MySQL握手包解析
    smb.py          SMB协商解析
    netbios.py      NetBIOS会话解析
    vmware.py       VMware认证Banner解析
    version_hints.py 从Banner提取版本号
  identify/         服务识别
    service.py      从Banner提取服务名
    well_known_ports.py 端口号到服务名的映射表
  vuln/             漏洞检测
    vulndb.py       OSV和NVD API集成
    identity.py     软件身份解析管线
    plugins.py      本地漏洞检测插件
    cpe_map.py      CPE厂商和产品映射
  ui/               图形界面
    gui.py          基于customtkinter的界面
  report/           HTML报告生成
    report.py       报告生成器
  main.py           程序入口
```

## 工作原理

1. 通过 ipconfig 或 UDP socket 路由获取本机IP和子网掩码
2. 对IP和掩码做按位运算，算出子网范围
3. 多线程 ICMP ping 发现存活主机
4. 对每个主机，使用线程池扫描端口
5. 对开放端口，使用协议特定的探针抓取 Banner
6. 从 Banner、指纹或端口号识别服务
7. 解析软件身份（产品名和版本号）
8. 查询 OSV 和 NVD API 获取已知漏洞
9. 运行本地插件做行为级漏洞检测
10. 生成 HTML 格式的扫描报告

## 使用的公开API

- OSV API (osv.dev) - 开源漏洞数据库，无需密钥
- NVD API (nvd.nist.gov) - 美国国家漏洞数据库，无需密钥

## 许可证

MIT
