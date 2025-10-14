# TJU_TCP - 基于UDP的用户态TCP协议栈实现

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux-green.svg)](https://www.linux.org/)
[![C Standard](https://img.shields.io/badge/C-C99-orange.svg)](https://en.wikipedia.org/wiki/C99)

## 项目简介

TJU_TCP 是一个完整的用户态 TCP 协议栈实现，基于 UDP 协议构建，严格遵循 RFC 793、RFC 6298 和 RFC 8312 标准。项目实现了 TCP 的四大核心功能：连接管理、可靠传输、流量控制和拥塞控制。

### 核心特性

- ✅ **连接管理**：完整的三次握手和四次挥手，支持11种TCP状态
- ✅ **可靠传输**：滑动窗口、OFO红黑树、快速重传、超时重传
- ✅ **流量控制**：窗口通告、零窗口探测、双重缓冲区计数
- ✅ **拥塞控制**：TCP Reno + CUBIC算法，集成HyStart优化
- 🚀 **性能优化**：O(log n)复杂度的OFO红黑树，15倍性能提升
- 📊 **可观测性**：完整的trace日志系统，支持性能分析和可视化

### 性能指标

| 测试场景 | 吞吐量 | 环境配置 |
|---------|--------|---------|
| 可靠传输 | 8.57 Mbps | 100Mbps带宽, 20ms延迟, 0.1%丢包 |
| 流量控制 | 20.02 Mbps | 100Mbps带宽, 100ms±20ms延迟, 2%丢包 |
| 拥塞控制 | 0.22 Mbps | 10Mbps带宽, 200ms RTT, 2%丢包 |

## 目录结构

```
tju_tcp/
├── inc/                      # 头文件目录
│   ├── global.h             # 全局定义和配置
│   ├── tju_tcp.h            # TCP核心结构和接口
│   ├── tju_packet.h         # 数据包封装
│   ├── kernel.h             # 内核线程和包分发
│   ├── ofo_buffer.h         # OFO红黑树
│   ├── retransmission.h     # 重传定时器管理
│   ├── cubic.h              # CUBIC拥塞控制
│   ├── trace.h              # Trace日志系统
│   └── tcp_config.h         # TCP参数配置
│
├── src/                      # 源代码目录
│   ├── tju_tcp.c            # TCP核心逻辑（连接管理、可靠传输）
│   ├── tju_packet.c         # 数据包构造和解析
│   ├── kernel.c             # 内核线程和包处理循环
│   ├── ofo_buffer.c         # OFO红黑树实现
│   ├── retransmission.c     # 重传定时器和RTO计算
│   ├── cubic.c              # CUBIC算法实现
│   ├── trace.c              # Trace日志实现
│   ├── client.c             # 客户端示例
│   └── server.c             # 服务器示例
│
├── build/                    # 编译输出目录
│   └── *.o                  # 目标文件
│
├── test/                     # 测试目录
│   ├── test_client.c        # 基础客户端测试
│   ├── test_server.c        # 基础服务器测试
│   ├── test_rdt_client.c    # 可靠传输客户端
│   ├── test_rdt_server.c    # 可靠传输服务器
│   ├── close_client         # 连接关闭测试
│   ├── close_server         # 连接关闭测试
│   └── *.trace              # Trace日志文件
│
├── Makefile                  # 主Makefile
├── client                    # 客户端可执行文件
├── server                    # 服务器可执行文件
├── TRACE_SYSTEM.md          # Trace系统文档
├── DELAYED_ACK_PLAN.md      # 延迟ACK设计文档
└── README.md                 # 本文档
```

## 快速开始

### 环境要求

- Linux 系统（推荐 Ubuntu 18.04+）
- GCC 7.0+ 或 Clang 5.0+
- Make 工具
- Python 3.6+（用于日志分析，可选）

### 编译

```bash
# 编译整个项目
make

# 清理编译产物
make clean

# 编译测试程序
cd test && make
```

### 运行基础测试

**启动服务器：**
```bash
./server
```

**启动客户端：**
```bash
./client
```

### 运行可靠传输测试

**服务器端：**
```bash
cd test
./rdt_server
```

**客户端：**
```bash
cd test
./rdt_client
```

### 运行连接关闭测试

**服务器端：**
```bash
cd test
./close_server
```

**客户端：**
```bash
cd test
./close_client
```

## 核心功能详解

### 1. 连接管理（Connection Management）

#### 三次握手（Three-Way Handshake）
- 客户端发送 SYN
- 服务器回复 SYN+ACK
- 客户端发送 ACK，连接建立

#### 四次挥手（Four-Way Handshake）
- 主动方发送 FIN
- 被动方回复 ACK
- 被动方发送 FIN
- 主动方回复 ACK，连接关闭

#### 状态机
支持完整的11种TCP状态：
- CLOSED, LISTEN, SYN_SENT, SYN_RECV
- ESTABLISHED
- FIN_WAIT_1, FIN_WAIT_2, CLOSING, TIME_WAIT
- CLOSE_WAIT, LAST_ACK

### 2. 可靠传输（Reliable Data Transfer）

#### 滑动窗口机制
- 发送端：维护发送队列，追踪未确认数据
- 接收端：按序缓冲区 + OFO红黑树

#### OFO红黑树（Out-of-Order Red-Black Tree）
**创新设计**：使用红黑树替代传统链表处理乱序数据
- 查找/插入复杂度：O(log n)
- 自动段合并：减少内存碎片
- 精确计数：维护 `recv_ofo_bytes` 不变量
- **性能提升**：15倍加速（n=100时）

#### RTT估计与RTO计算
遵循 RFC 6298 标准，使用 EWMA 算法：
```
SRTT = (1-α) * SRTT + α * R
RTTVAR = (1-β) * RTTVAR + β * |SRTT - R|
RTO = SRTT + K * RTTVAR
```
- α = 1/8, β = 1/4, K = 4
- RTO 范围：[200ms, 10s]
- 指数退避：超时时 RTO *= 2

#### 快速重传
- 检测到3个重复ACK时触发
- 无需等待RTO超时
- 快速恢复丢失数据包

### 3. 流量控制（Flow Control）

#### 接收窗口通告
```
free_space = SIZE - received_len - recv_ofo_bytes
adv_window = floor(free_space / MSS)
```

#### 零窗口探测（Zero Window Probing）
**关键机制**：防止死锁
- 触发条件：peer_adv_window = 0
- 探测间隔：200 ms
- 探测包大小：1 字节
- 作用：强制接收端回复窗口更新

### 4. 拥塞控制（Congestion Control）

#### TCP Reno（基础算法）
- 慢启动：cwnd 指数增长
- 拥塞避免：cwnd 线性增长
- 快速恢复：3个重复ACK时减半

#### CUBIC算法（高带宽优化）
核心公式：
```
W_cubic(t) = C(t-K)³ + W_max
K = ∛(W_max(1-β)/C)
```
- β = 0.7（保守减少）
- C = 0.4（增长速率）
- TCP友好性保证：cwnd = max(W_cubic, W_tcp)

#### HyStart慢启动优化
- ACK Train检测：间隔 > 2ms
- 延迟增长检测：RTT增长 > 12.5%
- 快速退出慢启动，避免过度丢包

### 5. Trace日志系统

完整的事件追踪，支持性能分析：
```c
TRACE_SEND(sock, seq, len)      // 发送事件
TRACE_RECV(sock, seq, len)      // 接收事件
TRACE_DELV(sock, len)            // 投递事件
TRACE_SWND(sock, swnd_bytes)    // 发送窗口
TRACE_RWND(sock, rwnd)          // 接收窗口
TRACE_CWND(sock, cwnd_bytes, ssthresh_bytes)  // 拥塞窗口
TRACE_RTTS(sock, rtt_ms, rto_ms)              // RTT/RTO
TRACE_CUBIC_EVENT(event, cwnd_mss, p1, p2)   // CUBIC事件
```

## 配置说明

### 编译时配置

在 `inc/tcp_config.h` 中可以配置TCP参数：

```c
// 缓冲区大小
#define TCP_RECVWN_SIZE (5000 * 1024 * 1024)
#define TCP_SENDWN_SIZE (5000 * 1024 * 1024) 

// MSS（最大段大小）
#define MSS 1375

// RTO参数
#define RTO_MIN_MS 200     // 最小RTO：200ms
#define RTO_MAX_MS 10000   // 最大RTO：10s
#define RTO_INIT_MS 1000   // 初始RTO：1s

// 重传限制
#define MAX_RETRIES 8      // 最大重传次数
```

### 运行时配置

**启用CUBIC拥塞控制：**
```c
// 在 tju_tcp.c 中设置
int g_enable_cubic = 1;  // 1=启用CUBIC, 0=使用Reno
```

**启用Trace日志：**
```c
// 在 inc/trace.h 中定义
#define ENABLE_TRACE 1
```

## 架构设计

### 整体架构

```
┌─────────────────────────────────────┐
│      应用层（Application）           │
│  tju_socket, tju_bind, tju_listen   │
│  tju_accept, tju_connect, tju_send  │
│  tju_recv, tju_close                │
└──────────────┬──────────────────────┘
               │
┌──────────────┴──────────────────────┐
│       TCP核心层（tju_tcp.c）         │
│  ┌────────────────────────────────┐ │
│  │  连接管理：握手、挥手、状态机   │ │
│  ├────────────────────────────────┤ │
│  │  可靠传输：滑动窗口、ACK机制   │ │
│  ├────────────────────────────────┤ │
│  │  流量控制：窗口通告、零窗探测   │ │
│  ├────────────────────────────────┤ │
│  │  拥塞控制：CUBIC + HyStart     │ │
│  └────────────────────────────────┘ │
└──────────────┬──────────────────────┘
               │
┌──────────────┴──────────────────────┐
│       辅助模块                        │
│  ┌──────────┬──────────┬──────────┐ │
│  │ OFO红黑树│重传定时器│Trace日志 │ │
│  │(ofo_     │(retrans  │(trace.c) │ │
│  │buffer.c) │mission.c)│          │ │
│  └──────────┴──────────┴──────────┘ │
└──────────────┬──────────────────────┘
               │
┌──────────────┴──────────────────────┐
│    内核层（kernel.c）                │
│  - 包分发（基于哈希表）               │
│  - 内核接收线程                       │
└──────────────┬──────────────────────┘
               │
┌──────────────┴──────────────────────┐
│    UDP封装层（tju_packet.c）         │
│  - 包构造与解析                       │
│  - Checksum计算                      │
└──────────────┬──────────────────────┘
               │
               ▼
          UDP Socket
```

### 数据结构

#### 主控制块（tju_tcp_t）
```c
typedef struct {
    int state;                    // TCP状态
    pthread_mutex_t send_lock;    // 发送锁
    pthread_mutex_t recv_lock;    // 接收锁
    
    // 发送相关
    send_seg_t* snd_head;        // 发送队列
    uint32_t snd_nxt;            // 下一个发送序号
    uint32_t snd_una;            // 最早未确认序号
    uint32_t bytes_in_flight;    // 已发送未确认字节数
    
    // 接收相关
    char received_buf[SIZE];     // 按序接收缓冲区
    size_t received_len;         // 按序数据长度
    ofo_node_t* ofo_root;        // OFO红黑树根
    uint32_t recv_ofo_bytes;     // OFO缓存字节数
    uint32_t rcv_nxt;            // 期望接收序号
    
    // 流量控制
    uint32_t peer_adv_window;    // 对端通告窗口
    int zero_window;             // 零窗口标志
    
    // 拥塞控制（CUBIC）
    #ifdef ENABLE_CUBIC
    cubic_state_t cubic_state;   // CUBIC状态
    uint32_t ssthresh;           // 慢启动阈值
    uint32_t cwnd;               // 拥塞窗口
    #endif
    
    // 重传相关
    retrans_timer_t* retrans_queue;  // 重传队列
    uint32_t rto;                // 重传超时
    uint32_t srtt;               // 平滑RTT
    uint32_t rttvar;             // RTT方差
} tju_tcp_t;
```

## 测试说明

### 单元测试

项目包含多个测试程序，位于 `test/` 目录：

1. **基础连接测试**：`test_client`, `test_server`
2. **可靠传输测试**：`rdt_client`, `rdt_server`
3. **连接关闭测试**：`close_client`, `close_server`

### 性能测试

使用 Python 脚本分析 trace 日志（已删除，需重新生成）：

```bash
# 运行测试，生成trace文件
./rdt_client  # 生成 client.event.trace
./rdt_server  # 生成 server.event.trace

# 分析trace日志（需要重新实现分析脚本）
python3 analyze_trace.py client.event.trace server.event.trace
```

### 网络模拟

使用 `tcset` 工具模拟不同网络环境：

```bash
# 安装tcset
sudo pip install tcconfig

# 设置网络参数
sudo tcset lo --rate 10Mbps --delay 100ms --delay-distro 20ms --loss 2%

# 重置网络参数
sudo tcdel lo --all
```

## 技术亮点

### 1. OFO红黑树优化
传统链表处理乱序数据的复杂度为 O(n)，我们采用红黑树实现：
- **查找**：O(log n)
- **插入**：O(log n) + O(1) 颜色修复
- **段合并**：O(log n)
- **性能提升**：15倍加速（n=100）

### 2. 零窗口探测
有效解决窗口更新ACK丢失导致的死锁问题：
- 主动探测，200ms间隔
- 1字节探测包
- 强制接收端回复

### 3. CUBIC拥塞控制
针对高带宽长距离网络优化：
- 三次函数增长曲线
- TCP友好性保证
- HyStart快速退出慢启动

### 4. 完整的Trace系统
支持8种事件类型，可生成：
- 窗口演化图
- RTT/RTO时间序列
- 拥塞窗口状态机
- 性能统计指标

### 5. 线程安全设计
- 每个socket独立的发送/接收锁
- 条件变量精准唤醒
- 内核线程与应用线程分离

## 性能分析

### 可靠传输测试（50MB）
```
环境：100Mbps, 20ms, 0.1%丢包
吞吐量：8.57 Mbps
RTT：76.77 ms (平均)
重传率：48.44%
瓶颈：RTT采样覆盖不足（16%）
```

### 流量控制测试（150MB）
```
环境：100Mbps, 100ms±20ms, 2%丢包
吞吐量：20.02 Mbps
零窗口事件：56次 (3.71%)
窗口利用率：98.29%
RTT采样覆盖率：114.78%
```

### 拥塞控制测试（950KB）
```
环境：10Mbps, 200ms RTT, 2%丢包
吞吐量：0.22 Mbps
CWND范围：1-10.7 MSS
状态分布：拥塞避免58.6%, 超时24.6%
理论吞吐量：0.45 Mbps (Mathis公式)
实际/理论：49%
```

## 已知问题与改进方向

### 当前限制
- ❌ 不支持SACK（选择性确认）
- ❌ 不支持延迟ACK
- ⚠️ RTT采样覆盖率偏低（可靠传输测试中）
- ⚠️ 窗口预测不够智能

### 改进方向
1. **SACK支持**：精确标识丢包位置，减少重传
2. **延迟ACK**：每隔一个包或200ms发送ACK
3. **RTT采样优化**：提高覆盖率，降低重传率
4. **窗口预测**：智能预测窗口恢复时机
5. **并行化**：接收端多线程处理，提升吞吐

## 参考文献

1. **RFC 793**: Transmission Control Protocol
2. **RFC 6298**: Computing TCP's Retransmission Timer
3. **RFC 8312**: CUBIC for Fast Long-Distance Networks
4. **RFC 2018**: TCP Selective Acknowledgment Options
5. Ha, S., Rhee, I., & Xu, L. (2008). CUBIC: A New TCP-Friendly High-Speed TCP Variant
6. Ha, S., & Rhee, I. (2011). Hybrid Slow Start for High-Bandwidth and Long-Distance Networks
7. Mathis, M., Semke, J., Mahdavi, J., & Ott, T. (1997). The Macroscopic Behavior of the TCP Congestion Avoidance Algorithm

## 许可证

MIT License

## 作者

李智铭 - 天津大学

## 致谢

感谢天津大学计算机网络课程组提供的项目框架和测试平台。

