#ifndef _GLOBAL_H_
#define _GLOBAL_H_

#include <netinet/in.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/select.h>
#include <arpa/inet.h>

// 单位是byte
#define SIZE32 4
#define SIZE16 2
#define SIZE8  1

// 一些Flag
#define NO_FLAG 0
#define NO_WAIT 1
#define TIMEOUT 2
#define TRUE 1
#define FALSE 0

// 定义最大包长 防止IP层分片
#define MAX_DLEN 1375	// 最大包长度（MSS，包含包头+数据）
#define MAX_LEN 1400 	// 最大包长度（与MSS相同）
#define MAX_DATA_PER_SEG (MAX_DLEN - DEFAULT_HEADER_LEN - 2)  // 实际数据载荷（减去头部和2字节校验）

// IP地址配置 - 方便本地和线上环境切换
//#define CLIENT_IP "172.17.0.5"    // 线上客户端IP
//#define SERVER_IP "172.17.0.6"    // 线上服务端IP
// 本地环境使用：
#define CLIENT_IP "172.17.0.2"
#define SERVER_IP "172.17.0.3"

// TCP socket 状态定义
#define CLOSED 0
#define LISTEN 1
#define SYN_SENT 2
#define SYN_RECV 3
#define ESTABLISHED 4
#define FIN_WAIT_1 5
#define FIN_WAIT_2 6
#define CLOSE_WAIT 7
#define CLOSING 8
#define LAST_ACK 9
#define TIME_WAIT 10

// TCP 拥塞控制状态
#define SLOW_START 0
#define CONGESTION_AVOIDANCE 1
#define FAST_RECOVERY 2

// 拥塞控制常量 (标准RFC实现)
#define INITIAL_CWND_MSS 10         // 初始拥塞窗口：10个MSS (RFC 6928标准)
#define INITIAL_SSTHRESH_MSS 65535  // 初始慢启动阈值：无限大 (RFC 5681标准)
#define MAX_CWND_MSS 256            // 最大拥塞窗口：256个MSS (中等合理上限)
#define DUPLICATE_ACK_THRESHOLD 3   // 快速重传阈值：3个重复ACK

// 标准TCP常量
#define FAST_CONVERGENCE_BETA 512   // 快速收敛因子: 0.5*1024 (RFC 5681标准)

// Socket角色定义
#define SOCKET_ROLE_UNDEFINED 0
#define SOCKET_ROLE_CLIENT 1
#define SOCKET_ROLE_SERVER 2

// TCP 缓冲区大小 (任务强制要求：至少5000个MSS)
#define TCP_SEND_BUF_SIZE (5000*MAX_DLEN)    // 发送缓冲区：5000 MSS (约6.875MB)
#define TCP_RECV_BUF_SIZE (5000*MAX_DLEN)    // 接收缓冲区：5000 MSS (约6.875MB)

// TCP 窗口大小 (流控制协议) - 中等设置
#define TCP_RECV_WINDOW_SIZE (256*1024)      // 接收窗口：256KB (中等窗口大小)
#define TCP_RECV_WINDOW_MSS (TCP_RECV_WINDOW_SIZE/MAX_DLEN)  // 转换为MSS单位 (~186 MSS)

// 前向声明 - 解决循环依赖问题
typedef struct tju_tcp tju_tcp_t;

typedef struct {
	uint32_t ip;
	uint16_t port;
} tju_sock_addr;

// TCP 发送窗口
// 注释的内容如果想用就可以用 不想用就删掉 仅仅提供思路和灵感
typedef struct {
	uint16_t window_size;

//   uint32_t base;
//   uint32_t nextseq;
//   uint32_t estmated_rtt;
//   int ack_cnt;
//   pthread_mutex_t ack_cnt_lock;
//   struct timeval send_time;
//   struct timeval timeout;
//   uint16_t rwnd; 
//   int congestion_status;
//   uint16_t cwnd; 
//   uint16_t ssthresh; 
} sender_window_t;

// TCP 接受窗口
// 注释的内容如果想用就可以用 不想用就删掉 仅仅提供思路和灵感
typedef struct {
	char received[TCP_RECV_BUF_SIZE];

//   received_packet_t* head;
//   char buf[TCP_RECV_BUF_SIZE];
//   uint8_t marked[TCP_RECV_BUF_SIZE];
//   uint32_t expect_seq;
} receiver_window_t;

// TCP 窗口 每个建立了连接的TCP都包括发送和接受两个窗口
typedef struct {
	sender_window_t* wnd_send;
  	receiver_window_t* wnd_recv;
} window_t;

// 前向声明
typedef struct tju_tcp tju_tcp_t;
typedef struct retransmission_timer retransmission_timer_t;
// 前向声明 发送/乱序节点（在tju_tcp.c中定义）
typedef struct send_seg send_seg_t;
typedef struct ofo_node ofo_node_t;

// 连接队列结构体
#define MAX_CONN_QUEUE 16
typedef struct conn_queue {
    tju_tcp_t* connections[MAX_CONN_QUEUE];  // 现在可以使用tju_tcp_t了
    int front;
    int rear;
    int count;
    pthread_mutex_t queue_lock;
    pthread_cond_t queue_cond;
} conn_queue_t;

// 拥塞控制状态管理
typedef struct {
    uint32_t cwnd;              // 拥塞窗口(字节)
    uint32_t ssthresh;          // 慢启动阈值(字节)
    int state;                  // 拥塞控制状态
    int duplicate_acks;         // 重复ACK计数
    uint32_t recover_seq;       // 快速恢复模式的恢复序列号
    double cwnd_credit;         // 拥塞避免阶段的窗口增量信用
    uint32_t last_cwnd_reduction; // 上次窗口缩减时间（防止同一RTT内多次缩减）
    pthread_mutex_t cc_lock;    // 拥塞控制状态锁
} congestion_control_t;

// TJU_TCP 结构体 保存TJU_TCP用到的各种数据
struct tju_tcp {
	int state; // TCP的状态

	tju_sock_addr bind_addr; // 存放bind和listen时该socket绑定的IP和端口
	tju_sock_addr established_local_addr; // 存放建立连接后 本机的 IP和端口
	tju_sock_addr established_remote_addr; // 存放建立连接后 连接对方的 IP和端口

	// 序列号管理
	uint32_t client_seq;   // 客户端初始序列号
	uint32_t server_seq;   // 服务端初始序列号
	uint32_t client_nextseq; // 客户端下一个发送序列号
	uint32_t server_nextseq; // 服务端下一个发送序列号

	// 通用序列号与ACK状态（便于累计ACK与分片）
	uint32_t snd_una;      // 最早未确认
	uint32_t snd_nxt;      // 下一个待发送
	uint32_t iss;          // 本端初始发送序号
	uint32_t rcv_nxt;      // 期望接收的下一个序号
	uint32_t irs;          // 对端初始发送序号
	uint32_t last_acked;   // 上次累计ACK的ack_num
	int dup_ack_count;     // 重复ACK计数
	uint16_t adv_window_current; // 动态通告窗口（单位：MSS个数）

	// 发送窗口与乱序缓存
	send_seg_t* snd_head;        // 未确认段链表头
	uint32_t bytes_in_flight;    // 已发送未确认字节数
	ofo_node_t* ofo_root;        // 乱序链表/树根
	uint32_t recv_ofo_bytes;     // 乱序缓存占用
	uint16_t peer_adv_window_mss;// 对端通告窗口（单位MSS）

	// 零窗口状态标志（兼容现有代码）
	int zero_window;

	// Socket角色标识（0=未定义，1=客户端，2=服务端）
	int socket_role;

	// 流量控制等待计数（防死锁）
	int flow_ctrl_wait_count;
	
	// 日志优化变量（避免静态变量竞态条件）
	uint16_t last_adv_window;       // 上次通告窗口
	uint32_t last_effective_window; // 上次有效发送窗口

	pthread_mutex_t send_lock; // 发送数据锁
	char* sending_buf; // 发送数据缓存区
	int sending_len; // 发送数据缓存长度

	pthread_mutex_t recv_lock; // 接收数据锁
	char* received_buf; // 接收数据缓存区
	int received_len; // 接收数据缓存长度

	pthread_cond_t wait_cond; // 可以被用来唤醒recv函数调用时等待的线程

	window_t window; // 发送和接受窗口

	conn_queue_t accept_queue; // 连接队列（用于listen socket）- 直接嵌入结构体

	// 重传和超时机制
	struct {
		uint32_t rto;              // 重传超时时间(微秒)
		uint32_t srtt;             // 平滑RTT
		uint32_t rttvar;           // RTT方差
		retransmission_timer_t* retransmission_queue; // 重传队列头
		int retransmission_count;  // 重传队列长度
		pthread_mutex_t lock;      // 重传队列互斥锁
	} retransmission;

	// 零窗口探测机制
	struct {
		int probe_active;          // 是否正在进行零窗口探测
		struct timeval next_probe_time; // 下次探测时间
		int probe_interval_ms;     // 当前探测间隔(毫秒)
		uint32_t probe_seq;        // 探测包序列号
		int probe_retries;         // 探测重试次数
	} zero_window_probe;

	// 拥塞控制机制
	congestion_control_t congestion_control;

	// 发送缓冲区管理（异步发送支持）
	pthread_mutex_t send_buf_lock;          // 发送缓冲区锁
	uint32_t send_buf_head;                 // 下一个发送位置
	uint32_t send_buf_tail;                 // 下一个写入位置  
	uint32_t send_buf_data_len;             // 缓冲区中数据长度
	pthread_cond_t send_buf_not_full;       // 缓冲区非满条件变量
	pthread_cond_t send_buf_not_empty;      // 缓冲区非空条件变量
	pthread_t send_thread;                  // 发送线程ID
	int send_thread_running;                // 发送线程运行标记

};

#endif