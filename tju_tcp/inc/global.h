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

// CUBIC Congestion Control (optional module)
#ifdef ENABLE_CUBIC
#include "cubic.h"
// 注意：g_enable_cubic 在 cubic.h 中声明
#endif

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
#define MAX_DLEN 1375 	// 最大包内数据长度
#define MAX_LEN 1400 	// 最大包长度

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

// TCP 接受窗口大小
#define TCP_RECVWN_SIZE (5000*MAX_DLEN)
#define TCP_SEND_BUF_SIZE (5000*MAX_DLEN) // 发送缓冲区至少5000个MSS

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
	char received[TCP_RECVWN_SIZE];

//   received_packet_t* head;
//   char buf[TCP_RECVWN_SIZE];
//   uint8_t marked[TCP_RECVWN_SIZE];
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

// ==================== 发送窗口数据结构 ====================
typedef struct send_seg {
    uint32_t seq;
    uint32_t len;
    int acked;
    int retransmitted;
    struct timeval send_time;
    char* pkt;
    uint16_t pkt_len;
    struct send_seg* next;
} send_seg_t;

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
	uint32_t rcv_nxt;      // 下一个期望接收序列号

	uint32_t last_acked;   // 上次累计ACK的ack_num
	int dup_ack_count;     // 重复ACK计数
	uint16_t adv_window_current; // 动态通告窗口（单位：MSS个数）
	
	// 延迟ACK机制
	int delayed_ack_count;  // 已收到但未ACK的按序包数量
	int need_send_ack;      // 是否需要发送ACK标志

	// 发送窗口与乱序缓存
	send_seg_t* snd_head;        // 未确认段链表头
	uint32_t bytes_in_flight;    // 已发送未确认字节数
	ofo_node_t* ofo_root;        // 乱序链表/树根
	uint32_t recv_ofo_bytes;     // 乱序缓存占用
	uint16_t peer_adv_window_mss;// 对端通告窗口（单位MSS）
	pthread_mutex_t ofo_lock;    // 乱序缓存操作锁（保护ofo_root和recv_ofo_bytes）

	// 0窗口探测状态
	int zero_window;
	struct timeval last_probe_time;

	pthread_mutex_t send_lock; // 发送数据锁
	char* sending_buf; // 发送数据缓存区
	int sending_len; // 发送数据缓存长度

	pthread_mutex_t recv_lock; // 接收数据锁
	char* received_buf; // 接收数据缓存区
	int received_len; // 接收数据缓存长度

	pthread_cond_t wait_cond; // 可以被用来唤醒recv函数调用时等待的线程
	pthread_cond_t send_cond; // 用于唤醒因零窗口阻塞的发送线程

	window_t window; // 发送和接受窗口

	conn_queue_t accept_queue; // 连接队列（用于listen socket）- 直接嵌入结构体

	// 重传和超时机制
	struct {
		uint32_t rto;              // 重传超时时间(微秒)
		uint32_t srtt;             // 平滑RTT
		uint32_t rttvar;           // RTT方差
		retransmission_timer_t* retransmission_queue; // 重传队列头
		int retransmission_count;  // 重传队列长度
		pthread_mutex_t queue_lock;  // 重传队列线程安全保护锁
	} retransmission;

	// ==================== 拥塞控制（CUBIC - 可选模块） ====================
	#ifdef ENABLE_CUBIC
	cubic_state_t cubic_state;     // CUBIC拥塞控制状态
	uint32_t ssthresh;             // 慢启动阈值
	uint32_t cwnd;                 // 拥塞窗口（MSS units）
	uint32_t cwnd_cnt;             // 拥塞窗口增长计数器
	#endif

};

#endif