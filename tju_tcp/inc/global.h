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
#include <string.h>
#include <unistd.h>
#include "global.h"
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
#define MAX_DLEN 1375 	// 最大包内数据长度
#define MAX_LEN 1400 	// 最大包长度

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

// TCP 连接关闭参数
#define MSL 60                    // Maximum Segment Lifetime (秒)
#define TIME_WAIT_TIMEOUT (2*MSL) // TIME_WAIT状态超时时间（2MSL = 120秒）
#define FIN_WAIT_TIMEOUT 60       // FIN_WAIT_2状态最大等待时间（秒）

// TCP 接受窗口大小
#define TCP_RECVWN_SIZE 32*MAX_DLEN // 比如最多放32个满载数据包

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

// Accept队列结构 - 用于LISTEN socket维护已完成连接的队列
#define ACCEPT_QUEUE_SIZE 32
typedef struct {
	void* conn_queue[ACCEPT_QUEUE_SIZE];  // 存储tju_tcp_t*指针
	int queue_head;
	int queue_tail;
	int queue_size;
	pthread_mutex_t queue_lock;
	pthread_cond_t queue_cond;  // 队列非空时唤醒accept
} accept_queue_t;

typedef struct {
	uint32_t ip;
	uint16_t port;
} tju_sock_addr;


// TJU_TCP 结构体 保存TJU_TCP用到的各种数据
typedef struct {
	int state; // TCP的状态

	tju_sock_addr bind_addr; // 存放bind和listen时该socket绑定的IP和端口
	tju_sock_addr established_local_addr; // 存放建立连接后 本机的 IP和端口
	tju_sock_addr established_remote_addr; // 存放建立连接后 连接对方的 IP和端口

	// ========== RFC 793 序列号管理变量 ==========
	uint32_t ISS;        // Initial Send Sequence Number
	uint32_t IRS;        // Initial Receive Sequence Number
	uint32_t SND_UNA;    // Send Unacknowledged
	uint32_t SND_NXT;    // Send Next
	uint32_t RCV_NXT;    // Receive Next
	// ===========================================

	// Accept队列 (仅LISTEN状态的socket使用)
	accept_queue_t* accept_queue;

	// 对于SYN_RECV状态的连接，指向对应的LISTEN socket
	void* parent_listen_sock;  // 实际类型是tju_tcp_t*

	// 连接关闭控制
	int fin_sent;              // 是否已发送FIN（0=未发送，1=已发送）
	int fin_acked;             // FIN是否已被确认（0=未确认，1=已确认）
	uint32_t FIN_SEQ;          // 发送的FIN序列号
	struct timeval close_time; // 进入TIME_WAIT的时间

	pthread_mutex_t send_lock; // 发送数据锁
	char* sending_buf; // 发送数据缓存区
	int sending_len; // 发送数据缓存长度

	pthread_mutex_t recv_lock; // 接收数据锁
	char* received_buf; // 接收数据缓存区
	int received_len; // 接收数据缓存长度

	pthread_cond_t wait_cond; // 可以被用来唤醒recv函数调用时等待的线程

	window_t window; // 发送和接受窗口

} tju_tcp_t;

#endif