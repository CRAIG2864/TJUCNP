#ifndef _RETRANSMISSION_H_
#define _RETRANSMISSION_H_

#include <sys/time.h>
#include <stdint.h>
#include <stdlib.h>

// 前向声明
typedef struct tju_tcp tju_tcp_t;

// 重传定时器结构体
typedef struct retransmission_timer {
    uint32_t seq_num;           // 需要重传的数据包序列号
    struct timeval send_time;   // 发送时间
    struct timeval timeout;     // 超时时间
    int retries;               // 重试次数
    char* packet_data;         // 包数据
    int packet_len;            // 包长度
    struct retransmission_timer* next; // 链表下一个节点
} retransmission_timer_t;

// RTT估计结构体
typedef struct {
    uint32_t srtt;             // 平滑RTT
    uint32_t rttvar;           // RTT方差
    uint32_t rto;              // 重传超时时间
} rtt_estimator_t;

// 函数声明
void init_retransmission_timer(tju_tcp_t* sock);
void add_retransmission_timer(tju_tcp_t* sock, uint32_t seq_num, char* packet, int len);
void check_retransmission_timeouts(tju_tcp_t* sock);

// RTT估计（符合RFC6298标准）
void update_rtt(tju_tcp_t* sock, uint32_t rtt_sample);

// ACK处理：移除已确认的重传定时器（实现Karn算法：只对首次发送的包计算RTT）
void handle_packet_ack(tju_tcp_t* sock, uint32_t ack_num);

// 全局重传线程初始化
void start_global_retransmission_thread(void);

// 检查指定序列号的定时器是否已存在
int retransmission_timer_exists(tju_tcp_t* sock, uint32_t seq_num);

#endif
