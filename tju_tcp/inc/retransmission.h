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
    int is_fast_retx; // 是否是快速重传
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
void update_rtt(tju_tcp_t* sock, uint32_t rtt_sample);
void handle_packet_ack(tju_tcp_t* sock, uint32_t ack_num);

// 新增：按累计ACK范围批量移除已确认的定时器
void handle_packet_ack_by_range(tju_tcp_t* sock, uint32_t ack_num);

#endif
