#ifndef _RETRANSMISSION_H_
#define _RETRANSMISSION_H_

#include "global.h"
#include "tju_tcp.h"

// 重传定时器结构体
typedef struct {
    uint32_t seq_num;           // 需要重传的数据包序列号
    struct timeval send_time;   // 发送时间
    struct timeval timeout;     // 超时时间
    int retries;               // 重试次数
    char* packet_data;         // 包数据
    int packet_len;            // 包长度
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

#endif
