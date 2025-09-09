#include "retransmission.h"
#include <stdlib.h>
#include <string.h>

// 初始化重传定时器
void init_retransmission_timer(tju_tcp_t* sock) {
    // 初始化RTT估计器
    rtt_estimator_t* rtt = (rtt_estimator_t*)malloc(sizeof(rtt_estimator_t));
    rtt->srtt = 0;
    rtt->rttvar = 0;
    rtt->rto = 1000000; // 初始RTO为1秒 (微秒)

    // 这里可以添加到socket结构体中，需要扩展socket结构体
    // sock->rtt_estimator = rtt;
}

// 添加重传定时器
void add_retransmission_timer(tju_tcp_t* sock, uint32_t seq_num, char* packet, int len) {
    retransmission_timer_t* timer = (retransmission_timer_t*)malloc(sizeof(retransmission_timer_t));

    timer->seq_num = seq_num;
    timer->retries = 0;
    timer->packet_data = (char*)malloc(len);
    memcpy(timer->packet_data, packet, len);
    timer->packet_len = len;

    // 设置发送时间和超时时间
    gettimeofday(&timer->send_time, NULL);

    // 设置超时时间为当前时间 + RTO
    timer->timeout = timer->send_time;
    timer->timeout.tv_usec += 1000000; // 1秒超时 (可以从RTT估计器获取)

    // 将定时器添加到socket的重传队列中
    // 这里需要实现一个定时器队列的数据结构
}

// 检查重传超时
void check_retransmission_timeouts(tju_tcp_t* sock) {
    struct timeval current_time;
    gettimeofday(&current_time, NULL);

    // 遍历重传队列，检查是否有超时的包
    // 如果有超时，重传该包并增加重试次数
    // 如果重试次数超过阈值，可能需要断开连接
}

// 更新RTT估计
void update_rtt(tju_tcp_t* sock, uint32_t rtt_sample) {
    // 根据RFC6298更新RTT估计
    // SRTT = (1 - α) * SRTT + α * RTT_SAMPLE
    // RTTVAR = (1 - β) * RTTVAR + β * |SRTT - RTT_SAMPLE|
    // RTO = SRTT + 4 * RTTVAR

    // 这里需要访问socket的RTT估计器
}

// 处理ACK确认
void handle_packet_ack(tju_tcp_t* sock, uint32_t ack_num) {
    // 从重传队列中移除已确认的包
    // 更新RTT估计
    // 可能触发新的数据发送（滑动窗口移动）
}
