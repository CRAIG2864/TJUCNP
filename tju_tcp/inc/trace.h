#ifndef _TRACE_H_
#define _TRACE_H_

#include <stdint.h>
#include <stdio.h>
#include <sys/time.h>

/*
 * TCP Trace System
 * 用于记录TCP协议栈的关键事件，支持后续可视化分析
 * 
 * 事件格式：
 * [utctime_us] [EVENT_TYPE] key1:value1 key2:value2 ...
 * 
 * 支持的事件类型：
 * - SEND: 发送数据包 (seq, ack, flag, length)
 * - RECV: 接收数据包 (seq, ack, flag, length)
 * - CWND: 拥塞窗口变化 (type, size) [预留，暂未实现拥塞控制]
 * - RWND: 接收窗口变化 (size)
 * - SWND: 发送窗口变化 (size)
 * - RTTS: RTT统计更新 (SampleRTT, EstimatedRTT, DeviationRTT, TimeoutInterval)
 * - DELV: 数据交付到应用层 (seq, size)
 */

// Trace事件类型
typedef enum {
    TRACE_SEND = 0,
    TRACE_RECV,
    TRACE_CWND,
    TRACE_RWND,
    TRACE_SWND,
    TRACE_RTTS,
    TRACE_DELV
} trace_event_type_t;

// 拥塞控制状态（预留）
typedef enum {
    CWND_SLOW_START = 0,
    CWND_CONGESTION_AVOIDANCE = 1,
    CWND_FAST_RETRANSMIT = 2,
    CWND_TIMEOUT = 3
} cwnd_type_t;

// Trace系统初始化/清理
void trace_init(const char* filename);
void trace_close(void);

// 获取微秒级时间戳
uint64_t trace_get_timestamp_us(void);

// 事件记录函数
void trace_send(uint32_t seq, uint32_t ack, const char* flag, uint32_t length);
void trace_recv(uint32_t seq, uint32_t ack, const char* flag, uint32_t length);
void trace_cwnd(cwnd_type_t type, uint32_t cwnd_bytes, uint32_t ssthresh_bytes);
void trace_rwnd(uint32_t size);
void trace_swnd(uint32_t size);
void trace_rtts(double sample_rtt_ms, double estimated_rtt_ms, double deviation_rtt_ms, double timeout_interval_ms);
void trace_delv(uint32_t seq, uint32_t size);
void trace_cubic_event(const char* event, uint32_t cwnd_mss, uint32_t param1, uint32_t param2);

// 便捷宏（可选使用）
#define TRACE_SEND(seq, ack, flag, len) trace_send(seq, ack, flag, len)
#define TRACE_RECV(seq, ack, flag, len) trace_recv(seq, ack, flag, len)
#define TRACE_CWND(type, cwnd, ssthresh) trace_cwnd(type, cwnd, ssthresh)
#define TRACE_RWND(size) trace_rwnd(size)
#define TRACE_SWND(size) trace_swnd(size)
#define TRACE_RTTS(sample, estimated, deviation, timeout) trace_rtts(sample, estimated, deviation, timeout)
#define TRACE_DELV(seq, size) trace_delv(seq, size)

#endif // _TRACE_H_

