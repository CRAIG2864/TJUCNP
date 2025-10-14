#include "trace.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <pthread.h>
#include <sys/time.h>

// 全局trace文件和锁
static FILE* g_trace_file = NULL;
static pthread_mutex_t g_trace_lock = PTHREAD_MUTEX_INITIALIZER;

/*
 * 初始化trace系统
 * filename: trace文件路径
 */
void trace_init(const char* filename) {
    pthread_mutex_lock(&g_trace_lock);
    if (g_trace_file != NULL) {
        fclose(g_trace_file);
    }
    g_trace_file = fopen(filename, "w");
    if (g_trace_file == NULL) {
        fprintf(stderr, "[TRACE] Failed to open trace file: %s\n", filename);
    } else {
        fprintf(stderr, "[TRACE] Trace system initialized: %s\n", filename);
    }
    pthread_mutex_unlock(&g_trace_lock);
}

/*
 * 关闭trace系统
 */
void trace_close(void) {
    pthread_mutex_lock(&g_trace_lock);
    if (g_trace_file != NULL) {
        fclose(g_trace_file);
        g_trace_file = NULL;
        fprintf(stderr, "[TRACE] Trace system closed.\n");
    }
    pthread_mutex_unlock(&g_trace_lock);
}

/*
 * 获取微秒级时间戳
 */
uint64_t trace_get_timestamp_us(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000 + (uint64_t)tv.tv_usec;
}

/*
 * 内部函数：写入trace记录
 */
static void trace_write(const char* format, ...) {
    pthread_mutex_lock(&g_trace_lock);
    if (g_trace_file != NULL) {
        va_list args;
        va_start(args, format);
        vfprintf(g_trace_file, format, args);
        va_end(args);
        fflush(g_trace_file);  // 立即刷新，确保数据不丢失
    }
    pthread_mutex_unlock(&g_trace_lock);
}

/*
 * 记录SEND事件
 */
void trace_send(uint32_t seq, uint32_t ack, const char* flag, uint32_t length) {
    uint64_t ts = trace_get_timestamp_us();
    trace_write("%lu SEND seq:%u ack:%u flag:%s length:%u\n", ts, seq, ack, flag, length);
}

/*
 * 记录RECV事件
 */
void trace_recv(uint32_t seq, uint32_t ack, const char* flag, uint32_t length) {
    uint64_t ts = trace_get_timestamp_us();
    trace_write("%lu RECV seq:%u ack:%u flag:%s length:%u\n", ts, seq, ack, flag, length);
}

/*
 * 记录CWND事件
 * type: 拥塞控制状态 (0=慢启动, 1=拥塞避免, 2=快速重传, 3=超时)
 * cwnd_bytes: 拥塞窗口大小（字节）
 * ssthresh_bytes: 慢启动阈值（字节）
 */
void trace_cwnd(cwnd_type_t type, uint32_t cwnd_bytes, uint32_t ssthresh_bytes) {
    uint64_t ts = trace_get_timestamp_us();
    trace_write("%lu CWND type:%d cwnd:%u ssthresh:%u\n", 
                ts, (int)type, cwnd_bytes, ssthresh_bytes);
}

/*
 * 记录RWND事件
 */
void trace_rwnd(uint32_t size) {
    uint64_t ts = trace_get_timestamp_us();
    trace_write("%lu RWND size:%u\n", ts, size);
}

/*
 * 记录SWND事件
 */
void trace_swnd(uint32_t size) {
    uint64_t ts = trace_get_timestamp_us();
    trace_write("%lu SWND size:%u\n", ts, size);
}

/*
 * 记录RTTS事件
 * 所有时间单位：毫秒(ms)
 */
void trace_rtts(double sample_rtt_ms, double estimated_rtt_ms, 
                double deviation_rtt_ms, double timeout_interval_ms) {
    uint64_t ts = trace_get_timestamp_us();
    trace_write("%lu RTTS SampleRTT:%.3f EstimatedRTT:%.3f DeviationRTT:%.3f TimeoutInterval:%.3f\n",
                ts, sample_rtt_ms, estimated_rtt_ms, deviation_rtt_ms, timeout_interval_ms);
}

/*
 * 记录DELV事件（数据交付到应用层）
 */
void trace_delv(uint32_t seq, uint32_t size) {
    uint64_t ts = trace_get_timestamp_us();
    trace_write("%lu DELV seq:%u size:%u\n", ts, seq, size);
}

/*
 * 记录CUBIC事件（用于替代printf调试信息）
 * event: 事件类型（INIT/RESET/LOSS/HYSTART等）
 * cwnd_mss: cwnd值（MSS单位）
 * param1, param2: 额外参数（根据事件类型而定）
 */
void trace_cubic_event(const char* event, uint32_t cwnd_mss, uint32_t param1, uint32_t param2) {
    uint64_t ts = trace_get_timestamp_us();
    trace_write("%lu CUBIC_EVENT event:%s cwnd:%u p1:%u p2:%u\n", 
                ts, event, cwnd_mss, param1, param2);
}

