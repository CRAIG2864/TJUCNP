#include "../inc/retransmission.h"
#include "../inc/global.h"
#include "../inc/kernel.h"
#include "../inc/trace.h"
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>
#include <pthread.h>

// ==================== 全局重传轮询线程 ====================
static pthread_t g_retx_thread;
static pthread_once_t g_retx_once = PTHREAD_ONCE_INIT;

static void* retransmission_thread(void* arg) {
    (void)arg;
    while (1) {
        for (int i = 0; i < MAX_SOCK; i++) {
            if (established_socks[i] != NULL) {
                check_retransmission_timeouts(established_socks[i]);
            }
        }
        usleep(20000); // 20ms 轮询
    }
    return NULL;
}

static void start_retransmission_thread_once(void) {
    pthread_create(&g_retx_thread, NULL, retransmission_thread, NULL);
}

void start_global_retransmission_thread(void) {
    pthread_once(&g_retx_once, start_retransmission_thread_once);
}

// ==================== 重传功能实现 ====================
void init_retransmission_timer(tju_tcp_t* sock) {
    (void)sock;
}

void add_retransmission_timer(tju_tcp_t* sock, uint32_t seq_num, char* packet, int len) {
    retransmission_timer_t* timer = (retransmission_timer_t*)malloc(sizeof(retransmission_timer_t));
    if (!timer) return;

    timer->seq_num = seq_num;
    timer->retries = 0;
    timer->packet_data = (char*)malloc(len);
    if (!timer->packet_data) { free(timer); return; }
    memcpy(timer->packet_data, packet, len);
    timer->packet_len = len;

    gettimeofday(&timer->send_time, NULL);
    timer->timeout = timer->send_time;
    timer->timeout.tv_usec += sock->retransmission.rto;
    if (timer->timeout.tv_usec >= 1000000) {
        timer->timeout.tv_sec += timer->timeout.tv_usec / 1000000;
        timer->timeout.tv_usec %= 1000000;
    }

    // 🛡️ 线程安全：获取重传队列锁
    pthread_mutex_lock(&sock->retransmission.queue_lock);
    timer->next = sock->retransmission.retransmission_queue;
    sock->retransmission.retransmission_queue = timer;
    sock->retransmission.retransmission_count++;
    pthread_mutex_unlock(&sock->retransmission.queue_lock);
    // 🛡️ 线程安全：释放重传队列锁
}

void check_retransmission_timeouts(tju_tcp_t* sock) {
    struct timeval current_time; gettimeofday(&current_time, NULL);
    
    // 🛡️ 线程安全：获取重传队列锁 - 整个遍历过程需要保护
    pthread_mutex_lock(&sock->retransmission.queue_lock);
    
    retransmission_timer_t* prev = NULL;
    retransmission_timer_t* curr = sock->retransmission.retransmission_queue;
    while (curr != NULL) {
        if (timercmp(&current_time, &curr->timeout, >=)) {
            curr->retries++;
            if (curr->retries >= 8) { // 增加重传次数限制，从3次改为8次
                // 更优雅的超时处理：移除超时数据包，但不立即关闭连接
                retransmission_timer_t* to_free = curr;
                if (prev) prev->next = curr->next; else sock->retransmission.retransmission_queue = curr->next;
                curr = curr->next;
                sock->retransmission.retransmission_count--;
                free(to_free->packet_data); free(to_free);
                
                // 如果没有其他待重传的包，且连接状态不是ESTABLISHED，才考虑关闭
                if (sock->retransmission.retransmission_count == 0 && sock->state != ESTABLISHED) {
                    sock->state = CLOSED;
                }
                continue;
            } else {
                // ==================== CUBIC拥塞控制：超时重传 ====================
                #ifdef ENABLE_CUBIC
                extern int g_enable_cubic;  // 引用全局开关
                if (g_enable_cubic && curr->retries == 1) {
                    // 第一次超时：重置cwnd和ssthresh
                    // ssthresh = max(cwnd/2, 2)，确保至少为2以便慢启动
                    uint32_t new_ssthresh = sock->cwnd / 2;
                    if (new_ssthresh < 2) new_ssthresh = 2;
                    sock->ssthresh = new_ssthresh;
                    sock->cwnd = 1;  // 超时时cwnd重置为1 MSS
                    
                    // 重新初始化CUBIC epoch
                    cubic_reset(&sock->cubic_state, sock->cwnd);
                    
                    // Trace记录（在持有锁时是安全的，因为trace_write是线程安全的）
                    TRACE_CWND(CWND_TIMEOUT, sock->cwnd * (uint32_t)MAX_DLEN, sock->ssthresh * (uint32_t)MAX_DLEN);
                }
                #endif
                // ================================================================
                
                // 进行重传 - 在持有锁时发送，避免队列结构被其他线程修改
                sendToLayer3(curr->packet_data, curr->packet_len);
                gettimeofday(&curr->timeout, NULL);
                // 指数退避：RTO * 2^(retries-1)，但限制最大值
                uint32_t backoff_rto = sock->retransmission.rto * (1 << (curr->retries - 1));
                if (backoff_rto > 10000000) backoff_rto = 10000000; // 最大10秒
                curr->timeout.tv_usec += backoff_rto;
                if (curr->timeout.tv_usec >= 1000000) {
                    curr->timeout.tv_sec += curr->timeout.tv_usec / 1000000;
                    curr->timeout.tv_usec %= 1000000;
                }
            }
        }
        prev = curr; curr = curr->next;
    }
    
    pthread_mutex_unlock(&sock->retransmission.queue_lock);
    // 🛡️ 线程安全：释放重传队列锁
}

// RTT估计与RTO计算（符合RFC6298）
// SRTT = (1-α) * SRTT + α * RTT_SAMPLE, α = 1/8
// RTTVAR = (1-β) * RTTVAR + β * |SRTT - RTT_SAMPLE|, β = 1/4
// RTO = SRTT + 4 * RTTVAR
void update_rtt(tju_tcp_t* sock, uint32_t rtt_sample) {
    const double ALPHA = 0.125; // α = 1/8
    const double BETA = 0.25;   // β = 1/4
    
    if (sock->retransmission.srtt == 0) {
        // 首次RTT测量
        sock->retransmission.srtt = rtt_sample;
        sock->retransmission.rttvar = rtt_sample / 2;
    } else {
        // 平滑RTT估计
        uint32_t rtt_diff = (rtt_sample > sock->retransmission.srtt) ? 
            (rtt_sample - sock->retransmission.srtt) : 
            (sock->retransmission.srtt - rtt_sample);
        sock->retransmission.rttvar = (uint32_t)((1 - BETA) * sock->retransmission.rttvar + BETA * rtt_diff);
        sock->retransmission.srtt = (uint32_t)((1 - ALPHA) * sock->retransmission.srtt + ALPHA * rtt_sample);
    }
    
    // 计算RTO
    sock->retransmission.rto = sock->retransmission.srtt + 4 * sock->retransmission.rttvar;
    
    // RTO范围限制：200ms ~ 10s (优化局域网性能)
    if (sock->retransmission.rto < 50000) sock->retransmission.rto = 200000;      // 最小200ms
    else if (sock->retransmission.rto > 10000000) sock->retransmission.rto = 10000000;  // 最大10s
    
    // 记录RTT统计事件（所有值转换为毫秒）
    TRACE_RTTS(
        rtt_sample / 1000.0,                        // SampleRTT (ms)
        sock->retransmission.srtt / 1000.0,         // EstimatedRTT (ms)
        sock->retransmission.rttvar / 1000.0,       // DeviationRTT (ms)
        sock->retransmission.rto / 1000.0           // TimeoutInterval (ms)
    );
}

// 处理ACK确认，移除已确认的重传定时器
// 实现Karn算法：只对首次发送的包计算RTT
void handle_packet_ack(tju_tcp_t* sock, uint32_t ack_num) {
    // 优化：只获取一次时间戳，所有确认包共用
    struct timeval ack_time;
    gettimeofday(&ack_time, NULL);
    
    // 🛡️ 线程安全：获取重传队列锁 - 整个遍历删除过程需要保护
    pthread_mutex_lock(&sock->retransmission.queue_lock);
    
    retransmission_timer_t* prev = NULL;
    retransmission_timer_t* curr = sock->retransmission.retransmission_queue;
    
    while (curr != NULL) {
        uint16_t hlen = get_hlen(curr->packet_data);
        uint16_t plen = get_plen(curr->packet_data);
        uint32_t payload_len = (plen > hlen) ? (plen - hlen) : 0;
        if (payload_len >= 2) payload_len -= 2;
        uint32_t end_seq = curr->seq_num + (payload_len > 0 ? payload_len : 1);
        
        if (ack_num >= end_seq) {
            // Karn算法：只对首次发送的包（未重传）计算RTT
            if (curr->retries == 0) {
                uint32_t rtt_sample = (ack_time.tv_sec - curr->send_time.tv_sec) * 1000000 + 
                                     (ack_time.tv_usec - curr->send_time.tv_usec);
                update_rtt(sock, rtt_sample);
            }
            // 移除已确认的定时器
            retransmission_timer_t* to_free = curr;
            if (prev) prev->next = curr->next; 
            else sock->retransmission.retransmission_queue = curr->next;
            curr = (prev ? prev->next : sock->retransmission.retransmission_queue);
            sock->retransmission.retransmission_count--;
            free(to_free->packet_data); 
            free(to_free);
            continue;
        }
        prev = curr; 
        curr = curr->next;
    }
    
    pthread_mutex_unlock(&sock->retransmission.queue_lock);
    // 🛡️ 线程安全：释放重传队列锁
}

// 检查指定序列号的定时器是否已存在
int retransmission_timer_exists(tju_tcp_t* sock, uint32_t seq_num) {
    if (!sock) return 0;
    
    // 🛡️ 线程安全：获取重传队列锁进行检查
    pthread_mutex_lock(&sock->retransmission.queue_lock);
    
    retransmission_timer_t* curr = sock->retransmission.retransmission_queue;
    while (curr != NULL) {
        if (curr->seq_num == seq_num) {
            pthread_mutex_unlock(&sock->retransmission.queue_lock);
            return 1; // 找到匹配的定时器
        }
        curr = curr->next;
    }
    
    pthread_mutex_unlock(&sock->retransmission.queue_lock);
    return 0; // 未找到匹配的定时器
}
