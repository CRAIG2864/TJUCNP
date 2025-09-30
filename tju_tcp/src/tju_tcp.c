#include "tju_tcp.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/time.h>
#include <ifaddrs.h>
#include <errno.h>
#include <time.h>
#include <stdbool.h>
#include <limits.h>
#include "retransmission.h"

// 数据分片每段有效数据最大，预留2B校验
#ifndef MAX_DATA_PER_SEG
#define MAX_DATA_PER_SEG (MAX_DLEN - 2)
#endif

// 调试宏已移除，保持输出干净
#define COREDBG(fmt, ...)

// ==================== 流量控制辅助函数 ====================

// 计算当前可通告的接收窗口大小（单位：MSS）
static uint16_t calculate_advertised_window(tju_tcp_t* sock) {
    pthread_mutex_lock(&sock->recv_lock);
    
    // 计算当前可用缓冲区空间
    uint32_t used_space = sock->received_len + sock->recv_ofo_bytes;
    uint32_t free_space = (used_space < TCP_RECV_BUF_SIZE) ? 
                          (TCP_RECV_BUF_SIZE - used_space) : 0;
    
    // 窗口大小不能超过协议允许的最大窗口  
    uint32_t max_window_bytes = TCP_RECV_WINDOW_SIZE;
    uint32_t actual_window = (free_space < max_window_bytes) ? free_space : max_window_bytes;
    
    // 转换为MSS单位
    uint16_t window_mss = actual_window / MAX_DLEN;
    
    // 确保至少通告1个MSS的窗口（如果有任何剩余空间）
    if (free_space > 0 && window_mss == 0) {
        window_mss = 1;
    }
    
    pthread_mutex_unlock(&sock->recv_lock);
    
    // 优化：仅在窗口变化时记录，减少日志噪音（改为socket成员变量以避免竞态条件）
    if (window_mss != sock->last_adv_window) {
        //trace_log("FLOW_CTRL: calc adv_window actual_window=%u mss=%u used=%u total=%u", 
                  //actual_window, window_mss, used_space, TCP_RECV_BUF_SIZE);
        sock->last_adv_window = window_mss;
    }
    
    return window_mss;
}

// 获取当前socket的发送序列号
static uint32_t get_send_seq(tju_tcp_t* sock) {
    if (sock->socket_role == SOCKET_ROLE_CLIENT) {
        return sock->client_nextseq;
    } else if (sock->socket_role == SOCKET_ROLE_SERVER) {
        return sock->server_nextseq;
    } else {
        // 未定义角色，使用客户端序列号作为后备（较安全的选择）
        //trace_log("WARNING: socket role undefined, using fallback logic - defaulting to client_nextseq");
        return sock->client_nextseq;
    }
}

// 获取对端序列号（用于ACK字段）
static uint32_t get_peer_seq(tju_tcp_t* sock) {
    if (sock->socket_role == SOCKET_ROLE_CLIENT) {
        return sock->server_nextseq;
    } else if (sock->socket_role == SOCKET_ROLE_SERVER) {
        return sock->client_nextseq;  
    } else {
        // 未定义角色，使用服务端序列号作为后备（通常对端是服务端）
        //trace_log("WARNING: socket role undefined for peer seq, using fallback - defaulting to server_nextseq");
        return sock->server_nextseq;
    }
}

// 更新当前socket的发送序列号
static void increment_send_seq(tju_tcp_t* sock) {
    if (sock->socket_role == SOCKET_ROLE_CLIENT) {
        sock->client_nextseq++;
    } else if (sock->socket_role == SOCKET_ROLE_SERVER) {
        sock->server_nextseq++;
    } else {
        // 未定义角色，使用客户端序列号作为后备
        //trace_log("WARNING: socket role undefined for seq increment - defaulting to client_nextseq");
        sock->client_nextseq++;
    }
}

// 启动零窗口探测
static void start_zero_window_probing(tju_tcp_t* sock) {
    if (sock->zero_window_probe.probe_active) {
        return; // 已经在探测中
    }
    
    struct timeval now;
    gettimeofday(&now, NULL);
    
    sock->zero_window_probe.probe_active = 1;
    sock->zero_window_probe.probe_interval_ms = 500; // 初始500ms间隔
    sock->zero_window_probe.probe_retries = 0;
    
    // 设置下次探测时间
    sock->zero_window_probe.next_probe_time = now;
    sock->zero_window_probe.next_probe_time.tv_usec += sock->zero_window_probe.probe_interval_ms * 1000;
    if (sock->zero_window_probe.next_probe_time.tv_usec >= 1000000) {
        sock->zero_window_probe.next_probe_time.tv_sec += sock->zero_window_probe.next_probe_time.tv_usec / 1000000;
        sock->zero_window_probe.next_probe_time.tv_usec %= 1000000;
    }
    
    // 设置探测序列号为当前发送序列号
    sock->zero_window_probe.probe_seq = get_send_seq(sock);
    
    //trace_log("ZERO_WIN_PROBE: started probe_seq=%u interval=%d", 
              //sock->zero_window_probe.probe_seq, sock->zero_window_probe.probe_interval_ms);
}

// 发送零窗口探测包
static int send_zero_window_probe(tju_tcp_t* sock) {
    if (!sock->zero_window_probe.probe_active) {
        return 0;
    }
    
    struct timeval now;
    gettimeofday(&now, NULL);
    
    // 检查是否到了探测时间
    if (timercmp(&now, &sock->zero_window_probe.next_probe_time, <)) {
        return 0; // 还没到探测时间
    }
    
    // 构造1字节探测包
    char probe_data = 0x00; // 探测数据
    uint32_t probe_seq = sock->zero_window_probe.probe_seq;
    
    char* probe_packet = create_packet_buf(
        sock->established_local_addr.port,
        sock->established_remote_addr.port,
        probe_seq,
        0, // ACK字段不重要
        DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN + 1,
        NO_FLAG, // 不设置任何标志
        sock->adv_window_current,
        0, &probe_data, 1
    );
    
    if (!probe_packet) {
        return -1;
    }
    
    // 获取发送时间戳
    struct timeval probe_send_time;
    gettimeofday(&probe_send_time, NULL);
    
    // 发送探测包
    uint16_t probe_len = get_plen(probe_packet);
    sendToLayer3(probe_packet, probe_len);
    
    // 使用带时间戳的版本，确保RTT计算准确性
    add_retransmission_timer_with_time(sock, probe_seq, probe_packet, probe_len, &probe_send_time);
    
    // 更新探测状态
    sock->zero_window_probe.probe_retries++;
    
    // 计算下次探测时间（指数退避，最大64秒 = 64000ms）
    int next_interval_ms = sock->zero_window_probe.probe_interval_ms * 2;
    if (next_interval_ms > 64000) next_interval_ms = 64000;
    sock->zero_window_probe.probe_interval_ms = next_interval_ms;
    
    sock->zero_window_probe.next_probe_time = now;
    sock->zero_window_probe.next_probe_time.tv_usec += next_interval_ms * 1000;
    if (sock->zero_window_probe.next_probe_time.tv_usec >= 1000000) {
        sock->zero_window_probe.next_probe_time.tv_sec += sock->zero_window_probe.next_probe_time.tv_usec / 1000000;
        sock->zero_window_probe.next_probe_time.tv_usec %= 1000000;
    }
    
    //trace_log("ZERO_WIN_PROBE: sent seq=%u retry=%d next_interval=%d", 
              //probe_seq, sock->zero_window_probe.probe_retries, next_interval_ms);
    
    free(probe_packet);
    return 1;
}

// 检查并处理零窗口探测
static void check_zero_window_probing(tju_tcp_t* sock) {
    if (sock->zero_window && sock->peer_adv_window_mss == 0) {
        if (!sock->zero_window_probe.probe_active) {
            start_zero_window_probing(sock);
        }
        send_zero_window_probe(sock);
    }
}

// ==================== 全局重传轮询线程 ====================
static pthread_t g_retx_thread;
static pthread_once_t g_retx_once = PTHREAD_ONCE_INIT;

static void* retransmission_thread(void* arg) {
    (void)arg;
    while (1) {
        pthread_mutex_lock(&g_socks_lock);
        for (int i = 0; i < MAX_SOCK; i++) {
            tju_tcp_t* s = established_socks[i];
            if (s != NULL) {
                // 在遍历期间先引用，再在锁外处理，缩短持锁时间
                // 这里先解锁后处理单个socket，避免长时间持锁
                // 但为了简化，暂时在锁内复制指针，锁外调用
            }
        }
        // 为避免持锁时间过长，逐个处理：
        tju_tcp_t* local_list[MAX_SOCK];
        for (int i = 0; i < MAX_SOCK; i++) local_list[i] = established_socks[i];
        pthread_mutex_unlock(&g_socks_lock);

        // 自适应轮询优化：根据活跃定时器数量调整轮询间隔
        int active_timers = 0;
        int active_sockets = 0;
        
        for (int i = 0; i < MAX_SOCK; i++) {
            if (local_list[i] != NULL) {
                active_sockets++;
                
                // 统计活跃重传定时器数量
                pthread_mutex_lock(&local_list[i]->retransmission.lock);
                active_timers += local_list[i]->retransmission.retransmission_count;
                pthread_mutex_unlock(&local_list[i]->retransmission.lock);
                
                check_retransmission_timeouts(local_list[i]);
                // 检查零窗口探测
                check_zero_window_probing(local_list[i]);
            }
        }
        
        // 自适应间隔：负载感知轮询优化
        const int HIGH_LOAD_THRESHOLD = 5;  // 5个以上活跃定时器视为高负载
        int poll_interval;
        
        if (active_timers > HIGH_LOAD_THRESHOLD || active_sockets > 2) {
            poll_interval = 5000;   // 高负载：5ms轮询（平衡响应性与CPU）
            //trace_log("THREAD_POLL: high_load timers=%d sockets=%d interval=5ms", active_timers, active_sockets);
        } else if (active_sockets > 0) {
            poll_interval = 10000;  // 中等负载：10ms（标准平衡）
        } else {
            poll_interval = 20000;  // 低负载：20ms轮询（接近标准，节省资源）
            //trace_log("THREAD_POLL: low_load interval=20ms");
        }
        
        usleep(poll_interval);
    }
    return NULL;
}

static void start_retransmission_thread_once(void) {
    pthread_create(&g_retx_thread, NULL, retransmission_thread, NULL);
}

// ==================== 发送窗口节点（需在重传代码之前可见） ====================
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

// ==================== 内联重传功能实现（避免依赖独立的retransmission.o） ====================
void init_retransmission_timer(tju_tcp_t* sock) {
    pthread_mutex_init(&sock->retransmission.lock, NULL);
}

// ==================== 拥塞控制算法实现 ====================

// 初始化拥塞控制状态
static void init_congestion_control(tju_tcp_t* sock) {
    pthread_mutex_init(&sock->congestion_control.cc_lock, NULL);
    sock->congestion_control.cwnd = INITIAL_CWND_MSS * MAX_DLEN;
    sock->congestion_control.ssthresh = INITIAL_SSTHRESH_MSS * MAX_DLEN;
    sock->congestion_control.state = SLOW_START;
    sock->congestion_control.duplicate_acks = 0;
    sock->congestion_control.recover_seq = 0;
    sock->congestion_control.cwnd_credit = 0.0;
    sock->congestion_control.last_cwnd_reduction = 0;
}

// 慢启动算法：RFC 5681
static void congestion_control_slow_start(tju_tcp_t* sock, uint32_t acked_bytes) {
    pthread_mutex_lock(&sock->congestion_control.cc_lock);
    
    uint32_t old_cwnd = sock->congestion_control.cwnd;
    
    // 标准RFC 5681慢启动：每个ACK增加acked_bytes
    // 简化实现，不使用ABC限制
    uint32_t increment = acked_bytes;
    
    sock->congestion_control.cwnd += increment;
    
    // 达到ssthresh时转入拥塞避免
    if (sock->congestion_control.cwnd >= sock->congestion_control.ssthresh) {
        sock->congestion_control.state = CONGESTION_AVOIDANCE;
        trace_event_cwnd(1, sock->congestion_control.cwnd); // type=1: congestion_avoidance (字节单位)
        //trace_log("CWND_SLOW_START_RESULT: cwnd=%u->%u (switched to CONGESTION_AVOIDANCE)", old_cwnd, sock->congestion_control.cwnd);
    } else {
        trace_event_cwnd(0, sock->congestion_control.cwnd); // type=0: slow_start (字节单位)
        //trace_log("CWND_SLOW_START_RESULT: cwnd=%u->%u (remaining in SLOW_START)", old_cwnd, sock->congestion_control.cwnd);
    }
    
    pthread_mutex_unlock(&sock->congestion_control.cc_lock);
}

// 拥塞避免算法：RFC 5681 + ABC优化，提升带宽利用效率
static void congestion_control_congestion_avoidance(tju_tcp_t* sock, uint32_t acked_bytes) {
    pthread_mutex_lock(&sock->congestion_control.cc_lock);
    
    uint32_t old_cwnd = sock->congestion_control.cwnd;
    
    // RFC 5681标准拥塞避免：每RTT增加1个MSS
    // 使用浮点数累积信用，避免整数除法导致的增长停滞
    sock->congestion_control.cwnd_credit += (double)acked_bytes;
    
    uint32_t increment = 0;
    while (sock->congestion_control.cwnd_credit >= MAX_DLEN) {
        increment += MAX_DLEN;
        sock->congestion_control.cwnd_credit -= MAX_DLEN;
    }
    
    if (increment > 0) {
        sock->congestion_control.cwnd += increment;
    
        // 限制最大窗口
        uint32_t max_cwnd = MAX_CWND_MSS * MAX_DLEN;
        if (sock->congestion_control.cwnd > max_cwnd) {
            sock->congestion_control.cwnd = max_cwnd;
        }
    
        trace_event_cwnd(1, sock->congestion_control.cwnd); // type=1: congestion_avoidance (字节单位)
    }
    
    pthread_mutex_unlock(&sock->congestion_control.cc_lock);
}

// 前置声明：在持有 sock->retransmission.lock 的前提下按序号查找定时器
static retransmission_timer_t* find_timer_by_seq_locked(tju_tcp_t* sock, uint32_t seq);

// 新增：重构的重传辅助函数
static void retransmit_head_segment(tju_tcp_t* sock) {
    if (!sock->snd_head) return;  // 没有待重传的数据
    
    char* packet_copy = NULL;
    int packet_len_to_send = 0;
    uint32_t seq_to_send = 0;
    int need_create_timer = 0;
    struct timeval original_send_time = {0, 0};
    
    // 在锁内准备重传数据并安全复制
    pthread_mutex_lock(&sock->retransmission.lock);
    {
        retransmission_timer_t* fast_timer = find_timer_by_seq_locked(sock, sock->snd_head->seq);
        
        if (fast_timer && fast_timer->retries == 0) {
            // 安全复制重传包数据
            packet_len_to_send = fast_timer->packet_len;
            seq_to_send = sock->snd_head->seq;
            packet_copy = (char*)malloc(packet_len_to_send);
            if (packet_copy) {
                memcpy(packet_copy, fast_timer->packet_data, packet_len_to_send);
            }
            
            // 更新重传状态
            fast_timer->retries = 1;  // 标记已快速重传
            fast_timer->is_fast_retx = 1; // 标记快速重传，后续不参与RTT计算
            gettimeofday(&fast_timer->timeout, NULL);
            fast_timer->timeout.tv_usec += sock->retransmission.rto * 2; // 下次用2*RTO
            if (fast_timer->timeout.tv_usec >= 1000000) {
                fast_timer->timeout.tv_sec += fast_timer->timeout.tv_usec / 1000000;
                fast_timer->timeout.tv_usec %= 1000000;
            }
        } else if (!fast_timer) {
            // 安全复制原始包数据（使用原始包时间戳）
            packet_len_to_send = sock->snd_head->pkt_len;
            seq_to_send = sock->snd_head->seq;
            original_send_time = sock->snd_head->send_time;
            packet_copy = (char*)malloc(packet_len_to_send);
            if (packet_copy) {
                memcpy(packet_copy, sock->snd_head->pkt, packet_len_to_send);
            }
            need_create_timer = 1;
        }
    }
    pthread_mutex_unlock(&sock->retransmission.lock);
    
    // 锁外安全执行IO操作（使用复制的数据）
    if (packet_copy && packet_len_to_send > 0) {
        if (need_create_timer) {
            add_retransmission_timer_with_time(sock, seq_to_send, packet_copy, packet_len_to_send, &original_send_time);
        }
        sendToLayer3(packet_copy, packet_len_to_send);
        free(packet_copy);  // 释放复制的内存
    }
}

// 快速重传触发：RFC793标准实现，包含窗口管理和数据重传
static void congestion_control_fast_retransmit(tju_tcp_t* sock) {
    // 第一步：拥塞控制窗口管理
    pthread_mutex_lock(&sock->congestion_control.cc_lock);
    
    // 设置恢复序列号
    sock->congestion_control.recover_seq = get_send_seq(sock);
    
    // NewReno: ssthresh = max(FlightSize/2, 2*MSS)
    {
        uint32_t flight = sock->bytes_in_flight;
        uint32_t new_ssthresh = flight / 2;
        if (new_ssthresh < 2 * MAX_DLEN) new_ssthresh = 2 * MAX_DLEN;
        sock->congestion_control.ssthresh = new_ssthresh;
    }
    
    // 进入快速恢复，cwnd = ssthresh + 3*MSS
    sock->congestion_control.cwnd = sock->congestion_control.ssthresh + 3 * MAX_DLEN;
    sock->congestion_control.state = FAST_RECOVERY;
    
    trace_event_cwnd(2, sock->congestion_control.cwnd); // type=2: fast_retransmit (字节单位)
    pthread_mutex_unlock(&sock->congestion_control.cc_lock);
    
    // 第二步：执行数据重传
    retransmit_head_segment(sock);
}

// 快速恢复阶段
static void congestion_control_fast_recovery(tju_tcp_t* sock, uint32_t ack_num) {
    pthread_mutex_lock(&sock->congestion_control.cc_lock);
    
    // NewReno: 仅在收到确认所有数据的完整ACK时退出快速恢复
    if (ack_num >= sock->congestion_control.recover_seq) {
        // 恢复完成，退出快速恢复
        sock->congestion_control.cwnd = sock->congestion_control.ssthresh;
        sock->congestion_control.state = CONGESTION_AVOIDANCE;
        sock->congestion_control.duplicate_acks = 0;
        sock->congestion_control.cwnd_credit = 0.0; // 重置信用
        trace_event_cwnd(1, sock->congestion_control.cwnd); // 转入拥塞避免 (字节单位)
    }
    
    pthread_mutex_unlock(&sock->congestion_control.cc_lock);
}

// 超时事件处理：快速收敛优化
static void congestion_control_timeout(tju_tcp_t* sock) {
    pthread_mutex_lock(&sock->congestion_control.cc_lock);
    
    // 标准RFC 5681超时处理：ssthresh = max(cwnd/2, 2*MSS)
    sock->congestion_control.ssthresh = sock->congestion_control.cwnd / 2;
    if (sock->congestion_control.ssthresh < 2 * MAX_DLEN) {
        sock->congestion_control.ssthresh = 2 * MAX_DLEN;
    }
    
    // 重置为慢启动
    sock->congestion_control.cwnd = INITIAL_CWND_MSS * MAX_DLEN;
    sock->congestion_control.state = SLOW_START;
    sock->congestion_control.duplicate_acks = 0;
    
    trace_event_cwnd(3, sock->congestion_control.cwnd); // type=3: timeout (字节单位)
    pthread_mutex_unlock(&sock->congestion_control.cc_lock);
}

// 通用ACK处理拥塞控制逻辑：优化锁使用，减少争用
static void handle_ack_congestion_control(tju_tcp_t* sock, uint32_t ack_num, uint32_t acked_bytes) {
    // 快速读取状态，避免在switch中持锁
    int current_state;
    pthread_mutex_lock(&sock->congestion_control.cc_lock);
    current_state = sock->congestion_control.state;
    pthread_mutex_unlock(&sock->congestion_control.cc_lock);
    
    switch (current_state) {
        case SLOW_START:
            //trace_log("CWND_SWITCH_SLOW_START: calling slow_start");
            congestion_control_slow_start(sock, acked_bytes);
            break;
        case CONGESTION_AVOIDANCE:
            //trace_log("CWND_SWITCH_CONG_AVOID: calling congestion_avoidance");
            congestion_control_congestion_avoidance(sock, acked_bytes);
            break;
        case FAST_RECOVERY:
            // NewReno 逻辑
            if (ack_num >= sock->congestion_control.recover_seq) {
                // 完整ACK，退出快速恢复
                congestion_control_fast_recovery(sock, ack_num);
            } else {
                // 部分ACK：保持在快速恢复，先对cwnd执行deflate再+MSS以维持流水
                pthread_mutex_lock(&sock->congestion_control.cc_lock);
                uint32_t cwnd_now = sock->congestion_control.cwnd;
                uint32_t ssthresh_now = sock->congestion_control.ssthresh;
                // deflate by acked_bytes
                if (acked_bytes >= cwnd_now) {
                    cwnd_now = 2 * MAX_DLEN; // 最低保护
                } else {
                    cwnd_now -= acked_bytes;
                    if (cwnd_now < 2 * MAX_DLEN) cwnd_now = 2 * MAX_DLEN;
                }
                // +MSS 保持流水
                cwnd_now += MAX_DLEN;
                // clamp 到 ssthresh + 3*MSS（NewReno典型上界）
                uint32_t fr_cap = ssthresh_now + 3 * MAX_DLEN;
                if (cwnd_now > fr_cap) cwnd_now = fr_cap;
                sock->congestion_control.cwnd = cwnd_now;
                sock->congestion_control.duplicate_acks = 0;
                trace_event_cwnd(2, sock->congestion_control.cwnd);
                pthread_mutex_unlock(&sock->congestion_control.cc_lock);
                // 立即重传下一未确认的段
                retransmit_head_segment(sock);
            }
            break;
        default:
            //trace_log("CWND_SWITCH_UNKNOWN: unknown state=%d", current_state);
            break;
    }
}

// 计算段长度：数据负载长度（去除2字节校验）+ SYN/FIN 各占1
static uint32_t calculate_segment_length(char* packet_data) {
    uint16_t flags = get_flags(packet_data);
    uint16_t plen = get_plen(packet_data);
    uint16_t hlen = get_hlen(packet_data);
    uint32_t payload_len = (plen > hlen) ? (uint32_t)(plen - hlen) : 0u;
    if (payload_len >= 2u) payload_len -= 2u;
    if (flags & SYN_FLAG_MASK) payload_len += 1u;
    if (flags & FIN_FLAG_MASK) payload_len += 1u;
    return payload_len;
}

// 安全的RTT计算函数：增强时间戳验证和异常值过滤
static uint32_t calculate_rtt_safe(struct timeval* ack_time, struct timeval* send_time) {
    // 时间戳合理性检查
    if (timercmp(ack_time, send_time, <)) {
        // ACK时间早于发送时间，异常
        //trace_log("RTT_ERROR: ack_time < send_time, using default 1ms");
        return 1000; // 返回默认1ms
    }
    
    uint32_t rtt_sample;
    if (ack_time->tv_usec >= send_time->tv_usec) {
        rtt_sample = (ack_time->tv_sec - send_time->tv_sec) * 1000000 + 
                     (ack_time->tv_usec - send_time->tv_usec);
    } else {
        rtt_sample = (ack_time->tv_sec - send_time->tv_sec - 1) * 1000000 + 
                     (1000000 + ack_time->tv_usec - send_time->tv_usec);
    }
    
    // 异常值过滤
    if (rtt_sample > 60000000) { // 大于60秒
        //trace_log("RTT_WARNING: rtt_sample %u > 60s, using 1s", rtt_sample);
        return 1000000; // 返回1秒作为保守值
    }
    
    if (rtt_sample < 100) { // 小于0.1ms，可能是时钟精度问题
        //trace_log("RTT_WARNING: rtt_sample %u < 0.1ms, using 1ms", rtt_sample);
        return 1000; // 返回1ms
    }
    
    return rtt_sample;
}

// 在已持有 sock->retransmission.lock 情况下按范围处理ACK（不加锁版本）
// 修复HOL blocking RTT污染：只对最早段计算RTT，避免累计ACK造成的虚假RTT膨胀
static void handle_packet_ack_by_range_locked(tju_tcp_t* sock, uint32_t ack_num) {
    retransmission_timer_t* prev = NULL;
    retransmission_timer_t* curr = sock->retransmission.retransmission_queue;
    struct timeval ack_time; gettimeofday(&ack_time, NULL);
    
    // 第一步：找到最早的未重传原始段进行RTT测量（避免HOL blocking污染）
    // 改进：按发送时间选择最早的段，而不是按序列号
    retransmission_timer_t* rtt_candidate = NULL;
    struct timeval earliest_time = {LONG_MAX, 0};
    
    retransmission_timer_t* scan = curr;
    while (scan) {
        uint32_t seg_len = calculate_segment_length(scan->packet_data);
        uint32_t end_seq = scan->seq_num + seg_len;
        if (ack_num >= end_seq && scan->retries == 0 && !scan->is_fast_retx) {
            // 选择发送时间最早的段
            if (timercmp(&scan->send_time, &earliest_time, <)) {
                earliest_time = scan->send_time;
                rtt_candidate = scan;
            }
        }
        scan = scan->next;
    }
    
    // 只对最早发送时间的段计算RTT，避免累计ACK时的RTT污染
    if (rtt_candidate) {
        uint32_t rtt_sample = calculate_rtt_safe(&ack_time, &rtt_candidate->send_time);
        update_rtt(sock, rtt_sample);
        //trace_log("RTT_EARLIEST_TIME seq=%u ack=%u sample_us=%u (HOL_blocking_safe)", rtt_candidate->seq_num, ack_num, rtt_sample);
    }
    
    // 第二步：移除所有被确认的段（但不重复更新RTT）
    while (curr) {
        uint32_t seg_len = calculate_segment_length(curr->packet_data);
        uint32_t end_seq = curr->seq_num + seg_len;
        if (ack_num >= end_seq) {
            //trace_log("RTT_REMOVE seq=%u len=%u end=%u ack=%u", curr->seq_num, seg_len, end_seq, ack_num);
            retransmission_timer_t* to_free = curr;
            if (prev) prev->next = curr->next; else sock->retransmission.retransmission_queue = curr->next;
            curr = (prev ? prev->next : sock->retransmission.retransmission_queue);
            sock->retransmission.retransmission_count--;
            free(to_free->packet_data); free(to_free);
            continue;
        }
        prev = curr; curr = curr->next;
    }
}

// TCP序列号比较辅助函数（处理32位环绕）
static inline int seq_leq(uint32_t a, uint32_t b) { 
    return (int32_t)(a - b) <= 0; 
}

static inline int seq_lt(uint32_t a, uint32_t b) { 
    return (int32_t)(a - b) < 0; 
}

// 原子化处理：在一个临界区中同步定时器与发送窗口，并校验缺口段定时器
static void atomic_segment_management(tju_tcp_t* sock, uint32_t ack_num) {
    pthread_mutex_lock(&sock->retransmission.lock);
    // 1) 先处理ACK，移除已确认定时器
    handle_packet_ack_by_range_locked(sock, ack_num);

    // 2) 同步更新发送窗口（释放已确认段）
    //trace_log("DEBUG: segment release check - ack=%u, snd_head_seq=%u, snd_head_len=%u", 
              //ack_num, sock->snd_head ? sock->snd_head->seq : 0, 
              //sock->snd_head ? sock->snd_head->len : 0);
    // 恢复正确的TCP段释放条件：段被完全确认才释放（使用安全序列号比较）
    int released_count = 0;
    while (sock->snd_head && !seq_lt(ack_num, sock->snd_head->seq + sock->snd_head->len)) {
        send_seg_t* done = sock->snd_head;
        sock->snd_head = done->next;
        uint32_t old_in_flight = sock->bytes_in_flight;
        if (sock->bytes_in_flight >= done->len) sock->bytes_in_flight -= done->len; else sock->bytes_in_flight = 0;
        //trace_log("DEBUG: bytes_in_flight %u -> %u (removed seg len=%u seq=%u), released_count=%d", 
                  //old_in_flight, sock->bytes_in_flight, done->len, done->seq, ++released_count);
        // 释放包数据内存，避免内存泄漏
        if (done->pkt) free(done->pkt);
        free(done);
    }
    
    // 2.5) 强制一致性修复：确保bytes_in_flight与队列状态完全一致
    if (!sock->snd_head) {
        if (sock->bytes_in_flight != 0) {
            //trace_log("DEBUG: bytes_in_flight reset to 0 (no segments)");
            sock->bytes_in_flight = 0;
        }
    } else {
        // 计算实际应有的bytes_in_flight（使用64位累加避免溢出）
        uint64_t actual_in_flight = 0;
        send_seg_t* seg = sock->snd_head;
        while (seg) {
            actual_in_flight += seg->len;
            seg = seg->next;
        }
        // 检查溢出并强制修正不一致
        if (actual_in_flight > UINT32_MAX) {
            //trace_log("WARNING: bytes_in_flight overflow detected, actual=%llu", actual_in_flight);
        }
        uint32_t actual_32 = (uint32_t)actual_in_flight;
        if (actual_32 != sock->bytes_in_flight) {
            //trace_log("DEBUG: bytes_in_flight correction %u -> %u (diff=%d)", 
                      //sock->bytes_in_flight, actual_32, 
                      //(int)actual_32 - (int)sock->bytes_in_flight);
            sock->bytes_in_flight = actual_32;
        }
    }

    // 3) 安全地检查并重建gap timer（避免悬指针和重复timer）
    uint32_t gap_seq_to_rebuild = 0;
    char* pkt_copy = NULL;
    uint16_t pkt_len_copy = 0;
    struct timeval gap_send_time = {0, 0};
    
    if (sock->snd_head) {
        uint32_t gap_seq = sock->snd_head->seq;
        retransmission_timer_t* gap_timer = find_timer_by_seq_locked(sock, gap_seq);
        if (!gap_timer) {
            // 在锁内复制必要数据，避免悬指针
            gap_seq_to_rebuild = gap_seq;
            pkt_len_copy = sock->snd_head->pkt_len;
            gap_send_time = sock->snd_head->send_time; // 复制原始发送时间戳
            pkt_copy = (char*)malloc(pkt_len_copy);
            if (pkt_copy) {
                memcpy(pkt_copy, sock->snd_head->pkt, pkt_len_copy);
            }
        }
    }
    
    pthread_mutex_unlock(&sock->retransmission.lock);
    
    // 在锁外安全地重建timer（使用复制的数据）
    if (gap_seq_to_rebuild != 0 && pkt_copy) {
        // 二次检查：避免在unlock期间其他线程已经添加了timer
        pthread_mutex_lock(&sock->retransmission.lock);
        retransmission_timer_t* double_check = find_timer_by_seq_locked(sock, gap_seq_to_rebuild);
        pthread_mutex_unlock(&sock->retransmission.lock);
        
        if (!double_check) {
            // 使用原始包的发送时间戳，确保RTT计算准确性
            add_retransmission_timer_with_time(sock, gap_seq_to_rebuild, pkt_copy, pkt_len_copy, &gap_send_time);
            //trace_log("ATOMIC_REPAIR: Rebuilt timer for gap seq=%u", gap_seq_to_rebuild);
        }
        free(pkt_copy);
    } else if (gap_seq_to_rebuild != 0) {
        //trace_log("WARNING: Failed to allocate memory for gap timer rebuild");
    }
}
// 在持有 sock->retransmission.lock 的前提下按序号查找定时器
static retransmission_timer_t* find_timer_by_seq_locked(tju_tcp_t* sock, uint32_t seq){
    retransmission_timer_t* t = sock->retransmission.retransmission_queue;
    while (t){ if (t->seq_num == seq) return t; t = t->next; }
    return NULL;
}

// 保留原接口的兼容性
void add_retransmission_timer(tju_tcp_t* sock, uint32_t seq_num, char* packet, int len) {
    add_retransmission_timer_with_time(sock, seq_num, packet, len, NULL);
}

// 新增：带时间戳参数的版本，确保时间戳一致性
void add_retransmission_timer_with_time(tju_tcp_t* sock, uint32_t seq_num, 
                                       char* packet, int len, struct timeval* send_time) {
    retransmission_timer_t* timer = (retransmission_timer_t*)malloc(sizeof(retransmission_timer_t));
    if (!timer) return;

    timer->seq_num = seq_num;
    timer->retries = 0;
    timer->is_fast_retx = 0;  // 初始化快速重传标记
    timer->packet_data = (char*)malloc(len);
    if (!timer->packet_data) { free(timer); return; }
    memcpy(timer->packet_data, packet, len);
    timer->packet_len = len;

    // 使用传入的时间戳，不重新获取
    if (send_time) {
        timer->send_time = *send_time;
    } else {
        gettimeofday(&timer->send_time, NULL);
    }

    // 延迟//trace_log到RTT测量完成后，避免IO干扰时间戳
    timer->timeout = timer->send_time;
    timer->timeout.tv_usec += sock->retransmission.rto;
    if (timer->timeout.tv_usec >= 1000000) {
        timer->timeout.tv_sec += timer->timeout.tv_usec / 1000000;
        timer->timeout.tv_usec %= 1000000;
    }

    pthread_mutex_lock(&sock->retransmission.lock);
    timer->next = sock->retransmission.retransmission_queue;
    sock->retransmission.retransmission_queue = timer;
    sock->retransmission.retransmission_count++;
    pthread_mutex_unlock(&sock->retransmission.lock);
    
    // 优化：减少RTT_TX日志频率，仅记录关键包（SYN、FIN、重传）
    uint16_t flags = get_flags(packet);
    if ((flags & (SYN_FLAG_MASK | FIN_FLAG_MASK)) || seq_num % 100 == 0) {
        //trace_log("RTT_TX seq=%u len=%d flags=0x%x", seq_num, len, flags);
    }
}

void check_retransmission_timeouts(tju_tcp_t* sock) {
    struct timeval current_time; gettimeofday(&current_time, NULL);
    pthread_mutex_lock(&sock->retransmission.lock);
    // 优先重传缺口段（Head-Of-Line segment）
    if (sock->snd_head) {
        retransmission_timer_t* hol = find_timer_by_seq_locked(sock, sock->snd_head->seq);
        if (!hol) {
            uint32_t seq_rebuild = sock->snd_head->seq;
            uint16_t len_rebuild = sock->snd_head->pkt_len;
            struct timeval rebuild_send_time = sock->snd_head->send_time; // 复制原始发送时间戳
            // 安全复制包数据，避免use-after-free
            char* pkt_copy = (char*)malloc(len_rebuild);
            if (pkt_copy && sock->snd_head->pkt) {
                memcpy(pkt_copy, sock->snd_head->pkt, len_rebuild);
            }
            pthread_mutex_unlock(&sock->retransmission.lock);
            //trace_log("CRITICAL: Gap segment seq=%u missing timer, rebuilding", seq_rebuild);
            if (pkt_copy) {
                // 使用原始包的发送时间戳，确保RTT计算准确性
                add_retransmission_timer_with_time(sock, seq_rebuild, pkt_copy, len_rebuild, &rebuild_send_time);
                free(pkt_copy);  // add_retransmission_timer内部会复制数据
            }
            pthread_mutex_lock(&sock->retransmission.lock);
            hol = find_timer_by_seq_locked(sock, seq_rebuild);
        }
        if (hol && timercmp(&current_time, &hol->timeout, >=)) {
            hol->retries++;
            //trace_log("RTT_RETX seq=%u try=%d rto_us=%u", hol->seq_num, hol->retries, sock->retransmission.rto);
            sendToLayer3(hol->packet_data, hol->packet_len);
            gettimeofday(&hol->timeout, NULL);
            hol->timeout.tv_usec += sock->retransmission.rto * (1 << (hol->retries - 1));
            if (hol->timeout.tv_usec >= 1000000) { hol->timeout.tv_sec += hol->timeout.tv_usec / 1000000; hol->timeout.tv_usec %= 1000000; }
        }
    }
    retransmission_timer_t* prev = NULL;
    retransmission_timer_t* curr = sock->retransmission.retransmission_queue;
    while (curr != NULL) {
        // 避免在存在缺口段时重传更高序号段（优先填补缺口）
        if (sock->snd_head && curr->seq_num != sock->snd_head->seq && curr->seq_num > sock->snd_head->seq) {
            prev = curr; curr = curr->next; continue;
        }
        if (timercmp(&current_time, &curr->timeout, >=)) {
            curr->retries++;
            if (curr->retries >= 8) {  // 提升重传次数至8次，适应10%丢包率环境
                // 超时，触发拥塞控制
                congestion_control_timeout(sock);
                sock->state = CLOSED;
                retransmission_timer_t* to_free = curr;
                if (prev) prev->next = curr->next; else sock->retransmission.retransmission_queue = curr->next;
                curr = curr->next;
                sock->retransmission.retransmission_count--;
                free(to_free->packet_data); free(to_free);
                continue;
            } else {
                //trace_log("RTT_RETX seq=%u try=%d rto_us=%u", curr->seq_num, curr->retries, sock->retransmission.rto);
                sendToLayer3(curr->packet_data, curr->packet_len);
                gettimeofday(&curr->timeout, NULL);
                curr->timeout.tv_usec += sock->retransmission.rto * (1 << (curr->retries - 1));
                if (curr->timeout.tv_usec >= 1000000) {
                    curr->timeout.tv_sec += curr->timeout.tv_usec / 1000000;
                    curr->timeout.tv_usec %= 1000000;
                }
            }
        }
        prev = curr; curr = curr->next;
    }
    pthread_mutex_unlock(&sock->retransmission.lock);
}

void update_rtt(tju_tcp_t* sock, uint32_t rtt_sample) {
    const double ALPHA = 0.125; const double BETA = 0.25;
    
    // 基本RTT合理性检查（仅防止极端异常值）
    if (rtt_sample < 1000) {
        //trace_log("RTT_SAMPLE_TOO_SMALL usec=%u (using 1ms)", rtt_sample);
        rtt_sample = 1000;    // 1ms最小保护
    }
    
    //trace_log("RTT_SAMPLE usec=%u", rtt_sample);
    if (sock->retransmission.srtt == 0) {
        sock->retransmission.srtt = rtt_sample;
        sock->retransmission.rttvar = rtt_sample / 2;
    } else {
        uint32_t rtt_diff = (rtt_sample > sock->retransmission.srtt) ? (rtt_sample - sock->retransmission.srtt) : (sock->retransmission.srtt - rtt_sample);
        sock->retransmission.rttvar = (uint32_t)((1 - BETA) * sock->retransmission.rttvar + BETA * rtt_diff);
        sock->retransmission.srtt = (uint32_t)((1 - ALPHA) * sock->retransmission.srtt + ALPHA * rtt_sample);
    }
    sock->retransmission.rto = sock->retransmission.srtt + 4 * sock->retransmission.rttvar;
    // 标准RFC 6298 RTO边界值
    if (sock->retransmission.rto < 200000) sock->retransmission.rto = 200000;        // 最小200ms (优化值)
    else if (sock->retransmission.rto > 60000000) sock->retransmission.rto = 60000000; // 最大60s (RFC 6298标准)
    //trace_log("RTT_UPDATE srtt=%u rttvar=%u rto=%u", sock->retransmission.srtt, sock->retransmission.rttvar, sock->retransmission.rto);
    
    // 新增：绘图兼容的RTTS事件（单位转换为毫秒）
    double sample_rtt_ms = rtt_sample / 1000.0;
    double estimated_rtt_ms = sock->retransmission.srtt / 1000.0;
    double deviation_rtt_ms = sock->retransmission.rttvar / 1000.0;
    double timeout_interval_ms = sock->retransmission.rto / 1000.0;
    trace_event_rtts(sample_rtt_ms, estimated_rtt_ms, deviation_rtt_ms, timeout_interval_ms);
}

void handle_packet_ack(tju_tcp_t* sock, uint32_t ack_num) {
    pthread_mutex_lock(&sock->retransmission.lock);
    // 直接调用已修复的内部函数，统一RTT处理逻辑
    handle_packet_ack_by_range_locked(sock, ack_num);
    pthread_mutex_unlock(&sock->retransmission.lock);
}

void handle_packet_ack_by_range(tju_tcp_t* sock, uint32_t ack_num) {
    pthread_mutex_lock(&sock->retransmission.lock);
    // 直接调用已修复的内部函数，避免代码重复
    handle_packet_ack_by_range_locked(sock, ack_num);
    pthread_mutex_unlock(&sock->retransmission.lock);
}
// ==================== 重传功能实现结束 ====================
// ==================== 发送窗口与乱序缓存数据结构 ====================

// 红黑树节点（乱序缓存）
typedef struct ofo_node {
    uint32_t seq;
    uint32_t len;
    char* data;
    uint8_t color; // 0=BLACK, 1=RED
    struct ofo_node* parent;
    struct ofo_node* left;
    struct ofo_node* right;
} ofo_node_t;

#define RB_RED 1
#define RB_BLACK 0
// 全局TNULL哨兵节点（黑色）
static ofo_node_t OFO_TNULL = {0, 0, NULL, RB_BLACK, NULL, NULL, NULL};
static pthread_once_t ofo_tnull_once = PTHREAD_ONCE_INIT;
static void ofo_init_tnull_impl(void){
    OFO_TNULL.parent = &OFO_TNULL;
    OFO_TNULL.left = &OFO_TNULL;
    OFO_TNULL.right = &OFO_TNULL;
}
static inline void ofo_init_tnull(){ pthread_once(&ofo_tnull_once, ofo_init_tnull_impl); }

static inline uint8_t ofo_color(ofo_node_t* n){ return (n == NULL || n == &OFO_TNULL) ? RB_BLACK : n->color; }
static inline void ofo_set_color(ofo_node_t* n, uint8_t c){ if(n && n != &OFO_TNULL) n->color = c; }

static ofo_node_t* ofo_new_node(uint32_t seq, const char* data, uint32_t len){
    ofo_node_t* n = (ofo_node_t*)malloc(sizeof(ofo_node_t));
    if(!n) return NULL;
    n->seq = seq; n->len = len; n->color = RB_RED;
    n->parent = &OFO_TNULL; n->left = &OFO_TNULL; n->right = &OFO_TNULL;
    n->data = (char*)malloc(len);
    if (!n->data){ free(n); return NULL; }
    memcpy(n->data, data, len);
    return n;
}
static void ofo_free_node(ofo_node_t* n){ if(!n || n == &OFO_TNULL) return; if(n->data) free(n->data); free(n); }

static ofo_node_t* ofo_tree_min(ofo_node_t* x){ while(x != &OFO_TNULL && x->left != &OFO_TNULL) x = x->left; return x; }
static ofo_node_t* ofo_tree_max(ofo_node_t* x){ while(x != &OFO_TNULL && x->right != &OFO_TNULL) x = x->right; return x; }
static ofo_node_t* ofo_successor(ofo_node_t* x){
    if (x == &OFO_TNULL) return &OFO_TNULL;
    if (x->right != &OFO_TNULL) return ofo_tree_min(x->right);
    ofo_node_t* y = x->parent;
    while (y != &OFO_TNULL && x == y->right){ x = y; y = y->parent; }
    return y;
}
static ofo_node_t* ofo_predecessor(ofo_node_t* x){
    if (x == &OFO_TNULL) return &OFO_TNULL;
    if (x->left != &OFO_TNULL) return ofo_tree_max(x->left);
    ofo_node_t* y = x->parent;
    while (y != &OFO_TNULL && x == y->left){ x = y; y = y->parent; }
    return y;
}

static void ofo_left_rotate(tju_tcp_t* sock, ofo_node_t* x){
    ofo_node_t* y = x->right;
    x->right = y->left;
    if (y->left != &OFO_TNULL) y->left->parent = x;
    y->parent = x->parent;
    if (x->parent == &OFO_TNULL) sock->ofo_root = y;
    else if (x == x->parent->left) x->parent->left = y;
    else x->parent->right = y;
    y->left = x; x->parent = y;
}
static void ofo_right_rotate(tju_tcp_t* sock, ofo_node_t* y){
    ofo_node_t* x = y->left;
    y->left = x->right;
    if (x->right != &OFO_TNULL) x->right->parent = y;
    x->parent = y->parent;
    if (y->parent == &OFO_TNULL) sock->ofo_root = x;
    else if (y == y->parent->right) y->parent->right = x;
    else y->parent->left = x;
    x->right = y; y->parent = x;
}
static void ofo_insert_fixup(tju_tcp_t* sock, ofo_node_t* z){
    while (ofo_color(z->parent) == RB_RED){
        ofo_node_t* gp = z->parent->parent;
        if (z->parent == gp->left){
            ofo_node_t* y = gp->right; // uncle
            if (ofo_color(y) == RB_RED){
                ofo_set_color(z->parent, RB_BLACK);
                ofo_set_color(y, RB_BLACK);
                ofo_set_color(gp, RB_RED);
                z = gp;
            } else {
                if (z == z->parent->right){ z = z->parent; ofo_left_rotate(sock, z); }
                ofo_set_color(z->parent, RB_BLACK);
                ofo_set_color(gp, RB_RED);
                ofo_right_rotate(sock, gp);
            }
        } else {
            ofo_node_t* y = gp->left;
            if (ofo_color(y) == RB_RED){
                ofo_set_color(z->parent, RB_BLACK);
                ofo_set_color(y, RB_BLACK);
                ofo_set_color(gp, RB_RED);
                z = gp;
            } else {
                if (z == z->parent->left){ z = z->parent; ofo_right_rotate(sock, z); }
                ofo_set_color(z->parent, RB_BLACK);
                ofo_set_color(gp, RB_RED);
                ofo_left_rotate(sock, gp);
            }
        }
    }
    ofo_set_color(sock->ofo_root, RB_BLACK);
}
static void ofo_transplant(tju_tcp_t* sock, ofo_node_t* u, ofo_node_t* v){
    if (u->parent == &OFO_TNULL) sock->ofo_root = v;
    else if (u == u->parent->left) u->parent->left = v; else u->parent->right = v;
    if (v != &OFO_TNULL) v->parent = u->parent; // 不修改哨兵的parent，防止破坏哨兵结构
}
static void ofo_delete_fixup(tju_tcp_t* sock, ofo_node_t* x, ofo_node_t* x_parent){
    while (x != sock->ofo_root && ofo_color(x) == RB_BLACK){
        if (x_parent != &OFO_TNULL && x == x_parent->left){
            ofo_node_t* w = x_parent->right;
            if (ofo_color(w) == RB_RED){
                ofo_set_color(w, RB_BLACK);
                ofo_set_color(x_parent, RB_RED);
                ofo_left_rotate(sock, x_parent);
                w = x_parent->right;
            }
            if (ofo_color(w->left) == RB_BLACK && ofo_color(w->right) == RB_BLACK){
                ofo_set_color(w, RB_RED);
                x = x_parent;
                x_parent = x_parent->parent;
            } else {
                if (ofo_color(w->right) == RB_BLACK){
                    ofo_set_color(w->left, RB_BLACK);
                    ofo_set_color(w, RB_RED);
                    ofo_right_rotate(sock, w);
                    w = x_parent->right;
                }
                ofo_set_color(w, ofo_color(x_parent));
                ofo_set_color(x_parent, RB_BLACK);
                ofo_set_color(w->right, RB_BLACK);
                ofo_left_rotate(sock, x_parent);
                x = sock->ofo_root;
                x_parent = &OFO_TNULL;
            }
        } else if (x_parent != &OFO_TNULL) {
            ofo_node_t* w = x_parent->left;
            if (ofo_color(w) == RB_RED){
                ofo_set_color(w, RB_BLACK);
                ofo_set_color(x_parent, RB_RED);
                ofo_right_rotate(sock, x_parent);
                w = x_parent->left;
            }
            if (ofo_color(w->right) == RB_BLACK && ofo_color(w->left) == RB_BLACK){
                ofo_set_color(w, RB_RED);
                x = x_parent;
                x_parent = x_parent->parent;
            } else {
                if (ofo_color(w->left) == RB_BLACK){
                    ofo_set_color(w->right, RB_BLACK);
                    ofo_set_color(w, RB_RED);
                    ofo_left_rotate(sock, w);
                    w = x_parent->left;
                }
                ofo_set_color(w, ofo_color(x_parent));
                ofo_set_color(x_parent, RB_BLACK);
                ofo_set_color(w->left, RB_BLACK);
                ofo_right_rotate(sock, x_parent);
                x = sock->ofo_root;
                x_parent = &OFO_TNULL;
            }
        }
    }
    ofo_set_color(x, RB_BLACK);
}
static void ofo_delete_node(tju_tcp_t* sock, ofo_node_t* z){
    ofo_node_t* y = z; uint8_t y_orig = y->color; ofo_node_t* x = &OFO_TNULL; ofo_node_t* x_parent = &OFO_TNULL;
    if (z->left == &OFO_TNULL){ x = z->right; x_parent = z->parent; ofo_transplant(sock, z, z->right); }
    else if (z->right == &OFO_TNULL){ x = z->left; x_parent = z->parent; ofo_transplant(sock, z, z->left); }
    else {
        y = ofo_tree_min(z->right); y_orig = y->color; x = y->right;
        if (y->parent == z){ x_parent = y; }
        else { ofo_transplant(sock, y, y->right); y->right = z->right; y->right->parent = y; x_parent = y; }
        ofo_transplant(sock, z, y); y->left = z->left; y->left->parent = y; y->color = z->color;
    }
    if (y_orig == RB_BLACK) ofo_delete_fixup(sock, x, x_parent);
}

// 安全追加封装，避免realloc失败导致状态不一致
static bool ofo_try_append(ofo_node_t* base, const char* src, uint32_t offset, uint32_t extra, uint32_t* added_bytes){
    if (extra == 0) { if (added_bytes) *added_bytes = 0; return true; }
    char* nd = (char*)realloc(base->data, base->len + extra);
    if (!nd) return false;
    memcpy(nd + base->len, src + offset, extra);
    base->data = nd;
    base->len += extra;
    if (added_bytes) *added_bytes = extra;
    return true;
}

static void ofo_insert_and_merge(tju_tcp_t* sock, uint32_t seq, const char* data, uint32_t len) {
    // BST插入
    ofo_node_t* z = ofo_new_node(seq, data, len);
    if (!z) return;
    ofo_node_t* y = &OFO_TNULL; ofo_node_t* x = sock->ofo_root; ofo_node_t* pred = NULL; ofo_node_t* succ = NULL;
    while (x != &OFO_TNULL){
        y = x;
        if (seq < x->seq){ succ = x; x = x->left; }
        else { pred = x; x = x->right; }
    }
    z->parent = y;
    if (y == &OFO_TNULL) sock->ofo_root = z;
    else if (seq < y->seq) y->left = z; else y->right = z;
    ofo_insert_fixup(sock, z);
    sock->recv_ofo_bytes += len;

    // 与前驱合并（尽力合并，失败则保留）
    ofo_node_t* base = z;
    if (pred){
        uint32_t pred_end = pred->seq + pred->len;
        if (pred_end >= base->seq){
            uint32_t overlap = pred_end > base->seq ? (pred_end - base->seq) : 0;
            uint32_t extra = (base->len > overlap) ? (base->len - overlap) : 0;
            if (extra == 0){
                // 完全覆盖，删除z
                sock->recv_ofo_bytes -= base->len;
                ofo_delete_node(sock, base);
                ofo_free_node(base);
                base = pred;
            } else {
                uint32_t added = 0;
                if (ofo_try_append(pred, base->data, overlap, extra, &added)){
                    sock->recv_ofo_bytes -= base->len;
                    ofo_delete_node(sock, base);
                    ofo_free_node(base);
                    sock->recv_ofo_bytes += added;
                    base = pred;
                } else {
                    base = z; // 保留z，后续仅与succ尝试
                }
            }
        }
    }

    // 与后继连续合并（可能多个）
    while (base){
        succ = ofo_successor(base);
        if (succ == &OFO_TNULL) break;
        if (base->seq + base->len >= succ->seq){
            uint32_t overlap = (base->seq + base->len > succ->seq) ? (base->seq + base->len - succ->seq) : 0;
            uint32_t extra = (succ->len > overlap) ? (succ->len - overlap) : 0;
            if (extra == 0){
                sock->recv_ofo_bytes -= succ->len;
                ofo_node_t* to_del = succ;
                succ = ofo_successor(succ);
                if (to_del == &OFO_TNULL) break; // 保护：不删除哨兵
                ofo_delete_node(sock, to_del);
                ofo_free_node(to_del);
            continue;
            } else {
                uint32_t added = 0;
                if (ofo_try_append(base, succ->data, overlap, extra, &added)){
                    sock->recv_ofo_bytes -= succ->len;
                    ofo_node_t* to_del = succ;
                    succ = ofo_successor(succ);
                    if (to_del == &OFO_TNULL) break; // 保护：不删除哨兵
                    ofo_delete_node(sock, to_del);
                    ofo_free_node(to_del);
                    sock->recv_ofo_bytes += added;
                    continue;
                } else {
                    break; // 扩容失败，停止向右合并
                }
            }
        } else break;
    }
}

static void ofo_drain_inorder(tju_tcp_t* sock) {
    for(;;){
        ofo_node_t* node = ofo_tree_min(sock->ofo_root);
        if (node == &OFO_TNULL) break;
        if (node->seq > sock->rcv_nxt) break;

        if (node->seq + node->len <= sock->rcv_nxt){
            sock->recv_ofo_bytes -= node->len;
            ofo_delete_node(sock, node);
            ofo_free_node(node);
            continue;
        }

        uint32_t start_off = sock->rcv_nxt - node->seq;
        uint32_t write_len = node->len - start_off;
        pthread_mutex_lock(&sock->recv_lock);
        int can_write = (sock->received_len + (int)write_len <= TCP_RECV_BUF_SIZE);
        if (can_write){
            memcpy(sock->received_buf + sock->received_len, node->data + start_off, write_len);
            sock->received_len += write_len;
            sock->rcv_nxt += write_len;
        }
        pthread_mutex_unlock(&sock->recv_lock);
        if (!can_write) break;

        if (start_off == 0 && write_len == node->len){
            sock->recv_ofo_bytes -= node->len;
            ofo_delete_node(sock, node);
            ofo_free_node(node);
        } else {
            // 部分写入情况：需要调整节点保留未写入的后段
            if (start_off + write_len >= node->len) {
                // 写完了整个节点，删除
                sock->recv_ofo_bytes -= node->len;
                ofo_delete_node(sock, node);
                ofo_free_node(node);
            } else {
                // 还有剩余部分，调整节点保留后段
                uint32_t remaining_len = node->len - start_off - write_len;
                char* new_data = (char*)malloc(remaining_len);
                if (new_data) {
                    memcpy(new_data, node->data + start_off + write_len, remaining_len);
                    free(node->data);
                    node->data = new_data;
                    node->seq += start_off + write_len;
                    node->len = remaining_len;
                    sock->recv_ofo_bytes -= (start_off + write_len);
                } else {
                    // 内存分配失败，删除整个节点
                    sock->recv_ofo_bytes -= node->len;
                    ofo_delete_node(sock, node);
                    ofo_free_node(node);
                }
            }
        }
        pthread_cond_signal(&sock->wait_cond);
    }
}

// 释放ofo子树（后序），忽略TNULL
static void ofo_free_subtree(ofo_node_t* root){
    if (root == NULL || root == &OFO_TNULL) return;
    ofo_free_subtree(root->left);
    ofo_free_subtree(root->right);
    if (root->data) free(root->data);
    free(root);
}

// ==================== 重传功能定义由 retransmission.c 提供 ====================

// 前向声明异步发送相关函数
static void* send_work_thread(void* arg);
static void send_data_from_buffer(tju_tcp_t* sock);

/*
 创建 TCP socket 
 初始化对应的结构体
 设置初始状态为 CLOSED
*/
tju_tcp_t* tju_socket(){
    tju_tcp_t* sock = (tju_tcp_t*)malloc(sizeof(tju_tcp_t));
    if (!sock) {
        return NULL;
    }

    sock->state = CLOSED;

    // 初始序号（示例固定值，与你原实现保持一致）
    sock->client_seq = 12345;
    sock->server_seq = 0;
    sock->client_nextseq = sock->client_seq; // nextseq 默认为初始 ISN（connect 时发送 SYN 后会 +1）
    sock->server_nextseq = 0;

    pthread_mutex_init(&(sock->send_lock), NULL);
    sock->sending_buf = (char*)malloc(TCP_SEND_BUF_SIZE);
    sock->sending_len = 0;

    pthread_mutex_init(&(sock->recv_lock), NULL);
    sock->received_buf = (char*)malloc(TCP_RECV_BUF_SIZE);
    sock->received_len = 0;

    if (pthread_cond_init(&sock->wait_cond, NULL) != 0) {
        perror("ERROR condition variable not set\n");
        free(sock);
        return NULL;
    }

    sock->window.wnd_send = NULL;
    sock->window.wnd_recv = NULL;

    // 新序号与ACK相关字段初始化
    sock->snd_una = 0;
    sock->snd_nxt = 0;
    sock->iss = 0;
    sock->rcv_nxt = 0;
    sock->irs = 0;
    sock->last_acked = 0;
    sock->dup_ack_count = 0;
    sock->adv_window_current = TCP_RECV_WINDOW_MSS;

    // 发送窗口与乱序初始化
    ofo_init_tnull();
    sock->snd_head = NULL;
    sock->bytes_in_flight = 0;
    sock->ofo_root = &OFO_TNULL;
    sock->recv_ofo_bytes = 0;
    sock->peer_adv_window_mss = TCP_RECV_WINDOW_MSS;  // 初始化为合理窗口大小
    sock->zero_window = 0;
    sock->socket_role = SOCKET_ROLE_UNDEFINED;
    sock->flow_ctrl_wait_count = 0;
    
    // 日志优化变量初始化
    sock->last_adv_window = 0;
    sock->last_effective_window = UINT32_MAX;

    // accept 队列初始化
    sock->accept_queue.front = 0;
    sock->accept_queue.rear = 0;
    sock->accept_queue.count = 0;
    pthread_mutex_init(&sock->accept_queue.queue_lock, NULL);
    pthread_cond_init(&sock->accept_queue.queue_cond, NULL);

    // 重传机制初始化  
    sock->retransmission.rto = 3000000; // 初始3秒 (RFC 6298标准)
    sock->retransmission.srtt = 0;
    sock->retransmission.rttvar = 0;
    sock->retransmission.retransmission_queue = NULL;
    sock->retransmission.retransmission_count = 0;
    pthread_mutex_init(&sock->retransmission.lock, NULL);

    // 零窗口探测机制初始化
    sock->zero_window_probe.probe_active = 0;
    sock->zero_window_probe.next_probe_time.tv_sec = 0;
    sock->zero_window_probe.next_probe_time.tv_usec = 0;
    sock->zero_window_probe.probe_interval_ms = 500; // 初始500ms间隔
    sock->zero_window_probe.probe_seq = 0;
    sock->zero_window_probe.probe_retries = 0;

    // 拥塞控制初始化
    init_congestion_control(sock);

    // 发送缓冲区初始化（异步发送支持）
    sock->send_buf_head = 0;
    sock->send_buf_tail = 0;
    sock->send_buf_data_len = 0;
    sock->send_thread_running = 1;
    
    pthread_mutex_init(&sock->send_buf_lock, NULL);
    pthread_cond_init(&sock->send_buf_not_full, NULL);
    pthread_cond_init(&sock->send_buf_not_empty, NULL);
    
    // 创建发送线程
    if (pthread_create(&sock->send_thread, NULL, send_work_thread, sock) != 0) {
        perror("ERROR: failed to create send thread");
        free(sock->sending_buf);
        free(sock->received_buf);
        free(sock);
        return NULL;
    }

    // 启动全局重传线程（只启动一次）
    pthread_once(&g_retx_once, start_retransmission_thread_once);
    return sock;
}

/* 绑定 */
int tju_bind(tju_tcp_t* sock, tju_sock_addr bind_addr){
    sock->bind_addr = bind_addr;
    return 0;
}

/* 监听 */
int tju_listen(tju_tcp_t* sock){
    sock->state = LISTEN;
    sock->socket_role = SOCKET_ROLE_SERVER; // 标记为服务端
    int hashval = cal_hash(sock->bind_addr.ip, sock->bind_addr.port, 0, 0);
    pthread_mutex_lock(&g_socks_lock);
    listen_socks[hashval] = sock;
    pthread_mutex_unlock(&g_socks_lock);
    trace_open_server();
    //trace_log("LISTEN on %u:%u", sock->bind_addr.ip, sock->bind_addr.port);
    return 0;
}

/* accept - 从 listen_sock 的 accept_queue 取出已建立的连接 */
tju_tcp_t* tju_accept(tju_tcp_t* listen_sock){
    pthread_mutex_lock(&listen_sock->accept_queue.queue_lock);
    while (listen_sock->accept_queue.count == 0) {
        pthread_cond_wait(&listen_sock->accept_queue.queue_cond,
                          &listen_sock->accept_queue.queue_lock);
    }

    tju_tcp_t* conn = listen_sock->accept_queue.connections[listen_sock->accept_queue.front];
    listen_sock->accept_queue.front = (listen_sock->accept_queue.front + 1) % MAX_CONN_QUEUE;
    listen_sock->accept_queue.count--;

    pthread_mutex_unlock(&listen_sock->accept_queue.queue_lock);
    return conn;
}

/* connect（三次握手） */
int tju_connect(tju_tcp_t* sock, tju_sock_addr target_addr){
    sock->established_remote_addr = target_addr;
    sock->socket_role = SOCKET_ROLE_CLIENT; // 标记为客户端
    trace_open_client();
    trace_set_rtt_only(0); // 临时关闭RTT-only以便调试流量控制
    //trace_log("CONNECT begin target=%u:%u", target_addr.ip, target_addr.port);

    tju_sock_addr local_addr;
    local_addr.ip = inet_network(CLIENT_IP);
    local_addr.port = 5678; // 连接方进行connect连接的时候 内核中是随机分配一个可用的端口
    sock->established_local_addr = local_addr;

    sock->state = SYN_SENT;
    //trace_log("STATE -> SYN_SENT");

    // 构造并发送 SYN（使用 sock->client_seq 作为 ISN）
    char* syn_packet = create_packet_buf(
        local_addr.port, target_addr.port,
        sock->client_seq, 0,
        DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
        SYN_FLAG_MASK,
        TCP_RECV_WINDOW_MSS,
        0, NULL, 0
    );

    // 获取发送时间戳
    struct timeval syn_send_time;
    gettimeofday(&syn_send_time, NULL);
    
    // 发送 SYN
    uint16_t syn_len = get_plen(syn_packet);
    sendToLayer3(syn_packet, syn_len);
    // 绘图兼容的SEND事件（移除冗余//trace_log）
    trace_event_send(sock->client_seq, 0, SYN_FLAG_MASK, syn_len);

    // SYN 消耗一个序号：发送后本端下一个序号为 ISN + 1
    sock->client_nextseq = sock->client_seq + 1;

    // 使用带时间戳的版本，确保RTT计算准确性
    add_retransmission_timer_with_time(sock, sock->client_seq, syn_packet, 
                                      DEFAULT_HEADER_LEN + 2, &syn_send_time);

    // 将 socket 注册到已建立连接哈希表（即便尚未建立成功）
    int hashval = cal_hash(local_addr.ip, local_addr.port, target_addr.ip, target_addr.port);
    pthread_mutex_lock(&g_socks_lock);
    established_socks[hashval] = sock;
    pthread_mutex_unlock(&g_socks_lock);

    // 阻塞等待 ESTABLISHED，带超时重传
    pthread_mutex_lock(&sock->recv_lock);
    struct timespec timeout;
    int retry_count = 0;
    const int MAX_RETRIES = 5;
    
    while (sock->state != ESTABLISHED && retry_count < MAX_RETRIES) {
        // 设置1秒超时
        clock_gettime(CLOCK_REALTIME, &timeout);
        timeout.tv_sec += 1;
        
        int result = pthread_cond_timedwait(&sock->wait_cond, &sock->recv_lock, &timeout);
        
        if (result == ETIMEDOUT && sock->state != ESTABLISHED) {
            // 超时，重传SYN（先释放锁避免死锁）
            retry_count++;
            pthread_mutex_unlock(&sock->recv_lock);
            sendToLayer3(syn_packet, get_plen(syn_packet));
            //trace_log("RETX SYN attempt=%d seq=%u", retry_count, sock->client_seq);
            pthread_mutex_lock(&sock->recv_lock);
        }
    }
    pthread_mutex_unlock(&sock->recv_lock);

    return 0;
}

/* 发送数据（异步缓冲区版本） */
int tju_send(tju_tcp_t* sock, const void *buffer, int len) {
    if (!sock || !buffer || len <= 0) return -1;
    
    const char* data = (const char*)buffer;
    int written = 0;
    
    pthread_mutex_lock(&sock->send_buf_lock);
    
    while (written < len) {
        // 计算可用空间（环形缓冲区）
        uint32_t available_space = TCP_SEND_BUF_SIZE - sock->send_buf_data_len;
        
        // 缓冲区满时等待
        while (available_space == 0 && sock->send_thread_running) {
            pthread_cond_wait(&sock->send_buf_not_full, &sock->send_buf_lock);
            available_space = TCP_SEND_BUF_SIZE - sock->send_buf_data_len;
        }
        
        if (!sock->send_thread_running) break;
        
        // 计算本次写入长度
        int to_write = (len - written < available_space) ? (len - written) : available_space;
        
        // 环形缓冲区写入
        uint32_t tail_to_end = TCP_SEND_BUF_SIZE - sock->send_buf_tail;
        if (to_write <= tail_to_end) {
            memcpy(sock->sending_buf + sock->send_buf_tail, data + written, to_write);
        } else {
            memcpy(sock->sending_buf + sock->send_buf_tail, data + written, tail_to_end);
            memcpy(sock->sending_buf, data + written + tail_to_end, to_write - tail_to_end);
        }
        
        // 更新指针
        sock->send_buf_tail = (sock->send_buf_tail + to_write) % TCP_SEND_BUF_SIZE;
        sock->send_buf_data_len += to_write;
        written += to_write;
        
        // 通知发送线程
        pthread_cond_signal(&sock->send_buf_not_empty);
    }
    
    pthread_mutex_unlock(&sock->send_buf_lock);
    return written;
}

/* 发送工作线程 */
static void* send_work_thread(void* arg) {
    tju_tcp_t* sock = (tju_tcp_t*)arg;
    
    while (sock->send_thread_running) {
        pthread_mutex_lock(&sock->send_buf_lock);
        
        // 等待缓冲区有数据
        while (sock->send_buf_data_len == 0 && sock->send_thread_running) {
            pthread_cond_wait(&sock->send_buf_not_empty, &sock->send_buf_lock);
        }
        
        if (!sock->send_thread_running) {
            pthread_mutex_unlock(&sock->send_buf_lock);
            break;
        }
        
        pthread_mutex_unlock(&sock->send_buf_lock);
        
        // 调用发送数据函数
        send_data_from_buffer(sock);
        
        usleep(500);  // 500微秒间隔，批量发送后适当休息
    }
    
    return NULL;
}

/* 从缓冲区发送数据（批量发送优化版本） */
static void send_data_from_buffer(tju_tcp_t* sock) {
    // 批量发送：在一次调用中尽可能多地发送数据包
    while (1) {
        pthread_mutex_lock(&sock->send_buf_lock);
        
        if (sock->send_buf_data_len == 0) {
            pthread_mutex_unlock(&sock->send_buf_lock);
            return; // 缓冲区空了，退出
        }
        
        // 确定发送chunk大小
        int chunk = (sock->send_buf_data_len > MAX_DATA_PER_SEG) ? 
                    MAX_DATA_PER_SEG : sock->send_buf_data_len;
        
        // 【复制原始窗口控制逻辑】
        uint32_t peer_bytes;
        uint32_t effective_window;

        pthread_mutex_lock(&sock->retransmission.lock);
        peer_bytes = (uint32_t)sock->peer_adv_window_mss * (uint32_t)MAX_DLEN;
        
        // 获取当前拥塞窗口
        uint32_t congestion_window_bytes;
        pthread_mutex_lock(&sock->congestion_control.cc_lock);
        congestion_window_bytes = sock->congestion_control.cwnd;
        pthread_mutex_unlock(&sock->congestion_control.cc_lock);
        
        // 通告窗口可用空间
        uint32_t adv_window_available = (peer_bytes > sock->bytes_in_flight) ? 
                                       (peer_bytes - sock->bytes_in_flight) : 0;
        
        // 拥塞窗口可用空间
        uint32_t cwnd_available = (congestion_window_bytes > sock->bytes_in_flight) ?
                                 (congestion_window_bytes - sock->bytes_in_flight) : 0;
        
        // 有效窗口为两者的最小值
        effective_window = (adv_window_available < cwnd_available) ? 
                                   adv_window_available : cwnd_available;
        pthread_mutex_unlock(&sock->retransmission.lock);

        // 窗口不足时退出批量发送
        if (effective_window < (uint32_t)chunk) {
            pthread_mutex_unlock(&sock->send_buf_lock);
            return; // 窗口用完了，退出
        }
    
    // 从缓冲区读取数据
    char data_to_send[MAX_DATA_PER_SEG];
    uint32_t head_to_end = TCP_SEND_BUF_SIZE - sock->send_buf_head;
    
    if (chunk <= head_to_end) {
        memcpy(data_to_send, sock->sending_buf + sock->send_buf_head, chunk);
    } else {
        memcpy(data_to_send, sock->sending_buf + sock->send_buf_head, head_to_end);
        memcpy(data_to_send + head_to_end, sock->sending_buf, chunk - head_to_end);
    }
    
    // 立即更新缓冲区状态，确保原子性
    sock->send_buf_head = (sock->send_buf_head + chunk) % TCP_SEND_BUF_SIZE;
    sock->send_buf_data_len -= chunk;
    pthread_cond_signal(&sock->send_buf_not_full);

    pthread_mutex_unlock(&sock->send_buf_lock);
    
    // 【复制原始发送逻辑，只修改数据源】
    uint32_t seq = get_send_seq(sock);
    char* msg = create_packet_buf(
        sock->established_local_addr.port,
        sock->established_remote_addr.port,
        seq, 0,
        DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN + chunk,
        NO_FLAG,
        sock->adv_window_current,
        0, data_to_send, chunk);  // 使用从缓冲区读取的数据

    uint16_t send_len = get_plen(msg);
    sendToLayer3(msg, send_len);

    // 更新 nextseq（使用正确的角色判断）
    if (sock->socket_role == SOCKET_ROLE_CLIENT) {
        sock->client_nextseq += chunk;
    } else if (sock->socket_role == SOCKET_ROLE_SERVER) {
        sock->server_nextseq += chunk;
    } else {
        //trace_log("WARNING: socket role undefined in send, using fallback");
        sock->client_nextseq += chunk;
    }
    
    // 锁优化：批量操作合并，3次加锁→1次（性能关键）
    pthread_mutex_lock(&sock->retransmission.lock);
    {
        // 1) 更新bytes_in_flight
        uint32_t old_in_flight = sock->bytes_in_flight;
        sock->bytes_in_flight += (uint32_t)chunk;
        // 优化：仅在显著变化时记录bytes_in_flight
        if (chunk > 1000 || (old_in_flight == 0 && sock->bytes_in_flight > 0)) {
            //trace_log("DEBUG: bytes_in_flight %u -> %u (added chunk=%d)", 
                      //old_in_flight, sock->bytes_in_flight, chunk);
        }
        
        // 2) 获取统一发送时间戳（确保RTT计算准确性）
        struct timeval unified_send_time;
        gettimeofday(&unified_send_time, NULL);
        
        // 内联添加重传定时器（使用统一时间戳）
        retransmission_timer_t* timer = (retransmission_timer_t*)malloc(sizeof(retransmission_timer_t));
        if (timer) {
            timer->seq_num = seq;
            timer->retries = 0;
            timer->is_fast_retx = 0;  // 初始化快速重传标记
            timer->packet_data = (char*)malloc(send_len);
            if (timer->packet_data) {
                memcpy(timer->packet_data, msg, send_len);
                timer->packet_len = send_len;
                timer->send_time = unified_send_time;  // 使用统一时间戳
                timer->timeout = timer->send_time;
                timer->timeout.tv_usec += sock->retransmission.rto;
                if (timer->timeout.tv_usec >= 1000000) {
                    timer->timeout.tv_sec += timer->timeout.tv_usec / 1000000;
                    timer->timeout.tv_usec %= 1000000;
                }
                // 加入重传队列
                timer->next = sock->retransmission.retransmission_queue;
                sock->retransmission.retransmission_queue = timer;
                sock->retransmission.retransmission_count++;
            } else {
                free(timer);
            }
        }
        
        // 3) 更新发送窗口链表
        send_seg_t* seg = (send_seg_t*)malloc(sizeof(send_seg_t));
        if (seg) {
            seg->seq = seq; seg->len = (uint32_t)chunk; seg->acked = 0; seg->retransmitted = 0;
            seg->send_time = unified_send_time;  // 使用同一时间戳确保一致性
            // 复制包数据，避免指针生命周期问题
            seg->pkt = (char*)malloc(send_len);
            if (seg->pkt) {
                memcpy(seg->pkt, msg, send_len);
                seg->pkt_len = send_len; seg->next = NULL;
                if (sock->snd_head == NULL) sock->snd_head = seg;
                else {
                    send_seg_t* tail = sock->snd_head; 
                    while (tail->next) tail = tail->next; 
                    tail->next = seg;
                }
            } else {
                free(seg);
            }
        }
    }
    pthread_mutex_unlock(&sock->retransmission.lock);
    
    // 绘图兼容的SEND事件和DELV事件
    trace_event_send(seq, 0, 0, send_len);  // 数据包发送
    trace_event_delv(seq, chunk);           // 数据交付记录
    // 发送窗口状态更新：重新计算当前发送窗口总大小
    uint32_t current_peer_bytes = (uint32_t)sock->peer_adv_window_mss * (uint32_t)MAX_DLEN;
    uint32_t current_cwnd_bytes;
    pthread_mutex_lock(&sock->congestion_control.cc_lock);
    current_cwnd_bytes = sock->congestion_control.cwnd;
    pthread_mutex_unlock(&sock->congestion_control.cc_lock);
     
     // 正确的发送窗口计算：SWND = min(CWND, RWND) - bytes_in_flight
     uint32_t effective_window_total = (current_peer_bytes < current_cwnd_bytes) ? current_peer_bytes : current_cwnd_bytes;
     uint32_t actual_send_window = (effective_window_total > sock->bytes_in_flight) ? (effective_window_total - sock->bytes_in_flight) : 0;
    trace_event_swnd(actual_send_window); // 发送窗口总大小 (字节单位)

    // 释放包缓冲区
    free(msg);
    
    // 继续while循环，尝试发送更多数据包
    }
}


/* 接收（使用条件变量等待，返回读取字节数） */
int tju_recv(tju_tcp_t* sock, void *buffer, int len){
    pthread_mutex_lock(&(sock->recv_lock));
    while (sock->received_len == 0) {
        pthread_cond_wait(&sock->wait_cond, &sock->recv_lock);
    }

    int read_len = (sock->received_len >= len) ? len : sock->received_len;

    memcpy(buffer, sock->received_buf, read_len);

    if (read_len < sock->received_len) {
        // 移动剩余数据到缓冲区开头
        memmove(sock->received_buf, sock->received_buf + read_len, sock->received_len - read_len);
        sock->received_len -= read_len;
    } else {
        sock->received_len = 0;
        // 不释放缓冲区，保持可用
    }

    pthread_mutex_unlock(&(sock->recv_lock));
    return read_len;
}

/* 处理接收到的包（包含建立连接、数据、关闭等状态机） */
int tju_handle_packet(tju_tcp_t* sock, char* pkt){
    // 校验和验证失败则丢弃
    uint16_t raw_plen = get_plen(pkt);
    if (!tju_verify_checksum(pkt, raw_plen)) {
        //trace_log("DEBUG: checksum verification failed, plen=%u", raw_plen);
        return 0;
    }

    uint32_t seq_num = get_seq(pkt);
    uint32_t ack_num = get_ack(pkt);
    uint16_t flags = get_flags(pkt);
    uint16_t src_port = get_src(pkt);
    uint32_t plen = raw_plen;
    
    // 移除DEBUG日志，使用绘图事件格式代替

    /* LISTEN: 收到 SYN，生成新的连接（SYN_RECV -> 发送 SYN+ACK） */
    if (sock->state == LISTEN) {
        if ((flags & SYN_FLAG_MASK) && !(flags & ACK_FLAG_MASK)) {
            tju_tcp_t* new_conn = tju_socket();
            if (!new_conn) return -1;

            new_conn->socket_role = SOCKET_ROLE_SERVER; // 新连接为服务端
            new_conn->established_local_addr = sock->bind_addr;
            // 远端IP按平台固定映射
            new_conn->established_remote_addr.ip = inet_network(CLIENT_IP);
            new_conn->established_remote_addr.port = src_port;

            new_conn->state = SYN_RECV;
            // 期望的下一个接收序号为对端ISN+1
            new_conn->rcv_nxt = seq_num + 1;

            // 服务器端选择一个 ISN（示例固定）
            new_conn->server_seq = 67890;
            new_conn->server_nextseq = new_conn->server_seq;

        // 发送 SYN+ACK，seq = server_nextseq，ack = client seq + 1
            uint32_t synack_seq = new_conn->server_nextseq;  // 保存发送时使用的序列号
            char* syn_ack_packet = create_packet_buf(
                new_conn->established_local_addr.port,
                new_conn->established_remote_addr.port,
                synack_seq,
                seq_num + 1,
                DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                SYN_FLAG_MASK | ACK_FLAG_MASK,
                TCP_RECV_WINDOW_MSS,
                0, NULL, 0
            );

            // SYN+ACK 占用服务端一个序号
            new_conn->server_nextseq++;

            // 获取发送时间戳
            struct timeval synack_send_time;
            gettimeofday(&synack_send_time, NULL);
            
            // 发送并加入重传队列
            uint16_t synack_len = get_plen(syn_ack_packet);
            sendToLayer3(syn_ack_packet, synack_len);
            // 使用带时间戳的版本，确保RTT计算准确性
            add_retransmission_timer_with_time(new_conn, synack_seq, syn_ack_packet, 
                                              synack_len, &synack_send_time);
        // 绘图兼容的RECV事件（接收SYN）和SEND事件（发送SYN+ACK）
        trace_event_recv(seq_num, 0, SYN_FLAG_MASK, plen);
        trace_event_send(synack_seq, seq_num+1, SYN_FLAG_MASK | ACK_FLAG_MASK, synack_len);

            // 放入已建立（部分）的哈希表
            int hashval = cal_hash(new_conn->established_local_addr.ip,
                                   new_conn->established_local_addr.port,
                                   new_conn->established_remote_addr.ip,
                                   new_conn->established_remote_addr.port);
            pthread_mutex_lock(&g_socks_lock);
            established_socks[hashval] = new_conn;
            pthread_mutex_unlock(&g_socks_lock);

            return 0;
        }
    }

    /* SYN_SENT: 客户端收到 SYN+ACK：发送 ACK 完成三次握手 */
    if (sock->state == SYN_SENT) {
        if ((flags & SYN_FLAG_MASK) && (flags & ACK_FLAG_MASK) && (ack_num == sock->client_seq + 1)) {
            // 绘图兼容的RECV事件（移除冗余//trace_log）
        trace_event_recv(seq_num, ack_num, SYN_FLAG_MASK | ACK_FLAG_MASK, plen);
            // 记录对端 ISN
            sock->server_seq = seq_num;
            sock->server_nextseq = seq_num + 1;
            // 设置接收端期望序号
            sock->rcv_nxt = sock->server_nextseq;

            // 用当前本端 nextseq 发送 ACK（注意：本端 nextseq 在发送 SYN 后已设为 ISN+1）
            char* ack_packet = create_packet_buf(
                sock->established_local_addr.port,
                sock->established_remote_addr.port,
                sock->client_nextseq,
                sock->server_nextseq,
                DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                ACK_FLAG_MASK,
                TCP_RECV_WINDOW_MSS,
                0, NULL, 0
            );

            // 发送 ACK（通常普通 ACK 不需要加入重传队列）
            uint16_t ack_len = get_plen(ack_packet);
            sendToLayer3(ack_packet, ack_len);
            // ACK-only 不入重传队列，立即释放
            free(ack_packet);
            // 绘图兼容的SEND事件（移除冗余//trace_log）
            trace_event_send(sock->client_nextseq, sock->server_nextseq, ACK_FLAG_MASK, ack_len);
            // 如果你的实现把 ACK 也加入重传处理，使用 add_retransmission_timer；这里不加以避免多余重传

            // 移除 SYN 的重传计时（对端 ACK 确认了我们的 SYN）
            handle_packet_ack(sock, sock->client_seq + 1); // ack 对应我们发送的 SYN (client_seq + 1)

            sock->state = ESTABLISHED;
            //trace_log("STATE -> ESTABLISHED");
            
            // 绘图兼容的窗口初始化事件
            trace_event_cwnd(0, sock->congestion_control.cwnd);  // 初始拥塞窗口 (字节单位)
             // 初始发送窗口计算：连接刚建立时bytes_in_flight=0
             uint32_t initial_effective_window = sock->peer_adv_window_mss * MAX_DLEN;
             uint32_t initial_cwnd;
             pthread_mutex_lock(&sock->congestion_control.cc_lock);
             initial_cwnd = sock->congestion_control.cwnd;
             pthread_mutex_unlock(&sock->congestion_control.cc_lock);
             uint32_t initial_send_window = (initial_effective_window < initial_cwnd) ? initial_effective_window : initial_cwnd;
             // 减去bytes_in_flight（此时应该为0，但保持一致性）
             initial_send_window = (initial_send_window > sock->bytes_in_flight) ? (initial_send_window - sock->bytes_in_flight) : 0;
             trace_event_swnd(initial_send_window);  // 发送窗口 (字节单位)
            // 唤醒等待 connect 的线程
            pthread_cond_signal(&sock->wait_cond);

            return 0;
        }
    }

    /* SYN_RECV: 服务器收到客户端的第三次 ACK，连接建立 */
    if (sock->state == SYN_RECV) {
        if (flags & ACK_FLAG_MASK) {
            // 客户端的 ACK 确认了我们发送的 SYN+ACK（ack_num）
            handle_packet_ack(sock, ack_num);
            sock->state = ESTABLISHED;
            
            // 把连接放入监听 socket 的 accept 队列（若存在）
            tju_tcp_t* listen_sock = find_listen_socket(sock->established_local_addr);
            if (listen_sock) {
                pthread_mutex_lock(&listen_sock->accept_queue.queue_lock);
                if (listen_sock->accept_queue.count < MAX_CONN_QUEUE) {
                    int rear = listen_sock->accept_queue.rear;
                    listen_sock->accept_queue.connections[rear] = sock;
                    listen_sock->accept_queue.rear = (rear + 1) % MAX_CONN_QUEUE;
                    listen_sock->accept_queue.count++;
                    pthread_cond_signal(&listen_sock->accept_queue.queue_cond);
                }
                pthread_mutex_unlock(&listen_sock->accept_queue.queue_lock);
            }
            return 0;
        }
    }

    /* ESTABLISHED: 正常数据或收到 FIN（被动关闭），或ACK-only */
    if (sock->state == ESTABLISHED) {
        // ACK-only：累计确认与快速重传
        uint16_t hlen_est = get_hlen(pkt);
        // 移除DEBUG日志，使用绘图事件格式代替
        // DEBUG: 临时移除长度检查，诊断拥塞控制问题
        
        if ((flags & ACK_FLAG_MASK) && !(flags & FIN_FLAG_MASK) && plen == hlen_est) {
            // 关键修复：先更新窗口，再处理段释放，确保流量控制使用最新状态
            uint16_t peer_adv_window = get_advertised_window(pkt);
            
            pthread_mutex_lock(&sock->retransmission.lock);
            uint16_t old_window = sock->peer_adv_window_mss;
            sock->peer_adv_window_mss = peer_adv_window;
            pthread_mutex_unlock(&sock->retransmission.lock);

            // 原子化：同一临界区先移除定时器，再同步发送窗口，并修复缺口定时器
            uint32_t ack = ack_num;
            atomic_segment_management(sock, ack);
            
            // 检查零窗口情况
            if (peer_adv_window == 0 && old_window > 0) {
                // 对端窗口变为0，启动零窗口探测
                sock->zero_window = 1;
                //trace_log("FLOW_CTRL: peer window closed, start probing");
            } else if (peer_adv_window > 0 && sock->zero_window) {
                // 窗口重新打开
                sock->zero_window = 0;
                sock->zero_window_probe.probe_active = 0;
                //trace_log("FLOW_CTRL: peer window reopened size=%u", peer_adv_window);
            }
            
            // 绘图兼容的RECV事件和RWND事件：只记录非重复ACK（修复重复事件问题）
            if (ack != sock->last_acked) {  // 只记录非重复ACK，避免344个重复事件
                trace_event_recv(seq_num, ack, ACK_FLAG_MASK, plen);
            }
            trace_event_rwnd(peer_adv_window * MAX_DLEN);  // 对端告诉我们的接收窗口大小 (字节单位)
            
     // 同时更新SWND状态，确保与RWND/CWND调用频率一致
     uint32_t peer_bytes_for_swnd = (uint32_t)peer_adv_window * (uint32_t)MAX_DLEN;
     uint32_t cwnd_bytes_for_swnd;
     pthread_mutex_lock(&sock->congestion_control.cc_lock);
     cwnd_bytes_for_swnd = sock->congestion_control.cwnd;
     pthread_mutex_unlock(&sock->congestion_control.cc_lock);
     
     // 正确的发送窗口计算：SWND = min(CWND, RWND) - bytes_in_flight
     uint32_t effective_window = (peer_bytes_for_swnd < cwnd_bytes_for_swnd) ? peer_bytes_for_swnd : cwnd_bytes_for_swnd;
     uint32_t current_send_window = (effective_window > sock->bytes_in_flight) ? (effective_window - sock->bytes_in_flight) : 0;
     trace_event_swnd(current_send_window);  // 发送窗口状态 (字节单位)
            
            //trace_log("CWND_ACK_DEBUG: received ack=%u last_acked=%u (equal=%s)", 
                     //ack, sock->last_acked, (ack == sock->last_acked) ? "YES" : "NO");
            
            if (ack == sock->last_acked) {
                sock->dup_ack_count++;
                
                // 拥塞控制的重复ACK处理
                pthread_mutex_lock(&sock->congestion_control.cc_lock);
                sock->congestion_control.duplicate_acks++;
                
                if (sock->congestion_control.duplicate_acks >= DUPLICATE_ACK_THRESHOLD &&
                    sock->congestion_control.state != FAST_RECOVERY) {
                    pthread_mutex_unlock(&sock->congestion_control.cc_lock);
                    congestion_control_fast_retransmit(sock);
                } else {
                    if (sock->congestion_control.state == FAST_RECOVERY) {
                        sock->congestion_control.cwnd += MAX_DLEN;
                        trace_event_cwnd(2, sock->congestion_control.cwnd); // 快速恢复窗口膨胀 (字节单位)
                    }
                    pthread_mutex_unlock(&sock->congestion_control.cc_lock);
                }
                
                // 原有快速重传逻辑已移至统一的拥塞控制系统中
                // 保持计数器同步，但实际重传由拥塞控制处理
                if (sock->dup_ack_count >= 3) {
                    sock->dup_ack_count = 0; // 重置重复ACK计数
                }
            } else if (ack > sock->last_acked) {
                //trace_log("CWND_NEW_ACK: ack=%u last_acked=%u", ack, sock->last_acked);
                // 新ACK，重置重复计数
                pthread_mutex_lock(&sock->congestion_control.cc_lock);
                sock->congestion_control.duplicate_acks = 0;
                pthread_mutex_unlock(&sock->congestion_control.cc_lock);
                
                // ACK处理已经在atomic_segment_management中完成
                // 计算确认的字节数并调用拥塞控制
                uint32_t acked_bytes = ack - sock->last_acked;
                //trace_log("CWND_BEFORE_CALL: ack=%u acked_bytes=%u", ack, acked_bytes);
                handle_ack_congestion_control(sock, ack, acked_bytes);
                
                sock->last_acked = ack;
                sock->dup_ack_count = 0;
            } else {
                //trace_log("CWND_OLD_ACK: ack=%u < last_acked=%u (ignored)", ack, sock->last_acked);
            }
            return 0;
        }
        if (flags & FIN_FLAG_MASK) {
            // 收到对端 FIN（可能伴随 ACK）
            // 对端 FIN 占用一个序号 -> 记录对端下一个期望 seq
            sock->server_nextseq = seq_num + 1;

            // 回复 ACK（ACK 的SEQ应使用本端的发送序号：服务端用server_nextseq，客户端用client_nextseq）
            uint32_t my_seq_ack = get_send_seq(sock);
            char* ack_packet = create_packet_buf(
                sock->established_local_addr.port,
                sock->established_remote_addr.port,
                my_seq_ack,
                sock->server_nextseq,
                DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                ACK_FLAG_MASK,
                TCP_RECV_WINDOW_MSS,
                0, NULL, 0
            );

            uint16_t ack_plen = get_plen(ack_packet);
            sendToLayer3(ack_packet, ack_plen);
            // ACK-only 不入重传队列，立即释放，避免泄漏
            free(ack_packet);
            // 绘图兼容的RECV事件（接收FIN）和SEND事件（发送ACK）
            trace_event_recv(seq_num, 0, FIN_FLAG_MASK, plen);
            trace_event_send(my_seq_ack, sock->server_nextseq, ACK_FLAG_MASK, ack_plen);

            // 进入被动关闭态
            sock->state = CLOSE_WAIT;
            return 0;
        }

        /* 处理普通数据包（累计ACK与乱序缓存） */
        uint32_t data_len = 0;
        if (plen >= DEFAULT_HEADER_LEN) {
            uint16_t hlen = get_hlen(pkt);
            // 头长度必须有效：不少于默认头，且不大于总长度
            if (hlen >= DEFAULT_HEADER_LEN && hlen <= plen) {
                if (plen > hlen) {
                    data_len = plen - hlen;
                    if (data_len >= 2) data_len -= 2; else data_len = 0;
                }
            } else {
                // 非法包头长度，丢弃
                data_len = 0;
            }
        }
        if (data_len > 0) {
            if (seq_num == sock->rcv_nxt) {
                // 按序数据，写入缓冲，推进rcv_nxt
            pthread_mutex_lock(&(sock->recv_lock));
            if (sock->received_len + data_len <= TCP_RECV_BUF_SIZE) {
                memcpy(sock->received_buf + sock->received_len, pkt + get_hlen(pkt), data_len);
                sock->received_len += data_len;
                    sock->rcv_nxt += data_len;
            }
            pthread_mutex_unlock(&(sock->recv_lock));
            pthread_cond_signal(&sock->wait_cond);
                ofo_drain_inorder(sock);
                // 绘图兼容的RECV事件（数据包接收）
                trace_event_recv(seq_num, sock->rcv_nxt, 0, data_len);
            } else if (seq_num > sock->rcv_nxt) {
                // 乱序：插入缓存
                ofo_insert_and_merge(sock, seq_num, pkt + get_hlen(pkt), data_len);
                // 绘图兼容的RECV事件（乱序数据包接收）
                trace_event_recv(seq_num, sock->rcv_nxt, 0, data_len);
            } else {
                // 旧数据，忽略负载
            }

            // 发送累计ACK（ack=rcv_nxt），SEQ取本端发送序号（server用server_nextseq）
            uint16_t adv_window = calculate_advertised_window(sock);
            uint32_t my_seq_ack2 = get_send_seq(sock);
            char* ack_packet = create_packet_buf(
                sock->established_local_addr.port,
                sock->established_remote_addr.port,
                my_seq_ack2,
                sock->rcv_nxt,
                DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                ACK_FLAG_MASK,
                adv_window,
                0, NULL, 0
            );
            uint16_t ack_len = get_plen(ack_packet);
            sendToLayer3(ack_packet, ack_len);
            free(ack_packet);
            // 绘图兼容的SEND事件（累计ACK发送）
            trace_event_send(my_seq_ack2, sock->rcv_nxt, ACK_FLAG_MASK, ack_len);
            // 绘图兼容的RWND事件（通告窗口状态）
            trace_event_rwnd(adv_window * MAX_DLEN); // 接收窗口 (字节单位)
        }
        return 0;
    }

    /* FIN_WAIT_1: 主动关闭方等待 ACK 或 对端同时 FIN */
    if (sock->state == FIN_WAIT_1) {
        // 如果只是 ACK（确认了我们的 FIN）
        if ((flags & ACK_FLAG_MASK) && !(flags & FIN_FLAG_MASK)) {
            // 移除 FIN 的重传计时（ack_num 为对方对我们 FIN 的确认序号）
            handle_packet_ack(sock, ack_num);
            sock->state = FIN_WAIT_2;
            return 0;
        }
        // 如果同时收到 FIN+ACK（对方同时关闭）
        if ((flags & FIN_FLAG_MASK) && (flags & ACK_FLAG_MASK)) {
            // 记录对端 FIN（占用 1）
            sock->server_nextseq = seq_num + 1;

            // 移除 FIN 的重传计时
            handle_packet_ack(sock, ack_num);

            // 发送最终 ACK（使用本端 current nextseq）
            char* ack_packet = create_packet_buf(
                sock->established_local_addr.port,
                sock->established_remote_addr.port,
                sock->client_nextseq,
                sock->server_nextseq,
                DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                ACK_FLAG_MASK,
                TCP_RECV_WINDOW_MSS,
                0, NULL, 0
            );
            sendToLayer3(ack_packet, get_plen(ack_packet));
            free(ack_packet);

            // 进入 CLOSING（等待对方确认）
            sock->state = CLOSING;
            return 0;
        }
    }

    /* FIN_WAIT_2: 等待对方的 FIN（对方在收到我们的 FIN 后发送 FIN） */
    if (sock->state == FIN_WAIT_2) {
        if (flags & FIN_FLAG_MASK) {
            // 记录对端 FIN（占用一个序号）
            sock->server_nextseq = seq_num + 1;

            // 发送最终 ACK（使用本端 current nextseq）
            char* ack_packet = create_packet_buf(
                sock->established_local_addr.port,
                sock->established_remote_addr.port,
                sock->client_nextseq,
                sock->server_nextseq,
                DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                ACK_FLAG_MASK,
                TCP_RECV_WINDOW_MSS,
                0, NULL, 0
            );
            sendToLayer3(ack_packet, get_plen(ack_packet));
            free(ack_packet);

            // 主动方在收到对方 FIN 后通常进入 TIME_WAIT，
            // 但你的测试中期望直接 closed 或者有自己的超时逻辑；
            // 为简单一致性我们先直接设为 CLOSED（与原实现行为一致）
            sock->state = CLOSED;
            return 0;
        }
    }

    /* CLOSING: 等待最后的 ACK（对方确认我们的 FIN） */
    if (sock->state == CLOSING) {
        if (flags & ACK_FLAG_MASK) {
            handle_packet_ack(sock, ack_num);
            sock->state = CLOSED;
            return 0;
        }
    }

    /* LAST_ACK: 被动关闭方等待最后的 ACK */
    if (sock->state == LAST_ACK) {
        if (flags & ACK_FLAG_MASK) {
            handle_packet_ack(sock, ack_num);
            sock->state = CLOSED;
            return 0;
        }
    }

    return 0;
}

/* 关闭连接（发 FIN）——保持与你原实现类似的阻塞等待风格 */
int tju_close(tju_tcp_t* sock){
    if (!sock) return -1;

    if (sock->state == ESTABLISHED) {
        // 优雅关闭：确保所有数据在发送FIN之前都已进入发送流程
        pthread_mutex_lock(&sock->send_buf_lock);
        while (sock->send_buf_data_len > 0) {
            pthread_cond_broadcast(&sock->send_buf_not_empty); // 唤醒发送线程
            pthread_mutex_unlock(&sock->send_buf_lock);
            usleep(100); // 短暂让出CPU，让发送线程工作
            pthread_mutex_lock(&sock->send_buf_lock);
        }
        pthread_mutex_unlock(&sock->send_buf_lock);

        // 发送 FIN（使用本端 current nextseq）
        char* fin_packet = create_packet_buf(
            sock->established_local_addr.port,
            sock->established_remote_addr.port,
            sock->client_nextseq,
            sock->server_nextseq,
            DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
            FIN_FLAG_MASK | ACK_FLAG_MASK,
            TCP_RECV_WINDOW_MSS,
            0, NULL, 0
        );

        // FIN 消耗一个序号：发出后本端 nextseq ++
        sock->client_nextseq++;

        // 获取发送时间戳
        struct timeval fin_send_time;
        gettimeofday(&fin_send_time, NULL);
        
        // 发送并加入重传计时（以便重发 FIN）
        sendToLayer3(fin_packet, get_plen(fin_packet));
        // 使用带时间戳的版本，确保RTT计算准确性
        add_retransmission_timer_with_time(sock, sock->client_nextseq - 1, fin_packet, 
                                          get_plen(fin_packet), &fin_send_time);

        sock->state = FIN_WAIT_1;

        // 等待直到状态变为 CLOSED
        while (sock->state != CLOSED) {
            usleep(10000); // 增加等待时间，减少CPU空转
            check_retransmission_timeouts(sock);
        }
        return 0;
    }
    else if (sock->state == CLOSE_WAIT) {
        // 被动方需要在应用层调用 close() 后发送 FIN
        pthread_mutex_lock(&sock->send_buf_lock);
        while (sock->send_buf_data_len > 0) {
            pthread_cond_broadcast(&sock->send_buf_not_empty);
            pthread_mutex_unlock(&sock->send_buf_lock);
            usleep(100);
            pthread_mutex_lock(&sock->send_buf_lock);
        }
        pthread_mutex_unlock(&sock->send_buf_lock);

        // 发送 FIN（使用本端当前 nextseq — 视本端为 server 时用 server_nextseq）
        uint32_t my_fin_seq = get_send_seq(sock);

        char* fin_packet = create_packet_buf(
            sock->established_local_addr.port,
            sock->established_remote_addr.port,
            my_fin_seq,
            get_peer_seq(sock),
            DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
            FIN_FLAG_MASK | ACK_FLAG_MASK,
            TCP_RECV_WINDOW_MSS,
            0, NULL, 0
        );

        // 消耗本端序号
        increment_send_seq(sock);

        // 获取发送时间戳
        struct timeval fin_send_time2;
        gettimeofday(&fin_send_time2, NULL);
        
        sendToLayer3(fin_packet, get_plen(fin_packet));
        // 使用带时间戳的版本，确保RTT计算准确性
        add_retransmission_timer_with_time(sock, my_fin_seq, fin_packet, 
                                          get_plen(fin_packet), &fin_send_time2);

        sock->state = LAST_ACK;

        while (sock->state != CLOSED) {
            usleep(10000); // 增加等待时间
            check_retransmission_timeouts(sock);
        }
        return 0;
    }

    // 停止发送线程并清理资源
    sock->send_thread_running = 0;
    pthread_cond_broadcast(&sock->send_buf_not_empty);
    pthread_join(sock->send_thread, NULL);
    
    // 清理发送缓冲区相关资源
    pthread_cond_destroy(&sock->send_buf_not_full);
    pthread_cond_destroy(&sock->send_buf_not_empty);
    pthread_mutex_destroy(&sock->send_buf_lock);

    // 其它状态直接返回
    return 0;
}

/* 资源清理 */
void tju_socket_cleanup(tju_tcp_t* sock) {
    if (!sock) return;

    if (sock->sending_buf) free(sock->sending_buf);
    if (sock->received_buf) free(sock->received_buf);
    if (sock->window.wnd_send) free(sock->window.wnd_send);
    if (sock->window.wnd_recv) free(sock->window.wnd_recv);

    retransmission_timer_t* curr = sock->retransmission.retransmission_queue;
    while (curr) {
        retransmission_timer_t* next = curr->next;
        if (curr->packet_data) free(curr->packet_data);
        free(curr);
        curr = next;
    }
    pthread_mutex_destroy(&sock->retransmission.lock);

    // 清理拥塞控制
    pthread_mutex_destroy(&sock->congestion_control.cc_lock);

    // 清理发送段链表
    send_seg_t* send_curr = sock->snd_head;
    while (send_curr) {
        send_seg_t* send_next = send_curr->next;
        if (send_curr->pkt) free(send_curr->pkt);
        free(send_curr);
        send_curr = send_next;
    }

    // 清理乱序树
    if (sock->ofo_root && sock->ofo_root != &OFO_TNULL){
        ofo_free_subtree(sock->ofo_root);
        sock->ofo_root = &OFO_TNULL;
    }
    sock->recv_ofo_bytes = 0;

    pthread_mutex_destroy(&sock->send_lock);
    pthread_mutex_destroy(&sock->recv_lock);
    pthread_mutex_destroy(&sock->accept_queue.queue_lock);
    pthread_cond_destroy(&sock->wait_cond);
    pthread_cond_destroy(&sock->accept_queue.queue_cond);

    free(sock);
}
