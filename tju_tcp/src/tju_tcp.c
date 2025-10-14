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
#include "retransmission.h"
#include "ofo_buffer.h"
#include "trace.h"

// ==================== CUBIC拥塞控制全局开关 ====================
#ifdef ENABLE_CUBIC
// 运行时开关：0=禁用（默认），1=启用CUBIC
// 当设为0时，代码行为与原版完全一致
int g_enable_cubic = 0;
#endif
// ================================================================

// 数据分片每段有效数据最大，预留2B校验
#ifndef MAX_DATA_PER_SEG
#define MAX_DATA_PER_SEG (MAX_DLEN - 2)
#endif

// ==================== Trace辅助函数 ====================
/*
 * 将flags转换为字符串表示
 */
static const char* flags_to_string(uint8_t flags) {
    static char flag_str[16];
    flag_str[0] = '\0';
    
    if (flags & SYN_FLAG_MASK) strcat(flag_str, "S");
    if (flags & ACK_FLAG_MASK) strcat(flag_str, "A");
    if (flags & FIN_FLAG_MASK) strcat(flag_str, "F");
    if (flag_str[0] == '\0') strcpy(flag_str, "-");
    
    return flag_str;
}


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
    sock->sending_buf = (char*)malloc(TCP_RECVWN_SIZE);
    sock->sending_len = 0;

    pthread_mutex_init(&(sock->recv_lock), NULL);
    sock->received_buf = (char*)malloc(TCP_RECVWN_SIZE);
    sock->received_len = 0;

    if (pthread_cond_init(&sock->wait_cond, NULL) != 0) {
        perror("ERROR condition variable not set\n");
        free(sock);
        return NULL;
    }
    
    if (pthread_cond_init(&sock->send_cond, NULL) != 0) {
        perror("ERROR send condition variable not set\n");
        pthread_cond_destroy(&sock->wait_cond);
        free(sock);
        return NULL;
    }

    sock->window.wnd_send = NULL;
    sock->window.wnd_recv = NULL;

    sock->last_acked = 0;
    sock->dup_ack_count = 0;
    sock->adv_window_current = TCP_RECVWN_SIZE / MAX_DLEN;
    sock->delayed_ack_count = 0;
    sock->need_send_ack = 0;

    // 发送窗口与乱序初始化
    ofo_init_tnull();
    sock->snd_head = NULL;
    sock->bytes_in_flight = 0;
    sock->ofo_root = ofo_get_tnull();
    sock->recv_ofo_bytes = 0;
    sock->peer_adv_window_mss = TCP_RECVWN_SIZE / MAX_DLEN;
    pthread_mutex_init(&sock->ofo_lock, NULL);  // 初始化乱序缓存锁
    sock->zero_window = 0;
    sock->last_probe_time.tv_sec = 0; sock->last_probe_time.tv_usec = 0;

    // accept 队列初始化
    sock->accept_queue.front = 0;
    sock->accept_queue.rear = 0;
    sock->accept_queue.count = 0;
    pthread_mutex_init(&sock->accept_queue.queue_lock, NULL);
    pthread_cond_init(&sock->accept_queue.queue_cond, NULL);

    // 重传机制初始化
    sock->retransmission.rto = 1000000; // 1s (微秒或毫秒由你的实现决定)
    sock->retransmission.srtt = 0;
    sock->retransmission.rttvar = 0;
    sock->retransmission.retransmission_queue = NULL;
    sock->retransmission.retransmission_count = 0;
    
    // 🛡️ 初始化重传队列线程安全锁
    if (pthread_mutex_init(&sock->retransmission.queue_lock, NULL) != 0) {
        free(sock);
        return NULL;
    }

    // ==================== CUBIC拥塞控制初始化 ====================
    #ifdef ENABLE_CUBIC
    if (g_enable_cubic) {
        // 初始化拥塞窗口参数
        sock->ssthresh = 65535;  // 初始ssthresh = 64KB/MSS ≈ 47 MSS
        sock->cwnd = 10;         // 初始cwnd = 10 MSS (RFC 6928: IW10)
        sock->cwnd_cnt = 0;
        
        // 初始化CUBIC状态机
        cubic_init(&sock->cubic_state);
        
        // Trace记录初始窗口值
        TRACE_CWND(CWND_SLOW_START, sock->cwnd * MAX_DLEN, sock->ssthresh * MAX_DLEN);
    }
    #endif
    // ================================================================

    // 启动全局重传线程（只启动一次）
    start_global_retransmission_thread();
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
    int hashval = cal_hash(sock->bind_addr.ip, sock->bind_addr.port, 0, 0);
    listen_socks[hashval] = sock;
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

    tju_sock_addr local_addr;
    local_addr.ip = inet_network(CLIENT_IP);
    local_addr.port = 5678; // 连接方进行connect连接的时候 内核中是随机分配一个可用的端口
    sock->established_local_addr = local_addr;

    sock->state = SYN_SENT;

    // 构造并发送 SYN（使用 sock->client_seq 作为 ISN）
    char* syn_packet = create_packet_buf(
        local_addr.port, target_addr.port,
        sock->client_seq, 0,
        DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
        SYN_FLAG_MASK,
        TCP_RECVWN_SIZE / MAX_DLEN,
        0, NULL, 0
    );

    // 发送 SYN
    uint16_t syn_len = get_plen(syn_packet);
    sendToLayer3(syn_packet, syn_len);
    TRACE_SEND(get_seq(syn_packet), get_ack(syn_packet), 
               flags_to_string(get_flags(syn_packet)), 0);

    // SYN 消耗一个序号：发送后本端下一个序号为 ISN + 1
    sock->client_nextseq = sock->client_seq + 1;

    // 添加重传计时（计时器内部拷贝数据）
    add_retransmission_timer(sock, sock->client_seq, syn_packet, syn_len);
    // 释放本地SYN缓冲，后续重传由计时器管理的副本承担
    free(syn_packet);

    // 将 socket 注册到已建立连接哈希表（即便尚未建立成功）
    int hashval = cal_hash(local_addr.ip, local_addr.port, target_addr.ip, target_addr.port);
    established_socks[hashval] = sock;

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
            // 超时，增加重试计数；实际重传由重传计时器负责
            retry_count++;
        }
    }
    pthread_mutex_unlock(&sock->recv_lock);

    return 0;
}

/* 发送数据（加入重传队列） */
int tju_send(tju_tcp_t* sock, const void *buffer, int len){
    const char* p = (const char*)buffer;
    int remaining = len;
    while (remaining > 0) {
        int chunk = remaining > MAX_DATA_PER_SEG ? MAX_DATA_PER_SEG : remaining;

        // 流量控制与拥塞控制：计算有效发送窗口
        uint32_t effective_window_bytes;
        #ifdef ENABLE_CUBIC
        if (g_enable_cubic) {
            // 拥塞控制启用：窗口 = min(peer_adv_window, cwnd)
            uint32_t peer_bytes = (uint32_t)sock->peer_adv_window_mss * (uint32_t)MAX_DLEN;
            uint32_t cwnd_bytes = sock->cwnd * (uint32_t)MAX_DLEN;
            effective_window_bytes = (cwnd_bytes < peer_bytes) ? cwnd_bytes : peer_bytes;
        } else {
            // 拥塞控制未启用：仅使用peer_adv_window（流量控制）
            effective_window_bytes = (uint32_t)sock->peer_adv_window_mss * (uint32_t)MAX_DLEN;
        }
        #else
        // 编译时未启用CUBIC：仅使用peer_adv_window
        effective_window_bytes = (uint32_t)sock->peer_adv_window_mss * (uint32_t)MAX_DLEN;
        #endif
        
        if (effective_window_bytes == 0 || sock->bytes_in_flight + (uint32_t)chunk > effective_window_bytes) {
            // 0窗口或窗口不足
            uint32_t peer_bytes = (uint32_t)sock->peer_adv_window_mss * (uint32_t)MAX_DLEN;
            // 0窗口或窗口不足：做简易探测（仅客户端侧打印）
            if (peer_bytes == 0) {
                struct timeval now; gettimeofday(&now, NULL);
                long elapsed_ms = (sock->last_probe_time.tv_sec ? 
                    (long)((now.tv_sec - sock->last_probe_time.tv_sec) * 1000 + (now.tv_usec - sock->last_probe_time.tv_usec) / 1000) : 1000000);
                if (elapsed_ms >= 200) {
                    // 🛡️ 发送零窗口探测包（RFC793 Section 3.7）
                    sock->last_probe_time = now;
                    sock->zero_window = 1;
         
                    // 🛡️ 边界检查：确保有实际数据包可供探测
                    // 检查是否发送过SYN之外的数据包
                    uint32_t data_start_seq = sock->client_seq + 1; // SYN后的第一个数据序列号
                    if (sock->client_nextseq <= data_start_seq) {
                        // 只发送了SYN，还没有数据包，跳过探测
                        usleep(1000);
                        continue;
                    }
                    
                    // 🛡️ RFC793标准：探测最后一个已发送数据字节的序列号
                    uint32_t probe_seq = sock->client_nextseq - 1;
                    
                    // 🛡️ 简化探测数据：使用固定字节，避免复杂的队列查找
                    // RFC793允许重发任意已发送数据，使用固定值提高效率
                    char probe_data = 0; // 使用NULL字节作为探测数据
                    
                    char* probe_msg = create_packet_buf(
                        sock->established_local_addr.port,
                        sock->established_remote_addr.port,
                        probe_seq, sock->rcv_nxt,
                        DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN + 1,
                        NO_FLAG,
                        sock->adv_window_current,
                        0, &probe_data, 1);
                    
                    uint16_t probe_len = get_plen(probe_msg);
                    sendToLayer3(probe_msg, probe_len);
                    TRACE_SEND(probe_seq, get_ack(probe_msg), flags_to_string(get_flags(probe_msg)), 1);

                    free(probe_msg);
                    // 发送探测包后，使用条件变量等待窗口恢复
                    pthread_mutex_lock(&sock->send_lock);
                    pthread_cond_wait(&sock->send_cond, &sock->send_lock);
                    pthread_mutex_unlock(&sock->send_lock);
                    continue;
                } else {
                    // 还未到探测时间，短暂等待
                    usleep(1000);
                    continue;
                }
            } else {
                // 窗口不足但非零，短暂等待后重试
                usleep(1000);
                continue;
            }
        } else {
            sock->zero_window = 0;
        }

    uint32_t seq = sock->client_nextseq;
        char* msg = create_packet_buf(
            sock->established_local_addr.port,
                                  sock->established_remote_addr.port,
                                  seq, sock->rcv_nxt,
            DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN + chunk,
            NO_FLAG,
            sock->adv_window_current,
            0, (char*)p, chunk);

        uint16_t send_len = get_plen(msg);
        sendToLayer3(msg, send_len);
        TRACE_SEND(seq, get_ack(msg), flags_to_string(get_flags(msg)), chunk);

        // 更新 nextseq
        sock->client_nextseq += chunk;
        sock->bytes_in_flight += (uint32_t)chunk;

        // 加入重传队列
        add_retransmission_timer(sock, seq, msg, send_len);

        //线程安全：写入发送队列
        send_seg_t* seg = (send_seg_t*)malloc(sizeof(send_seg_t));
        seg->seq = seq; seg->len = (uint32_t)chunk; seg->acked = 0; seg->retransmitted = 0;
        gettimeofday(&seg->send_time, NULL);
        seg->pkt = msg; seg->pkt_len = send_len; seg->next = NULL;
        
        pthread_mutex_lock(&sock->send_lock);
        if (sock->snd_head == NULL) sock->snd_head = seg;
        else {
            send_seg_t* tail = sock->snd_head; while (tail->next) tail = tail->next; tail->next = seg;
        }
        pthread_mutex_unlock(&sock->send_lock);

        // 📊 窗口trace：自己计算bytes_in_flight以保证准确性
        pthread_mutex_lock(&sock->send_lock);
        uint32_t calculated_inflight = 0;
        send_seg_t* s = sock->snd_head;
        while (s) {
            if (!s->acked) calculated_inflight += s->len;
            s = s->next;
        }
        pthread_mutex_unlock(&sock->send_lock);
        
        // 计算接收端通告窗口（字节）
        uint32_t rwnd_bytes = (uint32_t)sock->peer_adv_window_mss * (uint32_t)MAX_DLEN;
        
        // 计算有效窗口（考虑拥塞控制）
        uint32_t effective_win_bytes;
        #ifdef ENABLE_CUBIC
        if (g_enable_cubic && sock->cubic_state.initialized) {
            uint32_t cwnd_bytes = sock->cwnd * (uint32_t)MAX_DLEN;
            // effective_window = min(cwnd, rwnd)
            effective_win_bytes = (cwnd_bytes < rwnd_bytes) ? cwnd_bytes : rwnd_bytes;
        } else {
            effective_win_bytes = rwnd_bytes;
        }
        #else
        effective_win_bytes = rwnd_bytes;
        #endif
        
        // 计算发送窗口 = effective_window - bytes_in_flight
        uint32_t swnd_bytes = (effective_win_bytes > calculated_inflight) ? (effective_win_bytes - calculated_inflight) : 0;
        TRACE_SWND(swnd_bytes);
        
        // 注意：CWND的trace在收到ACK时记录（handle_recv_packet中），
        // 因为只有收到ACK后CWND才会增长，在发送时记录没有意义

        p += chunk;
        remaining -= chunk;
    }
    return len;
}


/* 接收（使用条件变量等待，返回读取字节数） */
int tju_recv(tju_tcp_t* sock, void *buffer, int len){
    pthread_mutex_lock(&(sock->recv_lock));
    while (sock->received_len == 0) {
        pthread_cond_wait(&sock->wait_cond, &sock->recv_lock);
    }

    int read_len = (sock->received_len >= len) ? len : sock->received_len;
    
    // 计算交付数据的起始seq：rcv_nxt - received_len
    uint32_t delv_seq = sock->rcv_nxt - sock->received_len;
    
    // 🛡️ 记录读取前的空闲空间（用于判断是否需要窗口更新）
    // 需要考虑乱序缓存占用空间
    pthread_mutex_lock(&sock->ofo_lock);
    uint32_t old_total_used = sock->received_len + sock->recv_ofo_bytes;
    uint32_t old_free_space = (old_total_used < TCP_RECVWN_SIZE) ? 
                             (TCP_RECVWN_SIZE - old_total_used) : 0;
    pthread_mutex_unlock(&sock->ofo_lock);

    memcpy(buffer, sock->received_buf, read_len);

    if (read_len < sock->received_len) {
        // 移动剩余数据到缓冲区开头
        memmove(sock->received_buf, sock->received_buf + read_len, sock->received_len - read_len);
        sock->received_len -= read_len;
    } else {
        sock->received_len = 0;
        // 不释放缓冲区，保持可用
    }
    
    // 🛡️ 计算读取后的空闲空间（包括乱序缓存）
    pthread_mutex_lock(&sock->ofo_lock);
    uint32_t new_total_used = sock->received_len + sock->recv_ofo_bytes;
    uint32_t new_free_space = (new_total_used < TCP_RECVWN_SIZE) ? 
                             (TCP_RECVWN_SIZE - new_total_used) : 0;
    pthread_mutex_unlock(&sock->ofo_lock);
    pthread_mutex_unlock(&(sock->recv_lock));
    
    // 记录数据交付事件
    TRACE_DELV(delv_seq, read_len);
    
    // 🛡️ 窗口更新通知：如果之前窗口很小且现在有足够空间，发送窗口更新
    if (old_free_space < MAX_DLEN && new_free_space >= MAX_DLEN) {
        // 计算当前状态并发送窗口更新ACK
        pthread_mutex_lock(&sock->recv_lock);
        pthread_mutex_lock(&sock->ofo_lock);
        uint32_t current_free_space = (TCP_RECVWN_SIZE - sock->received_len - sock->recv_ofo_bytes);
        uint32_t current_rcv_nxt = sock->rcv_nxt;
        pthread_mutex_unlock(&sock->ofo_lock);
        pthread_mutex_unlock(&sock->recv_lock);
        
        uint16_t free_space_mss = current_free_space / MAX_DLEN;
        if (current_free_space > 0 && free_space_mss == 0) free_space_mss = 1;
        
        uint32_t my_seq = (sock->server_nextseq != 0) ? sock->server_nextseq : sock->client_nextseq;
        char* window_update_ack = create_packet_buf(
            sock->established_local_addr.port,
            sock->established_remote_addr.port,
            my_seq, current_rcv_nxt,
            DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
            ACK_FLAG_MASK, free_space_mss,
            0, NULL, 0
        );
        
        sendToLayer3(window_update_ack, get_plen(window_update_ack));
        TRACE_SEND(get_seq(window_update_ack), get_ack(window_update_ack), 
                   flags_to_string(get_flags(window_update_ack)), 0);
        
        free(window_update_ack);
    }
    
    return read_len;
}

/* 处理接收到的包（包含建立连接、数据、关闭等状态机） */
int tju_handle_packet(tju_tcp_t* sock, char* pkt){
    // 校验和验证失败则丢弃
    uint16_t raw_plen = get_plen(pkt);
    if (!tju_verify_checksum(pkt, raw_plen)) {
        return 0;
    }

    uint32_t seq_num = get_seq(pkt);
    uint32_t ack_num = get_ack(pkt);
    uint16_t flags = get_flags(pkt);
    uint16_t src_port = get_src(pkt);
    uint32_t plen = raw_plen;
    
    // 计算数据长度用于trace
    uint32_t data_len_trace = 0;
    if (plen > DEFAULT_HEADER_LEN) {
        uint16_t hlen = get_hlen(pkt);
        if (plen > hlen) {
            data_len_trace = plen - hlen;
            if (data_len_trace >= 2) data_len_trace -= 2;
        }
    }
    
    // 记录接收事件
    TRACE_RECV(seq_num, ack_num, flags_to_string(flags), data_len_trace);

    /* LISTEN: 收到 SYN，生成新的连接（SYN_RECV -> 发送 SYN+ACK） */
    if (sock->state == LISTEN) {
        if ((flags & SYN_FLAG_MASK) && !(flags & ACK_FLAG_MASK)) {
            tju_tcp_t* new_conn = tju_socket();
            if (!new_conn) return -1;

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
            char* syn_ack_packet = create_packet_buf(
                new_conn->established_local_addr.port,
                new_conn->established_remote_addr.port,
                new_conn->server_nextseq,
                seq_num + 1,
                DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                SYN_FLAG_MASK | ACK_FLAG_MASK,
                TCP_RECVWN_SIZE / MAX_DLEN,
                0, NULL, 0
            );

            // SYN+ACK 占用服务端一个序号
            new_conn->server_nextseq++;

            // 发送并加入重传队列
            uint16_t synack_len = get_plen(syn_ack_packet);
            sendToLayer3(syn_ack_packet, synack_len);
            TRACE_SEND(get_seq(syn_ack_packet), get_ack(syn_ack_packet), 
                       flags_to_string(get_flags(syn_ack_packet)), 0);
            add_retransmission_timer(new_conn, new_conn->server_seq, syn_ack_packet, synack_len);

            // 放入已建立（部分）的哈希表
            int hashval = cal_hash(new_conn->established_local_addr.ip,
                                   new_conn->established_local_addr.port,
                                   new_conn->established_remote_addr.ip,
                                   new_conn->established_remote_addr.port);
            established_socks[hashval] = new_conn;

            return 0;
        }
    }

    /* SYN_SENT: 客户端收到 SYN+ACK：发送 ACK 完成三次握手 */
    if (sock->state == SYN_SENT) {
        if ((flags & SYN_FLAG_MASK) && (flags & ACK_FLAG_MASK)) {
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
                TCP_RECVWN_SIZE / MAX_DLEN,
                0, NULL, 0
            );

            // 发送 ACK（通常普通 ACK 不需要加入重传队列）
            uint16_t ack_len = get_plen(ack_packet);
            sendToLayer3(ack_packet, ack_len);
            TRACE_SEND(get_seq(ack_packet), get_ack(ack_packet), 
                       flags_to_string(get_flags(ack_packet)), 0);
           
            // 释放ACK包内存
            free(ack_packet);

            // 移除 SYN 的重传计时（对端 ACK 确认了我们的 SYN）
            handle_packet_ack(sock, sock->client_seq + 1); // ack 对应我们发送的 SYN (client_seq + 1)

            sock->state = ESTABLISHED;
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
        if ((flags & ACK_FLAG_MASK) && !(flags & FIN_FLAG_MASK) && plen == hlen_est) {
            // 🛡️ 窗口更新检测：记录旧窗口状态
            uint16_t old_window_mss = sock->peer_adv_window_mss;
            uint32_t old_window_bytes = (uint32_t)old_window_mss * (uint32_t)MAX_DLEN;
            
            // 更新对端通告窗口（从ACK包中提取）
            sock->peer_adv_window_mss = get_advertised_window(pkt);
            uint32_t new_window_bytes = (uint32_t)sock->peer_adv_window_mss * (uint32_t)MAX_DLEN;
            
            // 🛡️ 检测窗口从0变为非0的情况（窗口恢复）
            if (old_window_bytes == 0 && new_window_bytes > 0) {
                // 窗口恢复：清除零窗口标志并唤醒可能等待的发送逻辑
                sock->zero_window = 0;
                
                // 🛡️ 使用专门的发送条件变量唤醒因零窗口阻塞的发送线程
                pthread_mutex_lock(&sock->send_lock);
                pthread_cond_broadcast(&sock->send_cond); // 唤醒所有等待发送的线程
                pthread_mutex_unlock(&sock->send_lock);
                
                printf("[WINDOW_UPDATE] Window recovered: %u MSS (%u bytes), awakening sender\n", 
                       sock->peer_adv_window_mss, new_window_bytes);
            }
            
            // 🔒 线程安全：更新发送窗口，释放已确认段
            uint32_t ack = ack_num;
            pthread_mutex_lock(&sock->send_lock);
            while (sock->snd_head && ack >= sock->snd_head->seq + sock->snd_head->len) {
                send_seg_t* done = sock->snd_head;
                sock->snd_head = done->next;
                if (sock->bytes_in_flight >= done->len) sock->bytes_in_flight -= done->len; else sock->bytes_in_flight = 0;
                handle_packet_ack(sock, ack);
                if (done->pkt) free(done->pkt);
                free(done);
            }
            pthread_mutex_unlock(&sock->send_lock);
            
            // 📊 窗口trace：ACK处理后重新计算窗口状态
            pthread_mutex_lock(&sock->send_lock);
            uint32_t calculated_inflight_after_ack = 0;
            send_seg_t* s_ack = sock->snd_head;
            while (s_ack) {
                if (!s_ack->acked) calculated_inflight_after_ack += s_ack->len;
                s_ack = s_ack->next;
            }
            pthread_mutex_unlock(&sock->send_lock);
            
            // 计算接收端通告窗口（字节）- 使用最新的peer_adv_window_mss
            uint32_t rwnd_bytes_after_ack = new_window_bytes;
            
            // ==================== CUBIC拥塞控制：ACK处理 ====================
            #ifdef ENABLE_CUBIC
            if (g_enable_cubic && ack > sock->last_acked) {
                // 新ACK到达，更新cwnd
                // 注意：当 cwnd == ssthresh 时仍处于慢启动，只有 cwnd > ssthresh 才进入拥塞避免
                if (sock->cwnd <= sock->ssthresh) {
                    // 慢启动阶段：每个ACK增加1 MSS（指数增长）
                    sock->cwnd++;
                    
                    // Trace记录
                    TRACE_CWND(CWND_SLOW_START, sock->cwnd * (uint32_t)MAX_DLEN, sock->ssthresh * (uint32_t)MAX_DLEN);
                } else {
                    // 拥塞避免阶段：使用CUBIC算法
                    uint32_t rtt_ms = (sock->retransmission.srtt > 0) ? (sock->retransmission.srtt / 1000) : 100;
                    sock->cwnd = cubic_update(&sock->cubic_state, sock->cwnd, rtt_ms);
                    
                    // Trace记录
                    TRACE_CWND(CWND_CONGESTION_AVOIDANCE, sock->cwnd * (uint32_t)MAX_DLEN, sock->ssthresh * (uint32_t)MAX_DLEN);
                }
            }
            #endif
            
            // 计算有效窗口（考虑拥塞控制）
            uint32_t effective_win_after_ack;
            #ifdef ENABLE_CUBIC
            if (g_enable_cubic && sock->cubic_state.initialized) {
                uint32_t cwnd_bytes_after_ack = sock->cwnd * (uint32_t)MAX_DLEN;
                effective_win_after_ack = (cwnd_bytes_after_ack < rwnd_bytes_after_ack) ? cwnd_bytes_after_ack : rwnd_bytes_after_ack;
            } else {
                effective_win_after_ack = rwnd_bytes_after_ack;
            }
            #else
            effective_win_after_ack = rwnd_bytes_after_ack;
            #endif
            
            // 计算发送窗口 = effective_window - bytes_in_flight
            uint32_t swnd_bytes_after_ack = (effective_win_after_ack > calculated_inflight_after_ack) ? 
                                             (effective_win_after_ack - calculated_inflight_after_ack) : 0;
            TRACE_SWND(swnd_bytes_after_ack);
            // ================================================================
            
            if (ack == sock->last_acked) {
                sock->dup_ack_count++;
                
                // 🔒 线程安全：检查快速重传条件
                pthread_mutex_lock(&sock->send_lock);
                if (sock->dup_ack_count >= 3 && sock->snd_head) {
                    // ==================== CUBIC拥塞控制：快速重传 ====================
                    #ifdef ENABLE_CUBIC
                    if (g_enable_cubic) {
                        // CUBIC处理丢包：减小cwnd
                        sock->cwnd = cubic_on_loss(&sock->cubic_state, sock->cwnd);
                        // Trace记录
                        TRACE_CWND(CWND_FAST_RETRANSMIT, sock->cwnd * (uint32_t)MAX_DLEN, sock->ssthresh * (uint32_t)MAX_DLEN);
                    }
                    #endif
                    // ================================================================
                    
                    // 快速重传第一个未确认段 - 保存必要信息
                    send_seg_t* target = sock->snd_head;
                    uint32_t target_seq = target->seq;
                    char* target_pkt = target->pkt;
                    int target_pkt_len = target->pkt_len;
                    uint32_t target_len = target->len;
                    pthread_mutex_unlock(&sock->send_lock);
                    
                    // 在释放锁后发送数据包（避免死锁）
                    sendToLayer3(target_pkt, target_pkt_len);
                    TRACE_SEND(target_seq, get_ack(target_pkt), 
                               flags_to_string(get_flags(target_pkt)), target_len);
                    
                    // 🛡️ 防止定时器重复：检查该序列号是否已有定时器
                    if (!retransmission_timer_exists(sock, target_seq)) {
                        // 只有当定时器不存在时才添加新的定时器
                        add_retransmission_timer(sock, target_seq, target_pkt, target_pkt_len);
                    }
                    
                    sock->dup_ack_count = 0;
                } else {
                    pthread_mutex_unlock(&sock->send_lock);
                }
            } else if (ack > sock->last_acked) {
                sock->last_acked = ack;
                sock->dup_ack_count = 0;
            }
            return 0;
        }
        if (flags & FIN_FLAG_MASK) {
            // 收到对端 FIN（可能伴随 ACK）
            // 对端 FIN 占用一个序号 -> 记录对端下一个期望 seq
            sock->server_nextseq = seq_num + 1;

            // 回复 ACK（ACK 的SEQ应使用本端的发送序号：服务端用server_nextseq，客户端用client_nextseq）
            uint32_t my_seq_ack = (sock->server_nextseq != 0) ? sock->server_nextseq : sock->client_nextseq;
            char* ack_packet = create_packet_buf(
                sock->established_local_addr.port,
                sock->established_remote_addr.port,
                my_seq_ack,
                sock->server_nextseq,
                DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                ACK_FLAG_MASK,
                TCP_RECVWN_SIZE / MAX_DLEN,
                0, NULL, 0
            );

            sendToLayer3(ack_packet, get_plen(ack_packet));
            TRACE_SEND(get_seq(ack_packet), get_ack(ack_packet), 
                       flags_to_string(get_flags(ack_packet)), 0);
            
            //释放ACK包内存
            free(ack_packet);
            // 这里不把 ACK 加入重传，以免与原实现冲突

            // 进入被动关闭态
            sock->state = CLOSE_WAIT;
            return 0;
        }

        /* 处理普通数据包（累计ACK与乱序缓存） */
        uint32_t data_len = 0;
        if (plen > DEFAULT_HEADER_LEN) {
            uint16_t hlen = get_hlen(pkt);
            if (plen > hlen) {
                data_len = plen - hlen;
                if (data_len >= 2) data_len -= 2; else data_len = 0;
            }
        }
        if (data_len > 0) {
            if (seq_num == sock->rcv_nxt) {
                // 按序数据处理
                pthread_mutex_lock(&(sock->recv_lock));
                pthread_mutex_lock(&sock->ofo_lock); // 🛡️ 需要ofo_lock来安全读取recv_ofo_bytes
                uint32_t new_rcv_nxt = sock->rcv_nxt;
                int data_accepted = 0;
                
                // 🛡️ 修复：计算总缓冲区使用量，包括乱序缓存
                uint32_t total_used = sock->received_len + sock->recv_ofo_bytes;
                uint32_t available_space = (total_used < TCP_RECVWN_SIZE) ? 
                                          (TCP_RECVWN_SIZE - total_used) : 0;
                
                if (data_len <= available_space) {
                    // 🛡️ 缓冲区有足够空间：接收数据并推进rcv_nxt
                    memcpy(sock->received_buf + sock->received_len, pkt + DEFAULT_HEADER_LEN, data_len);
                    sock->received_len += data_len;
                    sock->rcv_nxt += data_len;
                    new_rcv_nxt = sock->rcv_nxt;
                    data_accepted = 1;
                    
                    // 注意：不在此处trace DELV，因为数据还在缓冲区中
                    // 只有在tju_recv实际交付给应用层时才trace
                } else {
                    // 🚨 缓冲区满：拒绝数据，但必须发送ACK确认当前状态
                    // 不更新 rcv_nxt，保持期望接收相同的序列号
                    // 通告窗口将为0，让发送方暂停发送
                    fprintf(stderr, "[WARNING] Buffer full, rejecting seq:%u len:%d (used:%u+%u, available:%u)\n", 
                            seq_num, data_len, sock->received_len, sock->recv_ofo_bytes, available_space);
                }
                
                pthread_mutex_unlock(&sock->ofo_lock);
                
                pthread_mutex_unlock(&(sock->recv_lock));
                
                if (data_accepted) {
                    pthread_cond_signal(&sock->wait_cond);
                }
                
                // 尝试排空乱序缓存（需要同时持有recv_lock和ofo_lock）
                pthread_mutex_lock(&sock->recv_lock);
                pthread_mutex_lock(&sock->ofo_lock);
                ofo_drain_inorder(sock);
                new_rcv_nxt = sock->rcv_nxt; // 更新为最新的rcv_nxt
                uint32_t free_space = (TCP_RECVWN_SIZE - sock->received_len - sock->recv_ofo_bytes);
                pthread_mutex_unlock(&sock->ofo_lock);
                pthread_mutex_unlock(&sock->recv_lock);
                
                // 立即发送更新的ACK，使用最新的rcv_nxt值（也响应零窗口探测）
                uint16_t free_space_mss = free_space / MAX_DLEN;
                if (free_space > 0 && free_space_mss == 0) free_space_mss = 1;
                uint32_t my_seq_ack = (sock->server_nextseq != 0) ? sock->server_nextseq : sock->client_nextseq;
                char* ack_packet = create_packet_buf(
                    sock->established_local_addr.port,
                    sock->established_remote_addr.port,
                    my_seq_ack,
                    new_rcv_nxt,
                    DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                    ACK_FLAG_MASK,
                    free_space_mss,
                    0, NULL, 0
                );
                sendToLayer3(ack_packet, get_plen(ack_packet));
                TRACE_SEND(get_seq(ack_packet), get_ack(ack_packet), 
                           flags_to_string(get_flags(ack_packet)), 0);
                
                // 📊 接收窗口trace：通告窗口
                uint32_t rwnd_advertised_bytes = free_space_mss * MAX_DLEN;
                TRACE_RWND(rwnd_advertised_bytes);
                
                //释放ACK包内存
                free(ack_packet);
                return 0; // 立即返回，避免重复ACK
            } else if (seq_num > sock->rcv_nxt) {
                // 乱序：插入缓存（加锁保护）
                pthread_mutex_lock(&sock->ofo_lock);
                ofo_insert_and_merge(sock, seq_num, pkt + DEFAULT_HEADER_LEN, data_len);
                pthread_mutex_unlock(&sock->ofo_lock);
            } else {
                // 旧数据，忽略负载且不发送重复ACK
                return 0;
            }

            // 发送累计ACK（ack=rcv_nxt），SEQ取本端发送序号（server用server_nextseq）
            // 计算通告窗口时需要加锁读取
            pthread_mutex_lock(&sock->recv_lock);
            pthread_mutex_lock(&sock->ofo_lock);
            uint32_t free_space = (TCP_RECVWN_SIZE - sock->received_len - sock->recv_ofo_bytes);
            uint32_t current_rcv_nxt = sock->rcv_nxt;
            pthread_mutex_unlock(&sock->ofo_lock);
            pthread_mutex_unlock(&sock->recv_lock);
            
            uint16_t free_space_mss = free_space / MAX_DLEN;
            if (free_space > 0 && free_space_mss == 0) free_space_mss = 1;
            uint32_t my_seq_ack2 = (sock->server_nextseq != 0) ? sock->server_nextseq : sock->client_nextseq;
            char* ack_packet = create_packet_buf(
                sock->established_local_addr.port,
                sock->established_remote_addr.port,
                my_seq_ack2,
                current_rcv_nxt,
                DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                ACK_FLAG_MASK,
                free_space_mss,
                0, NULL, 0
            );
            sendToLayer3(ack_packet, get_plen(ack_packet));
            TRACE_SEND(get_seq(ack_packet), get_ack(ack_packet), 
                       flags_to_string(get_flags(ack_packet)), 0);
            
            // 📊 接收窗口trace：通告窗口
            uint32_t rwnd_advertised_bytes2 = free_space_mss * MAX_DLEN;
            TRACE_RWND(rwnd_advertised_bytes2);
            
            // 释放ACK包内存
            free(ack_packet);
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
                TCP_RECVWN_SIZE / MAX_DLEN,
                0, NULL, 0
            );
            sendToLayer3(ack_packet, get_plen(ack_packet));
            TRACE_SEND(get_seq(ack_packet), get_ack(ack_packet), 
                       flags_to_string(get_flags(ack_packet)), 0);
            
            //释放ACK包内存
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
                TCP_RECVWN_SIZE / MAX_DLEN,
                0, NULL, 0
            );
            sendToLayer3(ack_packet, get_plen(ack_packet));
            TRACE_SEND(get_seq(ack_packet), get_ack(ack_packet), 
                       flags_to_string(get_flags(ack_packet)), 0);
            
            // 🧹 释放ACK包内存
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
        // 等待发送缓冲区清空
        while (sock->sending_len > 0) {
            usleep(1000);
        }

        // 发送 FIN（使用本端 current nextseq）
        char* fin_packet = create_packet_buf(
            sock->established_local_addr.port,
            sock->established_remote_addr.port,
            sock->client_nextseq,
            sock->server_nextseq,
            DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
            FIN_FLAG_MASK | ACK_FLAG_MASK,
            TCP_RECVWN_SIZE / MAX_DLEN,
            0, NULL, 0
        );

        // FIN 消耗一个序号：发出后本端 nextseq ++
        sock->client_nextseq++;

        // 发送并加入重传计时（以便重发 FIN）
        sendToLayer3(fin_packet, get_plen(fin_packet));
        TRACE_SEND(get_seq(fin_packet), get_ack(fin_packet), 
                   flags_to_string(get_flags(fin_packet)), 0);
        
        // 🛡️ 防止定时器重复：检查FIN序列号是否已有定时器
        uint32_t fin_seq = sock->client_nextseq - 1;
        if (!retransmission_timer_exists(sock, fin_seq)) {
            add_retransmission_timer(sock, fin_seq, fin_packet, get_plen(fin_packet));
        } else {
            printf("[CLOSE] Timer for FIN seq:%u already exists, skipping duplicate\n", fin_seq);
        }
        // 由计时器副本持有包数据，这里释放本地FIN缓冲
        free(fin_packet);

        sock->state = FIN_WAIT_1;

        // 等待直到状态变为 CLOSED
        while (sock->state != CLOSED) {
            usleep(1000);
            check_retransmission_timeouts(sock);
        }
        return 0;
    }
    else if (sock->state == CLOSE_WAIT) {
        // 被动方需要在应用层调用 close() 后发送 FIN
        while (sock->sending_len > 0) {
            usleep(1000);
        }

        // 发送 FIN（使用本端当前 nextseq — 视本端为 server 时用 server_nextseq）
        // 注意：在 server 角色下，本端发送序号是 server_nextseq；在 client 角色下，是 client_nextseq。
        // 这里为了兼容原代码的语义：如果 server_nextseq 非 0（说明是 server 端），用 server_nextseq；否则用 client_nextseq。
        uint32_t my_fin_seq = (sock->server_nextseq != 0) ? sock->server_nextseq : sock->client_nextseq;

        char* fin_packet = create_packet_buf(
            sock->established_local_addr.port,
            sock->established_remote_addr.port,
            my_fin_seq,
            (sock->server_nextseq != 0) ? sock->client_nextseq : sock->server_nextseq,
            DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
            FIN_FLAG_MASK | ACK_FLAG_MASK,
            TCP_RECVWN_SIZE / MAX_DLEN,
            0, NULL, 0
        );

        // 消耗本端序号（按我们上面选择的字段）
        if (sock->server_nextseq != 0) sock->server_nextseq++;
        else sock->client_nextseq++;

        sendToLayer3(fin_packet, get_plen(fin_packet));
        TRACE_SEND(get_seq(fin_packet), get_ack(fin_packet), 
                   flags_to_string(get_flags(fin_packet)), 0);
        
        // 🛡️ 防止定时器重复：检查FIN序列号是否已有定时器
        uint32_t fin_seq = (sock->server_nextseq != 0) ? 
                          (sock->server_nextseq - 1) : (sock->client_nextseq - 1);
        if (!retransmission_timer_exists(sock, fin_seq)) {
            add_retransmission_timer(sock, fin_seq, fin_packet, get_plen(fin_packet));
        }
        // 由计时器副本持有包数据，这里释放本地FIN缓冲
        free(fin_packet);

        sock->state = LAST_ACK;

        while (sock->state != CLOSED) {
            usleep(1000);
            check_retransmission_timeouts(sock);
        }
        return 0;
    }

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

    // 🧹 清理发送队列
    send_seg_t* snd_curr = sock->snd_head;
    while (snd_curr) {
        send_seg_t* snd_next = snd_curr->next;
        if (snd_curr->pkt) free(snd_curr->pkt);
        free(snd_curr);
        snd_curr = snd_next;
    }

    // 清理乱序树
    if (sock->ofo_root && sock->ofo_root != ofo_get_tnull()){
        ofo_free_subtree(sock->ofo_root);
        sock->ofo_root = ofo_get_tnull();
    }
    sock->recv_ofo_bytes = 0;

    pthread_mutex_destroy(&sock->send_lock);
    pthread_mutex_destroy(&sock->recv_lock);
    pthread_mutex_destroy(&sock->ofo_lock);  // 销毁乱序缓存锁
    pthread_mutex_destroy(&sock->accept_queue.queue_lock);
    pthread_mutex_destroy(&sock->retransmission.queue_lock);  // 🛡️ 销毁重传队列锁
    pthread_cond_destroy(&sock->wait_cond);
    pthread_cond_destroy(&sock->send_cond);  // 🛡️ 销毁发送条件变量
    pthread_cond_destroy(&sock->accept_queue.queue_cond);

    free(sock);
}
