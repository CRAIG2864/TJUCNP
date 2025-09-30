#include "tju_tcp_helper.h"
#include "kernel.h"
#include "tju_timer.h"
#include <sys/time.h>
#include <time.h>
#include <errno.h>

uint32_t generate_isn() {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    // RFC 793建议：每4微秒递增1
    return (tv.tv_sec * 1000000 + tv.tv_usec) / 4;
}

accept_queue_t* create_accept_queue() {
    accept_queue_t* queue = (accept_queue_t*)malloc(sizeof(accept_queue_t));
    if (queue == NULL) {
        return NULL;
    }
    
    queue->queue_head = 0;
    queue->queue_tail = 0;
    queue->queue_size = 0;
    
    pthread_mutex_init(&(queue->queue_lock), NULL);
    pthread_cond_init(&(queue->queue_cond), NULL);
    
    return queue;
}

void destroy_accept_queue(accept_queue_t* queue) {
    if (queue == NULL) {
        return;
    }
    
    pthread_mutex_destroy(&(queue->queue_lock));
    pthread_cond_destroy(&(queue->queue_cond));
    free(queue);
}

int enqueue_accept(accept_queue_t* queue, tju_tcp_t* conn) {
    pthread_mutex_lock(&(queue->queue_lock));
    
    if (queue->queue_size >= ACCEPT_QUEUE_SIZE) {
        pthread_mutex_unlock(&(queue->queue_lock));
        return -1; // 队列满
    }
    
    queue->conn_queue[queue->queue_tail] = conn;
    queue->queue_tail = (queue->queue_tail + 1) % ACCEPT_QUEUE_SIZE;
    queue->queue_size++;
    
    // 唤醒等待的accept
    pthread_cond_signal(&(queue->queue_cond));
    
    pthread_mutex_unlock(&(queue->queue_lock));
    return 0;
}

tju_tcp_t* dequeue_accept(accept_queue_t* queue) {
    pthread_mutex_lock(&(queue->queue_lock));
    
    // 队列为空时等待
    while (queue->queue_size == 0) {
        pthread_cond_wait(&(queue->queue_cond), &(queue->queue_lock));
    }
    
    tju_tcp_t* conn = (tju_tcp_t*)(queue->conn_queue[queue->queue_head]);
    queue->queue_head = (queue->queue_head + 1) % ACCEPT_QUEUE_SIZE;
    queue->queue_size--;
    
    pthread_mutex_unlock(&(queue->queue_lock));
    return conn;
}

int send_syn(tju_tcp_t* sock) {
    char* msg;
    uint16_t plen = DEFAULT_HEADER_LEN;
    
    msg = create_packet_buf(
        sock->established_local_addr.port,
        sock->established_remote_addr.port,
        sock->ISS,
        0,
        DEFAULT_HEADER_LEN,
        plen,
        SYN_FLAG_MASK,
        1,
        0,
        NULL,
        0
    );
    
    sendToLayer3(msg, plen);
    free(msg);
    return 0;
}

int send_synack(tju_tcp_t* sock) {
    char* msg;
    uint16_t plen = DEFAULT_HEADER_LEN;
    
    msg = create_packet_buf(
        sock->established_local_addr.port,
        sock->established_remote_addr.port,
        sock->ISS,
        sock->RCV_NXT,
        DEFAULT_HEADER_LEN,
        plen,
        SYN_FLAG_MASK | ACK_FLAG_MASK,
        1,
        0,
        NULL,
        0
    );
    
    sendToLayer3(msg, plen);
    free(msg);
    return 0;
}

int send_ack(tju_tcp_t* sock) {
    char* msg;
    uint16_t plen = DEFAULT_HEADER_LEN;
    
    msg = create_packet_buf(
        sock->established_local_addr.port,
        sock->established_remote_addr.port,
        sock->SND_NXT,
        sock->RCV_NXT,
        DEFAULT_HEADER_LEN,
        plen,
        ACK_FLAG_MASK,
        1,
        0,
        NULL,
        0
    );
    
    sendToLayer3(msg, plen);
    free(msg);
    return 0;
}

int handle_syn_in_listen(tju_tcp_t* listen_sock, char* pkt, 
                         uint32_t remote_ip, uint16_t remote_port) {
    // 创建新连接
    tju_tcp_t* new_conn = (tju_tcp_t*)malloc(sizeof(tju_tcp_t));
    
    // 初始化新连接的基本字段
    new_conn->state = SYN_RECV;
    
    // 设置地址
    new_conn->established_local_addr = listen_sock->bind_addr;
    new_conn->established_remote_addr.ip = remote_ip;
    new_conn->established_remote_addr.port = remote_port;
    
    // 从SYN包中提取IRS
    new_conn->IRS = get_seq(pkt);
    new_conn->RCV_NXT = new_conn->IRS + 1; // SYN占用一个序列号
    
    // 生成ISS
    new_conn->ISS = generate_isn();
    new_conn->SND_UNA = new_conn->ISS;
    new_conn->SND_NXT = new_conn->ISS;
    
    // 初始化锁和条件变量
    pthread_mutex_init(&(new_conn->send_lock), NULL);
    pthread_mutex_init(&(new_conn->recv_lock), NULL);
    pthread_cond_init(&(new_conn->wait_cond), NULL);
    
    // 初始化缓冲区
    new_conn->sending_buf = NULL;
    new_conn->sending_len = 0;
    new_conn->received_buf = NULL;
    new_conn->received_len = 0;
    
    // 初始化窗口
    new_conn->window.wnd_send = NULL;
    new_conn->window.wnd_recv = NULL;
    
    // 初始化accept队列为NULL
    new_conn->accept_queue = NULL;
    
    // 记录父监听socket
    new_conn->parent_listen_sock = listen_sock;
    
    // 将new_conn加入established_socks
    int hashval = cal_hash(
        new_conn->established_local_addr.ip,
        new_conn->established_local_addr.port,
        remote_ip,
        remote_port
    );
    established_socks[hashval] = new_conn;
    
    // 发送SYN-ACK
    send_synack(new_conn);
    new_conn->SND_NXT = new_conn->ISS + 1; // SYN占用一个序列号
    
    // 添加SYN-ACK重传定时器（1秒超时，最多重传5次）
    tju_timer_add(TIMER_TYPE_SYNACK_RETRANS, new_conn, 
                  synack_retrans_callback, 1000, 5, NULL);
    
    return 0;
}

int handle_synack_in_synsent(tju_tcp_t* sock, char* pkt) {
    uint32_t seg_seq = get_seq(pkt);
    uint32_t seg_ack = get_ack(pkt);
    
    // 检查ACK是否正确
    if (seg_ack != sock->ISS + 1) {
        return -1;
    }
    
    // 提取IRS
    sock->IRS = seg_seq;
    sock->RCV_NXT = sock->IRS + 1; // SYN占用一个序列号
    
    // 更新SND.UNA
    sock->SND_UNA = seg_ack;
    
    // 发送ACK
    send_ack(sock);
    
    // 删除SYN重传定时器
    tju_timer_delete_by_type_and_socket(TIMER_TYPE_SYN_RETRANS, sock);
    
    // 更新状态为ESTABLISHED
    pthread_mutex_lock(&(sock->recv_lock));
    sock->state = ESTABLISHED;
    pthread_cond_signal(&(sock->wait_cond));
    pthread_mutex_unlock(&(sock->recv_lock));
    
    return 0;
}

int handle_ack_in_synrecv(tju_tcp_t* sock, char* pkt, tju_tcp_t* listen_sock) {
    uint32_t seg_ack = get_ack(pkt);
    
    // 检查ACK是否正确
    if (seg_ack != sock->ISS + 1) {
        return -1;
    }
    
    // 更新SND.UNA
    sock->SND_UNA = seg_ack;
    
    // 更新状态为ESTABLISHED
    sock->state = ESTABLISHED;
    
    // 删除SYN-ACK重传定时器
    tju_timer_delete_by_type_and_socket(TIMER_TYPE_SYNACK_RETRANS, sock);
    
    // 将连接加入accept队列
    if (listen_sock != NULL && listen_sock->accept_queue != NULL) {
        enqueue_accept(listen_sock->accept_queue, sock);
    }
    
    return 0;
}

int syn_retrans_callback(void* sock_ptr, void* arg) {
    tju_tcp_t* sock = (tju_tcp_t*)sock_ptr;
    
    // 检查状态，如果已经不是SYN_SENT，则停止重传
    if (sock->state != SYN_SENT) {
        return -1; // 停止定时器
    }
    
    // 重传SYN
    send_syn(sock);
    
    return 0; // 继续定时器
}

int synack_retrans_callback(void* sock_ptr, void* arg) {
    tju_tcp_t* sock = (tju_tcp_t*)sock_ptr;
    
    // 检查状态，如果已经不是SYN_RECV，则停止重传
    if (sock->state != SYN_RECV) {
        return -1; // 停止定时器
    }
    
    // 重传SYN-ACK
    send_synack(sock);
    
    return 0; // 继续定时器
}

// ========== 四次挥手相关函数实现 ==========

int send_fin(tju_tcp_t* sock) {
    char* msg;
    uint16_t plen = DEFAULT_HEADER_LEN;
    
    msg = create_packet_buf(
        sock->established_local_addr.port,
        sock->established_remote_addr.port,
        sock->FIN_SEQ,
        sock->RCV_NXT,
        DEFAULT_HEADER_LEN,
        plen,
        FIN_FLAG_MASK | ACK_FLAG_MASK,  // FIN+ACK
        1,
        0,
        NULL,
        0
    );
    
    sendToLayer3(msg, plen);
    free(msg);
    return 0;
}

int wait_for_close(tju_tcp_t* sock) {
    pthread_mutex_lock(&(sock->recv_lock));
    
    struct timespec timeout;
    clock_gettime(CLOCK_REALTIME, &timeout);
    timeout.tv_sec += 65; // 65秒超时（略大于FIN_WAIT_TIMEOUT）
    
    // 等待状态变为CLOSED
    while (sock->state != CLOSED) {
        int ret = pthread_cond_timedwait(&sock->wait_cond, 
                                         &sock->recv_lock, 
                                         &timeout);
        if (ret == ETIMEDOUT) {
            pthread_mutex_unlock(&(sock->recv_lock));
            return -1; // 关闭超时
        }
    }
    
    pthread_mutex_unlock(&(sock->recv_lock));
    return 0;
}

int fin_retrans_callback(void* sock_ptr, void* arg) {
    tju_tcp_t* sock = (tju_tcp_t*)sock_ptr;
    
    // 检查状态，只在FIN_WAIT_1和LAST_ACK时重传
    if (sock->state != FIN_WAIT_1 && sock->state != LAST_ACK) {
        return -1; // 停止定时器
    }
    
    // 重传FIN
    send_fin(sock);
    
    return 0; // 继续定时器
}

int finwait2_timeout_callback(void* sock_ptr, void* arg) {
    tju_tcp_t* sock = (tju_tcp_t*)sock_ptr;
    
    // FIN_WAIT_2超时，强制关闭
    pthread_mutex_lock(&(sock->recv_lock));
    sock->state = CLOSED;
    pthread_cond_signal(&(sock->wait_cond));
    pthread_mutex_unlock(&(sock->recv_lock));
    
    return -1; // 停止定时器
}

int timewait_timeout_callback(void* sock_ptr, void* arg) {
    tju_tcp_t* sock = (tju_tcp_t*)sock_ptr;
    
    // TIME_WAIT超时（2MSL），关闭连接
    pthread_mutex_lock(&(sock->recv_lock));
    sock->state = CLOSED;
    pthread_cond_signal(&(sock->wait_cond));
    pthread_mutex_unlock(&(sock->recv_lock));
    
    return -1; // 停止定时器
}

int handle_fin_in_established(tju_tcp_t* sock, char* pkt) {
    uint32_t seg_seq = get_seq(pkt);
    
    // 验证序列号
    if (seg_seq != sock->RCV_NXT) {
        return -1;
    }
    
    // 更新RCV.NXT（FIN占用一个序列号）
    sock->RCV_NXT++;
    
    // 发送ACK
    send_ack(sock);
    
    // 进入CLOSE_WAIT状态
    sock->state = CLOSE_WAIT;
    
    return 0;
}

int handle_ack_in_finwait1(tju_tcp_t* sock, char* pkt) {
    uint32_t seg_ack = get_ack(pkt);
    
    // 检查是否确认了FIN
    if (seg_ack == sock->FIN_SEQ + 1) {
        sock->fin_acked = 1;
        
        // 删除FIN重传定时器
        tju_timer_delete_by_type_and_socket(TIMER_TYPE_FIN_RETRANS, sock);
        
        // 进入FIN_WAIT_2
        sock->state = FIN_WAIT_2;
        
        // 添加FIN_WAIT_2超时定时器（防止对方不发FIN）
        tju_timer_add(TIMER_TYPE_FIN_WAIT_2, sock,
                      finwait2_timeout_callback, FIN_WAIT_TIMEOUT * 1000, 0, NULL);
    }
    
    return 0;
}

int handle_fin_in_finwait1(tju_tcp_t* sock, char* pkt) {
    uint32_t seg_seq = get_seq(pkt);
    
    // 同时关闭：收到FIN
    if (seg_seq != sock->RCV_NXT) {
        return -1;
    }
    
    // 更新RCV.NXT
    sock->RCV_NXT++;
    
    // 发送ACK
    send_ack(sock);
    
    // 进入CLOSING状态
    sock->state = CLOSING;
    
    return 0;
}

int handle_fin_in_finwait2(tju_tcp_t* sock, char* pkt) {
    uint32_t seg_seq = get_seq(pkt);
    
    // 验证序列号
    if (seg_seq != sock->RCV_NXT) {
        return -1;
    }
    
    // 更新RCV.NXT
    sock->RCV_NXT++;
    
    // 发送ACK
    send_ack(sock);
    
    // 删除FIN_WAIT_2定时器
    tju_timer_delete_by_type_and_socket(TIMER_TYPE_FIN_WAIT_2, sock);
    
    // 进入TIME_WAIT状态
    sock->state = TIME_WAIT;
    gettimeofday(&sock->close_time, NULL);
    
    // 添加TIME_WAIT定时器（2MSL）
    tju_timer_add(TIMER_TYPE_TIME_WAIT, sock,
                  timewait_timeout_callback, TIME_WAIT_TIMEOUT * 1000, 0, NULL);
    
    return 0;
}

int handle_ack_in_closing(tju_tcp_t* sock, char* pkt) {
    uint32_t seg_ack = get_ack(pkt);
    
    // 检查是否确认了FIN
    if (seg_ack == sock->FIN_SEQ + 1) {
        sock->fin_acked = 1;
        
        // 删除FIN重传定时器
        tju_timer_delete_by_type_and_socket(TIMER_TYPE_FIN_RETRANS, sock);
        
        // 进入TIME_WAIT状态
        sock->state = TIME_WAIT;
        gettimeofday(&sock->close_time, NULL);
        
        // 添加TIME_WAIT定时器
        tju_timer_add(TIMER_TYPE_TIME_WAIT, sock,
                      timewait_timeout_callback, TIME_WAIT_TIMEOUT * 1000, 0, NULL);
    }
    
    return 0;
}

int handle_ack_in_lastack(tju_tcp_t* sock, char* pkt) {
    uint32_t seg_ack = get_ack(pkt);
    
    // 检查是否确认了FIN
    if (seg_ack == sock->FIN_SEQ + 1) {
        sock->fin_acked = 1;
        
        // 删除FIN重传定时器
        tju_timer_delete_by_type_and_socket(TIMER_TYPE_FIN_RETRANS, sock);
        
        // 关闭连接
        pthread_mutex_lock(&(sock->recv_lock));
        sock->state = CLOSED;
        pthread_cond_signal(&(sock->wait_cond));
        pthread_mutex_unlock(&(sock->recv_lock));
    }
    
    return 0;
}

int handle_data(tju_tcp_t* sock, char* pkt, uint32_t data_len) {
    // 原有的数据接收逻辑
    pthread_mutex_lock(&(sock->recv_lock));
    
    if(sock->received_buf == NULL){
        sock->received_buf = malloc(data_len);
    }else {
        sock->received_buf = realloc(sock->received_buf, 
                                     sock->received_len + data_len);
    }
    memcpy(sock->received_buf + sock->received_len, 
           pkt + DEFAULT_HEADER_LEN, data_len);
    sock->received_len += data_len;
    
    pthread_mutex_unlock(&(sock->recv_lock));
    
    return 0;
}
