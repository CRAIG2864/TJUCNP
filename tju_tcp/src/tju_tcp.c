#include "tju_tcp.h"
#include "tju_tcp_helper.h"
#include "tju_timer.h"
#include <errno.h>
#include <time.h>

/*
创建 TCP socket 
初始化对应的结构体
设置初始状态为 CLOSED
*/
tju_tcp_t* tju_socket(){
    tju_tcp_t* sock = (tju_tcp_t*)malloc(sizeof(tju_tcp_t));
    sock->state = CLOSED;
    
    // 初始化序列号变量
    sock->ISS = 0;
    sock->IRS = 0;
    sock->SND_UNA = 0;
    sock->SND_NXT = 0;
    sock->RCV_NXT = 0;
    
    // 初始化accept队列为NULL（只有LISTEN socket需要）
    sock->accept_queue = NULL;
    
    // 初始化父监听socket指针
    sock->parent_listen_sock = NULL;
    
    // 初始化连接关闭字段
    sock->fin_sent = 0;
    sock->fin_acked = 0;
    sock->FIN_SEQ = 0;
    sock->close_time.tv_sec = 0;
    sock->close_time.tv_usec = 0;
    
    pthread_mutex_init(&(sock->send_lock), NULL);
    sock->sending_buf = NULL;
    sock->sending_len = 0;

    pthread_mutex_init(&(sock->recv_lock), NULL);
    sock->received_buf = NULL;
    sock->received_len = 0;
    
    if(pthread_cond_init(&sock->wait_cond, NULL) != 0){
        perror("ERROR condition variable not set\n");
        exit(-1);
    }

    sock->window.wnd_send = NULL;
    sock->window.wnd_recv = NULL;

    return sock;
}

/*
绑定监听的地址 包括ip和端口
*/
int tju_bind(tju_tcp_t* sock, tju_sock_addr bind_addr){
    sock->bind_addr = bind_addr;
    return 0;
}

/*
被动打开 监听bind的地址和端口
设置socket的状态为LISTEN
注册该socket到内核的监听socket哈希表
*/
int tju_listen(tju_tcp_t* sock){
    sock->state = LISTEN;
    
    // 创建accept队列
    sock->accept_queue = create_accept_queue();
    if (sock->accept_queue == NULL) {
        return -1;
    }
    
    int hashval = cal_hash(sock->bind_addr.ip, sock->bind_addr.port, 0, 0);
    listen_socks[hashval] = sock;
    return 0;
}

/*
接受连接 
返回与客户端通信用的socket
这里返回的socket一定是已经完成3次握手建立了连接的socket
因为只要该函数返回, 用户就可以马上使用该socket进行send和recv
*/
tju_tcp_t* tju_accept(tju_tcp_t* listen_sock){
    // 从 accept 队列中取出已完成连接（阻塞等待）
    tju_tcp_t* new_conn = dequeue_accept(listen_sock->accept_queue);
    return new_conn;
}

/*
连接到服务端
该函数以一个socket为参数
调用函数前, 该socket还未建立连接
函数正常返回后, 该socket一定是已经完成了3次握手, 建立了连接
因为只要该函数返回, 用户就可以马上使用该socket进行send和recv
*/
int tju_connect(tju_tcp_t* sock, tju_sock_addr target_addr){
    sock->established_remote_addr = target_addr;

    tju_sock_addr local_addr;
    local_addr.ip = inet_network("172.17.0.2");
    local_addr.port = 5678; // 连接方进行connect连接的时候 内核中是随机分配一个可用的端口
    sock->established_local_addr = local_addr;

    // 生成ISN并初始化序列号变量
    sock->ISS = generate_isn();
    sock->SND_UNA = sock->ISS;
    sock->SND_NXT = sock->ISS;

    // 将socket加入established_socks（用于接收SYN-ACK）
    int hashval = cal_hash(local_addr.ip, local_addr.port, 
                           target_addr.ip, target_addr.port);
    established_socks[hashval] = sock;

    // 发送SYN包
    sock->state = SYN_SENT;
    if (send_syn(sock) < 0) {
        return -1;
    }
    sock->SND_NXT = sock->ISS + 1; // SYN占用一个序列号
    
    // 添加SYN重传定时器（1秒超时，最多重传5次）
    tju_timer_add(TIMER_TYPE_SYN_RETRANS, sock, 
                  syn_retrans_callback, 1000, 5, NULL);

    // 阻塞等待连接建立（30秒总超时）
    pthread_mutex_lock(&(sock->recv_lock));
    
    struct timespec timeout;
    clock_gettime(CLOCK_REALTIME, &timeout);
    timeout.tv_sec += 30; // 30秒超时
    
    while (sock->state != ESTABLISHED) {
        int ret = pthread_cond_timedwait(&sock->wait_cond, 
                                         &sock->recv_lock, 
                                         &timeout);
        if (ret == ETIMEDOUT) {
            pthread_mutex_unlock(&(sock->recv_lock));
            // 删除定时器
            tju_timer_delete_by_type_and_socket(TIMER_TYPE_SYN_RETRANS, sock);
            return -1; // 连接超时
        }
    }
    
    pthread_mutex_unlock(&(sock->recv_lock));
    return 0;
}

int tju_send(tju_tcp_t* sock, const void *buffer, int len){
    // 这里当然不能直接简单地调用sendToLayer3
    char* data = malloc(len);
    memcpy(data, buffer, len);

    char* msg;
    uint32_t seq = 464;
    uint16_t plen = DEFAULT_HEADER_LEN + len;

    msg = create_packet_buf(sock->established_local_addr.port, sock->established_remote_addr.port, seq, 0, 
              DEFAULT_HEADER_LEN, plen, NO_FLAG, 1, 0, data, len);

    sendToLayer3(msg, plen);
    
    return 0;
}

int tju_recv(tju_tcp_t* sock, void *buffer, int len){
    while(sock->received_len<=0){
        // 阻塞
    }

    while(pthread_mutex_lock(&(sock->recv_lock)) != 0); // 加锁

    int read_len = 0;
    if (sock->received_len >= len){ // 从中读取len长度的数据
        read_len = len;
    }else{
        read_len = sock->received_len; // 读取sock->received_len长度的数据(全读出来)
    }

    memcpy(buffer, sock->received_buf, read_len);

    if(read_len < sock->received_len) { // 还剩下一些
        char* new_buf = malloc(sock->received_len - read_len);
        memcpy(new_buf, sock->received_buf + read_len, sock->received_len - read_len);
        free(sock->received_buf);
        sock->received_len -= read_len;
        sock->received_buf = new_buf;
    }else{
        free(sock->received_buf);
        sock->received_buf = NULL;
        sock->received_len = 0;
    }
    pthread_mutex_unlock(&(sock->recv_lock)); // 解锁

    return 0;
}

int tju_handle_packet(tju_tcp_t* sock, char* pkt){
    uint8_t flags = get_flags(pkt);
    uint32_t seq = get_seq(pkt);
    uint32_t ack = get_ack(pkt);
    
    switch (sock->state) {
        case LISTEN:
            // LISTEN状态不应该直接处理包
            // 包处理在kernel.c的onTCPPocket中分发
            break;
            
        case SYN_SENT:
            if ((flags & SYN_FLAG_MASK) && (flags & ACK_FLAG_MASK)) {
                // 收到SYN-ACK
                handle_synack_in_synsent(sock, pkt);
            }
            break;
            
        case SYN_RECV:
            if (flags & ACK_FLAG_MASK) {
                // 收到ACK，完成三次握手
                tju_tcp_t* listen_sock = (tju_tcp_t*)(sock->parent_listen_sock);
                handle_ack_in_synrecv(sock, pkt, listen_sock);
            }
            break;
            
        case ESTABLISHED:
            // 检查是否收到FIN
            if (flags & FIN_FLAG_MASK) {
                handle_fin_in_established(sock, pkt);
            } else {
                // 处理数据传输
                uint32_t data_len = get_plen(pkt) - DEFAULT_HEADER_LEN;
                if (data_len > 0) {
                    handle_data(sock, pkt, data_len);
                }
            }
            break;
            
        case FIN_WAIT_1:
            if (flags & FIN_FLAG_MASK) {
                // 同时关闭：收到FIN
                handle_fin_in_finwait1(sock, pkt);
            } else if (flags & ACK_FLAG_MASK) {
                // 收到ACK
                handle_ack_in_finwait1(sock, pkt);
            }
            break;
            
        case FIN_WAIT_2:
            if (flags & FIN_FLAG_MASK) {
                // 收到FIN，进入TIME_WAIT
                handle_fin_in_finwait2(sock, pkt);
            }
            break;
            
        case CLOSE_WAIT:
            // CLOSE_WAIT状态下可能还会接收数据
            {
                uint32_t data_len = get_plen(pkt) - DEFAULT_HEADER_LEN;
                if (data_len > 0) {
                    // 处理数据（与ESTABLISHED相同）
                    handle_data(sock, pkt, data_len);
                }
            }
            break;
            
        case CLOSING:
            if (flags & ACK_FLAG_MASK) {
                // 收到对FIN的ACK，进入TIME_WAIT
                handle_ack_in_closing(sock, pkt);
            }
            break;
            
        case LAST_ACK:
            if (flags & ACK_FLAG_MASK) {
                // 收到对FIN的ACK，关闭连接
                handle_ack_in_lastack(sock, pkt);
            }
            break;
            
        case TIME_WAIT:
            // TIME_WAIT状态下可能收到重传的FIN，需要重新发送ACK
            if (flags & FIN_FLAG_MASK) {
                send_ack(sock);
            }
            break;
            
        default:
            break;
    }
    
    return 0;
}

int tju_close (tju_tcp_t* sock){
    if (sock == NULL) {
        return -1;
    }
    
    pthread_mutex_lock(&(sock->send_lock));
    
    // 根据当前状态决定关闭行为
    switch (sock->state) {
        case CLOSED:
            // 已关闭，直接返回
            pthread_mutex_unlock(&(sock->send_lock));
            return 0;
            
        case LISTEN:
            // LISTEN状态直接关闭
            sock->state = CLOSED;
            // 销毁accept队列
            if (sock->accept_queue != NULL) {
                destroy_accept_queue(sock->accept_queue);
                sock->accept_queue = NULL;
            }
            pthread_mutex_unlock(&(sock->send_lock));
            return 0;
            
        case SYN_SENT:
        case SYN_RECV:
            // 连接尚未建立，删除定时器后直接关闭
            tju_timer_delete_by_socket(sock);
            sock->state = CLOSED;
            pthread_mutex_unlock(&(sock->send_lock));
            return 0;
            
        case ESTABLISHED:
            // 主动关闭：发送FIN，进入FIN_WAIT_1
            if (!sock->fin_sent) {
                // 发送FIN
                sock->FIN_SEQ = sock->SND_NXT;
                if (send_fin(sock) < 0) {
                    pthread_mutex_unlock(&(sock->send_lock));
                    return -1;
                }
                sock->SND_NXT++; // FIN占用一个序列号
                sock->fin_sent = 1;
                
                // 添加FIN重传定时器
                tju_timer_add(TIMER_TYPE_FIN_RETRANS, sock, 
                              fin_retrans_callback, 1000, 5, NULL);
                
                sock->state = FIN_WAIT_1;
            }
            pthread_mutex_unlock(&(sock->send_lock));
            
            // 阻塞等待关闭完成
            return wait_for_close(sock);
            
        case CLOSE_WAIT:
            // 被动关闭：发送FIN，进入LAST_ACK
            if (!sock->fin_sent) {
                sock->FIN_SEQ = sock->SND_NXT;
                if (send_fin(sock) < 0) {
                    pthread_mutex_unlock(&(sock->send_lock));
                    return -1;
                }
                sock->SND_NXT++;
                sock->fin_sent = 1;
                
                // 添加FIN重传定时器
                tju_timer_add(TIMER_TYPE_FIN_RETRANS, sock, 
                              fin_retrans_callback, 1000, 5, NULL);
                
                sock->state = LAST_ACK;
            }
            pthread_mutex_unlock(&(sock->send_lock));
            
            // 阻塞等待关闭完成
            return wait_for_close(sock);
            
        case FIN_WAIT_1:
        case FIN_WAIT_2:
        case CLOSING:
        case LAST_ACK:
        case TIME_WAIT:
            // 已在关闭过程中，等待完成
            pthread_mutex_unlock(&(sock->send_lock));
            return wait_for_close(sock);
            
        default:
            pthread_mutex_unlock(&(sock->send_lock));
            return -1;
    }
}