#include "tju_tcp.h"

/*
创建 TCP socket 
初始化对应的结构体
设置初始状态为 CLOSED
*/
tju_tcp_t* tju_socket(){
    tju_tcp_t* sock = (tju_tcp_t*)malloc(sizeof(tju_tcp_t));
    if (!sock) {
        return NULL; // 检查malloc失败
    }

    sock->state = CLOSED;

    // 初始化序列号
    sock->client_seq = 12345;
    sock->server_seq = 0;
    sock->client_nextseq = 12345;
    sock->server_nextseq = 0;

    pthread_mutex_init(&(sock->send_lock), NULL);
    sock->sending_buf = NULL;
    sock->sending_len = 0;

    pthread_mutex_init(&(sock->recv_lock), NULL);
    sock->received_buf = NULL;
    sock->received_len = 0;

    if(pthread_cond_init(&sock->wait_cond, NULL) != 0){
        perror("ERROR condition variable not set\n");
        free(sock);
        return NULL;
    }

    sock->window.wnd_send = NULL;
    sock->window.wnd_recv = NULL;

    // 修复：直接初始化结构体成员，而不是分配指针
    sock->accept_queue.front = 0;
    sock->accept_queue.rear = 0;
    sock->accept_queue.count = 0;
    pthread_mutex_init(&sock->accept_queue.queue_lock, NULL);
    pthread_cond_init(&sock->accept_queue.queue_cond, NULL);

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
    pthread_mutex_lock(&listen_sock->accept_queue.queue_lock);

    // 等待连接队列有可用连接
    while(listen_sock->accept_queue.count == 0) {
        pthread_cond_wait(&listen_sock->accept_queue.queue_cond,
                         &listen_sock->accept_queue.queue_lock);
    }

    // 从队列中取出一个已建立的连接
    tju_tcp_t* conn = listen_sock->accept_queue.connections[listen_sock->accept_queue.front];
    listen_sock->accept_queue.front = (listen_sock->accept_queue.front + 1) % MAX_CONN_QUEUE;
    listen_sock->accept_queue.count--;

    pthread_mutex_unlock(&listen_sock->accept_queue.queue_lock);
    return conn;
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

    // 初始化TCP连接状态
    sock->state = SYN_SENT;

    // 发送SYN包开始三次握手，使用socket中维护的序列号
    char* syn_packet = create_packet_buf(
        local_addr.port, target_addr.port,
        sock->client_seq, 0,  // seq_num, ack_num
        DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,  // hlen, plen
        SYN_FLAG_MASK,  // SYN flag
        TCP_RECVWN_SIZE/MAX_DLEN,  // advertised_window (以MSS为单位)
        0, NULL, 0  // ext, data, data_len
    );

    // 发送SYN包
    sendToLayer3(syn_packet, DEFAULT_HEADER_LEN);

    // 将socket放入已建立连接哈希表（虽然还未完全建立）
    int hashval = cal_hash(local_addr.ip, local_addr.port, target_addr.ip, target_addr.port);
    established_socks[hashval] = sock;

    // 阻塞等待连接建立完成，使用条件变量
    pthread_mutex_lock(&sock->recv_lock);
    while(sock->state != ESTABLISHED) {
        pthread_cond_wait(&sock->wait_cond, &sock->recv_lock);
    }
    pthread_mutex_unlock(&sock->recv_lock);

    return 0;
}

int tju_send(tju_tcp_t* sock, const void *buffer, int len){
    char* data = malloc(len);
    memcpy(data, buffer, len);

    char* msg;
    // 使用socket中维护的序列号，而不是硬编码
    uint32_t seq = sock->client_nextseq;
    uint16_t plen = DEFAULT_HEADER_LEN + len;

    msg = create_packet_buf(sock->established_local_addr.port,
                           sock->established_remote_addr.port,
                           seq, 0,
                           DEFAULT_HEADER_LEN, plen, NO_FLAG, 1,
                           0, data, len);

    sendToLayer3(msg, plen);

    // 更新序列号
    sock->client_nextseq += len;

    free(data);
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
    uint32_t seq_num = get_seq(pkt);
    uint32_t ack_num = get_ack(pkt);
    uint16_t advertised_window = get_advertised_window(pkt);

    if(sock->state == LISTEN) {
        if(flags == SYN_FLAG_MASK) {
            // 创建新的socket处理这个连接
            tju_tcp_t* new_conn = tju_socket(); // 使用tju_socket创建，确保正确初始化
            if (!new_conn) {
                return -1;
            }

            // 设置连接地址信息
            new_conn->established_local_addr = sock->bind_addr;
            new_conn->established_remote_addr.ip = inet_network("172.17.0.2");
            new_conn->established_remote_addr.port = get_src(pkt);

            // 设置状态为SYN_RECV
            new_conn->state = SYN_RECV;

            // 设置服务端序列号
            new_conn->server_seq = 67890;
            new_conn->server_nextseq = 67890;

            // 发送SYN+ACK包
            char* syn_ack_packet = create_packet_buf(
                new_conn->established_local_addr.port,
                new_conn->established_remote_addr.port,
                new_conn->server_nextseq, seq_num + 1,
                DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                SYN_FLAG_MASK | ACK_FLAG_MASK,
                TCP_RECVWN_SIZE/MAX_DLEN,
                0, NULL, 0
            );

            new_conn->server_nextseq++;
            sendToLayer3(syn_ack_packet, DEFAULT_HEADER_LEN);

            // 将新连接放入established_socks哈希表
            int hashval = cal_hash(new_conn->established_local_addr.ip,
                                 new_conn->established_local_addr.port,
                                 new_conn->established_remote_addr.ip,
                                 new_conn->established_remote_addr.port);
            established_socks[hashval] = new_conn;

            return 0;
        }
    }
    else if(sock->state == SYN_SENT) {
        // 客户端收到SYN+ACK包
        if(flags == (SYN_FLAG_MASK | ACK_FLAG_MASK)) {
            sock->server_seq = seq_num;
            sock->server_nextseq = seq_num + 1;

            char* ack_packet = create_packet_buf(
                sock->established_local_addr.port,
                sock->established_remote_addr.port,
                sock->client_nextseq, seq_num + 1,  // 使用当前序列号
                DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                ACK_FLAG_MASK,
                TCP_RECVWN_SIZE/MAX_DLEN,
                0, NULL, 0
            );

            sendToLayer3(ack_packet, DEFAULT_HEADER_LEN);

            // 发送完ACK后再更新序列号
            sock->client_nextseq++;

            sock->state = ESTABLISHED;

            // 使用条件变量唤醒等待的connect
            pthread_cond_signal(&sock->wait_cond);

            return 0;
        }
    }
    else if(sock->state == SYN_RECV) {
        if(flags == ACK_FLAG_MASK) {
            sock->client_nextseq = seq_num;
            sock->state = ESTABLISHED;

            // 将建立的连接加入监听socket的accept队列
            tju_tcp_t* listen_sock = find_listen_socket(sock->established_local_addr);
            if(listen_sock) {
                pthread_mutex_lock(&listen_sock->accept_queue.queue_lock);

                // 检查队列是否已满
                if (listen_sock->accept_queue.count < MAX_CONN_QUEUE) {
                    int rear = listen_sock->accept_queue.rear;
                    listen_sock->accept_queue.connections[rear] = sock;
                    listen_sock->accept_queue.rear = (rear + 1) % MAX_CONN_QUEUE;
                    listen_sock->accept_queue.count++;

                    // 唤醒等待的accept
                    pthread_cond_signal(&listen_sock->accept_queue.queue_cond);
                }

                pthread_mutex_unlock(&listen_sock->accept_queue.queue_lock);
            }

            return 0;
        }
    }
    else if(sock->state == ESTABLISHED) {
        // 检查是否收到FIN包（连接关闭请求）
        if(flags == (FIN_FLAG_MASK | ACK_FLAG_MASK)) {
            // 收到FIN包，改变状态为CLOSE_WAIT
            sock->state = CLOSE_WAIT;

            // 更新客户端下一个序列号（收到FIN）
            sock->client_nextseq = seq_num + 1;

            // 发送ACK确认收到FIN，使用服务端下一个序列号
            char* ack_packet = create_packet_buf(
                sock->established_local_addr.port,
                sock->established_remote_addr.port,
                sock->server_nextseq, seq_num + 1,  // 服务端序列号，客户端确认号
                DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                ACK_FLAG_MASK,
                TCP_RECVWN_SIZE/MAX_DLEN,
                0, NULL, 0
            );

            // 更新服务端下一个序列号
            sock->server_nextseq++;

            sendToLayer3(ack_packet, DEFAULT_HEADER_LEN);
            return 0;
        }

        // 处理正常的数据传输
        uint32_t data_len = get_plen(pkt) - DEFAULT_HEADER_LEN;

        // 把收到的数据放到接受缓冲区
        while(pthread_mutex_lock(&(sock->recv_lock)) != 0); // 加锁

        if(sock->received_buf == NULL){
            sock->received_buf = malloc(data_len);
        }else {
            sock->received_buf = realloc(sock->received_buf, sock->received_len + data_len);
        }
        memcpy(sock->received_buf + sock->received_len, pkt + DEFAULT_HEADER_LEN, data_len);
        sock->received_len += data_len;

        pthread_mutex_unlock(&(sock->recv_lock)); // 解锁

        // 唤醒等待的recv函数
        pthread_cond_signal(&sock->wait_cond);
    }
    else if(sock->state == FIN_WAIT_1) {
        // 主动关闭方等待ACK和FIN
        if(flags == ACK_FLAG_MASK) {
            // 收到ACK，进入FIN_WAIT_2状态
            sock->state = FIN_WAIT_2;
        } else if(flags == (FIN_FLAG_MASK | ACK_FLAG_MASK)) {
            // 同时收到FIN和ACK
            sock->state = CLOSING;

            // 发送ACK
            char* ack_packet = create_packet_buf(
                sock->established_local_addr.port,
                sock->established_remote_addr.port,
                sock->client_nextseq, seq_num + 1,  // 使用下一个序列号
                DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                ACK_FLAG_MASK,
                TCP_RECVWN_SIZE/MAX_DLEN,
                0, NULL, 0
            );

            // 更新客户端下一个序列号
            sock->client_nextseq++;

            sendToLayer3(ack_packet, DEFAULT_HEADER_LEN);
        }
    }
    else if(sock->state == FIN_WAIT_2) {
        // 等待对方的FIN包
        if(flags == (FIN_FLAG_MASK | ACK_FLAG_MASK)) {
            // 发送ACK并关闭连接
            char* ack_packet = create_packet_buf(
                sock->established_local_addr.port,
                sock->established_remote_addr.port,
                sock->client_nextseq, seq_num + 1,  // 使用下一个序列号
                DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                ACK_FLAG_MASK,
                TCP_RECVWN_SIZE/MAX_DLEN,
                0, NULL, 0
            );

            // 更新客户端下一个序列号
            sock->client_nextseq++;

            sendToLayer3(ack_packet, DEFAULT_HEADER_LEN);

            sock->state = CLOSED;
        }
    }
    else if(sock->state == CLOSING) {
        // 等待最后的ACK
        if(flags == ACK_FLAG_MASK) {
            sock->state = CLOSED;
        }
    }
    else if(sock->state == LAST_ACK) {
        // 被动关闭方等待最后的ACK
        if(flags == ACK_FLAG_MASK) {
            sock->state = CLOSED;
        }
    }

    return 0;
}

int tju_close (tju_tcp_t* sock){
    if(sock->state == ESTABLISHED) {
        // 发送FIN包开始四次挥手
        char* fin_packet = create_packet_buf(
            sock->established_local_addr.port,
            sock->established_remote_addr.port,
            sock->client_nextseq, sock->server_nextseq,  // 使用下一个序列号
            DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
            FIN_FLAG_MASK | ACK_FLAG_MASK,  // FIN+ACK
            TCP_RECVWN_SIZE/MAX_DLEN,
            0, NULL, 0
        );

        // 更新客户端下一个序列号
        sock->client_nextseq++;

        sendToLayer3(fin_packet, DEFAULT_HEADER_LEN);

        // 改变状态为FIN_WAIT_1
        sock->state = FIN_WAIT_1;

        // 等待连接完全关闭
        while(sock->state != CLOSED) {
            usleep(1000);
        }

    } else if(sock->state == CLOSE_WAIT) {
        // 如果是被动关闭方，发送FIN包
        char* fin_packet = create_packet_buf(
            sock->established_local_addr.port,
            sock->established_remote_addr.port,
            sock->server_nextseq, sock->client_nextseq,  // 使用下一个序列号
            DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
            FIN_FLAG_MASK | ACK_FLAG_MASK,
            TCP_RECVWN_SIZE/MAX_DLEN,
            0, NULL, 0
        );

        // 更新服务端下一个序列号
        sock->server_nextseq++;

        sendToLayer3(fin_packet, DEFAULT_HEADER_LEN);

        sock->state = LAST_ACK;

        // 等待最后的ACK
        while(sock->state != CLOSED) {
            usleep(1000);
        }
    }

    return 0;
}

// 5. 添加资源清理函数
void tju_socket_cleanup(tju_tcp_t* sock) {
    if (!sock) return;

    // 清理缓冲区
    if (sock->sending_buf) {
        free(sock->sending_buf);
    }
    if (sock->received_buf) {
        free(sock->received_buf);
    }

    // 清理窗口
    if (sock->window.wnd_send) {
        free(sock->window.wnd_send);
    }
    if (sock->window.wnd_recv) {
        free(sock->window.wnd_recv);
    }

    // 销毁互斥锁和条件变量
    pthread_mutex_destroy(&sock->send_lock);
    pthread_mutex_destroy(&sock->recv_lock);
    pthread_mutex_destroy(&sock->accept_queue.queue_lock);
    pthread_cond_destroy(&sock->wait_cond);
    pthread_cond_destroy(&sock->accept_queue.queue_cond);

    free(sock);
}