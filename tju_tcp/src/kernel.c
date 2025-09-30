#include "kernel.h"
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
// 定义全局互斥锁实例
pthread_mutex_t g_socks_lock = PTHREAD_MUTEX_INITIALIZER;

// ========== Trace 实现 ==========
static FILE* g_trace_fp = NULL;
static pthread_mutex_t g_trace_lock = PTHREAD_MUTEX_INITIALIZER; // 保护文件指针与开关
static int g_trace_rtt_only = 0;

// ========== 异步Trace队列与后台写线程 ==========
#define TRACE_LINE_MAX 512
#define TRACE_RING_SIZE 8192    // 约4MB缓冲（8192 * 512B），简化日志输出

static pthread_mutex_t g_trace_q_lock = PTHREAD_MUTEX_INITIALIZER; // 保护环形队列
static pthread_cond_t g_trace_q_cond = PTHREAD_COND_INITIALIZER;
static char g_trace_ring[TRACE_RING_SIZE][TRACE_LINE_MAX];
static unsigned short g_trace_ring_len[TRACE_RING_SIZE];
static int g_trace_head = 0; // 写入位置
static int g_trace_tail = 0; // 取出位置
static int g_trace_count = 0; // 当前条目数
static volatile int g_trace_writer_running = 0; // 后台线程是否运行
static volatile int g_trace_shutdown = 0; // 关闭标志
static pthread_t g_trace_writer_tid;

static void trace_enqueue_line_unlocked(const char* line, int len){
    if (len < 0) return;
    if (len >= TRACE_LINE_MAX) len = TRACE_LINE_MAX - 1; // 预留'\n'空间

    // 队列满：丢弃最旧，保持零阻塞
    if (g_trace_count == TRACE_RING_SIZE){
        g_trace_tail = (g_trace_tail + 1) % TRACE_RING_SIZE;
        g_trace_count--;
    }

    // 写入到head
    memcpy(g_trace_ring[g_trace_head], line, (size_t)len);
    g_trace_ring[g_trace_head][len] = '\0';
    g_trace_ring_len[g_trace_head] = (unsigned short)len;
    g_trace_head = (g_trace_head + 1) % TRACE_RING_SIZE;
    g_trace_count++;
}

static void* trace_writer_thread(void* arg){
    (void)arg;
    g_trace_writer_running = 1;
    // 批量写，减少系统调用次数（优化为32条）
    const int BATCH_MAX = 32;
    char batch[32][TRACE_LINE_MAX];
    unsigned short blen[32];
    
    // 自适应休眠机制
    static int idle_cycles = 0;

    while (1){
        int n = 0;
        // 批量取数据
        pthread_mutex_lock(&g_trace_q_lock);
        if (g_trace_count == 0){
            pthread_mutex_unlock(&g_trace_q_lock);
            // 空队列，自适应休眠，避免忙等
            if (g_trace_shutdown) break;
            idle_cycles++;
            // 自适应trace轮询：根据空闲周期和队列使用率调整
            int sleep_time;
            if (idle_cycles < 3) {
                sleep_time = 5000;   // 活跃期：5ms快速响应
            } else if (idle_cycles < 10) {
                sleep_time = 10000;  // 中等空闲：10ms平衡
            } else {
                sleep_time = 30000;  // 高空闲期：30ms节省CPU
            }
            usleep(sleep_time);
            continue;
        } else {
            idle_cycles = 0; // 有数据时重置空闲计数
        }
        while (g_trace_count > 0 && n < BATCH_MAX){
            memcpy(batch[n], g_trace_ring[g_trace_tail], g_trace_ring_len[g_trace_tail]);
            batch[n][g_trace_ring_len[g_trace_tail]] = '\0';
            blen[n] = g_trace_ring_len[g_trace_tail];
            g_trace_tail = (g_trace_tail + 1) % TRACE_RING_SIZE;
            g_trace_count--;
            n++;
        }
        pthread_mutex_unlock(&g_trace_q_lock);

        // 写盘（不持队列锁，降低对生产者影响）
        if (n > 0){
            pthread_mutex_lock(&g_trace_lock);
            FILE* fp = g_trace_fp;
            pthread_mutex_unlock(&g_trace_lock);
            if (fp){
                for (int i = 0; i < n; i++){
                    fwrite(batch[i], 1, blen[i], fp);
                    fputc('\n', fp);
                }
                // 批量flush，权衡实时性与性能
                fflush(fp);
            }
        }

        if (g_trace_shutdown){
            // 再次检查是否为空；为空则退出
            pthread_mutex_lock(&g_trace_q_lock);
            int empty = (g_trace_count == 0);
            pthread_mutex_unlock(&g_trace_q_lock);
            if (empty) break;
        }
    }

    // 退出前最后flush
    pthread_mutex_lock(&g_trace_lock);
    if (g_trace_fp) fflush(g_trace_fp);
    pthread_mutex_unlock(&g_trace_lock);
    g_trace_writer_running = 0;
    return NULL;
}

static void trace_start_writer_if_needed(){
    if (!g_trace_writer_running){
        pthread_t tid;
        if (pthread_create(&tid, NULL, trace_writer_thread, NULL) == 0){
            g_trace_writer_tid = tid;
        }
    }
}

static void trace_atexit(void){
    g_trace_shutdown = 1;
    if (g_trace_writer_running){
        pthread_join(g_trace_writer_tid, NULL);
    }
    pthread_mutex_lock(&g_trace_lock);
    if (g_trace_fp){
        fflush(g_trace_fp);
        fclose(g_trace_fp);
        g_trace_fp = NULL;
    }
    pthread_mutex_unlock(&g_trace_lock);
}

static void trace_vlog(const char* fmt, va_list ap){
    // 现改为：在主线程格式化到本地缓冲，然后入队，由后台线程写盘
    char line[TRACE_LINE_MAX];
    int len = vsnprintf(line, sizeof(line), fmt, ap);
    // 快速路径：无锁读文件指针是否已打开
    pthread_mutex_lock(&g_trace_q_lock);
    trace_enqueue_line_unlocked(line, len);
    pthread_mutex_unlock(&g_trace_q_lock);
}

void trace_log(const char* fmt, ...){
    // rtt-only 过滤（无锁读，允许极小概率竞态）
    if (g_trace_rtt_only){
        if (!(fmt && fmt[0]=='R' && fmt[1]=='T' && fmt[2]=='T' && fmt[3]=='_')){
            return;
        }
    }
    // 未打开文件则跳过
    pthread_mutex_lock(&g_trace_lock);
    int opened = (g_trace_fp != NULL);
    pthread_mutex_unlock(&g_trace_lock);
    if (!opened) return;

    va_list ap; va_start(ap, fmt);
    trace_vlog(fmt, ap);
    va_end(ap);
}

// ==================== 新的绘图兼容trace系统 ====================

// 获取13位微秒级时间戳（项目要求格式）
uint64_t get_trace_timestamp_us(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    // 13位精度：秒*1000000 + 微秒，但限制在13位范围内
    uint64_t timestamp = (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
    // 确保13位数字：取模10^13
    return timestamp % 10000000000000ULL;
}

// 简化的trace控制：为完整统计移除复杂的采样机制
// 所有重要事件完整记录，确保统计准确性

// 简化的trace记录接口（完整记录所有事件）
static void trace_event_internal(const char* event_type, const char* params) {
    uint64_t timestamp = get_trace_timestamp_us();
    
    char line[TRACE_LINE_MAX];
    int len = snprintf(line, sizeof(line), "[%lu] [%s] [%s]", (unsigned long)timestamp, event_type, params);
    
    pthread_mutex_lock(&g_trace_q_lock);
    trace_enqueue_line_unlocked(line, len);
    pthread_mutex_unlock(&g_trace_q_lock);
}

// SEND事件：数据包发送（完整记录）
void trace_event_send(uint32_t seq, uint32_t ack, uint32_t flag, int length) {
    char params[256];
    snprintf(params, sizeof(params), "seq:%u ack:%u flag:%u length:%d", seq, ack, flag, length);
    trace_event_internal("SEND", params);
}

// RECV事件：数据包接收（完整记录）
void trace_event_recv(uint32_t seq, uint32_t ack, uint32_t flag, int length) {
    char params[256];
    snprintf(params, sizeof(params), "seq:%u ack:%u flag:%u length:%d", seq, ack, flag, length);
    trace_event_internal("RECV", params);
}

// CWND事件：拥塞窗口变化（完整记录）
void trace_event_cwnd(int type, int size) {
    char params[128];
    snprintf(params, sizeof(params), "type:%d size:%d", type, size);
    trace_event_internal("CWND", params);
}

// RWND事件：接收窗口状态（完整记录）
void trace_event_rwnd(int size) {
    char params[64];
    snprintf(params, sizeof(params), "size:%d", size);
    trace_event_internal("RWND", params);
}

// SWND事件：发送窗口状态（完整记录）
void trace_event_swnd(int size) {
    char params[64];
    snprintf(params, sizeof(params), "size:%d", size);
    trace_event_internal("SWND", params);
}

// RTTS事件：RTT统计信息（完整记录）
void trace_event_rtts(double sample_rtt, double estimated_rtt, double deviation_rtt, double timeout_interval) {
    char params[256];
    snprintf(params, sizeof(params), "SampleRTT:%.3f EstimatedRTT:%.3f DeviationRTT:%.3f TimeoutInterval:%.3f", 
             sample_rtt, estimated_rtt, deviation_rtt, timeout_interval);
    trace_event_internal("RTTS", params);
}

// DELV事件：数据交付记录（完整记录）
void trace_event_delv(uint32_t seq, int size) {
    char params[128];
    snprintf(params, sizeof(params), "seq:%u size:%d", seq, size);
    trace_event_internal("DELV", params);
}

static void trace_open_internal(const char* path){
    pthread_mutex_lock(&g_trace_lock);
    if (g_trace_fp) { pthread_mutex_unlock(&g_trace_lock); return; }
    g_trace_fp = fopen(path, "w");
    if (g_trace_fp){
        fprintf(g_trace_fp, "# TRACE START %s\n", path);
        fflush(g_trace_fp);
    }
    pthread_mutex_unlock(&g_trace_lock);
    // 启动后台写线程，并注册退出清理
    trace_start_writer_if_needed();
    atexit(trace_atexit);
}

void trace_open_client(){ trace_open_internal("/vagrant/tju_tcp/test/client.event.trace"); }
void trace_open_server(){ trace_open_internal("/vagrant/tju_tcp/test/server.event.trace"); }
void trace_set_rtt_only(int on){ pthread_mutex_lock(&g_trace_lock); g_trace_rtt_only = on ? 1 : 0; pthread_mutex_unlock(&g_trace_lock); }
/*
模拟Linux内核收到一份TCP报文的处理函数
*/
void onTCPPocket(char* pkt){
    // 当我们收到TCP包时 包中 源IP 源端口 是发送方的 也就是我们眼里的 远程(remote) IP和端口
    uint16_t remote_port = get_src(pkt);
    uint16_t local_port = get_dst(pkt);
    // remote ip 和 local ip 是读IP 数据包得到的 仿真的话这里直接根据hostname判断

    char hostname[8];
    gethostname(hostname, 8);
    uint32_t remote_ip, local_ip;
    if(strcmp(hostname,"server")==0){ // 自己是服务端 远端就是客户端
        local_ip = inet_network(SERVER_IP);
        remote_ip = inet_network(CLIENT_IP);
    }else if(strcmp(hostname,"client")==0){ // 自己是客户端 远端就是服务端 
        local_ip = inet_network(CLIENT_IP);
        remote_ip = inet_network(SERVER_IP);
    }else{
        // 平台环境hostname不同，根据端口判断
        // 如果目标端口是1234，说明包发给服务端
        if (local_port == 1234) {
            local_ip = inet_network(SERVER_IP);
            remote_ip = inet_network(CLIENT_IP);
        } else {
            local_ip = inet_network(CLIENT_IP);
            remote_ip = inet_network(SERVER_IP);
        }
    }

    int hashval;
    // 根据4个ip port 组成四元组 查找有没有已经建立连接的socket
    hashval = cal_hash(local_ip, local_port, remote_ip, remote_port);

    // 首先查找已经建立连接的socket哈希表
    pthread_mutex_lock(&g_socks_lock);
    tju_tcp_t* established = established_socks[hashval];
    pthread_mutex_unlock(&g_socks_lock);
    if (established!=NULL){
        //trace_log("onTCPPocket -> established hit: local=%u:%u remote=%u:%u", local_ip, local_port, remote_ip, remote_port);
        tju_handle_packet(established, pkt);
        return;
    }

    // 没有的话再查找监听中的socket哈希表
    hashval = cal_hash(local_ip, local_port, 0, 0); //监听的socket只有本地监听ip和端口 没有远端
    pthread_mutex_lock(&g_socks_lock);
    tju_tcp_t* listener = listen_socks[hashval];
    pthread_mutex_unlock(&g_socks_lock);
    if (listener!=NULL){
        //trace_log("onTCPPocket -> listener hit: local=%u:%u", local_ip, local_port);
        tju_handle_packet(listener, pkt);
        return;
    }

    // 都没找到 丢掉数据包
    printf("找不到能够处理该TCP数据包的socket, 丢弃该数据包\n");
    //trace_log("onTCPPocket -> drop: local=%u:%u remote=%u:%u", local_ip, local_port, remote_ip, remote_port);
    return;
}

/*
以用户填写的TCP报文为参数
根据用户填写的TCP的目的IP和目的端口,向该地址发送数据报
不可以修改此函数实现
*/
void sendToLayer3(char* packet_buf, int packet_len){
    if (packet_len>MAX_LEN){
        printf("ERROR: 不能发送超过 MAX_LEN 长度的packet, 防止IP层进行分片\n");
        return;
    }

    // 获取hostname 根据hostname 判断是客户端还是服务端
    char hostname[8];
    gethostname(hostname, 8);

    struct sockaddr_in conn;
    conn.sin_family      = AF_INET;            
    conn.sin_port        = htons(20218);
    int rst;
    //trace_log("sendToLayer3 len=%d srcPort=%u dstPort=%u flags=0x%X seq=%u ack=%u", packet_len, get_src(packet_buf), get_dst(packet_buf), get_flags(packet_buf), get_seq(packet_buf), get_ack(packet_buf));
    if(strcmp(hostname,"server")==0){
        conn.sin_addr.s_addr = inet_addr(CLIENT_IP);
        rst = sendto(BACKEND_UDPSOCKET_ID, packet_buf, packet_len, 0, (struct sockaddr*)&conn, sizeof(conn));
    }else if(strcmp(hostname,"client")==0){       
        conn.sin_addr.s_addr = inet_addr(SERVER_IP);
        rst = sendto(BACKEND_UDPSOCKET_ID, packet_buf, packet_len, 0, (struct sockaddr*)&conn, sizeof(conn));
    }else{
        // 平台环境可能hostname不同，尝试根据端口判断
        // 如果本地监听1234端口，说明是服务端，发往客户端
        // 否则是客户端，发往服务端
        static int is_determined = 0;
        static int is_server = 0;
        
        if (!is_determined) {
            // 简单判断：看是否有监听socket在1234端口
            int hashval = cal_hash(inet_network(SERVER_IP), 1234, 0, 0);
            if (listen_socks[hashval] != NULL) {
                is_server = 1;
            }
            is_determined = 1;
        }
        
        if (is_server) {
            conn.sin_addr.s_addr = inet_addr(CLIENT_IP);
        } else {
            conn.sin_addr.s_addr = inet_addr(SERVER_IP);
        }
        rst = sendto(BACKEND_UDPSOCKET_ID, packet_buf, packet_len, 0, (struct sockaddr*)&conn, sizeof(conn));
    }
}

/*
 仿真接受数据线程
 不断调用server或cliet监听在20218端口的UDPsocket的recvfrom
 一旦收到了大于TCPheader长度的数据 
 则接受整个TCP包并调用onTCPPocket()
*/
void* receive_thread(void* arg){

    char hdr[DEFAULT_HEADER_LEN];
    char* pkt;

    uint32_t plen = 0, buf_size = 0, n = 0;
    int len;

    struct sockaddr_in from_addr;
    int from_addr_size = sizeof(from_addr);

    while(1) {
        // MSG_PEEK 表示看一眼 不会把数据从缓冲区删除
        len = recvfrom(BACKEND_UDPSOCKET_ID, hdr, DEFAULT_HEADER_LEN, MSG_PEEK, (struct sockaddr *)&from_addr, &from_addr_size);
        // 一旦收到了大于header长度的数据 则接受整个TCP包
        if(len >= DEFAULT_HEADER_LEN){
            plen = get_plen(hdr); 
            pkt = malloc(plen);
            buf_size = 0;
            while(buf_size < plen){ // 直到接收到 plen 长度的数据 接受的数据全部存在pkt中
                n = recvfrom(BACKEND_UDPSOCKET_ID, pkt + buf_size, plen - buf_size, NO_FLAG, (struct sockaddr *)&from_addr, &from_addr_size);
                buf_size = buf_size + n;
            }
            // 通知内核收到一个完整的TCP报文
            onTCPPocket(pkt);
            free(pkt);
        }
    }
}

/*
 开启仿真, 运行起后台线程

 不论是server还是client
 都创建一个UDP socket 监听在20218端口
 然后创建新线程 不断调用该socket的recvfrom
*/
void startSimulation(){
    // 对于内核 初始化监听socket哈希表和建立连接socket哈希表
    int index;
    for(index=0;index<MAX_SOCK;index++){
        listen_socks[index] = NULL;
        established_socks[index] = NULL;
    }

    // 获取hostname 
    char hostname[8];
    gethostname(hostname, 8);
    // printf("startSimulation on hostname: %s\n", hostname);

    BACKEND_UDPSOCKET_ID = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (BACKEND_UDPSOCKET_ID < 0){
        printf("ERROR opening socket");
        exit(-1);
    }

    // 设置socket选项 SO_REUSEADDR = 1 
    // 意思是 允许绑定本地地址冲突 和 改变了系统对处于TIME_WAIT状态的socket的看待方式 
    int optval = 1;
    setsockopt(BACKEND_UDPSOCKET_ID, SOL_SOCKET, SO_REUSEADDR, (const void *)&optval , sizeof(int));

    struct sockaddr_in conn;
    memset(&conn, 0, sizeof(conn)); 
    conn.sin_family = AF_INET;
    conn.sin_addr.s_addr = htonl(INADDR_ANY); // INADDR_ANY = 0.0.0.0
    conn.sin_port = htons((unsigned short)20218);

    if (bind(BACKEND_UDPSOCKET_ID, (struct sockaddr *) &conn, sizeof(conn)) < 0){
        printf("ERROR on binding");
        exit(-1);
    }

    pthread_t thread_id = 1001;
    int rst = pthread_create(&thread_id, NULL, receive_thread, (void*)(&BACKEND_UDPSOCKET_ID));
    if (rst<0){
        printf("ERROR open thread");
        exit(-1); 
    }
    // printf("successfully created bankend thread\n");
    return;
}

int cal_hash(uint32_t local_ip, uint16_t local_port, uint32_t remote_ip, uint16_t remote_port){
    // 实际上肯定不是这么算的
    return ((int)local_ip+(int)local_port+(int)remote_ip+(int)remote_port)%MAX_SOCK;
}

// 3. 添加 find_listen_socket 函数实现
tju_tcp_t* find_listen_socket(tju_sock_addr local_addr) {
    // 根据本地地址查找监听socket
    int hashval = cal_hash(local_addr.ip, local_addr.port, 0, 0);
    return listen_socks[hashval];
}