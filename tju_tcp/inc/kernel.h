#ifndef _KERNEL_H_
#define _KERNEL_H_

#include "global.h"
#include "tju_packet.h"
#include <unistd.h>
#include "tju_tcp.h"

#define MAX_SOCK 32

tju_tcp_t* listen_socks[MAX_SOCK];
tju_tcp_t* established_socks[MAX_SOCK];

// 全局互斥锁：保护 listen_socks / established_socks 的并发访问
extern pthread_mutex_t g_socks_lock;

// ========== Trace 调试接口 ==========
// 线程安全trace：在client/listen时初始化对应trace文件
// 使用追加写入，每次事件flush，便于实时观察
void trace_open_client();
void trace_open_server();
void trace_log(const char* fmt, ...);

// 新的绘图兼容trace系统
void trace_event_send(uint32_t seq, uint32_t ack, uint32_t flag, int length);
void trace_event_recv(uint32_t seq, uint32_t ack, uint32_t flag, int length);
void trace_event_cwnd(int type, int size);
void trace_event_rwnd(int size);
void trace_event_swnd(int size);
void trace_event_rtts(double sample_rtt, double estimated_rtt, double deviation_rtt, double timeout_interval);
void trace_event_delv(uint32_t seq, int size);

// 辅助函数
uint64_t get_trace_timestamp_us(void);

// 配置trace事件间隔（单位：微秒）
void trace_set_intervals(uint64_t data_interval_us, uint64_t window_interval_us, uint64_t send_interval_us);
// 设置仅记录RTT系列（前缀为 "RTT_"）的日志；1=仅RTT，0=全部
void trace_set_rtt_only(int on);

/*
模拟Linux内核收到一份TCP报文的处理函数
*/
void onTCPPocket(char* pkt);

/*
根据地址找到对应的监听socket
*/
tju_tcp_t* find_listen_socket(tju_sock_addr addr);


/*
以用户填写的TCP报文为参数
根据用户填写的TCP的目的IP和目的端口,向该地址发送数据报
*/
void sendToLayer3(char* packet_buf, int packet_len);


/*
开启仿真, 运行起后台线程
*/
void startSimulation();


/*
 使用UDP进行数据接收的线程
*/
void* receive_thread(void * in);

// 接受UDP的socket的标识符
int BACKEND_UDPSOCKET_ID;


/*
 linux内核会根据
 本地IP 本地PORT 远端IP 远端PORT 计算hash值 四元组 
 找到唯一的那个socket

 (实际上真正区分socket的是五元组
  还有一个协议字段
  不过由于本项目是TCP 协议都一样, 就没必要了)
*/
int cal_hash(uint32_t local_ip, uint16_t local_port, uint32_t remote_ip, uint16_t remote_port);

#endif