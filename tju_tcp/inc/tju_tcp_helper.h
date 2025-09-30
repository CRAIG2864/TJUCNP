#ifndef _TJU_TCP_HELPER_H_
#define _TJU_TCP_HELPER_H_

#include "global.h"
#include "tju_packet.h"

/*
 * 生成初始序列号 (ISN)
 * 基于RFC 793建议，使用时间戳生成
 * 返回：32位随机初始序列号
 */
uint32_t generate_isn();

/*
 * 创建并初始化accept队列
 * 返回：指向新创建的accept_queue_t的指针
 */
accept_queue_t* create_accept_queue();

/*
 * 销毁accept队列并释放资源
 * 参数：queue - 要销毁的队列指针
 */
void destroy_accept_queue(accept_queue_t* queue);

/*
 * 向accept队列中添加已完成连接的socket
 * 参数：queue - accept队列指针
 *       conn - 已完成三次握手的连接
 * 返回：0成功，-1失败（队列满）
 */
int enqueue_accept(accept_queue_t* queue, tju_tcp_t* conn);

/*
 * 从accept队列中取出一个连接（阻塞）
 * 参数：queue - accept队列指针
 * 返回：已完成连接的socket指针，队列为空时阻塞等待
 */
tju_tcp_t* dequeue_accept(accept_queue_t* queue);

/*
 * 发送SYN包
 * 参数：sock - TCP socket
 * 返回：0成功，-1失败
 */
int send_syn(tju_tcp_t* sock);

/*
 * 发送SYN-ACK包
 * 参数：sock - TCP socket
 * 返回：0成功，-1失败
 */
int send_synack(tju_tcp_t* sock);

/*
 * 发送ACK包
 * 参数：sock - TCP socket
 * 返回：0成功，-1失败
 */
int send_ack(tju_tcp_t* sock);

/*
 * 在LISTEN状态处理收到的SYN包
 * 参数：listen_sock - 监听socket
 *       pkt - 收到的数据包
 *       remote_ip - 远端IP
 *       remote_port - 远端端口
 * 返回：0成功，-1失败
 */
int handle_syn_in_listen(tju_tcp_t* listen_sock, char* pkt, 
                         uint32_t remote_ip, uint16_t remote_port);

/*
 * 在SYN_SENT状态处理收到的SYN-ACK包
 * 参数：sock - TCP socket
 *       pkt - 收到的数据包
 * 返回：0成功，-1失败
 */
int handle_synack_in_synsent(tju_tcp_t* sock, char* pkt);

/*
 * 在SYN_RECV状态处理收到的ACK包
 * 参数：sock - TCP socket (处于SYN_RECV状态的新连接)
 *       pkt - 收到的数据包
 *       listen_sock - 对应的监听socket
 * 返回：0成功，-1失败
 */
int handle_ack_in_synrecv(tju_tcp_t* sock, char* pkt, tju_tcp_t* listen_sock);

/*
 * SYN重传回调函数
 * 参数：sock - TCP socket
 *       arg - 未使用
 * 返回：0继续重传，-1停止重传
 */
int syn_retrans_callback(void* sock, void* arg);

/*
 * SYN-ACK重传回调函数
 * 参数：sock - TCP socket
 *       arg - 未使用
 * 返回：0继续重传，-1停止重传
 */
int synack_retrans_callback(void* sock, void* arg);

/*
 * 发送FIN包
 * 参数：sock - TCP socket
 * 返回：0成功，-1失败
 */
int send_fin(tju_tcp_t* sock);

/*
 * 阻塞等待连接关闭完成
 * 参数：sock - TCP socket
 * 返回：0成功，-1超时
 */
int wait_for_close(tju_tcp_t* sock);

/*
 * FIN重传回调函数
 * 参数：sock - TCP socket
 *       arg - 未使用
 * 返回：0继续重传，-1停止重传
 */
int fin_retrans_callback(void* sock, void* arg);

/*
 * FIN_WAIT_2超时回调函数
 * 参数：sock - TCP socket
 *       arg - 未使用
 * 返回：-1停止定时器
 */
int finwait2_timeout_callback(void* sock, void* arg);

/*
 * TIME_WAIT超时回调函数
 * 参数：sock - TCP socket
 *       arg - 未使用
 * 返回：-1停止定时器
 */
int timewait_timeout_callback(void* sock, void* arg);

/*
 * 在ESTABLISHED状态处理收到的FIN包
 * 参数：sock - TCP socket
 *       pkt - 收到的数据包
 * 返回：0成功，-1失败
 */
int handle_fin_in_established(tju_tcp_t* sock, char* pkt);

/*
 * 在FIN_WAIT_1状态处理收到的ACK包
 * 参数：sock - TCP socket
 *       pkt - 收到的数据包
 * 返回：0成功，-1失败
 */
int handle_ack_in_finwait1(tju_tcp_t* sock, char* pkt);

/*
 * 在FIN_WAIT_1状态处理收到的FIN包（同时关闭）
 * 参数：sock - TCP socket
 *       pkt - 收到的数据包
 * 返回：0成功，-1失败
 */
int handle_fin_in_finwait1(tju_tcp_t* sock, char* pkt);

/*
 * 在FIN_WAIT_2状态处理收到的FIN包
 * 参数：sock - TCP socket
 *       pkt - 收到的数据包
 * 返回：0成功，-1失败
 */
int handle_fin_in_finwait2(tju_tcp_t* sock, char* pkt);

/*
 * 在CLOSING状态处理收到的ACK包
 * 参数：sock - TCP socket
 *       pkt - 收到的数据包
 * 返回：0成功，-1失败
 */
int handle_ack_in_closing(tju_tcp_t* sock, char* pkt);

/*
 * 在LAST_ACK状态处理收到的ACK包
 * 参数：sock - TCP socket
 *       pkt - 收到的数据包
 * 返回：0成功，-1失败
 */
int handle_ack_in_lastack(tju_tcp_t* sock, char* pkt);

/*
 * 处理数据包中的数据部分
 * 参数：sock - TCP socket
 *       pkt - 收到的数据包
 *       data_len - 数据长度
 * 返回：0成功，-1失败
 */
int handle_data(tju_tcp_t* sock, char* pkt, uint32_t data_len);

#endif
