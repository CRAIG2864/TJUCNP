#ifndef _TJU_TIMER_H_
#define _TJU_TIMER_H_

#include "global.h"
#include <sys/time.h>

// 定时器类型枚举
typedef enum {
    TIMER_TYPE_SYN_RETRANS,        // SYN重传定时器
    TIMER_TYPE_SYNACK_RETRANS,     // SYN-ACK重传定时器
    TIMER_TYPE_DATA_RETRANS,       // 数据重传定时器（后续使用）
    TIMER_TYPE_FIN_RETRANS,        // FIN重传定时器
    TIMER_TYPE_FIN_WAIT_2,         // FIN_WAIT_2超时定时器
    TIMER_TYPE_TIME_WAIT,          // TIME_WAIT定时器
    TIMER_TYPE_KEEPALIVE           // 保活定时器（后续使用）
} timer_type_t;

// 定时器回调函数类型定义
// 参数：sock - 关联的socket，arg - 额外参数
// 返回：0继续定时器，-1删除定时器
typedef int (*timer_callback_t)(void* sock, void* arg);

// 定时器任务结构
typedef struct timer_task {
    timer_type_t type;              // 定时器类型
    void* sock;                     // 关联的socket（tju_tcp_t*）
    void* arg;                      // 回调参数
    timer_callback_t callback;      // 超时回调函数
    
    struct timeval expire_time;     // 绝对过期时间
    int interval_ms;                // 定时间隔（毫秒）
    int max_retries;                // 最大重试次数（-1表示无限）
    int retry_count;                // 当前重试次数
    
    int active;                     // 是否激活（0=已删除，1=激活）
    int id;                         // 定时器ID
    
    struct timer_task* next;        // 链表指针
} timer_task_t;

// 定时器管理器结构
typedef struct {
    timer_task_t* head;             // 定时器队列头
    int next_id;                    // 下一个定时器ID
    pthread_mutex_t lock;           // 队列锁
    pthread_cond_t cond;            // 条件变量（用于唤醒定时器线程）
    int running;                    // 线程运行标志
    pthread_t thread_id;            // 定时器线程ID
} timer_manager_t;

/*
 * 初始化定时器管理器
 * 启动定时器线程
 * 返回：0成功，-1失败
 */
int tju_timer_init();

/*
 * 停止定时器管理器
 * 停止定时器线程并清理资源
 */
void tju_timer_destroy();

/*
 * 添加定时器任务
 * 参数：type - 定时器类型
 *       sock - 关联的socket
 *       callback - 超时回调函数
 *       timeout_ms - 超时时间（毫秒）
 *       max_retries - 最大重试次数（-1表示无限）
 *       arg - 回调参数
 * 返回：定时器ID（>0），失败返回-1
 */
int tju_timer_add(timer_type_t type, void* sock, timer_callback_t callback, 
                  int timeout_ms, int max_retries, void* arg);

/*
 * 删除定时器
 * 参数：timer_id - 定时器ID
 * 返回：0成功，-1失败
 */
int tju_timer_delete(int timer_id);

/*
 * 删除指定socket的所有定时器
 * 参数：sock - socket指针
 * 返回：删除的定时器数量
 */
int tju_timer_delete_by_socket(void* sock);

/*
 * 删除指定类型和socket的定时器
 * 参数：type - 定时器类型
 *       sock - socket指针
 * 返回：删除的定时器数量
 */
int tju_timer_delete_by_type_and_socket(timer_type_t type, void* sock);

/*
 * 重置定时器（重新计时）
 * 参数：timer_id - 定时器ID
 *       new_timeout_ms - 新的超时时间（毫秒），-1表示使用原超时时间
 * 返回：0成功，-1失败
 */
int tju_timer_reset(int timer_id, int new_timeout_ms);

#endif
