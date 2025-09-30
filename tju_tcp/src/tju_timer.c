#include "tju_timer.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// 全局定时器管理器
static timer_manager_t g_timer_manager;

// 定时器线程函数声明
static void* timer_thread(void* arg);

// 辅助函数：计算时间差（毫秒）
static long long time_diff_ms(struct timeval* t1, struct timeval* t2) {
    long long ms1 = (long long)t1->tv_sec * 1000 + t1->tv_usec / 1000;
    long long ms2 = (long long)t2->tv_sec * 1000 + t2->tv_usec / 1000;
    return ms1 - ms2;
}

int tju_timer_init() {
    // 初始化定时器管理器
    g_timer_manager.head = NULL;
    g_timer_manager.next_id = 1;
    g_timer_manager.running = 1;
    
    pthread_mutex_init(&g_timer_manager.lock, NULL);
    pthread_cond_init(&g_timer_manager.cond, NULL);
    
    // 创建定时器线程
    if (pthread_create(&g_timer_manager.thread_id, NULL, 
                       timer_thread, NULL) != 0) {
        return -1;
    }
    
    return 0;
}

void tju_timer_destroy() {
    // 停止定时器线程
    pthread_mutex_lock(&g_timer_manager.lock);
    g_timer_manager.running = 0;
    pthread_cond_signal(&g_timer_manager.cond);
    pthread_mutex_unlock(&g_timer_manager.lock);
    
    // 等待线程结束
    pthread_join(g_timer_manager.thread_id, NULL);
    
    // 清理所有定时器
    pthread_mutex_lock(&g_timer_manager.lock);
    timer_task_t* curr = g_timer_manager.head;
    while (curr != NULL) {
        timer_task_t* next = curr->next;
        free(curr);
        curr = next;
    }
    g_timer_manager.head = NULL;
    pthread_mutex_unlock(&g_timer_manager.lock);
    
    // 销毁锁和条件变量
    pthread_mutex_destroy(&g_timer_manager.lock);
    pthread_cond_destroy(&g_timer_manager.cond);
}

int tju_timer_add(timer_type_t type, void* sock, timer_callback_t callback, 
                  int timeout_ms, int max_retries, void* arg) {
    // 创建新定时器任务
    timer_task_t* task = (timer_task_t*)malloc(sizeof(timer_task_t));
    if (task == NULL) {
        return -1;
    }
    
    pthread_mutex_lock(&g_timer_manager.lock);
    
    // 初始化任务
    task->type = type;
    task->sock = sock;
    task->arg = arg;
    task->callback = callback;
    task->interval_ms = timeout_ms;
    task->max_retries = max_retries;
    task->retry_count = 0;
    task->active = 1;
    task->id = g_timer_manager.next_id++;
    
    // 计算过期时间
    struct timeval now;
    gettimeofday(&now, NULL);
    task->expire_time.tv_sec = now.tv_sec + timeout_ms / 1000;
    task->expire_time.tv_usec = now.tv_usec + (timeout_ms % 1000) * 1000;
    if (task->expire_time.tv_usec >= 1000000) {
        task->expire_time.tv_sec++;
        task->expire_time.tv_usec -= 1000000;
    }
    
    // 插入链表（按过期时间排序）
    if (g_timer_manager.head == NULL || 
        time_diff_ms(&task->expire_time, &g_timer_manager.head->expire_time) < 0) {
        // 插入到头部
        task->next = g_timer_manager.head;
        g_timer_manager.head = task;
    } else {
        // 查找插入位置
        timer_task_t* curr = g_timer_manager.head;
        while (curr->next != NULL && 
               time_diff_ms(&curr->next->expire_time, &task->expire_time) < 0) {
            curr = curr->next;
        }
        task->next = curr->next;
        curr->next = task;
    }
    
    int timer_id = task->id;
    
    // 唤醒定时器线程
    pthread_cond_signal(&g_timer_manager.cond);
    pthread_mutex_unlock(&g_timer_manager.lock);
    
    return timer_id;
}

int tju_timer_delete(int timer_id) {
    pthread_mutex_lock(&g_timer_manager.lock);
    
    timer_task_t* curr = g_timer_manager.head;
    while (curr != NULL) {
        if (curr->id == timer_id) {
            curr->active = 0; // 标记为删除，不立即释放内存
            pthread_mutex_unlock(&g_timer_manager.lock);
            return 0;
        }
        curr = curr->next;
    }
    
    pthread_mutex_unlock(&g_timer_manager.lock);
    return -1;
}

int tju_timer_delete_by_socket(void* sock) {
    int count = 0;
    pthread_mutex_lock(&g_timer_manager.lock);
    
    timer_task_t* curr = g_timer_manager.head;
    while (curr != NULL) {
        if (curr->sock == sock && curr->active) {
            curr->active = 0;
            count++;
        }
        curr = curr->next;
    }
    
    pthread_mutex_unlock(&g_timer_manager.lock);
    return count;
}

int tju_timer_delete_by_type_and_socket(timer_type_t type, void* sock) {
    int count = 0;
    pthread_mutex_lock(&g_timer_manager.lock);
    
    timer_task_t* curr = g_timer_manager.head;
    while (curr != NULL) {
        if (curr->type == type && curr->sock == sock && curr->active) {
            curr->active = 0;
            count++;
        }
        curr = curr->next;
    }
    
    pthread_mutex_unlock(&g_timer_manager.lock);
    return count;
}

int tju_timer_reset(int timer_id, int new_timeout_ms) {
    pthread_mutex_lock(&g_timer_manager.lock);
    
    timer_task_t* curr = g_timer_manager.head;
    timer_task_t* prev = NULL;
    
    // 查找定时器
    while (curr != NULL && curr->id != timer_id) {
        prev = curr;
        curr = curr->next;
    }
    
    if (curr == NULL || !curr->active) {
        pthread_mutex_unlock(&g_timer_manager.lock);
        return -1;
    }
    
    // 从链表中移除
    if (prev == NULL) {
        g_timer_manager.head = curr->next;
    } else {
        prev->next = curr->next;
    }
    
    // 更新超时时间
    if (new_timeout_ms > 0) {
        curr->interval_ms = new_timeout_ms;
    }
    
    // 重新计算过期时间
    struct timeval now;
    gettimeofday(&now, NULL);
    curr->expire_time.tv_sec = now.tv_sec + curr->interval_ms / 1000;
    curr->expire_time.tv_usec = now.tv_usec + (curr->interval_ms % 1000) * 1000;
    if (curr->expire_time.tv_usec >= 1000000) {
        curr->expire_time.tv_sec++;
        curr->expire_time.tv_usec -= 1000000;
    }
    
    // 重新插入链表
    if (g_timer_manager.head == NULL || 
        time_diff_ms(&curr->expire_time, &g_timer_manager.head->expire_time) < 0) {
        curr->next = g_timer_manager.head;
        g_timer_manager.head = curr;
    } else {
        timer_task_t* insert_curr = g_timer_manager.head;
        while (insert_curr->next != NULL && 
               time_diff_ms(&insert_curr->next->expire_time, &curr->expire_time) < 0) {
            insert_curr = insert_curr->next;
        }
        curr->next = insert_curr->next;
        insert_curr->next = curr;
    }
    
    pthread_cond_signal(&g_timer_manager.cond);
    pthread_mutex_unlock(&g_timer_manager.lock);
    return 0;
}

static void* timer_thread(void* arg) {
    while (1) {
        pthread_mutex_lock(&g_timer_manager.lock);
        
        if (!g_timer_manager.running) {
            pthread_mutex_unlock(&g_timer_manager.lock);
            break;
        }
        
        struct timeval now;
        gettimeofday(&now, NULL);
        
        // 处理所有已过期的定时器
        while (g_timer_manager.head != NULL) {
            timer_task_t* task = g_timer_manager.head;
            
            // 检查是否过期
            if (time_diff_ms(&now, &task->expire_time) < 0) {
                break; // 未过期，等待
            }
            
            // 从链表中移除
            g_timer_manager.head = task->next;
            
            // 如果定时器已被删除，释放内存
            if (!task->active) {
                free(task);
                continue;
            }
            
            // 调用回调函数（在持有锁的情况下，需要注意死锁）
            pthread_mutex_unlock(&g_timer_manager.lock);
            int result = task->callback(task->sock, task->arg);
            pthread_mutex_lock(&g_timer_manager.lock);
            
            // 根据回调结果决定是否继续定时器
            if (result == 0 && task->active) {
                // 继续定时器
                task->retry_count++;
                
                // 检查是否超过最大重试次数
                if (task->max_retries >= 0 && task->retry_count > task->max_retries) {
                    free(task);
                    continue;
                }
                
                // 使用指数退避计算新的超时时间
                int backoff = 1 << (task->retry_count < 5 ? task->retry_count : 5);
                int new_timeout = task->interval_ms * backoff;
                if (new_timeout > 60000) { // 最大60秒
                    new_timeout = 60000;
                }
                
                // 重新计算过期时间
                gettimeofday(&now, NULL);
                task->expire_time.tv_sec = now.tv_sec + new_timeout / 1000;
                task->expire_time.tv_usec = now.tv_usec + (new_timeout % 1000) * 1000;
                if (task->expire_time.tv_usec >= 1000000) {
                    task->expire_time.tv_sec++;
                    task->expire_time.tv_usec -= 1000000;
                }
                
                // 重新插入链表
                if (g_timer_manager.head == NULL || 
                    time_diff_ms(&task->expire_time, &g_timer_manager.head->expire_time) < 0) {
                    task->next = g_timer_manager.head;
                    g_timer_manager.head = task;
                } else {
                    timer_task_t* curr = g_timer_manager.head;
                    while (curr->next != NULL && 
                           time_diff_ms(&curr->next->expire_time, &task->expire_time) < 0) {
                        curr = curr->next;
                    }
                    task->next = curr->next;
                    curr->next = task;
                }
            } else {
                // 删除定时器
                free(task);
            }
        }
        
        // 计算等待时间
        if (g_timer_manager.head != NULL) {
            gettimeofday(&now, NULL);
            long long wait_ms = time_diff_ms(&g_timer_manager.head->expire_time, &now);
            if (wait_ms > 0) {
                struct timespec timeout;
                timeout.tv_sec = now.tv_sec + wait_ms / 1000;
                timeout.tv_nsec = (now.tv_usec + (wait_ms % 1000) * 1000) * 1000;
                if (timeout.tv_nsec >= 1000000000) {
                    timeout.tv_sec++;
                    timeout.tv_nsec -= 1000000000;
                }
                pthread_cond_timedwait(&g_timer_manager.cond, 
                                      &g_timer_manager.lock, &timeout);
            }
        } else {
            // 没有定时器，无限等待
            pthread_cond_wait(&g_timer_manager.cond, &g_timer_manager.lock);
        }
        
        pthread_mutex_unlock(&g_timer_manager.lock);
    }
    
    return NULL;
}
