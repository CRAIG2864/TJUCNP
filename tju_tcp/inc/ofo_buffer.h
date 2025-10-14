#ifndef _OFO_BUFFER_H_
#define _OFO_BUFFER_H_

#include <stdint.h>
#include <stdbool.h>

// 前向声明
typedef struct tju_tcp tju_tcp_t;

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

// 红黑树颜色定义
#define RB_RED 1
#define RB_BLACK 0

// 函数声明
void ofo_init_tnull(void);

// 插入乱序数据并合并（调用者必须持有 sock->ofo_lock）
void ofo_insert_and_merge(tju_tcp_t* sock, uint32_t seq, const char* data, uint32_t len);

// 按序排空乱序缓存（调用者必须同时持有 sock->recv_lock 和 sock->ofo_lock）
void ofo_drain_inorder(tju_tcp_t* sock);

// 释放乱序缓存树（清理时使用）
void ofo_free_subtree(ofo_node_t* root);

// 获取哨兵节点
ofo_node_t* ofo_get_tnull(void);

#endif

