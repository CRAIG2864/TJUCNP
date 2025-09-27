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

// 数据分片每段有效数据最大，预留2B校验
#ifndef MAX_DATA_PER_SEG
#define MAX_DATA_PER_SEG (MAX_DLEN - 2)
#endif

// 调试宏已移除，保持输出干净
#define COREDBG(fmt, ...)

// ==================== 全局重传轮询线程 ====================
static pthread_t g_retx_thread;
static pthread_once_t g_retx_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t g_socks_lock;
static pthread_once_t g_socks_lock_once = PTHREAD_ONCE_INIT;

static void init_socks_lock_once(void){
    pthread_mutex_init(&g_socks_lock, NULL);
}

static void* retransmission_thread(void* arg) {
    (void)arg;
    while (1) {
        pthread_mutex_lock(&g_socks_lock);
        for (int i = 0; i < MAX_SOCK; i++) {
            if (established_socks[i] != NULL) {
                check_retransmission_timeouts(established_socks[i]);
            }
        }
        pthread_mutex_unlock(&g_socks_lock);
        usleep(20000); // 20ms 轮询
    }
    return NULL;
}

static void start_retransmission_thread_once(void) {
    pthread_create(&g_retx_thread, NULL, retransmission_thread, NULL);
}

// ==================== 内联重传功能实现（避免依赖独立的retransmission.o） ====================
void init_retransmission_timer(tju_tcp_t* sock) {
    (void)sock;
}

void add_retransmission_timer(tju_tcp_t* sock, uint32_t seq_num, char* packet, int len) {
    retransmission_timer_t* timer = (retransmission_timer_t*)malloc(sizeof(retransmission_timer_t));
    if (!timer) return;

    timer->seq_num = seq_num;
    timer->retries = 0;
    timer->packet_data = (char*)malloc(len);
    if (!timer->packet_data) { free(timer); return; }
    memcpy(timer->packet_data, packet, len);
    timer->packet_len = len;

    gettimeofday(&timer->send_time, NULL);
    timer->timeout = timer->send_time;
    timer->timeout.tv_usec += sock->retransmission.rto;
    if (timer->timeout.tv_usec >= 1000000) {
        timer->timeout.tv_sec += timer->timeout.tv_usec / 1000000;
        timer->timeout.tv_usec %= 1000000;
    }

    pthread_mutex_lock(&sock->retransmission_lock);
    timer->next = sock->retransmission.retransmission_queue;
    sock->retransmission.retransmission_queue = timer;
    sock->retransmission.retransmission_count++;
    pthread_mutex_unlock(&sock->retransmission_lock);
}

void check_retransmission_timeouts(tju_tcp_t* sock) {
    struct timeval current_time; gettimeofday(&current_time, NULL);
    pthread_mutex_lock(&sock->retransmission_lock);
    retransmission_timer_t* prev = NULL;
    retransmission_timer_t* curr = sock->retransmission.retransmission_queue;
    while (curr != NULL) {
        if (timercmp(&current_time, &curr->timeout, >=)) {
            curr->retries++;
            if (curr->retries >= 3) {
                sock->state = CLOSED;
                retransmission_timer_t* to_free = curr;
                if (prev) prev->next = curr->next; else sock->retransmission.retransmission_queue = curr->next;
                curr = curr->next;
                sock->retransmission.retransmission_count--;
                free(to_free->packet_data); free(to_free);
                continue;
            } else {
                sendToLayer3(curr->packet_data, curr->packet_len);
                gettimeofday(&curr->timeout, NULL);
                curr->timeout.tv_usec += sock->retransmission.rto * (1 << (curr->retries - 1));
                if (curr->timeout.tv_usec >= 1000000) {
                    curr->timeout.tv_sec += curr->timeout.tv_usec / 1000000;
                    curr->timeout.tv_usec %= 1000000;
                }
            }
        }
        prev = curr; curr = curr->next;
    }
    pthread_mutex_unlock(&sock->retransmission_lock);
}

void update_rtt(tju_tcp_t* sock, uint32_t rtt_sample) {
    const double ALPHA = 0.125; const double BETA = 0.25;
    if (sock->retransmission.srtt == 0) {
        sock->retransmission.srtt = rtt_sample;
        sock->retransmission.rttvar = rtt_sample / 2;
    } else {
        uint32_t rtt_diff = (rtt_sample > sock->retransmission.srtt) ? (rtt_sample - sock->retransmission.srtt) : (sock->retransmission.srtt - rtt_sample);
        sock->retransmission.rttvar = (uint32_t)((1 - BETA) * sock->retransmission.rttvar + BETA * rtt_diff);
        sock->retransmission.srtt = (uint32_t)((1 - ALPHA) * sock->retransmission.srtt + ALPHA * rtt_sample);
    }
    sock->retransmission.rto = sock->retransmission.srtt + 4 * sock->retransmission.rttvar;
    if (sock->retransmission.rto < 1000000) sock->retransmission.rto = 1000000;
    else if (sock->retransmission.rto > 60000000) sock->retransmission.rto = 60000000;
}

void handle_packet_ack(tju_tcp_t* sock, uint32_t ack_num) {
    retransmission_timer_t* prev = NULL;
    retransmission_timer_t* curr = sock->retransmission.retransmission_queue;
    while (curr != NULL) {
        uint16_t hlen = get_hlen(curr->packet_data);
        uint16_t plen = get_plen(curr->packet_data);
        uint32_t payload_len = (plen > hlen) ? (plen - hlen) : 0;
        if (payload_len >= 2) payload_len -= 2;
        uint32_t end_seq = curr->seq_num + (payload_len > 0 ? payload_len : 1);
        if (ack_num >= end_seq) {
            struct timeval ack_time; gettimeofday(&ack_time, NULL);
            uint32_t rtt_sample = (ack_time.tv_sec - curr->send_time.tv_sec) * 1000000 + (ack_time.tv_usec - curr->send_time.tv_usec);
            
            retransmission_timer_t* to_free = curr;
            if (prev) prev->next = curr->next; else sock->retransmission.retransmission_queue = curr->next;
            curr = (prev ? prev->next : sock->retransmission.retransmission_queue);
            sock->retransmission.retransmission_count--;
            
            // 拿到锁之后再更新RTT和释放资源
            pthread_mutex_unlock(&sock->retransmission_lock);
            update_rtt(sock, rtt_sample);
            free(to_free->packet_data); 
            free(to_free);
            pthread_mutex_lock(&sock->retransmission_lock);

            if (curr == NULL) break; // 如果删除的是最后一个节点
            continue;
        }
        prev = curr; curr = curr->next;
    }
}

void handle_packet_ack_by_range(tju_tcp_t* sock, uint32_t ack_num) {
    pthread_mutex_lock(&sock->retransmission_lock);
    retransmission_timer_t* prev = NULL;
    retransmission_timer_t* curr = sock->retransmission.retransmission_queue;
    struct timeval ack_time; gettimeofday(&ack_time, NULL);
    while (curr) {
        uint16_t hlen = get_hlen(curr->packet_data);
        uint16_t plen = get_plen(curr->packet_data);
        uint32_t payload_len = (plen > hlen) ? (plen - hlen) : 0;
        if (payload_len >= 2) payload_len -= 2;
        uint32_t end_seq = curr->seq_num + (payload_len > 0 ? payload_len : 1);
        if (ack_num >= end_seq) {
            uint32_t rtt_sample = (ack_time.tv_sec - curr->send_time.tv_sec) * 1000000 + (ack_time.tv_usec - curr->send_time.tv_usec);
            
            retransmission_timer_t* to_free = curr;
            if (prev) prev->next = curr->next; else sock->retransmission.retransmission_queue = curr->next;
            curr = (prev ? prev->next : sock->retransmission.retransmission_queue);
            sock->retransmission.retransmission_count--;

            // 拿到锁之后再更新RTT和释放资源
            pthread_mutex_unlock(&sock->retransmission_lock);
            update_rtt(sock, rtt_sample);
            free(to_free->packet_data);
            free(to_free);
            pthread_mutex_lock(&sock->retransmission_lock);
            
            if (curr == NULL) break; // 如果删除的是最后一个节点
            continue;
        }
        prev = curr; curr = curr->next;
    }
    pthread_mutex_unlock(&sock->retransmission_lock);
}
// ==================== 重传功能实现结束 ====================
// ==================== 发送窗口与乱序缓存数据结构 ====================
typedef struct send_seg {
    uint32_t seq;
    uint32_t len;
    int acked;
    int retransmitted;
    struct timeval send_time;
    char* pkt;
    uint16_t pkt_len;
    struct send_seg* next;
} send_seg_t;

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

#define RB_RED 1
#define RB_BLACK 0
// 全局TNULL哨兵节点（黑色）
static ofo_node_t OFO_TNULL = {0, 0, NULL, RB_BLACK, NULL, NULL, NULL};
static pthread_once_t ofo_tnull_once = PTHREAD_ONCE_INIT;
static void ofo_init_tnull_impl(void){
    OFO_TNULL.parent = &OFO_TNULL;
    OFO_TNULL.left = &OFO_TNULL;
    OFO_TNULL.right = &OFO_TNULL;
}
static inline void ofo_init_tnull(){ pthread_once(&ofo_tnull_once, ofo_init_tnull_impl); }

static inline uint8_t ofo_color(ofo_node_t* n){ return (n == NULL || n == &OFO_TNULL) ? RB_BLACK : n->color; }
static inline void ofo_set_color(ofo_node_t* n, uint8_t c){ if(n && n != &OFO_TNULL) n->color = c; }

static ofo_node_t* ofo_new_node(uint32_t seq, const char* data, uint32_t len){
    ofo_node_t* n = (ofo_node_t*)malloc(sizeof(ofo_node_t));
    if(!n) return NULL;
    n->seq = seq; n->len = len; n->color = RB_RED;
    n->parent = &OFO_TNULL; n->left = &OFO_TNULL; n->right = &OFO_TNULL;
    n->data = (char*)malloc(len);
    if (!n->data){ free(n); return NULL; }
    memcpy(n->data, data, len);
    return n;
}
static void ofo_free_node(ofo_node_t* n){ if(!n || n == &OFO_TNULL) return; if(n->data) free(n->data); free(n); }

static ofo_node_t* ofo_tree_min(ofo_node_t* x){ while(x != &OFO_TNULL && x->left != &OFO_TNULL) x = x->left; return x; }
static ofo_node_t* ofo_tree_max(ofo_node_t* x){ while(x != &OFO_TNULL && x->right != &OFO_TNULL) x = x->right; return x; }
static ofo_node_t* ofo_successor(ofo_node_t* x){
    if (x == &OFO_TNULL) return &OFO_TNULL;
    if (x->right != &OFO_TNULL) return ofo_tree_min(x->right);
    ofo_node_t* y = x->parent;
    while (y != &OFO_TNULL && x == y->right){ x = y; y = y->parent; }
    return y;
}
static ofo_node_t* ofo_predecessor(ofo_node_t* x){
    if (x == &OFO_TNULL) return &OFO_TNULL;
    if (x->left != &OFO_TNULL) return ofo_tree_max(x->left);
    ofo_node_t* y = x->parent;
    while (y != &OFO_TNULL && x == y->left){ x = y; y = y->parent; }
    return y;
}

static void ofo_left_rotate(tju_tcp_t* sock, ofo_node_t* x){
    ofo_node_t* y = x->right;
    x->right = y->left;
    if (y->left != &OFO_TNULL) y->left->parent = x;
    y->parent = x->parent;
    if (x->parent == &OFO_TNULL) sock->ofo_root = y;
    else if (x == x->parent->left) x->parent->left = y;
    else x->parent->right = y;
    y->left = x; x->parent = y;
}
static void ofo_right_rotate(tju_tcp_t* sock, ofo_node_t* y){
    ofo_node_t* x = y->left;
    y->left = x->right;
    if (x->right != &OFO_TNULL) x->right->parent = y;
    x->parent = y->parent;
    if (y->parent == &OFO_TNULL) sock->ofo_root = x;
    else if (y == y->parent->right) y->parent->right = x;
    else y->parent->left = x;
    x->right = y; y->parent = x;
}
static void ofo_insert_fixup(tju_tcp_t* sock, ofo_node_t* z){
    while (ofo_color(z->parent) == RB_RED){
        ofo_node_t* gp = z->parent->parent;
        if (z->parent == gp->left){
            ofo_node_t* y = gp->right; // uncle
            if (ofo_color(y) == RB_RED){
                ofo_set_color(z->parent, RB_BLACK);
                ofo_set_color(y, RB_BLACK);
                ofo_set_color(gp, RB_RED);
                z = gp;
            } else {
                if (z == z->parent->right){ z = z->parent; ofo_left_rotate(sock, z); }
                ofo_set_color(z->parent, RB_BLACK);
                ofo_set_color(gp, RB_RED);
                ofo_right_rotate(sock, gp);
            }
        } else {
            ofo_node_t* y = gp->left;
            if (ofo_color(y) == RB_RED){
                ofo_set_color(z->parent, RB_BLACK);
                ofo_set_color(y, RB_BLACK);
                ofo_set_color(gp, RB_RED);
                z = gp;
            } else {
                if (z == z->parent->left){ z = z->parent; ofo_right_rotate(sock, z); }
                ofo_set_color(z->parent, RB_BLACK);
                ofo_set_color(gp, RB_RED);
                ofo_left_rotate(sock, gp);
            }
        }
    }
    ofo_set_color(sock->ofo_root, RB_BLACK);
}
static void ofo_transplant(tju_tcp_t* sock, ofo_node_t* u, ofo_node_t* v){
    if (u->parent == &OFO_TNULL) sock->ofo_root = v;
    else if (u == u->parent->left) u->parent->left = v; else u->parent->right = v;
    if (v != &OFO_TNULL) v->parent = u->parent; // 不修改哨兵的parent，防止破坏哨兵结构
}
static void ofo_delete_fixup(tju_tcp_t* sock, ofo_node_t* x, ofo_node_t* x_parent){
    while (x != sock->ofo_root && ofo_color(x) == RB_BLACK){
        if (x_parent != &OFO_TNULL && x == x_parent->left){
            ofo_node_t* w = x_parent->right;
            if (ofo_color(w) == RB_RED){
                ofo_set_color(w, RB_BLACK);
                ofo_set_color(x_parent, RB_RED);
                ofo_left_rotate(sock, x_parent);
                w = x_parent->right;
            }
            if (ofo_color(w->left) == RB_BLACK && ofo_color(w->right) == RB_BLACK){
                ofo_set_color(w, RB_RED);
                x = x_parent;
                x_parent = x_parent->parent;
            } else {
                if (ofo_color(w->right) == RB_BLACK){
                    ofo_set_color(w->left, RB_BLACK);
                    ofo_set_color(w, RB_RED);
                    ofo_right_rotate(sock, w);
                    w = x_parent->right;
                }
                ofo_set_color(w, ofo_color(x_parent));
                ofo_set_color(x_parent, RB_BLACK);
                ofo_set_color(w->right, RB_BLACK);
                ofo_left_rotate(sock, x_parent);
                x = sock->ofo_root;
                x_parent = &OFO_TNULL;
            }
        } else if (x_parent != &OFO_TNULL) {
            ofo_node_t* w = x_parent->left;
            if (ofo_color(w) == RB_RED){
                ofo_set_color(w, RB_BLACK);
                ofo_set_color(x_parent, RB_RED);
                ofo_right_rotate(sock, x_parent);
                w = x_parent->left;
            }
            if (ofo_color(w->right) == RB_BLACK && ofo_color(w->left) == RB_BLACK){
                ofo_set_color(w, RB_RED);
                x = x_parent;
                x_parent = x_parent->parent;
            } else {
                if (ofo_color(w->left) == RB_BLACK){
                    ofo_set_color(w->right, RB_BLACK);
                    ofo_set_color(w, RB_RED);
                    ofo_left_rotate(sock, w);
                    w = x_parent->left;
                }
                ofo_set_color(w, ofo_color(x_parent));
                ofo_set_color(x_parent, RB_BLACK);
                ofo_set_color(w->left, RB_BLACK);
                ofo_right_rotate(sock, x_parent);
                x = sock->ofo_root;
                x_parent = &OFO_TNULL;
            }
        }
    }
    ofo_set_color(x, RB_BLACK);
}
static void ofo_delete_node(tju_tcp_t* sock, ofo_node_t* z){
    ofo_node_t* y = z; uint8_t y_orig = y->color; ofo_node_t* x = &OFO_TNULL; ofo_node_t* x_parent = &OFO_TNULL;
    if (z->left == &OFO_TNULL){ x = z->right; x_parent = z->parent; ofo_transplant(sock, z, z->right); }
    else if (z->right == &OFO_TNULL){ x = z->left; x_parent = z->parent; ofo_transplant(sock, z, z->left); }
    else {
        y = ofo_tree_min(z->right); y_orig = y->color; x = y->right;
        if (y->parent == z){ 
            if (x != &OFO_TNULL) x_parent = y; else x_parent = z; // 如果x是哨兵，它的逻辑父节点是z
        }
        else { 
            x_parent = y->parent; 
            ofo_transplant(sock, y, y->right); 
            y->right = z->right; 
            y->right->parent = y; 
        }
        ofo_transplant(sock, z, y); y->left = z->left; y->left->parent = y; y->color = z->color;
    }
    if (y_orig == RB_BLACK) ofo_delete_fixup(sock, x, x_parent);
}

// 安全追加封装，避免realloc失败导致状态不一致
static bool ofo_try_append(ofo_node_t* base, const char* src, uint32_t offset, uint32_t extra, uint32_t* added_bytes){
    if (extra == 0) { if (added_bytes) *added_bytes = 0; return true; }
    char* nd = (char*)realloc(base->data, base->len + extra);
    if (!nd) return false;
    memcpy(nd + base->len, src + offset, extra);
    base->data = nd;
    base->len += extra;
    if (added_bytes) *added_bytes = extra;
    return true;
}

static void ofo_insert_and_merge(tju_tcp_t* sock, uint32_t seq, const char* data, uint32_t len) {
    // BST插入
    ofo_node_t* z = ofo_new_node(seq, data, len);
    if (!z) return;
    ofo_node_t* y = &OFO_TNULL; ofo_node_t* x = sock->ofo_root; ofo_node_t* pred = NULL; ofo_node_t* succ = NULL;
    while (x != &OFO_TNULL){
        y = x;
        if (seq < x->seq){ succ = x; x = x->left; }
        else { pred = x; x = x->right; }
    }
    z->parent = y;
    if (y == &OFO_TNULL) sock->ofo_root = z;
    else if (seq < y->seq) y->left = z; else y->right = z;
    ofo_insert_fixup(sock, z);
    sock->recv_ofo_bytes += len;

    // 与前驱合并（尽力合并，失败则保留）
    ofo_node_t* base = z;
    if (pred){
        uint32_t pred_end = pred->seq + pred->len;
        if (pred_end >= base->seq){
            uint32_t overlap = pred_end > base->seq ? (pred_end - base->seq) : 0;
            uint32_t extra = (base->len > overlap) ? (base->len - overlap) : 0;
            if (extra == 0){
                // 完全覆盖，删除z
                sock->recv_ofo_bytes -= base->len;
                ofo_delete_node(sock, base);
                ofo_free_node(base);
                base = pred;
            } else {
                uint32_t added = 0;
                if (ofo_try_append(pred, base->data, overlap, extra, &added)){
                    sock->recv_ofo_bytes -= base->len;
                    ofo_delete_node(sock, base);
                    ofo_free_node(base);
                    sock->recv_ofo_bytes += added;
                    base = pred;
                } else {
                    base = z; // 保留z，后续仅与succ尝试
                }
            }
        }
    }

    // 与后继连续合并（可能多个）
    while (base){
        succ = ofo_successor(base);
        if (succ == &OFO_TNULL) break;
        if (base->seq + base->len >= succ->seq){
            uint32_t overlap = (base->seq + base->len > succ->seq) ? (base->seq + base->len - succ->seq) : 0;
            uint32_t extra = (succ->len > overlap) ? (succ->len - overlap) : 0;
            if (extra == 0){
                sock->recv_ofo_bytes -= succ->len;
                ofo_node_t* to_del = succ;
                succ = ofo_successor(succ);
                if (to_del == &OFO_TNULL) break; // 保护：不删除哨兵
                ofo_delete_node(sock, to_del);
                ofo_free_node(to_del);
            continue;
            } else {
                uint32_t added = 0;
                if (ofo_try_append(base, succ->data, overlap, extra, &added)){
                    sock->recv_ofo_bytes -= succ->len;
                    ofo_node_t* to_del = succ;
                    succ = ofo_successor(succ);
                    if (to_del == &OFO_TNULL) break; // 保护：不删除哨兵
                    ofo_delete_node(sock, to_del);
                    ofo_free_node(to_del);
                    sock->recv_ofo_bytes += added;
                    continue;
                } else {
                    break; // 扩容失败，停止向右合并
                }
            }
        } else break;
    }
}

static void ofo_drain_inorder(tju_tcp_t* sock) {
    for(;;){
        ofo_node_t* node = ofo_tree_min(sock->ofo_root);
        if (node == &OFO_TNULL) break;
        if (node->seq > sock->rcv_nxt) break;

        if (node->seq + node->len <= sock->rcv_nxt){
            sock->recv_ofo_bytes -= node->len;
            ofo_delete_node(sock, node);
            ofo_free_node(node);
            continue;
        }

        uint32_t start_off = sock->rcv_nxt - node->seq;
        uint32_t write_len = node->len - start_off;
        pthread_mutex_lock(&sock->recv_lock);
        int can_write = (sock->received_len + (int)write_len <= TCP_RECVWN_SIZE);
        if (can_write){
            memcpy(sock->received_buf + sock->received_len, node->data + start_off, write_len);
            sock->received_len += write_len;
            sock->rcv_nxt += write_len;
        }
        pthread_mutex_unlock(&sock->recv_lock);
        if (!can_write) break;

        if (start_off == 0 && write_len == node->len){
            sock->recv_ofo_bytes -= node->len;
            ofo_delete_node(sock, node);
            ofo_free_node(node);
        } else {
            // 局部写入后截短节点
            node->len = start_off; // 保留前段（理论上应为0），简化处理为删除全部已写部分
            if (node->len == 0){
                sock->recv_ofo_bytes -= (write_len + start_off);
                ofo_delete_node(sock, node);
                ofo_free_node(node);
            } else {
                // 若保留前段，需调整data；为了简单，不保留前段（极少发生），如发生直接删除
                sock->recv_ofo_bytes -= node->len;
                ofo_delete_node(sock, node);
                ofo_free_node(node);
            }
        }
        pthread_cond_signal(&sock->wait_cond);
    }
}

// 释放ofo子树（后序），忽略TNULL
static void ofo_free_subtree(ofo_node_t* root){
    if (root == NULL || root == &OFO_TNULL) return;
    ofo_free_subtree(root->left);
    ofo_free_subtree(root->right);
    if (root->data) free(root->data);
    free(root);
}

// ==================== 重传功能定义由 retransmission.c 提供 ====================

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

    sock->window.wnd_send = NULL;
    sock->window.wnd_recv = NULL;

    // 新序号与ACK相关字段初始化
    sock->snd_una = 0;
    sock->snd_nxt = 0;
    sock->iss = 0;
    sock->rcv_nxt = 0;
    sock->irs = 0;
    sock->last_acked = 0;
    sock->dup_ack_count = 0;
    sock->adv_window_current = TCP_RECVWN_SIZE / MAX_DLEN;

    // 发送窗口与乱序初始化
    ofo_init_tnull();
    sock->snd_head = NULL;
    sock->bytes_in_flight = 0;
    sock->ofo_root = &OFO_TNULL;
    sock->recv_ofo_bytes = 0;
    sock->peer_adv_window_mss = TCP_RECVWN_SIZE / MAX_DLEN;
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
    pthread_mutex_init(&sock->retransmission_lock, NULL);

    // 启动全局重传线程（只启动一次）
    pthread_once(&g_retx_once, start_retransmission_thread_once);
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

    // SYN 消耗一个序号：发送后本端下一个序号为 ISN + 1
    sock->client_nextseq = sock->client_seq + 1;

    // 添加重传计时（保留同你原实现一致的调用）
    add_retransmission_timer(sock, sock->client_seq, syn_packet, DEFAULT_HEADER_LEN + 2);

    // 将 socket 注册到已建立连接哈希表（即便尚未建立成功）
    int hashval = cal_hash(local_addr.ip, local_addr.port, target_addr.ip, target_addr.port);
    pthread_mutex_lock(&g_socks_lock);
    established_socks[hashval] = sock;
    pthread_mutex_unlock(&g_socks_lock);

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
            // 超时，重传SYN
            retry_count++;
            sendToLayer3(syn_packet, get_plen(syn_packet));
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

        // 简单流控：根据接收方通告窗口（单位MSS）粗略限速
        uint32_t peer_bytes = (uint32_t)sock->peer_adv_window_mss * (uint32_t)MAX_DLEN;
        if (peer_bytes == 0 || sock->bytes_in_flight + (uint32_t)chunk > peer_bytes) {
            // 0窗口或窗口不足：做简易探测（仅客户端侧打印）
            if (peer_bytes == 0) {
                struct timeval now; gettimeofday(&now, NULL);
                long elapsed_ms = (sock->last_probe_time.tv_sec ? 
                    (long)((now.tv_sec - sock->last_probe_time.tv_sec) * 1000 + (now.tv_usec - sock->last_probe_time.tv_usec) / 1000) : 1000000);
                if (elapsed_ms >= 200) {
                    // 发送一个探测分片
                    sock->last_probe_time = now;
                    sock->zero_window = 1;
                    COREDBG("zero-window probe send: seq=%u chunk=%d", sock->client_nextseq, chunk);
                } else {
                    usleep(1000);
                    continue;
                }
            } else {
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
                                  seq, 0,
            DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN + chunk,
            NO_FLAG,
            sock->adv_window_current,
            0, (char*)p, chunk);

        uint16_t send_len = get_plen(msg);
        sendToLayer3(msg, send_len);

    // 更新 nextseq
        sock->client_nextseq += chunk;
        sock->bytes_in_flight += (uint32_t)chunk;

    // 加入重传队列
        add_retransmission_timer(sock, seq, msg, send_len);

        // 写入发送队列
        send_seg_t* seg = (send_seg_t*)malloc(sizeof(send_seg_t));
        seg->seq = seq; seg->len = (uint32_t)chunk; seg->acked = 0; seg->retransmitted = 0;
        gettimeofday(&seg->send_time, NULL);
        seg->pkt = msg; seg->pkt_len = send_len; seg->next = NULL;
        if (sock->snd_head == NULL) sock->snd_head = seg;
        else {
            send_seg_t* tail = sock->snd_head; while (tail->next) tail = tail->next; tail->next = seg;
        }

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

    memcpy(buffer, sock->received_buf, read_len);

    if (read_len < sock->received_len) {
        // 移动剩余数据到缓冲区开头
        memmove(sock->received_buf, sock->received_buf + read_len, sock->received_len - read_len);
        sock->received_len -= read_len;
    } else {
        sock->received_len = 0;
        // 不释放缓冲区，保持可用
    }

    pthread_mutex_unlock(&(sock->recv_lock));
    return read_len;
}

/* 处理接收到的包（包含建立连接、数据、关闭等状态机） */
int tju_handle_packet(tju_tcp_t* sock, char* pkt, int len){
    // 校验和验证失败则丢弃
    uint16_t plen_from_header = get_plen(pkt);
    if (plen_from_header > len){
        // 包头中声明的长度大于实际接收到的长度，丢弃
        return 0;
    }
    if (!tju_verify_checksum(pkt, plen_from_header)) {
        return 0;
    }

    uint32_t seq_num = get_seq(pkt);
    uint32_t ack_num = get_ack(pkt);
    uint16_t flags = get_flags(pkt);
    uint16_t src_port = get_src(pkt);
    // 使用来自头部的plen，因为它代表了发送方意图的长度
    uint32_t plen = plen_from_header;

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
            add_retransmission_timer(new_conn, new_conn->server_seq, syn_ack_packet, synack_len);

            // 放入已建立（部分）的哈希表
            int hashval = cal_hash(new_conn->established_local_addr.ip,
                                   new_conn->established_local_addr.port,
                                   new_conn->established_remote_addr.ip,
                                   new_conn->established_remote_addr.port);
            pthread_mutex_lock(&g_socks_lock);
            established_socks[hashval] = new_conn;
            pthread_mutex_unlock(&g_socks_lock);

            return 0;
        }
    }

    /* SYN_SENT: 客户端收到 SYN+ACK：发送 ACK 完成三次握手 */
    if (sock->state == SYN_SENT) {
        if ((flags & SYN_FLAG_MASK) && (flags & ACK_FLAG_MASK)) {
            if (ack_num != sock->client_seq + 1) {
                // 收到的ACK不正确，忽略该包
                return 0;
            }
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
            free(ack_packet); // 释放纯ACK包
            // 如果你的实现把 ACK 也加入重传处理，使用 add_retransmission_timer；这里不加以避免多余重传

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
            // 更新发送窗口：释放已确认段
            uint32_t ack = ack_num;
            while (sock->snd_head && ack >= sock->snd_head->seq + sock->snd_head->len) {
                send_seg_t* done = sock->snd_head;
                sock->snd_head = done->next;
                if (sock->bytes_in_flight >= done->len) sock->bytes_in_flight -= done->len; else sock->bytes_in_flight = 0;
                handle_packet_ack_by_range(sock, ack);
                if (done->pkt) free(done->pkt);
                free(done);
            }
            if (ack == sock->last_acked) {
                sock->dup_ack_count++;
                if (sock->dup_ack_count >= 3 && sock->snd_head) {
                    // 快速重传第一个未确认段
                    send_seg_t* target = sock->snd_head;
                    sendToLayer3(target->pkt, target->pkt_len);
                    // 重置该段的重传定时器：复用add接口（简化实现，可叠加队列） -【已移除，防止重复添加】
                    // add_retransmission_timer(sock, target->seq, target->pkt, target->pkt_len);
                    sock->dup_ack_count = 0;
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
            free(ack_packet); // 释放纯ACK包
            // 如果不加入重传队列，发送后可以 free（但原始实现多数没有 free）
            // 这里不把 ACK 加入重传，以免与原实现冲突

            // 进入被动关闭态
            sock->state = CLOSE_WAIT;
            return 0;
        }

        /* 处理普通数据包（累计ACK与乱序缓存） */
        uint32_t data_len = 0;
        uint16_t hlen = get_hlen(pkt);

        // 增加对hlen的校验
        if (hlen < DEFAULT_HEADER_LEN || hlen > plen) {
            return 0; // 无效的头部长度
        }

        if (plen > hlen) {
            data_len = plen - hlen;
            if (data_len >= 2) data_len -= 2; else data_len = 0;
        }

        if (data_len > 0) {
            if (seq_num == sock->rcv_nxt) {
                // 按序数据，写入缓冲，推进rcv_nxt
            pthread_mutex_lock(&(sock->recv_lock));
            if (sock->received_len + data_len <= TCP_RECVWN_SIZE) {
                memcpy(sock->received_buf + sock->received_len, pkt + DEFAULT_HEADER_LEN, data_len);
                sock->received_len += data_len;
                    sock->rcv_nxt += data_len;
            }
            pthread_mutex_unlock(&(sock->recv_lock));
            pthread_cond_signal(&sock->wait_cond);
                ofo_drain_inorder(sock);
            } else if (seq_num > sock->rcv_nxt) {
                // 乱序：插入缓存
                ofo_insert_and_merge(sock, seq_num, pkt + DEFAULT_HEADER_LEN, data_len);
            } else {
                // 旧数据，忽略负载
            }

            // 发送累计ACK（ack=rcv_nxt），SEQ取本端发送序号（server用server_nextseq）
            uint32_t free_space = (TCP_RECVWN_SIZE - sock->received_len - sock->recv_ofo_bytes);
            uint16_t free_space_mss = free_space / MAX_DLEN;
            if (free_space > 0 && free_space_mss == 0) free_space_mss = 1;
            uint32_t my_seq_ack2 = (sock->server_nextseq != 0) ? sock->server_nextseq : sock->client_nextseq;
            char* ack_packet = create_packet_buf(
                sock->established_local_addr.port,
                sock->established_remote_addr.port,
                my_seq_ack2,
                sock->rcv_nxt,
                DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                ACK_FLAG_MASK,
                free_space_mss,
                0, NULL, 0
            );
            sendToLayer3(ack_packet, get_plen(ack_packet));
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
            free(ack_packet); // 释放纯ACK包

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
            free(ack_packet); // 释放纯ACK包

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
        add_retransmission_timer(sock, sock->client_nextseq - 1, fin_packet, get_plen(fin_packet));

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
        // 将 FIN 放入重传队列（保持原语义）
        if (sock->server_nextseq != 0) {
            add_retransmission_timer(sock, sock->server_nextseq - 1, fin_packet, get_plen(fin_packet));
        } else {
            add_retransmission_timer(sock, sock->client_nextseq - 1, fin_packet, get_plen(fin_packet));
        }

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

    // 清理乱序树
    if (sock->ofo_root && sock->ofo_root != &OFO_TNULL){
        ofo_free_subtree(sock->ofo_root);
        sock->ofo_root = &OFO_TNULL;
    }
    sock->recv_ofo_bytes = 0;

    pthread_mutex_destroy(&sock->send_lock);
    pthread_mutex_destroy(&sock->recv_lock);
    pthread_mutex_destroy(&sock->accept_queue.queue_lock);
    pthread_mutex_destroy(&sock->retransmission_lock);
    pthread_cond_destroy(&sock->wait_cond);
    pthread_cond_destroy(&sock->accept_queue.queue_cond);

    free(sock);
}
