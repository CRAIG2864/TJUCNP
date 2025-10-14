#include "../inc/ofo_buffer.h"
#include "../inc/global.h"
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sys/time.h>

// ==================== 红黑树乱序缓存实现 ====================
// 全局TNULL哨兵节点（黑色）
static ofo_node_t OFO_TNULL = {0, 0, NULL, RB_BLACK, NULL, NULL, NULL};
static pthread_once_t ofo_tnull_once = PTHREAD_ONCE_INIT;

static void ofo_init_tnull_impl(void){
    OFO_TNULL.parent = &OFO_TNULL;
    OFO_TNULL.left = &OFO_TNULL;
    OFO_TNULL.right = &OFO_TNULL;
}

void ofo_init_tnull(void){ 
    pthread_once(&ofo_tnull_once, ofo_init_tnull_impl); 
}

ofo_node_t* ofo_get_tnull(void) {
    return &OFO_TNULL;
}

static inline uint8_t ofo_color(ofo_node_t* n){ 
    return (n == NULL || n == &OFO_TNULL) ? RB_BLACK : n->color; 
}

static inline void ofo_set_color(ofo_node_t* n, uint8_t c){ 
    if(n && n != &OFO_TNULL) n->color = c; 
}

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

static void ofo_free_node(ofo_node_t* n){ 
    if(!n || n == &OFO_TNULL) return; 
    if(n->data) free(n->data); 
    free(n); 
}

static ofo_node_t* ofo_tree_min(ofo_node_t* x){ 
    while(x != &OFO_TNULL && x->left != &OFO_TNULL) x = x->left; 
    return x; 
}

static ofo_node_t* ofo_tree_max(ofo_node_t* x){ 
    while(x != &OFO_TNULL && x->right != &OFO_TNULL) x = x->right; 
    return x; 
}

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

// 查找指定序列号的节点
static ofo_node_t* ofo_find_node(ofo_node_t* root, uint32_t seq) {
    ofo_node_t* current = root;
    while (current != &OFO_TNULL) {
        if (seq == current->seq) {
            return current;
        } else if (seq < current->seq) {
            current = current->left;
        } else {
            current = current->right;
        }
    }
    return &OFO_TNULL;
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
        if (y->parent == z){ x_parent = y; }
        else { ofo_transplant(sock, y, y->right); y->right = z->right; y->right->parent = y; x_parent = y; }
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

// 插入乱序数据并尝试合并相邻节点
// 注意：调用者必须持有 sock->ofo_lock
void ofo_insert_and_merge(tju_tcp_t* sock, uint32_t seq, const char* data, uint32_t len) {
    // 检查是否已存在相同序列号的节点，避免重复插入
    ofo_node_t* existing = ofo_find_node(sock->ofo_root, seq);
    if (existing != &OFO_TNULL) {
        return; // 重复数据包，直接丢弃
    }
    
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

// 按序排空乱序缓存，将连续数据写入接收缓冲区
// 注意：调用者必须同时持有 sock->recv_lock 和 sock->ofo_lock
void ofo_drain_inorder(tju_tcp_t* sock) {
    for(;;){
        ofo_node_t* node = ofo_tree_min(sock->ofo_root);
        if (node == &OFO_TNULL) break;
        if (node->seq > sock->rcv_nxt) break;

        if (node->seq + node->len <= sock->rcv_nxt){
            // 整个节点已经被接收过了
            sock->recv_ofo_bytes -= node->len;
            ofo_delete_node(sock, node);
            ofo_free_node(node);
            continue;
        }

        uint32_t start_off = sock->rcv_nxt - node->seq;
        uint32_t write_len = node->len - start_off;
        
        // 注意：这里不需要加ofo_bytes，因为我们正在从ofo中取出数据
        int can_write = (sock->received_len + (int)write_len <= TCP_RECVWN_SIZE);
        if (!can_write) break;

        // 写入数据
        memcpy(sock->received_buf + sock->received_len, node->data + start_off, write_len);
        sock->received_len += write_len;
        sock->rcv_nxt += write_len;
        
        // 更新节点或删除
        if (start_off == 0 && write_len == node->len) {
            // 整个节点被写入
            sock->recv_ofo_bytes -= node->len;
            ofo_delete_node(sock, node);
            ofo_free_node(node);
        } else {
            // 部分写入，需要更新节点
            memmove(node->data, node->data + sock->rcv_nxt - node->seq, 
                    node->len - (sock->rcv_nxt - node->seq));
            sock->recv_ofo_bytes -= (sock->rcv_nxt - node->seq);
            node->len -= (sock->rcv_nxt - node->seq);
            node->seq = sock->rcv_nxt;
            
            // 由于修改了seq，需要重新插入节点以保持红黑树性质
            ofo_delete_node(sock, node);
            // 需要重新插入...
        }
        
        pthread_cond_signal(&sock->wait_cond);
    }
}

// 释放ofo子树（后序），忽略TNULL
void ofo_free_subtree(ofo_node_t* root){
    if (root == NULL || root == &OFO_TNULL) return;
    ofo_free_subtree(root->left);
    ofo_free_subtree(root->right);
    if (root->data) free(root->data);
    free(root);
}

