/**
 * CUBIC Congestion Control for TJU TCP
 * 
 * Implementation of CUBIC algorithm with HyStart support
 * Based on RFC 8312 and Linux kernel tcp_cubic.c
 * 
 * Author: TJU Network Project
 * Date: 2025-10-12
 */

 #include "cubic.h"
 #include "trace.h"
 #include <stdio.h>
 #include <string.h>
 #include <sys/time.h>
 #include <math.h>
 
 /* Global switch - defaults to disabled */
 // 注意：g_enable_cubic 在 tju_tcp.c 中定义为 int 类型
// 此处不重复定义
 
 /* ==================== Time Helper ==================== */
 
 /**
  * Get current time in microseconds
  */
 uint64_t cubic_get_time_us(void) {
     struct timeval tv;
     gettimeofday(&tv, NULL);
     return (uint64_t)(tv.tv_sec * 1000000ULL + tv.tv_usec);
 }
 
 /* ==================== Helper Functions ==================== */
 
 /* Placeholder implementations for kernel functions */
 static inline int fls64(uint64_t x) {
     int r = 64;
     if (!x) return 0;
     if (!(x & 0xFFFFFFFF00000000ULL)) { x <<= 32; r -= 32; }
     if (!(x & 0xFFFF000000000000ULL)) { x <<= 16; r -= 16; }
     if (!(x & 0xFF00000000000000ULL)) { x <<= 8; r -= 8; }
     if (!(x & 0xF000000000000000ULL)) { x <<= 4; r -= 4; }
     if (!(x & 0xC000000000000000ULL)) { x <<= 2; r -= 2; }
     if (!(x & 0x8000000000000000ULL)) { r -= 1; }
     return r;
 }
 
 static inline uint64_t div64_u64(uint64_t dividend, uint64_t divisor) {
     return dividend / divisor;
 }
 
 /**
  * Fast cube root approximation using Newton's method
  * From Linux kernel implementation
  */
 uint32_t cubic_root(uint64_t a) {
     uint32_t x, b, shift;
     
     // Handle edge cases
     if (a == 0) return 0;
     
     // Simple approximation for small values
     if (a < 64) return 4;
     
     // Newton's method iteration
     // x_new = (2*x + a/(x*x)) / 3
     
     // Initial guess
     b = fls64(a);  // Find last set bit
     if (b < 7) {
         x = 2;
     } else {
         shift = (b + 2) / 3;
         x = ((uint32_t)1 << shift);
     }
     
     // Refine with Newton iterations
     x = (2 * x + (uint32_t)div64_u64(a, (uint64_t)x * (uint64_t)x)) / 3;
     x = (2 * x + (uint32_t)div64_u64(a, (uint64_t)x * (uint64_t)x)) / 3;
     x = (2 * x + (uint32_t)div64_u64(a, (uint64_t)x * (uint64_t)x)) / 3;
     
     return x;
 }
 
 /* ==================== CUBIC Core Functions ==================== */
 
/**
 * Initialize CUBIC state
 */
void cubic_init(cubic_state_t* cubic) {
    if (!cubic) return;
    
    memset(cubic, 0, sizeof(cubic_state_t));
    
    // Initialize CUBIC parameters
    cubic->fast_convergence = (CUBIC_FAST_CONVERGENCE != 0);
    cubic->initialized = true;
    
    // Initialize HyStart
    cubic->hystart_state = HYSTART_OFF;
    cubic->delay_min = 0;
    
    // Initialize timestamps
    cubic->epoch_start = 0;
    cubic->last_time = 0;
    cubic->last_max_cwnd = 0;
    
    // Trace记录CUBIC初始化
    trace_cubic_event("INIT", 0, cubic->fast_convergence ? 1 : 0, 0);
}

/**
 * Reset CUBIC state (e.g., after timeout)
 * This restarts the CUBIC epoch
 */
void cubic_reset(cubic_state_t* cubic, uint32_t cwnd) {
    if (!cubic || !cubic->initialized) return;
    
    // Reset epoch
    cubic->epoch_start = 0;
    cubic->last_time = 0;
    cubic->origin_point = 0;
    cubic->last_max_cwnd = 0;
    cubic->last_cwnd = cwnd;
    cubic->ack_cnt = 0;
    cubic->tcp_cwnd = cwnd;
    cubic->cnt = 0;
    
    // Reset HyStart
    cubic->hystart_state = HYSTART_OFF;
    hystart_reset(cubic, 0);  // last_seq_sent设为0，表示重新开始
    
    // Trace记录CUBIC重置
    trace_cubic_event("RESET", cwnd, 0, 0);
}
 
/**
 * Calculate CUBIC window at time t
 * W_cubic(t) = C * (t - K)^3 + W_max
 * where K = cubic_root(W_max * (1-beta) / C)
 */
static uint32_t cubic_calculate_w(cubic_state_t* cubic, uint32_t cwnd, 
                                   uint64_t elapsed_us) {
    uint64_t t, target;
    uint32_t w_cubic;
    int64_t offs;
    
    // Convert elapsed time to appropriate scale (in RTTs or ms)
    t = elapsed_us / 1000;  // Convert to milliseconds
    
    // Calculate offset from K: (t - K)
    // K is the time to reach W_max from the current position (stored in origin_point)
    if (t < cubic->origin_point) {
        offs = cubic->origin_point - t;
    } else {
        offs = t - cubic->origin_point;
    }
    
    // Calculate delta = |t - K|^3 * C
    // Using fixed-point arithmetic to avoid float
    target = (uint64_t)offs * (uint64_t)offs * (uint64_t)offs;
    target = target * (uint64_t)(CUBIC_C * 1024) / 1024;  // Apply C factor
    
    // W_cubic(t) = W_max + C * (t - K)^3
    if (t < cubic->origin_point) {
        // Before reaching W_max: W_cubic < W_max
        if (target > cubic->last_max_cwnd) {
            w_cubic = 1;  // Minimum cwnd
        } else {
            w_cubic = cubic->last_max_cwnd - (uint32_t)target;
        }
    } else {
        // After reaching W_max: W_cubic >= W_max
        w_cubic = cubic->last_max_cwnd + (uint32_t)target;
    }
    
    return w_cubic;
}
 
 /**
  * CUBIC window update on ACK
  * Returns new cwnd value
  */
uint32_t cubic_update(cubic_state_t* cubic, uint32_t cwnd, uint32_t rtt_ms) {
    uint64_t now_us, elapsed_us;
    uint32_t w_cubic, w_tcp;
    uint32_t delta;
    
    if (!cubic || rtt_ms == 0) return cwnd;
    
    // 注意：慢启动逻辑应该在调用cubic_update之前处理
    // 这里只处理拥塞避免阶段（cwnd >= ssthresh）
    
    now_us = cubic_get_time_us();
     
    // Start new epoch if needed
    if (cubic->epoch_start == 0) {
        cubic->epoch_start = now_us;
        
        // Fast convergence
        if (cubic->fast_convergence && cubic->last_max_cwnd <= cwnd) {
            cubic->last_max_cwnd = cwnd;
            cubic->origin_point = 0;
        } else {
            if (cubic->fast_convergence) {
                cubic->last_max_cwnd = cwnd * (2 - CUBIC_BETA) / 2;
            } else {
                cubic->last_max_cwnd = cwnd;
            }
            // K = cubic_root((W_max - cwnd) / C)
            uint64_t diff = (cubic->last_max_cwnd > cwnd) ? 
                           (cubic->last_max_cwnd - cwnd) : 0;
            uint64_t tmp = diff * 1000 / (uint64_t)(CUBIC_C * 1024);
            cubic->origin_point = cubic_root(tmp);
        }
        
        cubic->ack_cnt = cwnd;
        cubic->tcp_cwnd = cwnd;
    }
     
     // Calculate elapsed time since epoch start
     elapsed_us = now_us - cubic->epoch_start;
     
     // Calculate CUBIC window
     w_cubic = cubic_calculate_w(cubic, cwnd, elapsed_us);
     
     // TCP-friendly region check
     // W_tcp(t) = W_max * (1 - beta) + 3 * beta / (2 - beta) * t / RTT
     w_tcp = cubic->tcp_cwnd + (elapsed_us / 1000) * 3 * CUBIC_BETA / 
             ((2 - CUBIC_BETA) * rtt_ms);
     
     // Use the larger of CUBIC and TCP-friendly windows
     uint32_t target_cwnd = (w_cubic > w_tcp) ? w_cubic : w_tcp;
     
     // Gradually increase cwnd towards target
     if (target_cwnd > cwnd) {
         delta = target_cwnd - cwnd;
         // Increase cwnd by at most 1 MSS per ACK
         if (cubic->ack_cnt >= cwnd) {
             cubic->ack_cnt = 0;
             return cwnd + 1;
         }
         cubic->ack_cnt++;
     }
     
     cubic->last_time = now_us;
     return cwnd;
 }
 
 /**
  * Handle packet loss - multiplicative decrease
  * Returns new cwnd after loss
  */
 uint32_t cubic_on_loss(cubic_state_t* cubic, uint32_t cwnd) {
     uint32_t new_cwnd;
     
     if (!cubic) return cwnd / 2;  // Default Reno behavior
     
     // Save W_max before loss
     cubic->last_max_cwnd = cwnd;
     
     // Multiplicative decrease: cwnd = cwnd * beta
     new_cwnd = (uint32_t)(cwnd * CUBIC_BETA);
     if (new_cwnd < 2) new_cwnd = 2;  // Minimum 2 MSS
     
    // Reset epoch to start new CUBIC curve
    cubic->epoch_start = 0;
    cubic->origin_point = 0;
    cubic->ack_cnt = new_cwnd;
    cubic->tcp_cwnd = new_cwnd;
     
     // Reset HyStart state
     hystart_reset(cubic, cwnd);
     
     // Trace记录丢包事件：old_cwnd -> new_cwnd (W_max)
     trace_cubic_event("LOSS", new_cwnd, cwnd, cubic->last_max_cwnd);
     
     return new_cwnd;
 }
 
 /* ==================== HyStart Functions ==================== */
 
/**
 * Reset HyStart state for a new round
 */
void hystart_reset(cubic_state_t* cubic, uint32_t last_seq_sent) {
    if (!cubic) return;
    
    cubic->round_start = cubic_get_time_us() / 1000;  // Convert to ms
    cubic->curr_rtt = 0;
    cubic->sample_cnt = 0;
    cubic->found = 0;
    cubic->last_ack = 0;
    cubic->hystart_state = HYSTART_IN_PROGRESS;
}
 
 /**
  * Update HyStart state on each ACK
  * Returns true if should exit slow start
  */
bool hystart_update(cubic_state_t* cubic, uint32_t cwnd, uint32_t rtt_us,
                    uint64_t ack_time, uint32_t last_seq_acked) {
    bool exit_slow_start = false;
    
    if (!cubic || cubic->hystart_state != HYSTART_IN_PROGRESS) return false;
    if (cubic->found) return true;
    
    uint64_t now_us = cubic_get_time_us();
    
    // Check if we're in a new round
    if (cubic->round_start == 0) {
        cubic->round_start = now_us / 1000;  // Convert to ms
        cubic->curr_rtt = rtt_us;
        cubic->sample_cnt = 1;
        cubic->last_ack = ack_time;
        cubic->delay_min = rtt_us;
        return false;
    }
    
    // ACK Train Detection
    if (cubic->last_ack > 0) {
        uint64_t ack_spacing = ack_time - cubic->last_ack;
        
        // If ACK spacing exceeds threshold, potential congestion
        if (ack_spacing > HYSTART_ACK_DELTA) {
            printf("[HyStart] ACK train detected (delta=%lu us)\n", 
                   ack_spacing);
            exit_slow_start = true;
        }
    }
    cubic->last_ack = ack_time;
    
    // Delay Increase Detection
    if (rtt_us > 0) {
        // Track minimum RTT in this round
        if (cubic->sample_cnt == 0 || rtt_us < cubic->delay_min) {
            cubic->delay_min = rtt_us;
        }
        cubic->curr_rtt = rtt_us;
        cubic->sample_cnt++;
        
        // Need enough samples and minimum delay
        if (cubic->sample_cnt >= HYSTART_MIN_SAMPLES && 
            cubic->delay_min >= HYSTART_DELAY_MIN) {
            
            // Check if RTT increased significantly
            if (rtt_us > cubic->delay_min + cubic->delay_min / 8) {  // 12.5% increase
                printf("[HyStart] Delay increase detected (RTT: %u -> %u us)\n",
                       cubic->delay_min, rtt_us);
                exit_slow_start = true;
            }
        }
    }
    
    if (exit_slow_start) {
        cubic->found = 1;
        cubic->hystart_state = HYSTART_FOUND;
        // Trace记录HyStart退出慢启动
        trace_cubic_event("HYSTART_EXIT", cwnd, cubic->sample_cnt, cubic->delay_min);
    }
    
    return exit_slow_start;
}
 
 /* ==================== Debug and Stats ==================== */
 
/**
 * Print CUBIC state for debugging
 * 使用trace记录而非printf
 */
void cubic_print_state(const cubic_state_t* cubic, uint32_t cwnd) {
    if (!cubic) return;
    
    // Trace记录CUBIC状态快照：cwnd, W_max, origin_point
    trace_cubic_event("STATE", cwnd, cubic->last_max_cwnd, cubic->origin_point);
    // Trace记录HyStart状态：hystart_state, found, sample_cnt
    trace_cubic_event("HYSTART_STATE", cubic->hystart_state, cubic->found, cubic->sample_cnt);
}
 
 /**
  * Check if CUBIC is enabled globally
  */
 bool is_cubic_enabled(void) {
     return g_enable_cubic;
 }
 