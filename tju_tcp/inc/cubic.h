/*
 * CUBIC Congestion Control Algorithm Header
 * 
 * Based on:
 * - RFC 8312: CUBIC for Fast Long-Distance Networks
 * - Linux kernel tcp_cubic.c implementation
 * 
 * Features:
 * - CUBIC window growth function
 * - HyStart slow start optimization
 * - TCP-friendly region support
 */

#ifndef __CUBIC_H__
#define __CUBIC_H__

#include <stdint.h>
#include <stdbool.h>
#include <sys/time.h>

/* ==================== Configuration Constants ==================== */

// CUBIC parameters (from RFC 8312)
#define CUBIC_C                 0.4         // CUBIC scaling constant
#define CUBIC_BETA              0.7         // Multiplicative decrease factor (1-beta=0.3)
#define CUBIC_FAST_CONVERGENCE  1           // Enable fast convergence

// HyStart parameters (from Linux kernel)
#define HYSTART_ACK_DELTA       2000        // ACK delta threshold (2ms in us)
#define HYSTART_MIN_SAMPLES     8           // Minimum RTT samples for HyStart
#define HYSTART_DELAY_MIN       4000        // Minimum delay for HyStart (4ms in us)
#define HYSTART_DELAY_MAX       16000       // Maximum delay for HyStart (16ms in us)
#define HYSTART_ACK_TRAIN       5           // ACK train length threshold

// TCP-friendly region parameters
#define TCP_FRIENDLINESS        1           // Enable TCP-friendly region

/* ==================== Data Structures ==================== */

/**
 * HyStart state machine
 * From Linux kernel: used to detect when to exit slow start
 */
typedef enum {
    HYSTART_OFF = 0,        // HyStart disabled
    HYSTART_IN_PROGRESS,    // Currently in slow start, monitoring for exit
    HYSTART_FOUND           // Exit condition found, transition to CA
} hystart_state_t;

/**
 * CUBIC state structure (per-connection)
 * Maintains all state needed for CUBIC congestion control
 */
typedef struct cubic_state {
    // === CUBIC Core State ===
    uint32_t    cnt;                    // Congestion window increment counter
    uint32_t    last_max_cwnd;          // Last maximum cwnd before loss (W_max)
    uint32_t    last_cwnd;              // Cwnd before last loss
    uint32_t    last_time;              // Time when last loss occurred (in ms)
    uint32_t    origin_point;           // Origin point of cubic function (K)
    uint32_t    epoch_start;            // Beginning of an epoch (in ms)
    uint32_t    ack_cnt;                // Number of ACKs received in current RTT
    uint32_t    tcp_cwnd;               // Estimated cwnd in TCP-friendly region
    
    // === HyStart State ===
    hystart_state_t hystart_state;      // HyStart state machine
    uint32_t    delay_min;              // Minimum RTT seen in current round (us)
    uint32_t    round_start;            // Start time of current round (ms)
    uint32_t    end_seq;                // End sequence of current round
    uint32_t    last_ack;               // Last ACK time for ACK train (us)
    uint32_t    curr_rtt;               // Current round RTT sample (us)
    uint8_t     sample_cnt;             // Number of RTT samples in current round
    uint8_t     found;                  // HyStart exit condition flags
    
    // === Fast Convergence State ===
    bool        fast_convergence;       // Whether fast convergence is enabled
    
    // === Flags ===
    bool        initialized;            // Whether CUBIC state is initialized
} cubic_state_t;

/* ==================== Global Control ==================== */

/**
 * Global switch to enable/disable CUBIC congestion control
 * 设置方法：在 main() 函数开头设置 g_enable_cubic = 0 或 1
 * 定义位置：tju_tcp.c
 */
extern int g_enable_cubic;

/* ==================== Function Declarations ==================== */

/**
 * Initialize CUBIC state for a new connection
 * Call this when a new TCP connection is established
 * 
 * @param cubic: Pointer to CUBIC state structure
 */
void cubic_init(cubic_state_t* cubic);

/**
 * Reset CUBIC state (e.g., after timeout or loss detection)
 * 
 * @param cubic: Pointer to CUBIC state structure
 * @param cwnd: Current congestion window
 */
void cubic_reset(cubic_state_t* cubic, uint32_t cwnd);

/**
 * CUBIC congestion avoidance: calculate new cwnd
 * Called during congestion avoidance phase when ACK is received
 * 
 * @param cubic: Pointer to CUBIC state structure
 * @param cwnd: Current congestion window (in MSS units)
 * @param rtt: Current RTT estimate (in ms)
 * @return: New congestion window value
 */
uint32_t cubic_update(cubic_state_t* cubic, uint32_t cwnd, uint32_t rtt);

/**
 * Handle congestion event (packet loss detected)
 * Implements multiplicative decrease
 * 
 * @param cubic: Pointer to CUBIC state structure
 * @param cwnd: Current congestion window before loss
 * @return: New congestion window after decrease
 */
uint32_t cubic_on_loss(cubic_state_t* cubic, uint32_t cwnd);

/**
 * HyStart: detect when to exit slow start
 * Called during slow start phase for each ACK
 * 
 * @param cubic: Pointer to CUBIC state structure
 * @param cwnd: Current congestion window
 * @param rtt: Current RTT sample (in us)
 * @param ack_time: Time when ACK was received (in us)
 * @param last_seq_acked: Sequence number of last byte ACKed
 * @return: true if should exit slow start, false otherwise
 */
bool hystart_update(cubic_state_t* cubic, uint32_t cwnd, uint32_t rtt, 
                    uint64_t ack_time, uint32_t last_seq_acked);

/**
 * Start a new HyStart round (typically at the beginning of each RTT)
 * 
 * @param cubic: Pointer to CUBIC state structure
 * @param last_seq_sent: Sequence number of last byte sent
 */
void hystart_reset(cubic_state_t* cubic, uint32_t last_seq_sent);

/* ==================== Helper Functions ==================== */

/**
 * Get current time in milliseconds
 * 
 * @return: Current time in ms
 */
uint32_t cubic_get_time_ms(void);

/**
 * Get current time in microseconds
 * 
 * @return: Current time in us
 */
uint64_t cubic_get_time_us(void);

/**
 * Calculate cube root (approximation for CUBIC function)
 * 
 * @param x: Input value
 * @return: Approximated cube root
 */
uint32_t cubic_root(uint64_t x);

/**
 * Check if CUBIC is enabled
 * 
 * @return: true if CUBIC is enabled globally
 */
static inline bool cubic_is_enabled(void) {
    return g_enable_cubic;
}

#endif /* __CUBIC_H__ */

