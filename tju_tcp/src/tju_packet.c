#include "tju_packet.h"


/*
 输入header所有字段 和 TCP包数据内容及其长度
 构造tju_packet_t
 返回其指针
 */
tju_packet_t* create_packet(uint16_t src, uint16_t dst, uint32_t seq, 
    uint32_t ack, uint16_t hlen, uint16_t plen, uint8_t flags, 
    uint16_t adv_window, uint8_t ext, char* data, int len){

    tju_packet_t* new = malloc(sizeof(tju_packet_t));

    new->header.source_port = src;
    new->header.destination_port = dst;
    new->header.seq_num = seq;
    new->header.ack_num = ack;
    new->header.hlen = hlen;
    new->header.plen = plen;
    new->header.flags = flags;
    new->header.advertised_window = adv_window;
    new->header.ext = ext;

    if(len > 0){
        new->data = malloc(len);
        new->data = memcpy(new->data, data, len);
    }else{
        new->data = NULL;
    }
        
    return new;
}

/*
 输入header所有字段 和 TCP包数据内容及其长度
 构造tju_packet_t 
 返回其对应的字符串
 */
char* create_packet_buf(uint16_t src, uint16_t dst, uint32_t seq, uint32_t ack,
    uint16_t hlen, uint16_t plen, uint8_t flags, uint16_t adv_window, 
    uint8_t ext, char* data, int len){

    tju_packet_t* temp;
    char* final;  

    // 先按 hlen+len 生成报文，再扩展2字节并更新header中的plen
    uint16_t base_plen = hlen + (len > 0 ? len : 0);
    temp = create_packet(src, dst, seq, ack, hlen, base_plen, flags, adv_window, 
        ext, data, len);

    final = packet_to_buf(temp); // 长度为 base_plen

    // 仅对含数据的包追加2B校验；控制包保持plen=hlen
    if (len > 0) {
        uint16_t real_plen = base_plen + 2;
        char* with_ck = (char*)malloc(real_plen);
        memcpy(with_ck, final, base_plen);
        uint16_t nplen = htons(real_plen);
        memcpy(with_ck + 14, &nplen, sizeof(uint16_t));
        uint16_t cksum = tju_checksum(with_ck, real_plen - 2);
        uint16_t nck = htons(cksum);
        memcpy(with_ck + (real_plen - 2), &nck, sizeof(uint16_t));
        free(final);
        free_packet(temp);
        return with_ck;
    } else {
        // 无数据：不追加校验和，直接返回20字节包
        free_packet(temp);
        return final;
    }
}

/*
 清除一个tju_packet_t的内存占用
 */
void free_packet(tju_packet_t* packet){
    if(packet->data != NULL)
         free(packet->data);
    free(packet);
}


/*
 下面的函数全部都是从一个packet的字符串中
 根据各个字段的偏移量
 找到并返回对应的字段
*/ 

uint16_t get_src(char* msg){
    int offset = 0;
    uint16_t var;
    memcpy(&var, msg+offset, SIZE16);
    return ntohs(var);
}
uint16_t get_dst(char* msg){
    int offset = 2;
    uint16_t var;
    memcpy(&var, msg+offset, SIZE16);
    return ntohs(var);
}
uint32_t get_seq(char* msg){
    int offset = 4;
    uint32_t var;
    memcpy(&var, msg+offset, SIZE32);
    return ntohl(var);
}
uint32_t get_ack(char* msg){
    int offset = 8;
    uint32_t var;
    memcpy(&var, msg+offset, SIZE32);
    return ntohl(var);
}
uint16_t get_hlen(char* msg){
    int offset = 12;
    uint16_t var;
    memcpy(&var, msg+offset, SIZE16);
    return ntohs(var);
}
uint16_t get_plen(char* msg){
    int offset = 14;
    uint16_t var;
    memcpy(&var, msg+offset, SIZE16);
    return ntohs(var);
}
uint8_t get_flags(char* msg){
    int offset = 16;
    uint8_t var;
    memcpy(&var, msg+offset, SIZE8);
    return var;
}
uint16_t get_advertised_window(char* msg){
    int offset = 17;
    uint16_t var;
    memcpy(&var, msg+offset, SIZE16);
    return ntohs(var);
}
uint8_t get_ext(char* msg){
    int offset = 19;
    uint8_t var;
    memcpy(&var, msg+offset, SIZE8);
    return var;
}



/*############################################## 下面是实现上面函数功能的辅助函数 用户没必要调用 ##############################################*/


/*
 传入header所需的各种数据
 构造并返回header的字符串
 */
char* header_in_char(uint16_t src, uint16_t dst, uint32_t seq, uint32_t ack,
    uint16_t hlen, uint16_t plen, uint8_t flags, uint16_t adv_window, 
    uint8_t ext){

	uint16_t temp16;
    uint32_t temp32;
    
    char* msg = (char*) calloc(plen, sizeof(char));
    int index = 0;
    
    temp16 = htons(src);
    memcpy(msg+index, &temp16, SIZE16);
    index += SIZE16;

    temp16 = htons(dst);
    memcpy(msg+index, &temp16, SIZE16);
    index += SIZE16;

    temp32 = htonl(seq);
    memcpy(msg+index, &temp32, SIZE32);
    index += SIZE32;

    temp32 = htonl(ack);
    memcpy(msg+index, &temp32, SIZE32);
    index += SIZE32;
    
    temp16 = htons(hlen);
    memcpy(msg+index, &temp16, SIZE16);
    index += SIZE16;

    temp16 = htons(plen);
    memcpy(msg+index, &temp16, SIZE16);
    index += SIZE16;

    memcpy(msg+index, &flags, SIZE8);
    index += SIZE8;

    temp16 = htons(adv_window);
    memcpy(msg+index, &temp16, SIZE16);
    index += SIZE16;

    memcpy(msg+index, &ext, SIZE8);
    index += SIZE8;


	return msg;
}

/*
 根据传入的tju_packet_t指针
 构造并返回对应的字符串
 */
char* packet_to_buf(tju_packet_t* p){
    char* msg = header_in_char(p->header.source_port, p->header.destination_port, 
        p->header.seq_num, p->header.ack_num, p->header.hlen, p->header.plen, 
        p->header.flags, p->header.advertised_window, 
        p->header.ext);
    
    if(p->header.plen > p->header.hlen){
        memcpy(msg+(p->header.hlen), p->data, (p->header.plen - (p->header.hlen)));
    }
        

    return msg;
}

// Internet checksum (ones' complement sum over big-endian 16-bit words)
uint16_t tju_checksum(const char* buf, size_t len){
    uint32_t sum = 0;
    size_t i = 0;
    while (i + 1 < len) {
        uint16_t word = ((uint16_t)(uint8_t)buf[i] << 8) | (uint16_t)(uint8_t)buf[i+1];
        sum += word;
        if (sum & 0x10000) sum = (sum & 0xFFFF) + 1;
        i += 2;
    }
    if (i < len) { // odd tail: high byte
        uint16_t word = ((uint16_t)(uint8_t)buf[i]) << 8;
        sum += word;
        if (sum & 0x10000) sum = (sum & 0xFFFF) + 1;
    }
    return (uint16_t)~(sum & 0xFFFF);
}

int tju_verify_checksum(const char* pkt, uint16_t plen){
    uint16_t hlen = get_hlen((char*)pkt);
    if (plen == hlen) {
        // 无数据控制包：不校验，直接通过
        return 1;
    }
    if (plen < hlen + 2) return 0; // 有数据则至少需要2字节校验
    uint16_t stored_ck;
    memcpy(&stored_ck, pkt + (plen - 2), sizeof(uint16_t));
    stored_ck = ntohs(stored_ck);
    uint16_t calc = tju_checksum(pkt, plen - 2);
    return calc == stored_ck;
}
