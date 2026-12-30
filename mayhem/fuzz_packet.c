/* Packet pipeline without the capture file: IPv4 packets -> process_tcp_packet / process_udp_packet
 * (header validation) -> process_user_packet (SYN endpoint learning, request/response matching,
 * expiry of stale requests, per-endpoint stats, the protocol formatters, the raw packet printer).
 *
 * Input framing: byte 0 picks the protocol the user would pass with -p (0..3 -> raw, redis,
 * memcached, http). The rest is a sequence of frames, each `caplen` (1 byte), `extra` (1 byte: how
 * many more bytes the wire frame had than were captured, as a short snaplen gives), `dt` (1 byte:
 * seconds since the previous frame), then `caplen` bytes of IPv4 packet. Several frames per input are
 * needed because a response only matches a request, and an endpoint is only known, after earlier
 * packets. A fresh sniffer is built per input, so nothing carries over between inputs.
 * sniffer.c is #included for the same reason as in fuzz_pcap.c (its free callbacks are static). */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/log.h"
#include "../src/sniffer.c"

static ssize_t discard(void *cookie, const char *buf, size_t n) {
    (void)cookie; (void)buf;
    return (ssize_t)n;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    /* The program prints a line per packet; keep that out of the fuzzer's console. */
    cookie_io_functions_t io = {NULL, discard, NULL, NULL};
    FILE *sink = fopencookie(NULL, "w", io);
    if (sink) stdout = sink;
    /* tcpkit.c main() does this before capturing. */
    print_redirect(stdout);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const ProtocolType protocols[] = {ProtocolRaw, ProtocolRedis, ProtocolMemcached, ProtocolHTTP};
    struct sniffer *sniffer;
    struct timeval tv = {1000000, 0};
    size_t pos = 1;

    if (size < 1) return -1;
    sniffer = calloc(1, sizeof(*sniffer));
    if (!sniffer) return 0;
    sniffer->protocol = protocols[data[0] & 3];
    sniffer->ascii = data[0] & 4;
    sniffer->threshold = (data[0] & 8) ? 1 : 0;   /* -t: only report slow requests */
    /* Fewer buckets than sniffer_create's 102400: the bucket count only changes how keys spread,
     * and allocating 100k buckets per input would dominate the run time. */
    sniffer->syn_tab = hashtable_create(16);
    sniffer->requests = hashtable_create(1024);
    if (!sniffer->syn_tab || !sniffer->requests || pthread_mutex_init(&sniffer->stats_lock, NULL) != 0) {
        sniffer_destroy(sniffer);
        return 0;
    }
    sniffer->lock_ready = 1;
    sniffer->syn_tab->free = free_stats;
    sniffer->requests->free = free_request;

    while (pos + 3 <= size) {
        int caplen = data[pos], wirelen = caplen + data[pos + 1];
        struct user_packet up;
        unsigned char *ip;
        int ok = -1;

        tv.tv_sec += data[pos + 2];
        pos += 3;
        if (caplen > (int)(size - pos)) caplen = (int)(size - pos), wirelen = caplen;
        /* sniffer.c's packet_handler only goes on from a full struct ip of version 4. */
        if (caplen < (int)sizeof(struct ip)) { pos += caplen; continue; }
        ip = malloc(caplen);
        if (!ip) break;
        memcpy(ip, data + pos, caplen);
        pos += caplen;
        if (IP_V((const struct ip *)ip) == 4) {
            memset(&up, 0, sizeof(up));
            up.size = wirelen;
            if (((const struct ip *)ip)->ip_p == IPPROTO_TCP)
                ok = process_tcp_packet(tv, (const struct ip *)ip, caplen, wirelen, &up);
            else if (((const struct ip *)ip)->ip_p == IPPROTO_UDP)
                ok = process_udp_packet(tv, (const struct ip *)ip, caplen, wirelen, &up);
            if (ok == 0) process_user_packet(sniffer, &up);
        }
        free(ip);
    }
    sniffer_destroy(sniffer);
    return 0;
}
