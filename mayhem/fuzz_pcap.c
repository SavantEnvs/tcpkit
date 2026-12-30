/* Whole-pipeline target: a pcap capture file -> pcap_loop -> sniffer.c's packet_handler (link-layer
 * switch, IPv4 check, TCP/UDP header validation) -> process_user_packet (request/response matching,
 * hashtable, protocol formatters, stats).
 *
 * Input framing: byte 0 picks the protocol the user would pass with -p (bits 0-1: raw, redis,
 * memcached, http) and the -a / -t options (bits 2 and 3); the rest is the capture file exactly as `tcpkit -r` would read it.
 * sniffer.c is #included because packet_handler is static. */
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
    /* fmemopen cannot map an empty buffer; and a capture needs at least a file header. */
    if (size < 2) return -1;
    static const ProtocolType protocols[] = {ProtocolRaw, ProtocolRedis, ProtocolMemcached, ProtocolHTTP};
    char err[PCAP_ERRBUF_SIZE];
    struct sniffer *sniffer;
    FILE *fp;
    pcap_t *pcap;

    /* Same state sniffer_create builds for an offline capture without a script or filter. */
    sniffer = calloc(1, sizeof(*sniffer));
    if (!sniffer) return 0;
    sniffer->protocol = protocols[data[0] & 3];
    sniffer->ascii = data[0] & 4;
    sniffer->threshold = (data[0] & 8) ? 1 : 0;   /* -t: only report slow requests */
    sniffer->syn_tab = hashtable_create(16);
    /* sniffer_create uses 102400 buckets; the count only changes how keys spread, and allocating it
     * per input cost ~3k exec/s. */
    sniffer->requests = hashtable_create(1024);
    if (!sniffer->syn_tab || !sniffer->requests || pthread_mutex_init(&sniffer->stats_lock, NULL) != 0) {
        sniffer_destroy(sniffer);
        return 0;
    }
    sniffer->lock_ready = 1;
    sniffer->syn_tab->free = free_stats;
    sniffer->requests->free = free_request;

    fp = fmemopen((void *)(data + 1), size - 1, "r");
    if (!fp) { sniffer_destroy(sniffer); return 0; }
    pcap = pcap_fopen_offline(fp, err);
    if (!pcap) {
        fclose(fp);
        sniffer_destroy(sniffer);
        return -1;
    }
    sniffer->pcap = pcap;
    sniffer_run(sniffer);
    sniffer_destroy(sniffer);
    return 0;
}
