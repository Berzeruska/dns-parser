/**
 * main.c - Sniffer DNS usando libpcap
 * Captura pacotes UDP porta 53 e chama analyze_dns()
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pcap.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <net/ethernet.h>
#include <arpa/inet.h>
#include "../include/sniffer.h"

#define DNS_PORT 53
#define SNAPLEN 65535
#define TIMEOUT_MS 1000

static void packet_handler(u_char *user, const struct pcap_pkthdr *hdr,
                           const u_char *packet)
{
    FILE *logfp = (FILE *)user;
    struct ether_header *eth;
    struct ip *ip_hdr;
    struct udphdr *udp_hdr;
    const u_char *payload;
    int ip_header_len;

    eth = (struct ether_header *)packet;
    if (ntohs(eth->ether_type) != ETHERTYPE_IP)
        return;

    /* Tudo que vem do pacote é dado de terceiros: confira contra o que foi
       capturado (caplen) antes de ler, nunca contra o que o pacote diz. */
    size_t caplen = hdr->caplen;
    if (caplen < sizeof(struct ether_header) + sizeof(struct ip))
        return;

    ip_hdr = (struct ip *)(packet + sizeof(struct ether_header));
    ip_header_len = ip_hdr->ip_hl * 4;
    if (ip_header_len < 20 ||
        caplen < sizeof(struct ether_header) + (size_t)ip_header_len + sizeof(struct udphdr))
        return;

    if (ip_hdr->ip_p != IPPROTO_UDP)
        return;

    udp_hdr = (struct udphdr *)((u_char *)ip_hdr + ip_header_len);
    uint16_t src_port = ntohs(udp_hdr->uh_sport);
    uint16_t dst_port = ntohs(udp_hdr->uh_dport);

    if (src_port != DNS_PORT && dst_port != DNS_PORT)
        return;

    payload = (u_char *)udp_hdr + sizeof(struct udphdr);
    int payload_len = (int)ntohs(udp_hdr->uh_ulen) - (int)sizeof(struct udphdr);
    size_t captured = caplen - (size_t)(payload - packet);
    if (payload_len <= 0)
        return;
    if ((size_t)payload_len > captured)   /* uh_ulen mente: usa só o capturado */
        payload_len = (int)captured;

    Packet pkt;
    pkt.ts.tv_sec = hdr->ts.tv_sec;
    pkt.ts.tv_nsec = hdr->ts.tv_usec * 1000;  // pcap dá microssegundos
    strcpy(pkt.src_ip, inet_ntoa(ip_hdr->ip_src));
    strcpy(pkt.dst_ip, inet_ntoa(ip_hdr->ip_dst));
    pkt.payload = payload;
    pkt.payload_len = payload_len;

    analyze_dns(&pkt, logfp);
}

int main(int argc, char *argv[])
{
    char *dev = NULL;
    int opt;
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    struct bpf_program fp;
    char filter_exp[] = "udp port 53";
    bpf_u_int32 net, mask;

    while ((opt = getopt(argc, argv, "i:h")) != -1) {
        switch (opt) {
            case 'i':
                dev = optarg;
                break;
            default:
                fprintf(stderr, "Uso: %s -i <interface>\n", argv[0]);
                return EXIT_FAILURE;
        }
    }
    if (dev == NULL) {
        fprintf(stderr, "Interface não especificada. Use -i eth0 (ou wlan0, ens33...)\n");
        return EXIT_FAILURE;
    }

    if (pcap_lookupnet(dev, &net, &mask, errbuf) == -1) {
        fprintf(stderr, "pcap_lookupnet falhou: %s\n", errbuf);
        net = mask = 0;
    }

    handle = pcap_open_live(dev, SNAPLEN, 1, TIMEOUT_MS, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Erro ao abrir %s: %s\n", dev, errbuf);
        return EXIT_FAILURE;
    }

    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        fprintf(stderr, "Erro na compilação do filtro: %s\n", pcap_geterr(handle));
        pcap_close(handle);
        return EXIT_FAILURE;
    }
    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "Erro ao aplicar filtro: %s\n", pcap_geterr(handle));
        pcap_freecode(&fp);
        pcap_close(handle);
        return EXIT_FAILURE;
    }
    pcap_freecode(&fp);

    system("mkdir -p logs");
    FILE *logfp = fopen("logs/dns.log", "a");
    if (!logfp) {
        perror("fopen logs/dns.log");
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    printf("Escutando em %s, porta UDP 53... (Ctrl+C para parar)\n", dev);
    pcap_loop(handle, 0, packet_handler, (u_char *)logfp);

    fclose(logfp);
    pcap_close(handle);
    return 0;
}