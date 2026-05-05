/*
 * dns_parser.c — Analisador do protocolo DNS
 * ============================================
 * DNS roda sobre UDP porta 53 (e TCP para respostas > 512 bytes).
 *
 * Estrutura do pacote:
 *   [Header 12B][Questions][Answers][Authority][Additional]
 *
 * Header (12 bytes):
 *   ID(2) Flags(2) QDCount(2) ANCount(2) NSCount(2) ARCount(2)
 *
 * Flags:
 *   bit15     = QR (0=query, 1=response)
 *   bits14-11 = Opcode
 *   bit10     = AA (Authoritative Answer)
 *   bit9      = TC (Truncated)
 *   bit8      = RD (Recursion Desired)
 *   bit7      = RA (Recursion Available)
 *   bits3-0   = RCODE (0=ok, 3=NXDOMAIN)
 *
 * Codificação de nomes (label encoding):
 *   \x03www\x06google\x03com\x00  →  "www.google.com"
 *   Ponteiros: 2 bits altos = 11, restante = offset no pacote.
 *
 * Tipos de registro:
 *   A=1, NS=2, CNAME=5, SOA=6, PTR=12, MX=15, TXT=16, AAAA=28
 */

#include "../include/sniffer.h"
#include <arpa/inet.h>
#include <string.h>

typedef struct __attribute__((packed)) {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
} DnsHdr;

static const char *qtype_str(uint16_t t)
{
    switch (t) {
        case 1:   return "A";
        case 2:   return "NS";
        case 5:   return "CNAME";
        case 6:   return "SOA";
        case 12:  return "PTR";
        case 15:  return "MX";
        case 16:  return "TXT";
        case 28:  return "AAAA";
        case 33:  return "SRV";
        case 255: return "ANY";
        default:  return "?";
    }
}

/*
 * decode_name — decodifica nome DNS com suporte a ponteiros de compressão.
 * Retorna bytes consumidos no ponteiro atual (não conta saltos de ponteiro).
 * Proteção contra loops: máximo de 10 saltos.
 */
static int decode_name(const uint8_t *pkt, size_t plen,
                       const uint8_t *ptr, char *out, size_t outsz)
{
    size_t       pos     = 0;
    int          consumed = 0;
    int          jumped  = 0;
    int          jumps   = 0;
    const uint8_t *p    = ptr;

    while (p < pkt + plen) {
        uint8_t llen = *p;

        if (llen == 0) {
            if (!jumped) consumed++;
            break;
        }

        /* Ponteiro de compressão: bits 7-6 = 11 */
        if ((llen & 0xC0) == 0xC0) {
            if (p + 1 >= pkt + plen) break;
            if (!jumped) consumed += 2;
            uint16_t offset = ((uint16_t)(llen & 0x3F) << 8) | *(p+1);
            if (offset >= (uint16_t)plen) break;
            p = pkt + offset;
            jumped = 1;
            if (++jumps > 10) break;
            continue;
        }

        p++;
        if (!jumped) consumed++;

        if (pos > 0 && pos < outsz - 1) out[pos++] = '.';
        for (uint8_t i = 0; i < llen && p < pkt+plen; i++, p++) {
            if (pos < outsz - 1) out[pos++] = (char)*p;
            if (!jumped) consumed++;
        }
    }

    if (pos < outsz) out[pos] = '\0';
    return consumed;
}

/* ── Formata timestamp para string ──────────────────────────────── */
void fmt_ts(const struct timespec *ts, char *buf, size_t bufsz)
{
    struct tm tm;
    localtime_r(&ts->tv_sec, &tm);
    strftime(buf, bufsz, "%Y-%m-%d %H:%M:%S", &tm);
    size_t len = strlen(buf);
    if (len < bufsz - 4)
        snprintf(buf + len, bufsz - len, ".%03ld", ts->tv_nsec / 1000000);
}

/* ── Log simples em JSON (para análise posterior) ───────────────── */
void log_json(FILE *fp, const Packet *pkt, const char *type, const char *data)
{
    char ts[32];
    fmt_ts(&pkt->ts, ts, sizeof(ts));
    fprintf(fp, "{\"ts\":\"%s\",\"src\":\"%s\",\"dst\":\"%s\","
                "\"type\":\"%s\",\"data\":\"%s\"}\n",
            ts, pkt->src_ip, pkt->dst_ip, type, data);
    fflush(fp);
}

/* ── Analisador principal ────────────────────────────────────────── */
void analyze_dns(const Packet *pkt, FILE *logfp)
{
    if (!pkt->payload || pkt->payload_len < sizeof(DnsHdr)) return;

    const uint8_t *pay  = pkt->payload;
    size_t         plen = pkt->payload_len;
    const DnsHdr  *hdr  = (const DnsHdr *)pay;

    uint16_t flags   = ntohs(hdr->flags);
    uint16_t qdcount = ntohs(hdr->qdcount);
    uint16_t ancount = ntohs(hdr->ancount);
    int      is_res  = (flags >> 15) & 1;
    uint8_t  rcode   = flags & 0x0F;

    char ts[32];
    fmt_ts(&pkt->ts, ts, sizeof(ts));

    const char *rcode_str = "OK";
    if      (rcode == 1) rcode_str = "FORMAT_ERROR";
    else if (rcode == 2) rcode_str = "SERVFAIL";
    else if (rcode == 3) rcode_str = "NXDOMAIN";
    else if (rcode == 5) rcode_str = "REFUSED";

    printf(C_MAGENTA "\n╔══ DNS %-12s %s\n" C_RESET,
           is_res ? "RESPONSE" : "QUERY", ts);
    printf(C_MAGENTA "║" C_RESET " %s → %s  ID=0x%04X",
           pkt->src_ip, pkt->dst_ip, ntohs(hdr->id));
    if (is_res)
        printf("  RCODE=%s", rcode_str);
    printf("\n");

    const uint8_t *ptr = pay + sizeof(DnsHdr);
    char name[DNS_NAME_MAX];

    /* Questions */
    for (uint16_t i = 0; i < qdcount && ptr < pay + plen; i++) {
        int c = decode_name(pay, plen, ptr, name, sizeof(name));
        if (c <= 0) break;
        ptr += c;
        if (ptr + 4 > pay + plen) break;
        uint16_t qtype = ntohs(*(uint16_t *)ptr); ptr += 2;
        ptr += 2; /* qclass */
        printf(C_MAGENTA "║" C_RESET "  ?" C_BOLD " %s" C_RESET
               " [%s]\n", name, qtype_str(qtype));
        if (logfp && !is_res) log_json(logfp, pkt, "DNS_QUERY", name);
    }

    /* Answers */
    for (uint16_t i = 0; i < ancount && ptr + 10 <= pay + plen; i++) {
        int c = decode_name(pay, plen, ptr, name, sizeof(name));
        if (c <= 0) break;
        ptr += c;
        if (ptr + 10 > pay + plen) break;

        uint16_t type  = ntohs(*(uint16_t *)ptr); ptr += 2;
        ptr += 2; /* class */
        uint32_t ttl   = ntohl(*(uint32_t *)ptr);  ptr += 4;
        uint16_t rdlen = ntohs(*(uint16_t *)ptr);  ptr += 2;

        if (ptr + rdlen > pay + plen) break;

        char rdata[512] = {0};
        if (type == 1 && rdlen == 4) {
            snprintf(rdata, sizeof(rdata), "%u.%u.%u.%u",
                     ptr[0], ptr[1], ptr[2], ptr[3]);
        } else if (type == 28 && rdlen == 16) {
            struct in6_addr a6;
            memcpy(&a6, ptr, 16);
            inet_ntop(AF_INET6, &a6, rdata, sizeof(rdata));
        } else if ((type == 5 || type == 2 || type == 12) && rdlen > 0) {
            decode_name(pay, plen, ptr, rdata, sizeof(rdata));
        } else if (type == 16 && rdlen > 0) {
            /* Registro TXT: primeiro byte é o comprimento da string */
            uint8_t tl = ptr[0];
            size_t cp = (tl < rdlen && tl < sizeof(rdata)-1) ? tl : rdlen-1;
            memcpy(rdata, ptr+1, cp);
            rdata[cp] = '\0';
        } else {
            snprintf(rdata, sizeof(rdata), "[%u bytes]", rdlen);
        }

        printf(C_MAGENTA "║" C_RESET "  → " C_BOLD "%s" C_RESET
               " = " C_CYAN "%s" C_RESET " [%s TTL=%us]\n",
               name, rdata, qtype_str(type), ttl);

        if (logfp) log_json(logfp, pkt, "DNS_ANSWER", rdata);
        ptr += rdlen;
    }

    printf(C_MAGENTA "╚══════════════════════════════════════════════\n"
           C_RESET);
}