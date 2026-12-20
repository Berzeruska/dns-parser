#ifndef SNIFFER_H
#define SNIFFER_H

#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define DNS_NAME_MAX 256

/* Cores ANSI para saída no terminal */
#define C_RESET   "\033[0m"
#define C_BOLD    "\033[1m"
#define C_CYAN    "\033[36m"
#define C_MAGENTA "\033[35m"

/* Estrutura que representa um pacote capturado */
typedef struct {
    struct timespec ts;          /* timestamp do pacote */
    char src_ip[16];             /* IP origem (string) */
    char dst_ip[16];             /* IP destino (string) */
    const uint8_t *payload;      /* dados da camada superior (DNS) */
    size_t payload_len;
} Packet;

/* Protótipos das funções auxiliares */
void fmt_ts(const struct timespec *ts, char *buf, size_t bufsz);
void log_json(FILE *fp, const Packet *pkt, const char *type, const char *data);
void analyze_dns(const Packet *pkt, FILE *logfp);
void json_escape(FILE *fp, const char *s);
void sanitize_printable(char *s);

#endif