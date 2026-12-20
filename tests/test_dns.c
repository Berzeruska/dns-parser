/*
 * test_dns.c: testes do analisador, sem libpcap e sem rede.
 *
 * 1. Um TXT malicioso (aspas, quebra de linha, ESC) não quebra o log JSON.
 * 2. Ponteiro de compressão em laço não trava o programa.
 * 3. Milhares de pacotes aleatórios e truncados: rodando com
 *    -fsanitize=address,undefined, qualquer leitura fora do buffer derruba o teste.
 *
 * Rodar: make test
 */
#include "../include/sniffer.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

#define OK(msg) fprintf(stderr, "%s\n", msg)

static Packet make_pkt(const uint8_t *buf, size_t len)
{
    Packet p;
    memset(&p, 0, sizeof(p));
    strcpy(p.src_ip, "10.0.0.1");
    strcpy(p.dst_ip, "10.0.0.2");
    p.payload = buf;
    p.payload_len = len;
    return p;
}

/* Lê o log inteiro de um FILE* temporário. */
static char *slurp(FILE *fp)
{
    static char out[8192];
    rewind(fp);
    size_t n = fread(out, 1, sizeof(out) - 1, fp);
    out[n] = '\0';
    return out;
}

static void test_txt_malicioso_nao_quebra_o_json(void)
{
    /* Resposta: 0 perguntas, 1 resposta TXT com o nome "a" */
    const char evil[] = "x\"},{\"type\":\"FORJADO\n\x1b[31m";
    uint8_t pkt[512];
    size_t n = 0;
    const uint8_t hdr[12] = {0x12,0x34, 0x81,0x80, 0,0, 0,1, 0,0, 0,0};
    memcpy(pkt, hdr, 12); n = 12;
    pkt[n++] = 1; pkt[n++] = 'a'; pkt[n++] = 0;          /* nome "a" */
    pkt[n++] = 0; pkt[n++] = 16;                          /* tipo TXT */
    pkt[n++] = 0; pkt[n++] = 1;                           /* classe IN */
    pkt[n++] = 0; pkt[n++] = 0; pkt[n++] = 0; pkt[n++] = 60; /* TTL */
    uint8_t tl = (uint8_t)strlen(evil);
    pkt[n++] = 0; pkt[n++] = (uint8_t)(tl + 1);           /* rdlen */
    pkt[n++] = tl;
    memcpy(pkt + n, evil, tl); n += tl;

    FILE *log = tmpfile();
    Packet p = make_pkt(pkt, n);
    analyze_dns(&p, log);
    char *s = slurp(log);
    fclose(log);

    /* uma única linha, sem o tipo forjado como chave de verdade */
    assert(strchr(s, '\n') == s + strlen(s) - 1);
    assert(strstr(s, "\"type\":\"DNS_ANSWER\""));
    assert(strstr(s, "\\\"type\\\":\\\"FORJADO"));   /* a aspa foi escapada */
    assert(strstr(s, "\\u000a") && strstr(s, "\\u001b"));
    OK("ok  TXT malicioso vira texto escapado, não JSON novo");
}

static void test_ponteiro_em_laco_termina(void)
{
    /* Pergunta cujo nome é um ponteiro para si mesmo (offset 12). */
    const uint8_t pkt[] = {0,1, 0x01,0x00, 0,1, 0,0, 0,0, 0,0, 0xC0,12, 0,1, 0,1};
    Packet p = make_pkt(pkt, sizeof(pkt));
    analyze_dns(&p, NULL);
    OK("ok  ponteiro de compressão em laço termina");
}

static void test_pacotes_aleatorios_e_truncados(void)
{
    srand(42);
    uint8_t *buf;
    for (int i = 0; i < 20000; i++) {
        size_t len = (size_t)(rand() % 300);
        buf = malloc(len ? len : 1);       /* buffer exato: o ASan pega 1 byte além */
        for (size_t j = 0; j < len; j++) buf[j] = (uint8_t)rand();
        if (len >= 12 && (i & 1)) {        /* metade com cabeçalho plausível */
            buf[4] = 0; buf[5] = 1 + rand() % 3;
            buf[6] = 0; buf[7] = rand() % 4;
        }
        Packet p = make_pkt(buf, len);
        analyze_dns(&p, NULL);
        free(buf);
    }
    OK("ok  20.000 pacotes aleatórios sem leitura fora do buffer");
}

int main(void)
{
    /* a saída colorida do analisador vai para /dev/null; só os "ok" aparecem */
    if (!freopen("/dev/null", "w", stdout)) return 1;
    test_txt_malicioso_nao_quebra_o_json();
    test_ponteiro_em_laco_termina();
    test_pacotes_aleatorios_e_truncados();
    return 0;
}
