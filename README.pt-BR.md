# DNS Parser – Sniffer e analisador de protocolo DNS

[🇺🇸 Read in English](README.md)

![License](https://img.shields.io/badge/license-MIT-blue.svg)

Analisador de pacotes DNS escrito em C.  
Decodifica consultas e respostas DNS, suporta compressão de nomes (ponteiros), tipos comuns de registro (A, AAAA, CNAME, TXT, etc.) e gera saída colorida no terminal com logs em JSON.

---

## ✨ Funcionalidades

- Captura pacotes UDP na porta 53 usando `libpcap`
- Decodifica cabeçalho DNS, perguntas (questions) e respostas (answers)
- Suporte a compressão DNS (ponteiros) com proteção contra loops
- Reconhece os tipos de registro: A, AAAA, CNAME, NS, MX, TXT, SOA, PTR, SRV
- Exibe TTL e dados (endereços IPv4/IPv6, domínios, strings TXT)
- Código de retorno (RCODE) legível (OK, NXDOMAIN, SERVFAIL, ...)
- Logs em JSON (consultas e respostas) para integração com outras ferramentas
- Saída colorida no terminal (opcional)

---

## 🛠️ Pré‑requisitos

- Linux (testado em Ubuntu/Debian) ou WSL2
- Bibliotecas de desenvolvimento:
  - `libpcap-dev`
  - `build-essential` (gcc, make)

Instalação no Ubuntu/Debian:

```bash
sudo apt update
sudo apt install build-essential libpcap-dev
```

## 🚀 Compilar e rodar

```bash
make
sudo ./dns-parser -i eth0        # ou: make run INTERFACE=eth0
```

A captura exige root (ou `CAP_NET_RAW`). Em outro terminal, um `dig example.com` aparece no rastro. O log em JSON (uma linha por evento) vai para `logs/dns.log`.

## 🧪 Testes

```bash
make test    # sem libpcap e sem rede; compilado com AddressSanitizer e UBSan
```

- Um TXT malicioso (aspas, quebra de linha, ESC) continua texto escapado e não forja linhas no log JSON
- Ponteiro de compressão apontando para si mesmo termina
- 20.000 pacotes aleatórios e truncados sem nenhuma leitura fora do buffer

## ⚠️ Limites conhecidos

- Só IPv4 sobre Ethernet (sem transporte IPv6, sem VLAN)
- Só UDP: DNS sobre TCP (respostas acima de 512 bytes, transferência de zona) não é remontado
- Seções de autoridade e adicionais são contadas, mas não exibidas

## 📄 Licença

[MIT](LICENSE)
