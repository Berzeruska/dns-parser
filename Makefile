CC = gcc
CFLAGS = -Wall -Wextra -Iinclude -O2
LDFLAGS = -lpcap

SRC_DIR = src
BUILD_DIR = build
BIN = dns-parser

SRCS = $(wildcard $(SRC_DIR)/*.c)
OBJS = $(SRCS:$(SRC_DIR)/%.c=$(BUILD_DIR)/%.o)

.PHONY: all clean run test

all: $(BIN)

$(BIN): $(OBJS)
	$(CC) $^ -o $@ $(LDFLAGS)

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

clean:
	rm -rf $(BUILD_DIR) $(BIN)

run: $(BIN)
	sudo ./$(BIN) -i $(INTERFACE)

# Testes sem libpcap e sem rede, com AddressSanitizer e UBSan ligados.
test:
	$(CC) -Wall -Wextra -Iinclude -g -fsanitize=address,undefined -fno-sanitize-recover=all \
		src/dns_parser.c tests/test_dns.c -o build_test_dns
	./build_test_dns
