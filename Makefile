CC ?= cc
CFLAGS = -std=c11 -Wall -Wextra -Werror -pedantic -O2 -Iinclude
SAN_FLAGS = -std=c11 -Wall -Wextra -Werror -pedantic -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -Iinclude

SRCS = src/sha256.c src/cdc.c src/store.c
OBJS = $(SRCS:src/%.c=build/%.o)

.PHONY: all test clean

all: build/cdc-snap

build:
	mkdir -p build

build/%.o: src/%.c | build
	$(CC) $(CFLAGS) -c $< -o $@

build/cdc-snap: $(OBJS) src/main.c | build
	$(CC) $(CFLAGS) $(OBJS) src/main.c -o $@

test: | build
	$(CC) $(SAN_FLAGS) $(SRCS) tests/test_cdc_snapshot.c -o build/test_runner
	./build/test_runner

clean:
	rm -rf build
