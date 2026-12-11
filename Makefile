CC ?= cc
CFLAGS ?= -O2 -g
WARNINGS = -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Werror
SANITIZE = -fsanitize=address,undefined -fno-omit-frame-pointer
LIBRARY = src/pcap.c src/table.c src/detect.c
HEADERS = src/pcap.h src/table.h src/detect.h

pcapscope: src/main.c $(LIBRARY) $(HEADERS)
	$(CC) $(CFLAGS) $(WARNINGS) -o $@ src/main.c $(LIBRARY)

run-tests: tests/test.c $(LIBRARY) $(HEADERS)
	$(CC) $(CFLAGS) $(WARNINGS) $(SANITIZE) -o $@ tests/test.c $(LIBRARY)

test: run-tests
	./run-tests

clean:
	rm -f pcapscope run-tests

.PHONY: test clean
