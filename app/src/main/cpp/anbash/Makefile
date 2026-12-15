CC      ?= gcc
CFLAGS  ?= -std=c11 -O2 -Wall -Wextra -Wno-unused-parameter -D_POSIX_C_SOURCE=200809L
INC     := -Iinclude
SRC     := src/util.c src/lexer.c src/parser.c src/exec.c src/builtin.c src/lineedit.c src/android.c src/selapi.c src/rga.c src/bridge.c src/main.c
OBJ     := $(SRC:.c=.o)
BIN     := anbash

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ)

%.o: %.c include/anbash.h
	$(CC) $(CFLAGS) $(INC) -c -o $@ $<

test: $(BIN)
	python3 tests/run_tests.py

clean:
	rm -f $(OBJ) $(BIN)

.PHONY: all test clean
