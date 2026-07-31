CC = cc
CFLAGS = -O3 -std=c11 -Wall -Wextra -Wno-unused-parameter -arch arm64
LDFLAGS = -framework CoreFoundation

SOURCES = sm3_baseline.c sm3_arm64_neon.c main.c
TARGET = sm3_arm64_test

.PHONY: all clean run

all: $(TARGET)

$(TARGET): $(SOURCES) sm3_baseline.h sm3_arm64_neon.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(SOURCES)

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
