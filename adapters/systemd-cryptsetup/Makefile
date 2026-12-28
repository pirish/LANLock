CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Werror -fPIC -std=gnu99
LDFLAGS ?= -shared
TARGET := libcryptsetup-token-lanlock.so

.PHONY: all mock clean install

all: $(TARGET)

$(TARGET): libcryptsetup-token-lanlock.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< -lcryptsetup

mock: libcryptsetup-token-lanlock.c mock_libcryptsetup.h
	$(CC) $(CFLAGS) -DLANLOCK_USE_MOCK_CRYPTSETUP $(LDFLAGS) -o $(TARGET) $<

install: $(TARGET)
	install -D -m 0755 $(TARGET) $(DESTDIR)/usr/lib64/cryptsetup/$(TARGET)

clean:
	rm -f $(TARGET) *.o
