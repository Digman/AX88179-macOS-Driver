CC ?= clang
VERSION := $(shell cat VERSION)
CPPFLAGS += -DAX88179_VERSION='"$(VERSION)"'
CFLAGS ?= -O2 -Wall -Wextra -Werror=unguarded-availability -mmacosx-version-min=14.0 -arch arm64 -arch x86_64
LDFLAGS = -framework IOKit -framework IOUSBHost -framework CoreFoundation -framework SystemConfiguration -lpthread

TARGET = ax88179_driver
TOOL_MII = tools/dump_mii
PLIST = local.ax88179.driver.plist
TESTS = tests/test_driver tests/test_lifecycle tests/test_network tests/test_diagnostic tests/test_usb

.PHONY: all clean run tools test test-rx-depths bench-rx package install uninstall

all: $(TARGET)

$(TARGET): ax88179_driver.c ax88179_usb.h Makefile VERSION
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(LDFLAGS) -o $@

tools: $(TOOL_MII)

$(TOOL_MII): tools/dump_mii.c ax88179_usb.h Makefile
	$(CC) $(CFLAGS) $< $(LDFLAGS) -o $@

run: $(TARGET)
	sudo ./$(TARGET)

install: $(TARGET)
	sudo /bin/bash tools/service.sh install

uninstall: $(TARGET)
	sudo /bin/bash tools/service.sh uninstall

tests/%: tests/%.c ax88179_driver.c tools/dump_mii.c ax88179_usb.h
	$(CC) $(CPPFLAGS) -O1 -g -Wall -Wextra -Werror=unguarded-availability -mmacosx-version-min=14.0 -fsanitize=address,undefined $< $(LDFLAGS) -o $@

test: $(TESTS)
	@for test in $(TESTS); do ./$$test || exit $$?; done
	bash tests/test_service.sh
	bash tests/test_package.sh
	@for file in Install.command Uninstall.command tools/*.sh tests/*.sh; do bash -n "$$file" || exit $$?; done
	plutil -lint services/$(PLIST)

# Each depth gets a fresh native binary. Leave the universal driver and test targets intact.
test-rx-depths: RX_CHECK = -O1 -fsanitize=address,undefined tests/test_driver.c
bench-rx: RX_CHECK = -O2 tests/bench_rx.c
test-rx-depths bench-rx:
	@set -eu; dir=$$(mktemp -d "$${TMPDIR:-/tmp}/ax88179-depths.XXXXXX"); \
	trap 'rm -f "$${dir:?}/rx"; rmdir "$$dir"' EXIT; \
	for depth in 4 6 8; do \
		echo "$@ depth=$$depth"; \
		$(CC) $(CPPFLAGS) -DUSB_RX_DEPTH=$$depth -Wall -Wextra -Werror=unguarded-availability \
			-mmacosx-version-min=14.0 $(RX_CHECK) \
			$(LDFLAGS) -o "$$dir/rx"; \
		"$$dir/rx"; \
	done

package: $(TARGET)
	/bin/bash tools/package.sh

clean:
	rm -f $(TARGET) $(TOOL_MII) $(TESTS)
	rm -rf $(addsuffix .dSYM,$(TESTS))
