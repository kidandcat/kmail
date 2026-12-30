KERN ?= $(shell python3 -c 'import os,shutil;p=shutil.which("kern");print(os.path.realpath(p) if p else "kern")' 2>/dev/null || printf kern)
KERN_FLAGS ?= -Werror
CC ?= clang
C_STRICT_FLAGS := -std=c99 -O2 -Wall -Wextra -Wconversion -Wsign-conversion -Wstrict-prototypes -Wold-style-definition -pedantic -Werror
BUILD := build

.PHONY: all check fmt test interop crash-test linux-c clean

all: $(BUILD)/kernite-mail

$(BUILD):
	@mkdir -p $(BUILD)

$(BUILD)/kernite-mail: src/*.kn | $(BUILD)
	$(KERN) build $(KERN_FLAGS) src/main.kn -o $(BUILD)/kernite-mail.c
	$(CC) $(C_STRICT_FLAGS) $(BUILD)/kernite-mail.c -o $(BUILD)/kernite-mail -lm -lpthread

check:
	@for f in src/*.kn tests/*.kn; do \
		$(KERN) check --json $(KERN_FLAGS) "$$f" || exit 1; \
	done

fmt:
	$(KERN) fmt -w src/*.kn tests/*.kn

test: $(BUILD)/kernite-mail
	@for t in unit_test fuzz_test; do \
		$(KERN) build $(KERN_FLAGS) tests/$$t.kn -o $(BUILD)/$$t.c && \
		$(CC) $(C_STRICT_FLAGS) $(BUILD)/$$t.c -o $(BUILD)/$$t -lm -lpthread && \
		./$(BUILD)/$$t || exit 1; \
	done

interop: $(BUILD)/kernite-mail
	./tests/interop/run_interop.sh

crash-test: $(BUILD)/kernite-mail
	./tests/interop/crash_test.sh

linux-c: | $(BUILD)
	@mkdir -p $(BUILD)/linux
	$(KERN) emit-c $(KERN_FLAGS) src/main.kn -o $(BUILD)/linux/kernite-mail_linux.c
	$(KERN) emit-c $(KERN_FLAGS) tests/unit_test.kn -o $(BUILD)/linux/unit_test_linux.c
	$(KERN) emit-c $(KERN_FLAGS) tests/fuzz_test.kn -o $(BUILD)/linux/fuzz_test_linux.c

clean:
	rm -rf $(BUILD)
