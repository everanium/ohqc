# Builds the C99 GF(2)[X]/(X^n - 1), GF(2^8), Reed-Solomon, and Dup_m-RM(1,7) verifier.
BUILD ?= ../build
CFLAGS ?= -std=c99 -O3 -Wall -Wextra -Wpedantic

$(BUILD)/gf2_poly_check: gf2_poly_check.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@.tmp gf2_poly_check.c -lm && mv $@.tmp $@

.PHONY: clean
clean:
	rm -f $(BUILD)/gf2_poly_check
