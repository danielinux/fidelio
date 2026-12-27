# Host-side regression test for the CTAP2 COSE_Key wire format.
#
# Fidelio used to encode and parse COSE_Key maps by hand; that code is now
# wolfCOSE. Every credential already registered with a device depends on the
# encoding not changing, so this test pins it: it compares wolfCOSE's output
# byte-for-byte against the original hand-rolled encoder, checks the exact
# CTAP2 canonical layout, and asserts that encoding from a key which still
# holds its private scalar never serialises that scalar.
#
#   make -C tests run

TOP      := $(CURDIR)/..
WOLFSSL  := $(TOP)/lib/wolfssl
WOLFCOSE := $(TOP)/lib/wolfcose

CC      ?= gcc
CFLAGS  := -O1 -Wall -DWOLFSSL_USER_SETTINGS -DNO_PWDBASED -DNO_PKCS8 \
           -DNO_PKCS12 -I$(CURDIR) -I$(WOLFSSL) -I$(WOLFCOSE)/include

WC_SRC  := ecc sp_c32 sp_int wolfmath memory random hash sha256 hmac \
           error logging wc_port asn coding kdf aes
SRC     := cose_wire_test.c \
           $(WOLFCOSE)/src/wolfcose_cbor.c $(WOLFCOSE)/src/wolfcose_util.c \
           $(WOLFCOSE)/src/wolfcose_alg.c $(WOLFCOSE)/src/wolfcose_ecc.c \
           $(WOLFCOSE)/src/wolfcose_hdr.c $(WOLFCOSE)/src/wolfcose_key.c \
           $(WOLFCOSE)/src/wolfcose_struct.c $(WOLFCOSE)/src/wolfcose_recipient.c \
           $(patsubst %,$(WOLFSSL)/wolfcrypt/src/%.c,$(WC_SRC))

all: cose_wire_test

cose_wire_test: $(SRC) user_settings.h Makefile
	$(CC) $(CFLAGS) -o $@ $(SRC)

run: cose_wire_test
	./cose_wire_test
	$(MAKE) att_test

# att_test: the per-registration attestation key and the on-device certificate
# (src/att.c). Needs a host wolfSSL with certificate generation: a build with
# --enable-certgen --enable-certext plus -DWOLFSSL_EKU_OID
# -DHAVE_OID_ENCODING. Skipped when absent. Check key separation, certificate
# profile, self-signatures and agreement with the actual signing key.
WOLFSSL_CERTGEN_SRC   ?= /tmp/wolfssl-certgen

att_test:
	@if [ -f "$(WOLFSSL_CERTGEN_SRC)/src/.libs/libwolfssl.a" ]; then \
		set -e; \
		TMP=$$(mktemp -d); \
		trap 'rm -rf $$TMP' EXIT; \
		cp $(TOP)/src/att.c $(TOP)/src/att.h $$TMP/; \
		printf '#ifndef DEVICE_STATE_H\n#define DEVICE_STATE_H\n#include <stdint.h>\nconst uint8_t *device_get_secret(void);\n#endif\n' > $$TMP/device_state.h; \
		$(CC) -Wall -Wextra -DWOLFSSL_USE_OPTIONS_H -DForceZero=wc_ForceZero \
			-I"$(WOLFSSL_CERTGEN_SRC)" -I$$TMP att_test.c $$TMP/att.c \
			"$(WOLFSSL_CERTGEN_SRC)/src/.libs/libwolfssl.a" -o $$TMP/att_test; \
		(cd $$TMP && ./att_test); \
		for c in att_test_cert att_test_cert_rotated; do \
			openssl x509 -in $$TMP/$$c.der -inform der -out $$TMP/$$c.pem; \
			openssl x509 -in $$TMP/$$c.pem -noout -ext basicConstraints | \
				grep -Eq '^[[:space:]]*CA:FALSE[[:space:]]*$$' || { \
					echo "att_test: $$c must include Basic Constraints CA:FALSE" >&2; \
					exit 1; \
				}; \
			openssl verify -check_ss_sig -CAfile $$TMP/$$c.pem $$TMP/$$c.pem > /dev/null; \
			openssl x509 -in $$TMP/$$c.pem -noout -pubkey | \
				openssl ec -pubin -outform der -conv_form uncompressed 2>/dev/null | \
				tail -c 65 > $$TMP/$$c.pub; \
			case "$$c" in \
				*_rotated) want=$$TMP/att_test_pub_rotated.bin ;; \
				*)         want=$$TMP/att_test_pub.bin ;; \
			esac; \
			cmp $$TMP/$$c.pub $$want; \
		done; \
		echo "att_test: certificates parse, self-signatures verify, keys match"; \
	else \
		echo "att_test: SKIPPED (no certgen host wolfSSL at $(WOLFSSL_CERTGEN_SRC); set WOLFSSL_CERTGEN_SRC)"; \
	fi

check: run
	$(MAKE) -C leak_test run
	$(MAKE) -C ctap2 run

clean:
	rm -f cose_wire_test
	$(MAKE) -C leak_test clean
	$(MAKE) -C ctap2 clean

.PHONY: all run check clean att_test
