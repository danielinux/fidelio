# Linux host test with python-fido2 and the firmware crypto configuration.
TOP := ../..
WOLFSSL := $(TOP)/lib/wolfssl
WOLFCOSE := $(TOP)/lib/wolfcose
PYTHON ?= python3
WC := asn wc_port wolfmath hash memory misc ecc hmac kdf puf logging error \
      coding random aes chacha poly1305 chacha20_poly1305 sha256 sha512 \
      ge_low_mem fe_low_mem ge_operations sp_int sp_c32 ed25519 fe_operations \
      sha3 wc_mldsa
COSE := cbor util alg ecc hdr key struct recipient
SRC := platform.c $(addprefix $(TOP)/src/,ctap2.c u2f.c att.c cred_alg.c cred_store.c) \
       $(patsubst %,$(WOLFSSL)/wolfcrypt/src/%.c,$(WC)) \
       $(patsubst %,$(WOLFCOSE)/src/wolfcose_%.c,$(COSE))
DEFS := -DFIDELIO_BOARD_PICO -DWOLFSSL_USER_SETTINGS -DWOLFCOSE_LEAN \
        -DWOLFCOSE_ENABLE_EDDSA -DWOLFCOSE_ENABLE_MLDSA \
        -DWOLFCOSE_NO_SIGN1 -DWOLFCOSE_NO_ENCRYPT0 -DWOLFCOSE_NO_MAC0 \
        -DWOLFCOSE_NO_SIGN -DWOLFCOSE_NO_ENCRYPT -DWOLFCOSE_NO_MAC

.PHONY: run clean
run: ctap2.so
	$(PYTHON) test_ctap2.py -v

ctap2.so: $(SRC) $(wildcard $(TOP)/src/*.h hardware/*.h pico/*.h) Makefile
	$(CC) -O1 -Wall -fPIC -shared -Wl,-z,defs $(DEFS) -I. -I$(TOP)/src \
	    -I$(WOLFSSL) -I$(WOLFCOSE)/include -I../leak_test/stubs $(SRC) -o $@

clean:
	rm -f ctap2.so
