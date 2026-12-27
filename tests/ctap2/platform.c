/* Host-only adapters. No USB device or persistent storage is accessed. */
#include <assert.h>
#include <string.h>
#include <sys/random.h>
#include "hardware/flash.h"
#include "pico/stdlib.h"
#include "device_state.h"
#include "indicator.h"
#include "puf_sram.h"
#include "flash_rt.h"
#include "fdo.h"

_Alignas(8) uint8_t test_flash[2u * 1024u * 1024u];
static uint8_t secret[32];
uint64_t test_time_us;
int test_touch = 1;
int test_partial_write;

void test_reset_seed(void) { memset(secret, 0, sizeof(secret)); }

uint64_t time_us_64(void) { return test_time_us; }
const uint8_t *puf_master_secret(void) { return secret; }
int custom_random_seed(unsigned char *out, unsigned int n)
{
    return getrandom(out, n, 0) == n ? 0 : -1;
}
void fidelio_flash_erase(uint32_t off, uint32_t len)
{
    assert((size_t)off + len <= sizeof(test_flash));
    memset(test_flash + off, 0xff, len);
}
void fidelio_flash_program(uint32_t off, const void *buf, uint32_t len)
{
    assert((size_t)off + len <= sizeof(test_flash));
    if (test_partial_write && len > FLASH_SECTOR_SIZE) {
        len = FLASH_SECTOR_SIZE;
        test_partial_write = 0;
    }
    memcpy(test_flash + off, buf, len);
}
bool indicator_wait_for_button(uint16_t r, uint16_t g, uint16_t b)
{
    (void)r; (void)g; (void)b;
    return test_touch != 0;
}
void fdo_init(void) {}
void fdo_reset(void) {}
int puf_rotate_salt(void) { return custom_random_seed(secret, sizeof(secret)); }

/* Capture each frame until the test host acknowledges it. */
uint8_t test_report[64];
int test_report_pending;

int tud_hid_report(uint8_t instance, void *report, uint16_t len)
{
    (void)instance;
    assert(len == sizeof(test_report) && !test_report_pending);
    memcpy(test_report, report, len);
    test_report_pending = 1;
    return 0;
}
void indicator_set(uint16_t r, uint16_t g, uint16_t b) { (void)r; (void)g; (void)b; }
void indicator_set_idle(void) {}
void puf_factory_erase(void) {}
void watchdog_reboot(uint32_t a, uint32_t b, uint32_t c) { (void)a; (void)b; (void)c; }
