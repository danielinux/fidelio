#pragma once
#include <stdint.h>
extern uint8_t test_flash[2u*1024u*1024u];
#define XIP_BASE ((uintptr_t)test_flash)
#define FLASH_PAGE_SIZE 256
#define FLASH_SECTOR_SIZE 4096
