/*
 * Randombytes stub implementation for testing
 * 
 * WARNING: This is a test-only implementation using a simple PRNG.
 * For production use, replace with a secure random number generator.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Simple test PRNG state */
static uint64_t prng_state = 0x1234567890ABCDEF;

/* Test-only: Simple PRNG for deterministic testing */
void randombytes(uint8_t *out, size_t outlen)
{
  size_t i;
  for (i = 0; i < outlen; i++) {
    /* Simple LCG for testing */
    prng_state = prng_state * 1103515245 + 12345;
    out[i] = (uint8_t)(prng_state >> 24);
  }
}

/* Reset PRNG state for reproducible tests */
void randombytes_reset(void)
{
  prng_state = 0x1234567890ABCDEF;
}
