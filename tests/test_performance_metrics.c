/*
 * Performance Metrics Test Suite for IFC-refactored ML-KEM
 * 
 * Measures and reports:
 * - Encryption time (encapsulation)
 * - Decryption time (decapsulation)
 * - Key sizes
 * - Ciphertext size
 * - Energy consumption (estimated)
 * - Latency
 * - Memory usage
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <stdint.h>
#include <unistd.h>

/* Include refactored APIs */
#include "../outer_stub/outer_stub_api.h"
#include "../tee_keyvault/tee_keyvault_interface.h"
#include "../tee_keyvault/params.h"

/* Performance measurement utilities */

// Get current time in microseconds
static uint64_t get_time_us(void)
{
  struct timeval tv;
  gettimeofday(&tv, NULL);
  return (uint64_t)tv.tv_sec * 1000000 + (uint64_t)tv.tv_usec;
}

// Get current time in nanoseconds (if available) - kept for future use
#ifdef CLOCK_MONOTONIC
static uint64_t get_time_ns(void)
{
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
  }
  return get_time_us() * 1000;
}
#endif

// Get memory usage in bytes
// Note: ru_maxrss is the maximum resident set size (peak memory usage)
// For current memory usage, we track incremental changes
static size_t get_memory_usage(void)
{
  struct rusage usage;
  if (getrusage(RUSAGE_SELF, &usage) == 0) {
    return usage.ru_maxrss * 1024; // ru_maxrss is in KB on Linux
  }
  return 0;
}

// Get current memory usage (incremental)
static size_t get_current_memory_usage(void)
{
  FILE *f = fopen("/proc/self/status", "r");
  if (f == NULL) {
    return 0;
  }
  
  char line[128];
  size_t vm_rss = 0;
  while (fgets(line, sizeof(line), f)) {
    if (strncmp(line, "VmRSS:", 6) == 0) {
      sscanf(line, "VmRSS: %zu", &vm_rss);
      break;
    }
  }
  fclose(f);
  return vm_rss * 1024; // Convert from KB to bytes
}

// Estimate energy consumption (rough estimate based on CPU cycles)
// This is a simplified model - actual energy depends on CPU architecture
static double estimate_energy_consumption(uint64_t time_us, size_t memory_bytes)
{
  // Rough estimate: assume 1W per 100MB memory + CPU power
  // CPU power estimate: ~10W for active computation
  // This is a very rough approximation
  double memory_power = (memory_bytes / (1024.0 * 1024.0)) * 0.01; // W per 100MB
  double cpu_power = 10.0; // W (rough estimate)
  double total_power = memory_power + cpu_power;
  double time_seconds = time_us / 1000000.0;
  return total_power * time_seconds; // Joules
}

/* Performance test functions */

static void print_separator(void)
{
  printf("============================================================\n");
}

// Helper function for string-based metrics (kept for future use)
__attribute__((unused)) static void print_metric(const char *name, const char *value, const char *unit)
{
  printf("  %-30s: %15s %s\n", name, value, unit);
}

static void print_metric_double(const char *name, double value, const char *unit)
{
  printf("  %-30s: %15.6f %s\n", name, value, unit);
}

static void print_metric_uint64(const char *name, uint64_t value, const char *unit)
{
  printf("  %-30s: %15llu %s\n", name, (unsigned long long)value, unit);
}

static void print_metric_size(const char *name, size_t value, const char *unit)
{
  printf("  %-30s: %15zu %s\n", name, value, unit);
}

/* Test 1: Key Generation Performance */
static int test_keypair_performance(void)
{
  printf("\n");
  print_separator();
  printf("Key Generation Performance Test\n");
  print_separator();
  
  uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES];
  key_id_t key_id = KEY_ID_INVALID;
  
  size_t mem_before = get_current_memory_usage();
  uint64_t start_time = get_time_us();
  
  int ret = mlkem_keypair(pk, &key_id);
  
  uint64_t end_time = get_time_us();
  size_t mem_after = get_current_memory_usage();
  
  if (ret != 0) {
    printf("ERROR: Key generation failed\n");
    return 1;
  }
  
  uint64_t elapsed_us = end_time - start_time;
  size_t mem_used = (mem_after > mem_before) ? (mem_after - mem_before) : 0;
  size_t peak_mem = get_memory_usage();
  
  print_metric_size("Public Key Size", MLKEM_INDCCA_PUBLICKEYBYTES, "bytes");
  print_metric_size("Secret Key Size (stored)", MLKEM_INDCCA_SECRETKEYBYTES, "bytes");
  print_metric_size("Key ID Size", sizeof(key_id_t), "bytes");
  print_metric_uint64("Key Generation Time", elapsed_us, "microseconds");
  print_metric_double("Key Generation Time", elapsed_us / 1000.0, "milliseconds");
  print_metric_double("Key Generation Time", elapsed_us / 1000000.0, "seconds");
  print_metric_size("Memory Delta", mem_used, "bytes");
  print_metric_size("Peak Memory Usage", peak_mem, "bytes");
  print_metric_double("Estimated Energy", estimate_energy_consumption(elapsed_us, peak_mem), "Joules");
  
  return 0;
}

/* Test 2: Encapsulation Performance */
static int test_encapsulation_performance(void)
{
  printf("\n");
  print_separator();
  printf("Encapsulation Performance Test\n");
  print_separator();
  
  uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES];
  uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES];
  key_id_t key_id = KEY_ID_INVALID;
  session_id_t session_id = SESSION_ID_INVALID;
  
  // Generate keypair first
  if (mlkem_keypair(pk, &key_id) != 0) {
    printf("ERROR: Key generation failed\n");
    return 1;
  }
  
  size_t mem_before = get_current_memory_usage();
  uint64_t start_time = get_time_us();
  
  int ret = mlkem_encapsulate(ct, &session_id, pk);
  
  uint64_t end_time = get_time_us();
  size_t mem_after = get_current_memory_usage();
  
  if (ret != 0) {
    printf("ERROR: Encapsulation failed\n");
    return 1;
  }
  
  uint64_t elapsed_us = end_time - start_time;
  size_t mem_used = (mem_after > mem_before) ? (mem_after - mem_before) : 0;
  size_t peak_mem = get_memory_usage();
  
  print_metric_size("Ciphertext Size", MLKEM_INDCCA_CIPHERTEXTBYTES, "bytes");
  print_metric_size("Shared Secret Size (stored)", MLKEM_SSBYTES, "bytes");
  print_metric_size("Session ID Size", sizeof(session_id_t), "bytes");
  print_metric_uint64("Encapsulation Time", elapsed_us, "microseconds");
  print_metric_double("Encapsulation Time", elapsed_us / 1000.0, "milliseconds");
  print_metric_double("Encapsulation Time", elapsed_us / 1000000.0, "seconds");
  print_metric_size("Memory Delta", mem_used, "bytes");
  print_metric_size("Peak Memory Usage", peak_mem, "bytes");
  print_metric_double("Estimated Energy", estimate_energy_consumption(elapsed_us, peak_mem), "Joules");
  print_metric_double("Throughput", (MLKEM_INDCCA_CIPHERTEXTBYTES * 1000000.0) / elapsed_us, "bytes/sec");
  
  return 0;
}

/* Test 3: Decapsulation Performance */
static int test_decapsulation_performance(void)
{
  printf("\n");
  print_separator();
  printf("Decapsulation Performance Test\n");
  print_separator();
  
  uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES];
  uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES];
  key_id_t key_id = KEY_ID_INVALID;
  session_id_t session_id_enc = SESSION_ID_INVALID;
  session_id_t session_id_dec = SESSION_ID_INVALID;
  
  // Generate keypair and encapsulate
  if (mlkem_keypair(pk, &key_id) != 0) {
    printf("ERROR: Key generation failed\n");
    return 1;
  }
  
  if (mlkem_encapsulate(ct, &session_id_enc, pk) != 0) {
    printf("ERROR: Encapsulation failed\n");
    return 1;
  }
  
  size_t mem_before = get_current_memory_usage();
  uint64_t start_time = get_time_us();
  
  int ret = mlkem_decapsulate(&session_id_dec, ct, key_id);
  
  uint64_t end_time = get_time_us();
  size_t mem_after = get_current_memory_usage();
  
  if (ret != 0) {
    printf("ERROR: Decapsulation failed\n");
    return 1;
  }
  
  uint64_t elapsed_us = end_time - start_time;
  size_t mem_used = (mem_after > mem_before) ? (mem_after - mem_before) : 0;
  size_t peak_mem = get_memory_usage();
  
  print_metric_uint64("Decapsulation Time", elapsed_us, "microseconds");
  print_metric_double("Decapsulation Time", elapsed_us / 1000.0, "milliseconds");
  print_metric_double("Decapsulation Time", elapsed_us / 1000000.0, "seconds");
  print_metric_size("Memory Delta", mem_used, "bytes");
  print_metric_size("Peak Memory Usage", peak_mem, "bytes");
  print_metric_double("Estimated Energy", estimate_energy_consumption(elapsed_us, peak_mem), "Joules");
  print_metric_double("Throughput", (MLKEM_INDCCA_CIPHERTEXTBYTES * 1000000.0) / elapsed_us, "bytes/sec");
  
  return 0;
}

/* Test 4: End-to-End Latency */
static int test_end_to_end_latency(void)
{
  printf("\n");
  print_separator();
  printf("End-to-End Latency Test\n");
  print_separator();
  
  uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES];
  uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES];
  key_id_t key_id = KEY_ID_INVALID;
  session_id_t session_id_enc = SESSION_ID_INVALID;
  session_id_t session_id_dec = SESSION_ID_INVALID;
  
  size_t mem_before = get_current_memory_usage();
  uint64_t start_time = get_time_us();
  
  // Full KEM flow
  if (mlkem_keypair(pk, &key_id) != 0) {
    printf("ERROR: Key generation failed\n");
    return 1;
  }
  
  if (mlkem_encapsulate(ct, &session_id_enc, pk) != 0) {
    printf("ERROR: Encapsulation failed\n");
    return 1;
  }
  
  if (mlkem_decapsulate(&session_id_dec, ct, key_id) != 0) {
    printf("ERROR: Decapsulation failed\n");
    return 1;
  }
  
  uint64_t end_time = get_time_us();
  size_t mem_after = get_current_memory_usage();
  
  uint64_t total_latency_us = end_time - start_time;
  size_t total_mem_used = (mem_after > mem_before) ? (mem_after - mem_before) : 0;
  size_t peak_mem = get_memory_usage();
  
  print_metric_uint64("Total Latency", total_latency_us, "microseconds");
  print_metric_double("Total Latency", total_latency_us / 1000.0, "milliseconds");
  print_metric_double("Total Latency", total_latency_us / 1000000.0, "seconds");
  print_metric_size("Total Memory Delta", total_mem_used, "bytes");
  print_metric_size("Peak Memory Usage", peak_mem, "bytes");
  print_metric_double("Total Estimated Energy", estimate_energy_consumption(total_latency_us, peak_mem), "Joules");
  
  return 0;
}

/* Test 5: Multiple Operations Average */
static int test_average_performance(int iterations)
{
  printf("\n");
  print_separator();
  printf("Average Performance Test (%d iterations)\n", iterations);
  print_separator();
  
  uint64_t total_keygen_time = 0;
  uint64_t total_encap_time = 0;
  uint64_t total_decap_time = 0;
  size_t total_memory = 0;
  
  for (int i = 0; i < iterations; i++) {
    uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES];
    uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES];
    key_id_t key_id = KEY_ID_INVALID;
    session_id_t session_id_enc = SESSION_ID_INVALID;
    session_id_t session_id_dec = SESSION_ID_INVALID;
    
    // Key generation
    uint64_t start = get_time_us();
    if (mlkem_keypair(pk, &key_id) != 0) {
      printf("ERROR: Iteration %d key generation failed\n", i);
      return 1;
    }
    uint64_t end = get_time_us();
    total_keygen_time += (end - start);
    
    // Encapsulation
    start = get_time_us();
    if (mlkem_encapsulate(ct, &session_id_enc, pk) != 0) {
      printf("ERROR: Iteration %d encapsulation failed\n", i);
      return 1;
    }
    end = get_time_us();
    total_encap_time += (end - start);
    
    // Decapsulation
    start = get_time_us();
    if (mlkem_decapsulate(&session_id_dec, ct, key_id) != 0) {
      printf("ERROR: Iteration %d decapsulation failed\n", i);
      return 1;
    }
    end = get_time_us();
    total_decap_time += (end - start);
    
    // Track peak memory
    size_t peak = get_memory_usage();
    if (peak > total_memory) {
      total_memory = peak;
    }
    
    // Cleanup
    tee_keyvault_key_delete(key_id);
    tee_keyvault_session_delete(session_id_enc);
    tee_keyvault_session_delete(session_id_dec);
  }
  
  double avg_keygen = total_keygen_time / (double)iterations;
  double avg_encap = total_encap_time / (double)iterations;
  double avg_decap = total_decap_time / (double)iterations;
  
  printf("\nAverage Results:\n");
  print_metric_double("Avg Key Generation Time", avg_keygen / 1000.0, "milliseconds");
  print_metric_double("Avg Encapsulation Time", avg_encap / 1000.0, "milliseconds");
  print_metric_double("Avg Decapsulation Time", avg_decap / 1000.0, "milliseconds");
  print_metric_size("Peak Memory Usage", total_memory, "bytes");
  print_metric_double("Avg Key Gen Energy", estimate_energy_consumption((uint64_t)avg_keygen, total_memory), "Joules");
  print_metric_double("Avg Encaps Energy", estimate_energy_consumption((uint64_t)avg_encap, total_memory), "Joules");
  print_metric_double("Avg Decaps Energy", estimate_energy_consumption((uint64_t)avg_decap, total_memory), "Joules");
  
  return 0;
}

int main(void)
{
  printf("=== ML-KEM IFC Performance Metrics Test Suite ===\n");
  
  int failures = 0;
  
  failures += test_keypair_performance();
  failures += test_encapsulation_performance();
  failures += test_decapsulation_performance();
  failures += test_end_to_end_latency();
  failures += test_average_performance(100);
  
  printf("\n");
  print_separator();
  printf("Summary\n");
  print_separator();
  print_metric_size("Public Key Size", MLKEM_INDCCA_PUBLICKEYBYTES, "bytes");
  print_metric_size("Secret Key Size", MLKEM_INDCCA_SECRETKEYBYTES, "bytes");
  print_metric_size("Ciphertext Size", MLKEM_INDCCA_CIPHERTEXTBYTES, "bytes");
  print_metric_size("Shared Secret Size", MLKEM_SSBYTES, "bytes");
  print_metric_size("Key ID Size", sizeof(key_id_t), "bytes");
  print_metric_size("Session ID Size", sizeof(session_id_t), "bytes");
  
  printf("\n");
  if (failures == 0) {
    printf("All performance tests PASSED\n");
    return 0;
  } else {
    printf("%d test(s) FAILED\n", failures);
    return 1;
  }
}
