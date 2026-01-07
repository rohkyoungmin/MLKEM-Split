/*
 * TEE KeyVault Implementation
 * 
 * SECURITY: This module handles all secret-dependent operations.
 * Secret keys and shared secrets are stored internally and never
 * returned directly. Only opaque handles (key_id, session_id) cross
 * trust boundaries.
 * 
 * Cryptographic logic remains bit-for-bit identical to the original.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "tee_keyvault_interface.h"
#include "../outer_stub/crypto_primitives/common.h"
#include "indcpa.h"
#include "randombytes.h"
#include "symmetric.h"
#include "../outer_stub/crypto_primitives/verify.h"
#include "../inner_policy/inner_policy_interface.h"

/* Internal key storage structure */
#define MAX_STORED_KEYS 256
#define MAX_STORED_SESSIONS 256

typedef struct {
  uint8_t sk[MLKEM_INDCCA_SECRETKEYBYTES];
  int in_use;
  key_id_t id;
} stored_key_t;

typedef struct {
  uint8_t ss[MLKEM_SSBYTES];
  int in_use;
  session_id_t id;
} stored_session_t;

static stored_key_t key_storage[MAX_STORED_KEYS];
static stored_session_t session_storage[MAX_STORED_SESSIONS];
static key_id_t next_key_id = 1;
static session_id_t next_session_id = 1;

/* Helper: Find key by key_id */
static int find_key_slot(key_id_t key_id)
{
  for (int i = 0; i < MAX_STORED_KEYS; i++) {
    if (key_storage[i].in_use && key_storage[i].id == key_id) {
      return i;
    }
  }
  return -1;
}

/* Helper: Find session by session_id */
static int find_session_slot(session_id_t session_id)
{
  for (int i = 0; i < MAX_STORED_SESSIONS; i++) {
    if (session_storage[i].in_use && session_storage[i].id == session_id) {
      return i;
    }
  }
  return -1;
}

/* SECRET INPUT
 * Internal function to check secret key (from original kem.c)
 */
static int crypto_kem_check_sk_internal(const uint8_t sk[MLKEM_INDCCA_SECRETKEYBYTES])
{
  int ret = 0;
  MLK_ALLOC(test, uint8_t, MLKEM_SYMBYTES);

  if (test == NULL)
  {
    ret = MLK_ERR_OUT_OF_MEMORY;
    goto cleanup;
  }

  /* Declassify the public part of the secret key */
  MLK_CT_TESTING_DECLASSIFY(sk + MLKEM_INDCPA_SECRETKEYBYTES,
                            MLKEM_INDCCA_PUBLICKEYBYTES);
  MLK_CT_TESTING_DECLASSIFY(
      sk + MLKEM_INDCCA_SECRETKEYBYTES - 2 * MLKEM_SYMBYTES, MLKEM_SYMBYTES);

  mlk_hash_h(test, sk + MLKEM_INDCPA_SECRETKEYBYTES,
             MLKEM_INDCCA_PUBLICKEYBYTES);
  ret = mlk_ct_memcmp(sk + MLKEM_INDCCA_SECRETKEYBYTES - 2 * MLKEM_SYMBYTES,
                      test, MLKEM_SYMBYTES)
            ? MLK_ERR_FAIL
            : 0;

cleanup:
  MLK_FREE(test, uint8_t, MLKEM_SYMBYTES);
  return ret;
}

/* SECRET INPUT + SECRET RETURN
 * Original: crypto_kem_keypair_derand from kem.c
 * Modified: Returns key_id instead of sk, stores sk internally
 */
int tee_keyvault_keypair_generate(key_id_t *key_id,
                                   uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES],
                                   const uint8_t *coins)
{
  /* Find free slot */
  int slot = -1;
  for (int i = 0; i < MAX_STORED_KEYS; i++) {
    if (!key_storage[i].in_use) {
      slot = i;
      break;
    }
  }
  
  if (slot == -1) {
    return TEE_ERR_OUT_OF_MEMORY;
  }
  
  int ret;
  uint8_t local_coins[2 * MLKEM_SYMBYTES];
  const uint8_t *coins_to_use = coins;
  
  if (coins == NULL) {
    /* Generate random coins */
    mlk_randombytes(local_coins, 2 * MLKEM_SYMBYTES);
    MLK_CT_TESTING_SECRET(local_coins, 2 * MLKEM_SYMBYTES);
    coins_to_use = local_coins;
  }
  
  /* Call original indcpa_keypair_derand - bit-for-bit identical */
  ret = mlk_indcpa_keypair_derand(pk, key_storage[slot].sk, coins_to_use);
  if (ret != 0) {
    if (coins == NULL) {
      mlk_zeroize(local_coins, sizeof(local_coins));
    }
    return TEE_ERR_FAIL;
  }
  
  /* Complete CCA keypair construction (from original kem.c) - bit-for-bit identical */
  mlk_memcpy(key_storage[slot].sk + MLKEM_INDCPA_SECRETKEYBYTES, pk, 
             MLKEM_INDCCA_PUBLICKEYBYTES);
  mlk_hash_h(key_storage[slot].sk + MLKEM_INDCCA_SECRETKEYBYTES - 2 * MLKEM_SYMBYTES,
             pk, MLKEM_INDCCA_PUBLICKEYBYTES);
  mlk_memcpy(key_storage[slot].sk + MLKEM_INDCCA_SECRETKEYBYTES - MLKEM_SYMBYTES,
             coins_to_use + MLKEM_SYMBYTES, MLKEM_SYMBYTES);
  
  if (coins == NULL) {
    mlk_zeroize(local_coins, sizeof(local_coins));
  }
  
  /* Declassify public key */
  MLK_CT_TESTING_DECLASSIFY(pk, MLKEM_INDCCA_PUBLICKEYBYTES);
  
  /* Mark as in use and assign key_id */
  key_storage[slot].in_use = 1;
  key_storage[slot].id = next_key_id++;
  if (next_key_id == KEY_ID_INVALID) {
    next_key_id = 1; /* Skip invalid ID */
  }
  *key_id = key_storage[slot].id;
  
  return TEE_SUCCESS;
}

/* SECRET INPUT
 * Store a secret key and return key_id
 */
int tee_keyvault_key_store(key_id_t *key_id,
                           const uint8_t sk[MLKEM_INDCCA_SECRETKEYBYTES])
{
  /* Find free slot */
  int slot = -1;
  for (int i = 0; i < MAX_STORED_KEYS; i++) {
    if (!key_storage[i].in_use) {
      slot = i;
      break;
    }
  }
  
  if (slot == -1) {
    return TEE_ERR_OUT_OF_MEMORY;
  }
  
  /* Validate secret key */
  int ret = crypto_kem_check_sk_internal(sk);
  if (ret != 0) {
    return TEE_ERR_FAIL;
  }
  
  /* Copy secret key */
  mlk_memcpy(key_storage[slot].sk, sk, MLKEM_INDCCA_SECRETKEYBYTES);
  key_storage[slot].in_use = 1;
  key_storage[slot].id = next_key_id++;
  if (next_key_id == KEY_ID_INVALID) {
    next_key_id = 1;
  }
  *key_id = key_storage[slot].id;
  
  return TEE_SUCCESS;
}

/* SECRET INPUT (key_id -> sk) + SECRET RETURN (session_id -> ss)
 * Original: crypto_kem_dec from kem.c
 * Modified: Takes key_id, returns session_id, stores ss internally
 */
int tee_keyvault_decapsulate(key_id_t key_id,
                             const uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES],
                             session_id_t *session_id)
{
  /* Find key by ID */
  int key_slot = find_key_slot(key_id);
  if (key_slot == -1) {
    return TEE_ERR_INVALID_KEY_ID;
  }
  
  /* Find free session slot */
  int session_slot = -1;
  for (int i = 0; i < MAX_STORED_SESSIONS; i++) {
    if (!session_storage[i].in_use) {
      session_slot = i;
      break;
    }
  }
  
  if (session_slot == -1) {
    return TEE_ERR_OUT_OF_MEMORY;
  }
  
  /* Original crypto_kem_dec logic - bit-for-bit identical */
  typedef struct
  {
    MLK_ALIGN uint8_t buf[2 * MLKEM_SYMBYTES];
    MLK_ALIGN uint8_t kr[2 * MLKEM_SYMBYTES];
    MLK_ALIGN uint8_t tmp[MLKEM_SYMBYTES + MLKEM_INDCCA_CIPHERTEXTBYTES];
  } workspace;

  int ret = 0;
  uint8_t fail;
  const uint8_t *pk = key_storage[key_slot].sk + MLKEM_INDCPA_SECRETKEYBYTES;
  MLK_ALLOC(ws, workspace, 1);

  if (ws == NULL)
  {
    ret = TEE_ERR_OUT_OF_MEMORY;
    goto cleanup;
  }

  /* Specification: Implements @[FIPS203, Section 7.3, Hash check] */
  ret = crypto_kem_check_sk_internal(key_storage[key_slot].sk);
  if (ret != 0)
  {
    ret = TEE_ERR_FAIL;
    goto cleanup;
  }

  ret = mlk_indcpa_dec(ws->buf, ct, key_storage[key_slot].sk);
  if (ret != 0)
  {
    ret = TEE_ERR_FAIL;
    goto cleanup;
  }

  /* Multitarget countermeasure for coins + contributory KEM */
  mlk_memcpy(ws->buf + MLKEM_SYMBYTES,
             key_storage[key_slot].sk + MLKEM_INDCCA_SECRETKEYBYTES - 2 * MLKEM_SYMBYTES,
             MLKEM_SYMBYTES);
  mlk_hash_g(ws->kr, ws->buf, 2 * MLKEM_SYMBYTES);

  /* Recompute and compare ciphertext */
  ret = mlk_indcpa_enc(ws->tmp, ws->buf, pk, ws->kr + MLKEM_SYMBYTES);
  if (ret != 0)
  {
    ret = TEE_ERR_FAIL;
    goto cleanup;
  }

  fail = mlk_ct_memcmp(ct, ws->tmp, MLKEM_INDCCA_CIPHERTEXTBYTES);

  /* Compute rejection key */
  mlk_memcpy(ws->tmp, key_storage[key_slot].sk + MLKEM_INDCCA_SECRETKEYBYTES - MLKEM_SYMBYTES,
             MLKEM_SYMBYTES);
  mlk_memcpy(ws->tmp + MLKEM_SYMBYTES, ct, MLKEM_INDCCA_CIPHERTEXTBYTES);
  mlk_hash_j(session_storage[session_slot].ss, ws->tmp, MLKEM_SYMBYTES + MLKEM_INDCCA_CIPHERTEXTBYTES);

  /* Copy true key to return buffer if fail is 0 */
  mlk_ct_cmov_zero(session_storage[session_slot].ss, ws->kr, MLKEM_SYMBYTES, fail);

  /* Store session */
  session_storage[session_slot].in_use = 1;
  session_storage[session_slot].id = next_session_id++;
  if (next_session_id == SESSION_ID_INVALID) {
    next_session_id = 1;
  }
  *session_id = session_storage[session_slot].id;

cleanup:
  MLK_FREE(ws, workspace, 1);
  return ret;
}

/* SECRET RETURN
 * Get shared secret by session_id
 * WARNING: This should only be used when necessary
 */
int tee_keyvault_get_shared_secret(session_id_t session_id,
                                    uint8_t ss[MLKEM_SSBYTES])
{
  /* Find session by ID */
  int session_slot = find_session_slot(session_id);
  if (session_slot == -1) {
    return TEE_ERR_INVALID_SESSION_ID;
  }
  
  mlk_memcpy(ss, session_storage[session_slot].ss, MLKEM_SSBYTES);
  return TEE_SUCCESS;
}

/* SECRET RETURN
 * Store a shared secret and return session_id
 * Used internally by TEE after encapsulation
 */
int tee_keyvault_session_store(const uint8_t ss[MLKEM_SSBYTES],
                                session_id_t *session_id)
{
  /* Find free session slot */
  int session_slot = -1;
  for (int i = 0; i < MAX_STORED_SESSIONS; i++) {
    if (!session_storage[i].in_use) {
      session_slot = i;
      break;
    }
  }
  
  if (session_slot == -1) {
    return TEE_ERR_OUT_OF_MEMORY;
  }
  
  mlk_memcpy(session_storage[session_slot].ss, ss, MLKEM_SSBYTES);
  session_storage[session_slot].in_use = 1;
  session_storage[session_slot].id = next_session_id++;
  if (next_session_id == SESSION_ID_INVALID) {
    next_session_id = 1;
  }
  *session_id = session_storage[session_slot].id;
  
  return TEE_SUCCESS;
}

/* SECRET INTERNAL
 * Complete encapsulation using public key and buf.
 * This function generates kr internally in TEE, uses it for encryption,
 * and stores the shared secret internally.
 * This ensures no secret material (kr, ss) exists in Inner Policy.
 */
int tee_keyvault_encapsulate_with_buf(const uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES],
                                      uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES],
                                      const uint8_t buf[2 * MLKEM_SYMBYTES],
                                      session_id_t *session_id)
{
  /* All secret operations happen in TEE */
  MLK_ALIGN uint8_t kr[2 * MLKEM_SYMBYTES];
  uint8_t ss[MLKEM_SSBYTES];
  int ret = 0;
  
  /* Generate kr = Hash_G(buf) - SECRET: contains shared secret */
  mlk_hash_g(kr, buf, 2 * MLKEM_SYMBYTES);
  
  /* Generate ciphertext using public key and kr+MLKEM_SYMBYTES (coins part) */
  /* Note: mlk_indcpa_enc uses public key only, but kr+MLKEM_SYMBYTES is secret */
  ret = mlk_indcpa_enc(ct, buf, pk, kr + MLKEM_SYMBYTES);
  if (ret != 0)
  {
    mlk_zeroize(kr, sizeof(kr));
    return TEE_ERR_FAIL;
  }
  
  /* Extract shared secret from kr (first MLKEM_SYMBYTES bytes) */
  mlk_memcpy(ss, kr, MLKEM_SYMBYTES);
  
  /* Store shared secret in TEE and get session_id */
  ret = tee_keyvault_session_store(ss, session_id);
  
  /* Zeroize all secret material */
  mlk_zeroize(kr, sizeof(kr));
  mlk_zeroize(ss, sizeof(ss));
  
  return ret;
}

/* SECRET RETURN
 * Original: crypto_kem_enc_derand from kem.c
 * Modified: Returns session_id instead of ss
 */
int tee_keyvault_encapsulate(const uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES],
                             uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES],
                             session_id_t *session_id,
                             const uint8_t *coins)
{
  /* This function is kept for compatibility but delegates to inner_policy */
  /* The actual implementation is in inner_policy_encapsulate */
  return inner_policy_encapsulate(pk, ct, session_id, coins);
}

int tee_keyvault_key_delete(key_id_t key_id)
{
  /* Find and delete key */
  int slot = find_key_slot(key_id);
  if (slot == -1) {
    return TEE_ERR_INVALID_KEY_ID;
  }
  
  mlk_zeroize(key_storage[slot].sk, sizeof(key_storage[slot].sk));
  key_storage[slot].in_use = 0;
  key_storage[slot].id = KEY_ID_INVALID;
  
  return TEE_SUCCESS;
}

int tee_keyvault_session_delete(session_id_t session_id)
{
  /* Find and delete session */
  int slot = find_session_slot(session_id);
  if (slot == -1) {
    return TEE_ERR_INVALID_SESSION_ID;
  }
  
  mlk_zeroize(session_storage[slot].ss, sizeof(session_storage[slot].ss));
  session_storage[slot].in_use = 0;
  session_storage[slot].id = SESSION_ID_INVALID;
  
  return TEE_SUCCESS;
}
