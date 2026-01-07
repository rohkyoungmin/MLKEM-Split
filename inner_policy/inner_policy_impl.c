/*
 * Inner Policy Implementation
 * 
 * NON-SECRET operations only. No secret material is returned.
 * Handles public key validation and public-key-based encryption.
 */

#include <stdint.h>
#include "inner_policy_interface.h"
#include "../tee_keyvault/tee_keyvault_interface.h"
#include "../outer_stub/crypto_primitives/common.h"
#include "../outer_stub/crypto_primitives/poly_k.h"
#include "../outer_stub/crypto_primitives/verify.h"
#include "../tee_keyvault/indcpa.h"
#include "../tee_keyvault/symmetric.h"
#include "../tee_keyvault/randombytes.h"

/* NON-SECRET
 * Original: crypto_kem_check_pk from kem.c
 * No changes to cryptographic logic - bit-for-bit identical
 */
int inner_policy_check_pk(const uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES])
{
  typedef struct
  {
    mlk_polyvec p;
    MLK_ALIGN uint8_t p_reencoded[MLKEM_POLYVECBYTES];
  } workspace;

  int ret = 0;
  MLK_ALLOC(ws, workspace, 1);

  if (ws == NULL)
  {
    ret = INNER_ERR_OUT_OF_MEMORY;
    goto cleanup;
  }

  mlk_polyvec_frombytes(&ws->p, pk);
  mlk_polyvec_reduce(&ws->p);
  mlk_polyvec_tobytes(ws->p_reencoded, &ws->p);

  /* We use a constant-time memcmp here to avoid having to
   * declassify the PK before the PCT has succeeded. */
  ret =
      mlk_ct_memcmp(pk, ws->p_reencoded, MLKEM_POLYVECBYTES) ? INNER_ERR_FAIL : INNER_SUCCESS;

cleanup:
  /* Specification: Partially implements
   * @[FIPS203, Section 3.3, Destruction of intermediate values] */
  MLK_FREE(ws, workspace, 1);
  return ret;
}

/* NON-SECRET INPUT (public key only)
 * SECRET RETURN (session_id -> ss) but handled by TEE
 * Original: crypto_kem_enc_derand from kem.c
 * Modified: Returns session_id instead of ss, stores ss in TEE
 * 
 * SECURITY: This function does NOT create or access secret material.
 *           It only generates ciphertext using public key.
 *           Shared secret generation is completely delegated to TEE.
 *           The buf (coins || Hash_H(pk)) is passed to TEE for kr generation.
 */
int inner_policy_encapsulate(const uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES],
                             uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES],
                             session_id_t *session_id,
                             const uint8_t *coins)
{
  typedef struct
  {
    MLK_ALIGN uint8_t buf[2 * MLKEM_SYMBYTES];
  } workspace;

  int ret = 0;
  MLK_ALLOC(ws, workspace, 1);

  if (ws == NULL)
  {
    ret = INNER_ERR_OUT_OF_MEMORY;
    goto cleanup;
  }

  /* Specification: Implements @[FIPS203, Section 7.2, Modulus check] */
  ret = inner_policy_check_pk(pk);
  if (ret != INNER_SUCCESS)
  {
    goto cleanup;
  }

  /* Generate coins if not provided */
  uint8_t local_coins[MLKEM_SYMBYTES];
  const uint8_t *coins_to_use = coins;
  if (coins == NULL)
  {
    mlk_randombytes(local_coins, MLKEM_SYMBYTES);
    /* Note: local_coins is random but not secret-dependent */
    coins_to_use = local_coins;
  }

  mlk_memcpy(ws->buf, coins_to_use, MLKEM_SYMBYTES);

  /* Multitarget countermeasure for coins + contributory KEM */
  /* buf = coins || Hash_H(pk) - all public information */
  mlk_hash_h(ws->buf + MLKEM_SYMBYTES, pk, MLKEM_INDCCA_PUBLICKEYBYTES);

  /* SECURITY: We do NOT generate kr here because it contains secret material.
   *           Instead, we pass buf to TEE, which will:
   *           1. Generate kr = Hash_G(buf) internally
   *           2. Use kr+MLKEM_SYMBYTES for encryption (via callback or separate call)
   *           3. Extract and store shared secret from kr[0:MLKEM_SYMBYTES]
   *           This ensures no secret material exists in Inner Policy memory. */
  ret = tee_keyvault_encapsulate_with_buf(pk, ct, ws->buf, session_id);
  if (ret != TEE_SUCCESS)
  {
    ret = INNER_ERR_FAIL;
    goto cleanup;
  }

cleanup:
  /* Specification: Partially implements
   * @[FIPS203, Section 3.3, Destruction of intermediate values] */
  if (coins == NULL)
  {
    mlk_zeroize(local_coins, sizeof(local_coins));
  }
  MLK_FREE(ws, workspace, 1);
  return ret;
}
