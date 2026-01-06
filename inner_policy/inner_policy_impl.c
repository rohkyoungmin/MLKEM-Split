/*
 * Inner Policy Implementation
 * 
 * NON-SECRET operations only. No secret material is returned.
 * Handles public key validation and public-key-based encryption.
 */

#include <stdint.h>
#include "inner_policy_interface.h"
#include "../tee_keyvault/tee_keyvault_interface.h"
#include "../tee_keyvault/common.h"
#include "../tee_keyvault/poly_k.h"
#include "../tee_keyvault/verify.h"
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
 */
int inner_policy_encapsulate(const uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES],
                             uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES],
                             session_id_t *session_id,
                             const uint8_t *coins)
{
  typedef struct
  {
    MLK_ALIGN uint8_t buf[2 * MLKEM_SYMBYTES];
    MLK_ALIGN uint8_t kr[2 * MLKEM_SYMBYTES];
    MLK_ALIGN uint8_t ss[MLKEM_SSBYTES];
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
    MLK_CT_TESTING_SECRET(local_coins, MLKEM_SYMBYTES);
    coins_to_use = local_coins;
  }

  mlk_memcpy(ws->buf, coins_to_use, MLKEM_SYMBYTES);

  /* Multitarget countermeasure for coins + contributory KEM */
  mlk_hash_h(ws->buf + MLKEM_SYMBYTES, pk, MLKEM_INDCCA_PUBLICKEYBYTES);
  mlk_hash_g(ws->kr, ws->buf, 2 * MLKEM_SYMBYTES);

  /* coins are in kr+MLKEM_SYMBYTES */
  ret = mlk_indcpa_enc(ct, ws->buf, pk, ws->kr + MLKEM_SYMBYTES);
  if (ret != 0)
  {
    ret = INNER_ERR_FAIL;
    goto cleanup;
  }

  /* Extract shared secret */
  mlk_memcpy(ws->ss, ws->kr, MLKEM_SYMBYTES);

  /* Store shared secret in TEE and get session_id */
  ret = tee_keyvault_session_store(ws->ss, session_id);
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
