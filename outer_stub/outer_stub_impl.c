/*
 * Outer Stub Implementation
 * 
 * Public-facing API wrapper that uses IFC-secure internal APIs.
 */

#include "outer_stub_api.h"
#include "../tee_keyvault/tee_keyvault_interface.h"
#include "../inner_policy/inner_policy_interface.h"
#include "../tee_keyvault/randombytes.h"

/* Public API - compatible with original ML-KEM API where possible */

int mlkem_keypair(uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES],
                  key_id_t *key_id)
{
  return tee_keyvault_keypair_generate(key_id, pk, NULL);
}

int mlkem_encapsulate(uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES],
                     session_id_t *session_id,
                     const uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES])
{
  return inner_policy_encapsulate(pk, ct, session_id, NULL);
}

int mlkem_decapsulate(session_id_t *session_id,
                     const uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES],
                     key_id_t key_id)
{
  return tee_keyvault_decapsulate(key_id, ct, session_id);
}

int mlkem_get_shared_secret(uint8_t ss[MLKEM_SSBYTES],
                            session_id_t session_id)
{
  return tee_keyvault_get_shared_secret(session_id, ss);
}
