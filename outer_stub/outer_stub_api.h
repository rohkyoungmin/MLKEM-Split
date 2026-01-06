/*
 * Outer Stub API
 * 
 * This is the public-facing API for the refactored ML-KEM implementation.
 * It provides a compatibility layer that uses the IFC-secure internal APIs.
 */

#ifndef OUTER_STUB_API_H
#define OUTER_STUB_API_H

#include <stdint.h>
#include "../tee_keyvault/params.h"
#include "../tee_keyvault/tee_keyvault_interface.h"

/* Public API - compatible with original ML-KEM API where possible */

/*************************************************
 * Name:        mlkem_keypair
 *
 * Description: Generate a keypair.
 *              Returns public key and key_id (opaque handle for secret key).
 *
 * Arguments:   - uint8_t *pk: pointer to output public key
 *                (MLKEM_INDCCA_PUBLICKEYBYTES bytes)
 *              - key_id_t *key_id: pointer to output key identifier
 *
 * Returns:     - 0 on success
 *              - negative value on failure
 *
 * Note: Secret key is stored in TEE, never returned
 **************************************************/
int mlkem_keypair(uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES],
                  key_id_t *key_id);

/*************************************************
 * Name:        mlkem_encapsulate
 *
 * Description: Perform encapsulation.
 *              Returns ciphertext and session_id (opaque handle for shared secret).
 *
 * Arguments:   - uint8_t *ct: pointer to output ciphertext
 *                (MLKEM_INDCCA_CIPHERTEXTBYTES bytes)
 *              - session_id_t *session_id: pointer to output session identifier
 *              - const uint8_t *pk: pointer to input public key
 *                (MLKEM_INDCCA_PUBLICKEYBYTES bytes)
 *
 * Returns:     - 0 on success
 *              - negative value on failure
 *
 * Note: Shared secret is stored in TEE, never returned
 **************************************************/
int mlkem_encapsulate(uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES],
                     session_id_t *session_id,
                     const uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES]);

/*************************************************
 * Name:        mlkem_decapsulate
 *
 * Description: Perform decapsulation.
 *              Returns session_id (opaque handle for shared secret).
 *
 * Arguments:   - session_id_t *session_id: pointer to output session identifier
 *              - const uint8_t *ct: pointer to input ciphertext
 *                (MLKEM_INDCCA_CIPHERTEXTBYTES bytes)
 *              - key_id_t key_id: key identifier (opaque handle)
 *
 * Returns:     - 0 on success
 *              - negative value on failure
 *
 * Note: Shared secret is stored in TEE, never returned
 **************************************************/
int mlkem_decapsulate(session_id_t *session_id,
                     const uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES],
                     key_id_t key_id);

/*************************************************
 * Name:        mlkem_get_shared_secret
 *
 * Description: Get shared secret using session_id.
 *              WARNING: This function should only be used when
 *              the shared secret must leave the TEE context.
 *              For maximum security, keep shared secrets in TEE.
 *
 * Arguments:   - uint8_t *ss: pointer to output shared secret
 *                (MLKEM_SSBYTES bytes)
 *              - session_id_t session_id: session identifier
 *
 * Returns:     - 0 on success
 *              - negative value on failure
 *
 * Note: SECRET RETURN - use with caution
 **************************************************/
int mlkem_get_shared_secret(uint8_t ss[MLKEM_SSBYTES],
                            session_id_t session_id);

#endif /* OUTER_STUB_API_H */
