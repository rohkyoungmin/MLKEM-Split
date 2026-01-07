/*
 * TEE KeyVault Interface
 * 
 * This interface provides access to secret-dependent operations.
 * All secret material (secret keys, shared secrets) remains inside TEE.
 * Only opaque handles (key_id, session_id) cross trust boundaries.
 */

#ifndef TEE_KEYVAULT_INTERFACE_H
#define TEE_KEYVAULT_INTERFACE_H

#include <stdint.h>
#include "params.h"  /* ML-KEM parameter definitions */

/* Opaque handle types - actual values are TEE-internal */
typedef uint32_t key_id_t;
typedef uint32_t session_id_t;

#define KEY_ID_INVALID 0
#define SESSION_ID_INVALID 0

/* Error codes */
#define TEE_SUCCESS 0
#define TEE_ERR_FAIL -1
#define TEE_ERR_OUT_OF_MEMORY -2
#define TEE_ERR_INVALID_KEY_ID -3
#define TEE_ERR_INVALID_SESSION_ID -4

/*************************************************
 * Name:        tee_keyvault_keypair_generate
 *
 * Description: Generate a keypair and store the secret key internally.
 *              Returns an opaque key_id handle and the public key.
 *
 * Arguments:   - key_id_t *key_id: pointer to output key identifier
 *              - uint8_t *pk: pointer to output public key
 *                (MLKEM_INDCCA_PUBLICKEYBYTES bytes)
 *              - const uint8_t *coins: pointer to input randomness
 *                (2 * MLKEM_SYMBYTES bytes, optional if NULL uses randombytes)
 *
 * Returns:     - TEE_SUCCESS on success
 *              - TEE_ERR_FAIL on failure
 *              - TEE_ERR_OUT_OF_MEMORY on allocation failure
 *
 * Note: SECRET RETURN - secret key is stored internally, never returned
 **************************************************/
int tee_keyvault_keypair_generate(key_id_t *key_id,
                                   uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES],
                                   const uint8_t *coins);

/*************************************************
 * Name:        tee_keyvault_key_store
 *
 * Description: Store a secret key and return an opaque key_id handle.
 *
 * Arguments:   - key_id_t *key_id: pointer to output key identifier
 *              - const uint8_t *sk: pointer to input secret key
 *                (MLKEM_INDCCA_SECRETKEYBYTES bytes)
 *
 * Returns:     - TEE_SUCCESS on success
 *              - TEE_ERR_FAIL on failure
 *              - TEE_ERR_OUT_OF_MEMORY on allocation failure
 *
 * Note: SECRET INPUT - secret key is stored internally, never returned
 **************************************************/
int tee_keyvault_key_store(key_id_t *key_id,
                           const uint8_t sk[MLKEM_INDCCA_SECRETKEYBYTES]);

/*************************************************
 * Name:        tee_keyvault_decapsulate
 *
 * Description: Perform decapsulation using a stored secret key.
 *              Returns an opaque session_id handle for the shared secret.
 *
 * Arguments:   - key_id_t key_id: key identifier (opaque handle)
 *              - const uint8_t *ct: pointer to input ciphertext
 *                (MLKEM_INDCCA_CIPHERTEXTBYTES bytes)
 *              - session_id_t *session_id: pointer to output session identifier
 *
 * Returns:     - TEE_SUCCESS on success
 *              - TEE_ERR_FAIL on failure
 *              - TEE_ERR_INVALID_KEY_ID if key_id is invalid
 *              - TEE_ERR_OUT_OF_MEMORY on allocation failure
 *
 * Note: SECRET INPUT (key_id -> sk) + SECRET RETURN (session_id -> ss)
 *       Shared secret is stored internally, never returned directly
 **************************************************/
int tee_keyvault_decapsulate(key_id_t key_id,
                             const uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES],
                             session_id_t *session_id);

/*************************************************
 * Name:        tee_keyvault_get_shared_secret
 *
 * Description: Retrieve shared secret using session_id.
 *              WARNING: This function should only be called from within TEE.
 *              For external use, consider alternative designs.
 *
 * Arguments:   - session_id_t session_id: session identifier
 *              - uint8_t *ss: pointer to output shared secret
 *                (MLKEM_SSBYTES bytes)
 *
 * Returns:     - TEE_SUCCESS on success
 *              - TEE_ERR_INVALID_SESSION_ID if session_id is invalid
 *
 * Note: SECRET RETURN - but only accessible from TEE context
 **************************************************/
int tee_keyvault_get_shared_secret(session_id_t session_id,
                                    uint8_t ss[MLKEM_SSBYTES]);

/*************************************************
 * Name:        tee_keyvault_encapsulate
 *
 * Description: Perform encapsulation and store shared secret internally.
 *              Returns an opaque session_id handle.
 *
 * Arguments:   - const uint8_t *pk: pointer to input public key
 *                (MLKEM_INDCCA_PUBLICKEYBYTES bytes)
 *              - uint8_t *ct: pointer to output ciphertext
 *                (MLKEM_INDCCA_CIPHERTEXTBYTES bytes)
 *              - session_id_t *session_id: pointer to output session identifier
 *              - const uint8_t *coins: pointer to input randomness
 *                (MLKEM_SYMBYTES bytes, optional if NULL uses randombytes)
 *
 * Returns:     - TEE_SUCCESS on success
 *              - TEE_ERR_FAIL on failure
 *              - TEE_ERR_OUT_OF_MEMORY on allocation failure
 *
 * Note: SECRET RETURN - shared secret is stored internally, session_id returned
 **************************************************/
int tee_keyvault_encapsulate(const uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES],
                             uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES],
                             session_id_t *session_id,
                             const uint8_t *coins);

/*************************************************
 * Name:        tee_keyvault_key_delete
 *
 * Description: Delete a stored secret key.
 *
 * Arguments:   - key_id_t key_id: key identifier to delete
 *
 * Returns:     - TEE_SUCCESS on success
 *              - TEE_ERR_INVALID_KEY_ID if key_id is invalid
 **************************************************/
int tee_keyvault_key_delete(key_id_t key_id);

/*************************************************
 * Name:        tee_keyvault_session_delete
 *
 * Description: Delete a stored shared secret session.
 *
 * Arguments:   - session_id_t session_id: session identifier to delete
 *
 * Returns:     - TEE_SUCCESS on success
 *              - TEE_ERR_INVALID_SESSION_ID if session_id is invalid
 **************************************************/
int tee_keyvault_session_delete(session_id_t session_id);

/*************************************************
 * Name:        tee_keyvault_session_store
 *
 * Description: Store a shared secret and return session_id.
 *              Used internally by TEE after encapsulation.
 *
 * Arguments:   - const uint8_t *ss: pointer to input shared secret
 *                (MLKEM_SSBYTES bytes)
 *              - session_id_t *session_id: pointer to output session identifier
 *
 * Returns:     - TEE_SUCCESS on success
 *              - TEE_ERR_OUT_OF_MEMORY on allocation failure
 *
 * Note: SECRET INPUT - stores shared secret internally
 **************************************************/
int tee_keyvault_session_store(const uint8_t ss[MLKEM_SSBYTES],
                                session_id_t *session_id);

/*************************************************
 * Name:        tee_keyvault_encapsulate_with_buf
 *
 * Description: Complete encapsulation using public key and buf (coins || Hash_H(pk)).
 *              This function generates kr internally in TEE, uses it for encryption,
 *              and stores the shared secret internally.
 *              This ensures no secret material (kr, ss) exists in Inner Policy.
 *
 * Arguments:   - const uint8_t *pk: pointer to input public key
 *                (MLKEM_INDCCA_PUBLICKEYBYTES bytes)
 *              - uint8_t *ct: pointer to output ciphertext
 *                (MLKEM_INDCCA_CIPHERTEXTBYTES bytes)
 *              - const uint8_t *buf: pointer to input buffer
 *                (2 * MLKEM_SYMBYTES bytes) = coins || Hash_H(pk) - public info
 *              - session_id_t *session_id: pointer to output session identifier
 *
 * Returns:     - TEE_SUCCESS on success
 *              - TEE_ERR_FAIL on failure
 *              - TEE_ERR_OUT_OF_MEMORY on allocation failure
 *
 * Note: SECRET INTERNAL - kr and ss are generated and stored only in TEE
 **************************************************/
int tee_keyvault_encapsulate_with_buf(const uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES],
                                      uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES],
                                      const uint8_t buf[2 * MLKEM_SYMBYTES],
                                      session_id_t *session_id);

#endif /* TEE_KEYVAULT_INTERFACE_H */
