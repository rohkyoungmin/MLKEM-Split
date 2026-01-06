/*
 * Inner Policy Interface
 * 
 * This interface provides access to non-secret operations.
 * No secret material (secret keys, shared secrets) is returned.
 * Only public keys, ciphertexts, and status codes are handled.
 */

#ifndef INNER_POLICY_INTERFACE_H
#define INNER_POLICY_INTERFACE_H

#include <stdint.h>
#include "../tee_keyvault/params.h"
#include "../tee_keyvault/tee_keyvault_interface.h"

/* Error codes */
#define INNER_SUCCESS 0
#define INNER_ERR_FAIL -1
#define INNER_ERR_OUT_OF_MEMORY -2

/*************************************************
 * Name:        inner_policy_check_pk
 *
 * Description: Check public key validity (modulus check).
 *              NON-SECRET operation.
 *
 * Arguments:   - const uint8_t *pk: pointer to input public key
 *                (MLKEM_INDCCA_PUBLICKEYBYTES bytes)
 *
 * Returns:     - INNER_SUCCESS on success
 *              - INNER_ERR_FAIL if check failed
 *              - INNER_ERR_OUT_OF_MEMORY on allocation failure
 *
 * Note: NON-SECRET - only public key is checked
 **************************************************/
int inner_policy_check_pk(const uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES]);

/*************************************************
 * Name:        inner_policy_encapsulate
 *
 * Description: Perform encapsulation using public key.
 *              Returns ciphertext and session_id for shared secret.
 *              NON-SECRET operation (public key only).
 *
 * Arguments:   - const uint8_t *pk: pointer to input public key
 *                (MLKEM_INDCCA_PUBLICKEYBYTES bytes)
 *              - uint8_t *ct: pointer to output ciphertext
 *                (MLKEM_INDCCA_CIPHERTEXTBYTES bytes)
 *              - session_id_t *session_id: pointer to output session identifier
 *              - const uint8_t *coins: pointer to input randomness
 *                (MLKEM_SYMBYTES bytes, optional if NULL uses randombytes)
 *
 * Returns:     - INNER_SUCCESS on success
 *              - INNER_ERR_FAIL on failure
 *              - INNER_ERR_OUT_OF_MEMORY on allocation failure
 *
 * Note: NON-SECRET INPUT (public key only)
 *       SECRET RETURN (session_id -> ss) but handled by TEE
 **************************************************/
int inner_policy_encapsulate(const uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES],
                             uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES],
                             session_id_t *session_id,
                             const uint8_t *coins);

#endif /* INNER_POLICY_INTERFACE_H */
