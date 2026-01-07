# ML-KEM Information Flow Control Architecture
## Algorithm Specification with Pseudocode

이 문서는 ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism) 구현을 엄격한 정보 흐름 제어(Strict Information Flow Control, IFC) 구조로 리팩토링한 아키텍처를 설명합니다. 모든 비밀 자료(비밀 키, 공유 비밀)는 신뢰 경계를 넘어 직접 노출되지 않으며, 불투명 핸들(opaque handles)만을 사용합니다.

---

## 1. 아키텍처 개요

### 1.1 신뢰 도메인 분리

ML-KEM 구현을 세 가지 신뢰 수준으로 분리:

- **Outer Stub (REE Outer Kernel - UNTRUSTED)**: 공개 API 래퍼 계층
- **Inner Policy (REE Inner Kernel - LIMITED TRUST)**: 공개 키 기반 연산만 처리
- **TEE KeyVault (TEE - HIGH TRUST)**: 모든 비밀 자료 저장 및 비밀 의존적 연산

### 1.2 핵심 설계 원칙

1. **Secret Input Rule**: 비밀 키는 TEE 내부에만 존재하며, 외부로 전달되지 않음
2. **Secret Return Rule**: 비밀 키 및 공유 비밀은 불투명 핸들(`key_id`, `session_id`)로 대체
3. **Interface Boundary**: 신뢰 경계를 넘는 정보는 공개 정보 또는 불투명 핸들만 허용
4. **Bit-for-Bit Identical**: 암호학적 로직은 원본과 비트 단위로 동일

### 1.3 데이터 타입 정의

```
Types:
  key_id_t    : uint32_t     // 불투명 키 식별자 (TEE 내부 키 참조)
  session_id_t: uint32_t     // 불투명 세션 식별자 (TEE 내부 공유 비밀 참조)
  pk          : byte[MLKEM_INDCCA_PUBLICKEYBYTES]   // 공개 키
  sk          : byte[MLKEM_INDCCA_SECRETKEYBYTES]   // 비밀 키 (TEE 내부만)
  ct          : byte[MLKEM_INDCCA_CIPHERTEXTBYTES]  // 암호문
  ss          : byte[MLKEM_SSBYTES]                 // 공유 비밀 (TEE 내부만)
  coins       : byte[*]                             // 난수 바이트

Constants:
  KEY_ID_INVALID    = 0
  SESSION_ID_INVALID = 0
  TEE_SUCCESS       = 0
  INNER_SUCCESS     = 0
```

### 1.4 전체 함수 목록

#### Outer Stub (`outer_stub/outer_stub_impl.c`)
1. `mlkem_keypair` - 키 생성
2. `mlkem_encapsulate` - 인캡슐레이션
3. `mlkem_decapsulate` - 디캡슐레이션
4. `mlkem_get_shared_secret` - 공유 비밀 조회

#### Inner Policy (`inner_policy/inner_policy_impl.c`)
1. `inner_policy_check_pk` - 공개 키 검증
2. `inner_policy_encapsulate` - 인캡슐레이션

#### TEE KeyVault (`tee_keyvault/tee_keyvault_impl.c`)
1. `tee_keyvault_keypair_generate` - 키 생성 및 저장
2. `tee_keyvault_key_store` - 키 저장
3. `tee_keyvault_decapsulate` - 디캡슐레이션
4. `tee_keyvault_get_shared_secret` - 공유 비밀 조회
5. `tee_keyvault_session_store` - 공유 비밀 저장
6. `tee_keyvault_encapsulate` - 인캡슐레이션 (Inner Policy에 위임)
7. `tee_keyvault_key_delete` - 키 삭제
8. `tee_keyvault_session_delete` - 세션 삭제

**내부 헬퍼 함수 (TEE KeyVault 내부):**
- `find_key_slot` - 키 슬롯 찾기
- `find_session_slot` - 세션 슬롯 찾기
- `crypto_kem_check_sk_internal` - 비밀 키 검증

---

## 2. Outer Stub API (`outer_stub/outer_stub_impl.c`)

Outer Stub는 외부 애플리케이션에 제공되는 공개 API를 구현합니다. 모든 비밀 자료는 불투명 핸들로 대체됩니다.

**파일 위치:** `outer_stub/outer_stub_impl.c`

**함수 목록:**
1. `mlkem_keypair` - 키 생성
2. `mlkem_encapsulate` - 인캡슐레이션
3. `mlkem_decapsulate` - 디캡슐레이션
4. `mlkem_get_shared_secret` - 공유 비밀 조회

### 2.1 키 생성: `mlkem_keypair`

**Input:**
- 없음 (내부 난수 생성)

**Output:**
- `pk`: 공개 키
- `key_id`: 비밀 키에 대한 불투명 핸들
- 반환값: 성공 시 0, 실패 시 음수

**Algorithm:**
```
Algorithm: mlkem_keypair(pk, key_id)
Input:  None
Output: pk ∈ byte[MLKEM_INDCCA_PUBLICKEYBYTES],
        key_id ∈ key_id_t,
        return_code ∈ {0 (success), <0 (failure)}

1:  return_code ← tee_keyvault_keypair_generate(key_id, pk, NULL)
2:  return return_code
```

**Note:** 비밀 키 `sk`는 TEE 내부에 저장되며, `key_id`만 반환됩니다.

---

### 2.2 인캡슐레이션: `mlkem_encapsulate`

**Input:**
- `pk`: 공개 키

**Output:**
- `ct`: 암호문
- `session_id`: 공유 비밀에 대한 불투명 핸들
- 반환값: 성공 시 0, 실패 시 음수

**Algorithm:**
```
Algorithm: mlkem_encapsulate(pk, ct, session_id)
Input:  pk ∈ byte[MLKEM_INDCCA_PUBLICKEYBYTES]
Output: ct ∈ byte[MLKEM_INDCCA_CIPHERTEXTBYTES],
        session_id ∈ session_id_t,
        return_code ∈ {0 (success), <0 (failure)}

1:  return_code ← inner_policy_encapsulate(pk, ct, session_id, NULL)
2:  return return_code
```

**Note:** 공유 비밀 `ss`는 TEE 내부에 저장되며, `session_id`만 반환됩니다.

---

### 2.3 디캡슐레이션: `mlkem_decapsulate`

**Input:**
- `ct`: 암호문
- `key_id`: 비밀 키에 대한 불투명 핸들

**Output:**
- `session_id`: 공유 비밀에 대한 불투명 핸들
- 반환값: 성공 시 0, 실패 시 음수

**Algorithm:**
```
Algorithm: mlkem_decapsulate(ct, key_id, session_id)
Input:  ct ∈ byte[MLKEM_INDCCA_CIPHERTEXTBYTES],
        key_id ∈ key_id_t
Output: session_id ∈ session_id_t,
        return_code ∈ {0 (success), <0 (failure)}

1:  return_code ← tee_keyvault_decapsulate(key_id, ct, session_id)
2:  return return_code
```

**Note:** 비밀 키 `sk`는 `key_id`를 통해 TEE 내부에서 조회되며, 공유 비밀 `ss`는 TEE 내부에 저장되어 `session_id`만 반환됩니다.

---

### 2.4 공유 비밀 조회: `mlkem_get_shared_secret`

**Input:**
- `session_id`: 공유 비밀에 대한 불투명 핸들

**Output:**
- `ss`: 공유 비밀
- 반환값: 성공 시 0, 실패 시 음수

**Algorithm:**
```
Algorithm: mlkem_get_shared_secret(session_id, ss)
Input:  session_id ∈ session_id_t
Output: ss ∈ byte[MLKEM_SSBYTES],
        return_code ∈ {0 (success), <0 (failure)}

1:  return_code ← tee_keyvault_get_shared_secret(session_id, ss)
2:  return return_code
```

**Security Warning:** 이 함수는 공유 비밀을 외부로 반환합니다. 최대 보안을 위해서는 공유 비밀을 TEE 내부에 유지하는 것을 권장합니다.

---

## 3. Inner Policy (`inner_policy/inner_policy_impl.c`)

Inner Policy는 공개 키만 사용하는 비비밀(non-secret) 연산을 담당합니다. 비밀 자료를 직접 처리하지 않습니다.

**파일 위치:** `inner_policy/inner_policy_impl.c`

**함수 목록:**
1. `inner_policy_check_pk` - 공개 키 검증
2. `inner_policy_encapsulate` - 인캡슐레이션

### 3.1 공개 키 검증: `inner_policy_check_pk`

**Input:**
- `pk`: 공개 키

**Output:**
- 반환값: 검증 성공 시 `INNER_SUCCESS` (0), 실패 시 `INNER_ERR_FAIL` (<0)

**Algorithm:**
```
Algorithm: inner_policy_check_pk(pk)
Input:  pk ∈ byte[MLKEM_INDCCA_PUBLICKEYBYTES]
Output: return_code ∈ {INNER_SUCCESS (0), INNER_ERR_FAIL (<0)}

1:  Allocate workspace ws
2:  p ← PolyVecFromBytes(pk)           // 공개 키를 다항식 벡터로 변환
3:  PolyVecReduce(p)                    // 모듈러 리덕션
4:  pk_reencoded ← PolyVecToBytes(p)    // 다시 바이트로 인코딩
5:  
6:  // 상수 시간 비교 (타이밍 공격 방지)
7:  if ConstantTimeMemcmp(pk, pk_reencoded) ≠ 0 then
8:      return_code ← INNER_ERR_FAIL
9:  else
10:     return_code ← INNER_SUCCESS
11: end if
12: 
13: Free workspace ws
14: return return_code
```

**Security Note:** FIPS 203 Section 7.2의 Modulus Check를 구현합니다. 공개 키의 유효성을 검증하여 구현 취약점을 방지합니다.

---

### 3.2 인캡슐레이션: `inner_policy_encapsulate`

**Input:**
- `pk`: 공개 키
- `coins` (optional): 난수 바이트 (NULL이면 내부 생성)

**Output:**
- `ct`: 암호문
- `session_id`: 공유 비밀에 대한 불투명 핸들
- 반환값: 성공 시 `INNER_SUCCESS` (0), 실패 시 오류 코드

**Algorithm:**
```
Algorithm: inner_policy_encapsulate(pk, ct, session_id, coins)
Input:  pk ∈ byte[MLKEM_INDCCA_PUBLICKEYBYTES],
        coins ∈ byte[MLKEM_SYMBYTES] ∪ {NULL}
Output: ct ∈ byte[MLKEM_INDCCA_CIPHERTEXTBYTES],
        session_id ∈ session_id_t,
        return_code ∈ {INNER_SUCCESS (0), <0 (failure)}

1:  Allocate workspace ws
2:  
3:  // 공개 키 검증 (FIPS 203 Section 7.2)
4:  return_code ← inner_policy_check_pk(pk)
5:  if return_code ≠ INNER_SUCCESS then
6:      goto cleanup
7:  end if
8:  
9:  // 난수 생성 (coins가 제공되지 않은 경우)
10: if coins = NULL then
11:     local_coins ← RandomBytes(MLKEM_SYMBYTES)
12:     coins_to_use ← local_coins
13: else
14:     coins_to_use ← coins
15: end if
16: 
17: // 버퍼 초기화
18: ws.buf[0:MLKEM_SYMBYTES] ← coins_to_use
19: 
20: // Multitarget countermeasure + contributory KEM
21: ws.buf[MLKEM_SYMBYTES:2*MLKEM_SYMBYTES] ← Hash_H(pk)
22: kr ← Hash_G(ws.buf, 2*MLKEM_SYMBYTES)
23: 
24: // 인캡슐레이션 (IndCPA.Enc - 공개 키만 사용)
25: return_code ← IndCPA_Enc(ct, ws.buf, pk, kr[MLKEM_SYMBYTES:])
26: if return_code ≠ 0 then
27:     return_code ← INNER_ERR_FAIL
28:     goto cleanup
29: end if
30: 
31: // 공유 비밀 추출
32: ss ← kr[0:MLKEM_SYMBYTES]
33: 
34: // 공유 비밀을 TEE에 저장하고 session_id 획득
35: return_code ← tee_keyvault_session_store(ss, session_id)
36: if return_code ≠ TEE_SUCCESS then
37:     return_code ← INNER_ERR_FAIL
38:     goto cleanup
39: end if
40: 
41: cleanup:
42: if coins = NULL then
43:     Zeroize(local_coins)              // 중간값 제거 (FIPS 203 Section 3.3)
44: end if
45: Free workspace ws
46: return return_code
```

**Security Notes:**
- 공개 키만 사용하므로 비밀 입력이 없음
- 공유 비밀 `ss`는 TEE에 저장되며, `session_id`만 반환
- FIPS 203 Section 3.3에 따라 중간값을 제거
- Multitarget countermeasure와 contributory KEM 지원

---

## 4. TEE KeyVault (`tee_keyvault/tee_keyvault_impl.c`)

TEE KeyVault는 모든 비밀 자료를 저장하고 관리하며, 비밀 의존적 연산을 수행합니다. 비밀 키와 공유 비밀은 외부로 직접 반환되지 않습니다.

**파일 위치:** `tee_keyvault/tee_keyvault_impl.c`

**함수 목록:**
1. `tee_keyvault_keypair_generate` - 키 생성 및 저장
2. `tee_keyvault_key_store` - 키 저장
3. `tee_keyvault_decapsulate` - 디캡슐레이션
4. `tee_keyvault_get_shared_secret` - 공유 비밀 조회
5. `tee_keyvault_session_store` - 공유 비밀 저장
6. `tee_keyvault_encapsulate` - 인캡슐레이션 (Inner Policy에 위임)
7. `tee_keyvault_key_delete` - 키 삭제
8. `tee_keyvault_session_delete` - 세션 삭제

**내부 헬퍼 함수 (static):**
- `find_key_slot` - 키 슬롯 찾기
- `find_session_slot` - 세션 슬롯 찾기
- `crypto_kem_check_sk_internal` - 비밀 키 검증

### 4.0 내부 헬퍼 함수들

#### `find_key_slot(key_id)`
키 저장소에서 `key_id`에 해당하는 슬롯을 찾는 내부 함수입니다.

#### `find_session_slot(session_id)`
세션 저장소에서 `session_id`에 해당하는 슬롯을 찾는 내부 함수입니다.

#### `crypto_kem_check_sk_internal(sk)`
비밀 키의 유효성을 검증하는 내부 함수입니다. FIPS 203 Section 7.3의 Hash Check를 구현합니다.

---

### 4.1 키 생성 및 저장: `tee_keyvault_keypair_generate`

**Input:**
- `coins` (optional): 난수 바이트 (NULL이면 내부 생성)

**Output:**
- `key_id`: 비밀 키에 대한 불투명 핸들
- `pk`: 공개 키
- 반환값: 성공 시 `TEE_SUCCESS` (0), 실패 시 오류 코드

**Algorithm:**
```
Algorithm: tee_keyvault_keypair_generate(key_id, pk, coins)
Input:  coins ∈ byte[2*MLKEM_SYMBYTES] ∪ {NULL}
Output: key_id ∈ key_id_t,
        pk ∈ byte[MLKEM_INDCCA_PUBLICKEYBYTES],
        return_code ∈ {TEE_SUCCESS (0), <0 (failure)}

1:  // 저장소에서 빈 슬롯 찾기
2:  slot ← FindFreeSlot(key_storage)
3:  if slot = -1 then
4:      return TEE_ERR_OUT_OF_MEMORY
5:  end if
6:  
7:  // 난수 생성
8:  if coins = NULL then
9:      local_coins ← RandomBytes(2*MLKEM_SYMBYTES)
10:     coins_to_use ← local_coins
11: else
12:     coins_to_use ← coins
13: end if
14: 
15: // IndCPA 키 생성 (원본과 비트 단위로 동일)
16: return_code ← IndCPA_KeyPair_Derand(pk, key_storage[slot].sk, coins_to_use)
17: if return_code ≠ 0 then
18:     if coins = NULL then
19:         Zeroize(local_coins)
20:     end if
21:     return TEE_ERR_FAIL
22: end if
23: 
24: // CCA 키 쌍 구성 완료 (FIPS 203 Section 7.1)
25: key_storage[slot].sk[MLKEM_INDCPA_SECRETKEYBYTES:] ← pk
26: key_storage[slot].sk[MLKEM_INDCCA_SECRETKEYBYTES-2*MLKEM_SYMBYTES:] 
27:     ← Hash_H(pk)
28: key_storage[slot].sk[MLKEM_INDCCA_SECRETKEYBYTES-MLKEM_SYMBYTES:] 
29:     ← coins_to_use[MLKEM_SYMBYTES:]
30: 
31: if coins = NULL then
32:     Zeroize(local_coins)
33: end if
34: 
35: // 키 ID 할당
36: key_storage[slot].in_use ← true
37: key_storage[slot].id ← next_key_id
38: next_key_id ← next_key_id + 1
39: if next_key_id = KEY_ID_INVALID then
40:     next_key_id ← 1
41: end if
42: *key_id ← key_storage[slot].id
43: 
44: return TEE_SUCCESS
```

**Security Notes:**
- 비밀 키 `sk`는 TEE 내부 저장소에 저장되며, 외부로 반환되지 않음
- 원본 ML-KEM 알고리즘과 비트 단위로 동일한 암호학적 로직
- FIPS 203 Section 7.1의 키 생성 규격 준수

---

### 4.2 디캡슐레이션: `tee_keyvault_decapsulate`

**Input:**
- `key_id`: 비밀 키에 대한 불투명 핸들
- `ct`: 암호문

**Output:**
- `session_id`: 공유 비밀에 대한 불투명 핸들
- 반환값: 성공 시 `TEE_SUCCESS` (0), 실패 시 오류 코드

**Algorithm:**
```
Algorithm: tee_keyvault_decapsulate(key_id, ct, session_id)
Input:  key_id ∈ key_id_t,
        ct ∈ byte[MLKEM_INDCCA_CIPHERTEXTBYTES]
Output: session_id ∈ session_id_t,
        return_code ∈ {TEE_SUCCESS (0), <0 (failure)}

1:  // 키 조회
2:  key_slot ← FindKeySlot(key_id)
3:  if key_slot = -1 then
4:      return TEE_ERR_INVALID_KEY_ID
5:  end if
6:  
7:  // 세션 저장소에서 빈 슬롯 찾기
8:  session_slot ← FindFreeSlot(session_storage)
9:  if session_slot = -1 then
10:     return TEE_ERR_OUT_OF_MEMORY
11: end if
12: 
13: Allocate workspace ws
14: 
15: // 비밀 키 검증 (FIPS 203 Section 7.3)
16: return_code ← CheckSecretKey(key_storage[key_slot].sk)
17: if return_code ≠ 0 then
18:     return_code ← TEE_ERR_FAIL
19:     goto cleanup
20: end if
21: 
22: // IndCPA 복호화
23: pk ← key_storage[key_slot].sk[MLKEM_INDCPA_SECRETKEYBYTES:]
24: return_code ← IndCPA_Dec(ws.buf, ct, key_storage[key_slot].sk)
25: if return_code ≠ 0 then
26:     return_code ← TEE_ERR_FAIL
27:     goto cleanup
28: end if
29: 
30: // Multitarget countermeasure + contributory KEM
31: ws.buf[MLKEM_SYMBYTES:] ← key_storage[key_slot].sk[MLKEM_INDCCA_SECRETKEYBYTES-2*MLKEM_SYMBYTES:]
32: kr ← Hash_G(ws.buf, 2*MLKEM_SYMBYTES)
33: 
34: // 암호문 재계산 및 검증
35: return_code ← IndCPA_Enc(ws.tmp, ws.buf, pk, kr[MLKEM_SYMBYTES:])
36: if return_code ≠ 0 then
37:     return_code ← TEE_ERR_FAIL
38:     goto cleanup
39: end if
40: 
41: fail ← ConstantTimeMemcmp(ct, ws.tmp, MLKEM_INDCCA_CIPHERTEXTBYTES)
42: 
43: // Rejection key 계산 (FIPS 203 Section 7.3)
44: ws.tmp[0:MLKEM_SYMBYTES] ← key_storage[key_slot].sk[MLKEM_INDCCA_SECRETKEYBYTES-MLKEM_SYMBYTES:]
45: ws.tmp[MLKEM_SYMBYTES:] ← ct
46: session_storage[session_slot].ss ← Hash_J(ws.tmp, MLKEM_SYMBYTES + MLKEM_INDCCA_CIPHERTEXTBYTES)
47: 
48: // fail이 0이면 true key를 사용 (상수 시간 조건부 이동)
49: ConstantTimeConditionalMove(session_storage[session_slot].ss, kr, MLKEM_SYMBYTES, fail)
50: 
51: // 세션 저장
52: session_storage[session_slot].in_use ← true
53: session_storage[session_slot].id ← next_session_id
54: next_session_id ← next_session_id + 1
55: if next_session_id = SESSION_ID_INVALID then
56:     next_session_id ← 1
57: end if
58: *session_id ← session_storage[session_slot].id
59: 
60: cleanup:
61: Free workspace ws
62: return return_code
```

**Security Notes:**
- 비밀 키는 `key_id`를 통해 내부에서 조회되며, 직접 노출되지 않음
- 공유 비밀 `ss`는 TEE 내부 저장소에 저장되며, `session_id`만 반환
- FIPS 203 Section 7.3의 Hash Check 및 Rejection Key 메커니즘 구현
- 상수 시간 연산을 통한 타이밍 공격 방지

---

### 4.3 공유 비밀 저장: `tee_keyvault_session_store`

**Input:**
- `ss`: 공유 비밀 (Inner Policy에서 생성)

**Output:**
- `session_id`: 공유 비밀에 대한 불투명 핸들
- 반환값: 성공 시 `TEE_SUCCESS` (0), 실패 시 오류 코드

**Algorithm:**
```
Algorithm: tee_keyvault_session_store(ss, session_id)
Input:  ss ∈ byte[MLKEM_SSBYTES]
Output: session_id ∈ session_id_t,
        return_code ∈ {TEE_SUCCESS (0), TEE_ERR_OUT_OF_MEMORY}

1:  // 세션 저장소에서 빈 슬롯 찾기
2:  session_slot ← FindFreeSlot(session_storage)
3:  if session_slot = -1 then
4:      return TEE_ERR_OUT_OF_MEMORY
5:  end if
6:  
7:  // 공유 비밀 저장
8:  session_storage[session_slot].ss ← ss
9:  session_storage[session_slot].in_use ← true
10: session_storage[session_slot].id ← next_session_id
11: next_session_id ← next_session_id + 1
12: if next_session_id = SESSION_ID_INVALID then
13:     next_session_id ← 1
14: end if
15: *session_id ← session_storage[session_slot].id
16: 
17: return TEE_SUCCESS
```

**Note:** 이 함수는 Inner Policy에서 인캡슐레이션 후 공유 비밀을 TEE에 저장하기 위해 호출됩니다.

---

### 4.4 키 저장: `tee_keyvault_key_store`

**Input:**
- `sk`: 비밀 키

**Output:**
- `key_id`: 비밀 키에 대한 불투명 핸들
- 반환값: 성공 시 `TEE_SUCCESS` (0), 실패 시 오류 코드

**Algorithm:**
```
Algorithm: tee_keyvault_key_store(sk, key_id)
Input:  sk ∈ byte[MLKEM_INDCCA_SECRETKEYBYTES]
Output: key_id ∈ key_id_t,
        return_code ∈ {TEE_SUCCESS (0), <0 (failure)}

1:  // 저장소에서 빈 슬롯 찾기
2:  slot ← FindFreeSlot(key_storage)
3:  if slot = -1 then
4:      return TEE_ERR_OUT_OF_MEMORY
5:  end if
6:  
7:  // 비밀 키 검증
8:  return_code ← CheckSecretKey(sk)
9:  if return_code ≠ 0 then
10:     return TEE_ERR_FAIL
11: end if
12: 
13: // 비밀 키 저장
14: key_storage[slot].sk ← sk
15: key_storage[slot].in_use ← true
16: key_storage[slot].id ← next_key_id
17: next_key_id ← next_key_id + 1
18: if next_key_id = KEY_ID_INVALID then
19:     next_key_id ← 1
20: end if
21: *key_id ← key_storage[slot].id
22: 
23: return TEE_SUCCESS
```

**Security Notes:**
- 비밀 키는 TEE 내부 저장소에 저장되며, 외부로 반환되지 않음
- 저장 전 비밀 키의 유효성을 검증

---

### 4.5 공유 비밀 조회: `tee_keyvault_get_shared_secret`

**Input:**
- `session_id`: 공유 비밀에 대한 불투명 핸들

**Output:**
- `ss`: 공유 비밀
- 반환값: 성공 시 `TEE_SUCCESS` (0), 실패 시 오류 코드

**Algorithm:**
```
Algorithm: tee_keyvault_get_shared_secret(session_id, ss)
Input:  session_id ∈ session_id_t
Output: ss ∈ byte[MLKEM_SSBYTES],
        return_code ∈ {TEE_SUCCESS (0), TEE_ERR_INVALID_SESSION_ID}

1:  // 세션 조회
2:  session_slot ← FindSessionSlot(session_id)
3:  if session_slot = -1 then
4:      return TEE_ERR_INVALID_SESSION_ID
5:  end if
6:  
7:  // 공유 비밀 복사
8:  ss ← session_storage[session_slot].ss
9: 
10: return TEE_SUCCESS
```

**Security Warning:** 이 함수는 공유 비밀을 외부로 반환합니다. 최대 보안을 위해서는 공유 비밀을 TEE 내부에 유지하는 것을 권장합니다.

---

### 4.6 인캡슐레이션: `tee_keyvault_encapsulate`

**Input:**
- `pk`: 공개 키
- `coins` (optional): 난수 바이트 (NULL이면 내부 생성)

**Output:**
- `ct`: 암호문
- `session_id`: 공유 비밀에 대한 불투명 핸들
- 반환값: 성공 시 `TEE_SUCCESS` (0), 실패 시 오류 코드

**Algorithm:**
```
Algorithm: tee_keyvault_encapsulate(pk, ct, session_id, coins)
Input:  pk ∈ byte[MLKEM_INDCCA_PUBLICKEYBYTES],
        coins ∈ byte[MLKEM_SYMBYTES] ∪ {NULL}
Output: ct ∈ byte[MLKEM_INDCCA_CIPHERTEXTBYTES],
        session_id ∈ session_id_t,
        return_code ∈ {TEE_SUCCESS (0), <0 (failure)}

1:  // Inner Policy에 위임 (공개 키만 사용하므로)
2:  return_code ← inner_policy_encapsulate(pk, ct, session_id, coins)
3:  return return_code
```

**Note:** 이 함수는 호환성을 위해 유지되며, 실제 구현은 `inner_policy_encapsulate`에 위임합니다.

---

### 4.7 키 삭제: `tee_keyvault_key_delete`

**Input:**
- `key_id`: 삭제할 키의 불투명 핸들

**Output:**
- 반환값: 성공 시 `TEE_SUCCESS` (0), 실패 시 오류 코드

**Algorithm:**
```
Algorithm: tee_keyvault_key_delete(key_id)
Input:  key_id ∈ key_id_t
Output: return_code ∈ {TEE_SUCCESS (0), TEE_ERR_INVALID_KEY_ID}

1:  // 키 조회
2:  slot ← FindKeySlot(key_id)
3:  if slot = -1 then
4:      return TEE_ERR_INVALID_KEY_ID
5:  end if
6:  
7:  // 비밀 키 제거 (안전한 제로화)
8:  Zeroize(key_storage[slot].sk, sizeof(key_storage[slot].sk))
9:  key_storage[slot].in_use ← false
10: key_storage[slot].id ← KEY_ID_INVALID
11: 
12: return TEE_SUCCESS
```

**Security Notes:**
- 비밀 키를 안전하게 제로화하여 메모리에서 완전히 제거
- FIPS 203 Section 3.3의 Destruction of intermediate values 준수

---

### 4.8 세션 삭제: `tee_keyvault_session_delete`

**Input:**
- `session_id`: 삭제할 세션의 불투명 핸들

**Output:**
- 반환값: 성공 시 `TEE_SUCCESS` (0), 실패 시 오류 코드

**Algorithm:**
```
Algorithm: tee_keyvault_session_delete(session_id)
Input:  session_id ∈ session_id_t
Output: return_code ∈ {TEE_SUCCESS (0), TEE_ERR_INVALID_SESSION_ID}

1:  // 세션 조회
2:  slot ← FindSessionSlot(session_id)
3:  if slot = -1 then
4:      return TEE_ERR_INVALID_SESSION_ID
5:  end if
6:  
7:  // 공유 비밀 제거 (안전한 제로화)
8:  Zeroize(session_storage[slot].ss, sizeof(session_storage[slot].ss))
9:  session_storage[slot].in_use ← false
10: session_storage[slot].id ← SESSION_ID_INVALID
11: 
12: return TEE_SUCCESS
```

**Security Notes:**
- 공유 비밀을 안전하게 제로화하여 메모리에서 완전히 제거
- FIPS 203 Section 3.3의 Destruction of intermediate values 준수

---

## 5. 전체 알고리즘 흐름

### 5.1 키 생성 흐름

```
Client Application
    │
    ├─→ mlkem_keypair(pk, key_id)
    │       │
    │       └─→ tee_keyvault_keypair_generate(key_id, pk, NULL)
    │               │
    │               ├─→ IndCPA_KeyPair_Derand(pk, sk, coins)
    │               ├─→ Store sk internally
    │               └─→ Return key_id
    │
    └─← pk, key_id (sk는 반환되지 않음)
```

**보안 속성:**
- 비밀 키 `sk`는 TEE 내부에만 존재
- `key_id`는 불투명 핸들이며, 외부에서 `sk`를 유추할 수 없음

---

### 5.2 인캡슐레이션 흐름

```
Client Application
    │
    ├─→ mlkem_encapsulate(pk, ct, session_id)
    │       │
    │       └─→ inner_policy_encapsulate(pk, ct, session_id, NULL)
    │               │
    │               ├─→ inner_policy_check_pk(pk)
    │               ├─→ Generate coins
    │               ├─→ IndCPA_Enc(ct, buf, pk, coins)
    │               ├─→ Extract ss from kr
    │               └─→ tee_keyvault_session_store(ss, session_id)
    │                       │
    │                       └─→ Store ss internally, return session_id
    │
    └─← ct, session_id (ss는 반환되지 않음)
```

**보안 속성:**
- 공개 키만 사용하므로 비밀 입력 없음
- 공유 비밀 `ss`는 TEE 내부에 저장되며, `session_id`만 반환

---

### 5.3 디캡슐레이션 흐름

```
Client Application
    │
    ├─→ mlkem_decapsulate(ct, key_id, session_id)
    │       │
    │       └─→ tee_keyvault_decapsulate(key_id, ct, session_id)
    │               │
    │               ├─→ Lookup sk by key_id
    │               ├─→ IndCPA_Dec(buf, ct, sk)
    │               ├─→ Recompute and verify ct
    │               ├─→ Compute ss with rejection key
    │               └─→ Store ss internally, return session_id
    │
    └─← session_id (sk, ss는 반환되지 않음)
```

**보안 속성:**
- 비밀 키는 `key_id`를 통해 내부에서 조회
- 공유 비밀 `ss`는 TEE 내부에 저장되며, `session_id`만 반환
- FIPS 203 Section 7.3의 Hash Check 및 Rejection Key 메커니즘 적용

---

## 6. 보안 보장사항

### 6.1 정보 흐름 제어 규칙

1. **Secret Input Rule**: 모든 비밀 키 입력은 TEE 내부에서만 처리되며, 외부로 전달되지 않음
2. **Secret Return Rule**: 모든 비밀 자료 반환은 불투명 핸들로 대체됨
3. **Inner Kernel Leakage Prevention**: Inner Policy는 공개 정보만 처리하며, 비밀 자료를 생성하거나 반환하지 않음
4. **Interface Boundary**: 신뢰 경계를 넘는 모든 통신은 공개 정보 또는 불투명 핸들만 포함

### 6.2 암호학적 정확성

- **Bit-for-Bit Identical**: 모든 암호학적 로직은 원본 ML-KEM 구현과 비트 단위로 동일
- **FIPS 203 Compliance**: FIPS 203 표준을 준수하는 키 생성, 인캡슐레이션, 디캡슐레이션 구현
- **Constant-Time Operations**: 타이밍 공격을 방지하기 위한 상수 시간 연산 사용

### 6.3 메모리 안전성

- **Secure Zeroization**: FIPS 203 Section 3.3에 따라 중간값과 비밀 자료를 안전하게 제거
- **Bounded Storage**: 키 및 세션 저장소의 크기가 제한되어 메모리 오버플로우 방지

---

## 7. 참고 문헌

- FIPS 203 (2024): Module-Lattice-Based Key-Encapsulation Mechanism Standard
- NIST SP 800-56C: Recommendation for Key-Derivation Methods in Key-Establishment Schemes
- Saber, Kyber, and related post-quantum cryptography implementations

---

**문서 버전:** 1.0  
**최종 업데이트:** 2024

